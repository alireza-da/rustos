//! User processes: loading an ELF into a fresh address space and building the
//! Linux initial stack (argc, argv, envp, auxv) exactly as Linux does.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::sync::ProcessMutex as Mutex;

use crate::arch::Prot;
use crate::elf::{self, PF_R, PF_W, PF_X, PT_INTERP, PT_LOAD, PT_PHDR};
use crate::file::{Fd, OpenFile};
use crate::fs::{self, S_IFMT, S_IFREG};
use crate::signal::{self, SIGCHLD, SigState, ThreadSig};
use crate::sync::IrqMutex;
use crate::syscall::errno::{
    E2BIG, EACCES, EBADF, ECHILD, EINVAL, ELOOP, EMFILE, ENOEXEC, ENOMEM, EPERM, ERESTARTSYS, ESRCH,
};
use crate::{arch, mm, sched};

pub const PAGE: usize = mm::PAGE_SIZE as usize;
pub const STACK_TOP: usize = 0x0000_7fff_ffff_f000;
// shortcut: stack is mapped up front and cannot grow; add demand paging for stack growth.
const STACK_SIZE: usize = 256 * 1024;
/// Where static-pie executables are loaded (Linux's ELF_ET_DYN_BASE).
const PIE_BASE: usize = 0x5555_5555_4000;
pub const MMAP_BASE: usize = 0x7000_0000_0000;
/// Where the program interpreter (ld.so) goes: the start of the mmap area.
const INTERP_BASE: usize = MMAP_BASE;
pub const RW: Prot = Prot {
    read: true,
    write: true,
    exec: false,
};
pub const MMAP_END: usize = STACK_TOP - STACK_SIZE;

// Linux auxiliary vector keys (include/uapi/linux/auxvec.h).
const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHENT: usize = 4;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
const AT_BASE: usize = 7;
const AT_ENTRY: usize = 9;
const AT_UID: usize = 11;
const AT_EUID: usize = 12;
const AT_GID: usize = 13;
const AT_EGID: usize = 14;
const AT_CLKTCK: usize = 17;
const AT_SECURE: usize = 23;
const AT_RANDOM: usize = 25;
const AT_EXECFN: usize = 31;

/// A thread: what others may need to know about it.
pub struct Task {
    pub tid: u64,
    /// Its process (thread group) id: the first thread's id.
    pub tgid: u64,
    /// The thread group's shared signal state and thread list.
    pub group: Arc<SigState>,
    pub sig: ThreadSig,
    /// set_tid_address / CLONE_CHILD_CLEARTID: a user word zeroed and futex-woken when the
    /// thread exits (how pthread_join waits).
    pub clear_tid: AtomicUsize,
}

impl Task {
    /// Thread `tid` of group `tgid`, added to `group`, with `blocked` signals masked.
    pub fn new(tid: u64, tgid: u64, group: Arc<SigState>, blocked: u64) -> Arc<Task> {
        let task = Arc::new(Task {
            tid,
            tgid,
            group: group.clone(),
            sig: ThreadSig::new(blocked),
            clear_tid: AtomicUsize::new(0),
        });
        group.add_task(task.clone());
        task
    }
}

/// The calling thread's process id (its thread group's); a kernel thread's own id.
pub fn current_pid() -> u64 {
    sched::current_task().map_or_else(sched::current_id, |t| t.tgid)
}

/// Highest fd + 1, as RLIMIT_NOFILE reports.
pub const MAX_FDS: usize = 1024;

pub struct Process {
    pub brk_start: usize,
    pub brk: usize,
    pub mmap_next: usize,
    pub fds: Vec<Option<Fd>>,
    /// Absolute, normalized working directory.
    pub cwd: String,
    /// Absolute path of the running program (/proc/self/exe).
    pub exe: String,
    /// Program name (/proc/pid/comm): the file name exec was given, at most 15 bytes.
    pub comm: String,
    /// Arguments it was started with (/proc/self/cmdline).
    pub args: Vec<String>,
    /// Address space (page table root).
    pub root: u64,
    pub umask: u32,
    pub signals: Arc<SigState>,
}

impl Process {
    pub fn file(&self, fd: usize) -> Result<Arc<OpenFile>, usize> {
        let fd = self.fds.get(fd).and_then(Option::as_ref).ok_or(EBADF)?;
        Ok(fd.file.clone())
    }

    /// Installs `fd` at the lowest free number >= `min`.
    pub fn add_fd(&mut self, fd: Fd, min: usize) -> Result<usize, usize> {
        let n = (min..MAX_FDS).find(|&i| self.fds.get(i).is_none_or(Option::is_none));
        let n = n.ok_or(if min >= MAX_FDS { EINVAL } else { EMFILE })?;
        self.set_fd(n, Some(fd));
        Ok(n)
    }

    pub fn set_fd(&mut self, n: usize, fd: Option<Fd>) {
        if self.fds.len() <= n {
            self.fds.resize(n + 1, None);
        }
        self.fds[n] = fd;
    }

    /// The child's copy at fork, in address space `root`: same open files, directory and
    /// memory layout.
    pub fn fork(&self, root: u64) -> Process {
        Process {
            args: self.args.clone(),
            root,
            umask: self.umask,
            brk_start: self.brk_start,
            brk: self.brk,
            mmap_next: self.mmap_next,
            fds: self.fds.clone(),
            cwd: self.cwd.clone(),
            exe: self.exe.clone(),
            comm: self.comm.clone(),
            signals: self.signals.fork(),
        }
    }
}

#[derive(Clone, Copy)]
enum State {
    Running,
    /// Stopped by a signal; `reported` once a wait() with WUNTRACED has seen it.
    Stopped {
        sig: i32,
        reported: bool,
    },
    Continued {
        reported: bool,
    },
    /// Exited, with its wait status; removed when reaped.
    Zombie(i32),
}

/// What other processes need to know about a process: family, group, state, signals.
struct Entry {
    ppid: u64,
    pgid: u64,
    sid: u64,
    state: State,
    signals: Arc<SigState>,
    process: Weak<Mutex<Process>>,
    /// Creation time, microseconds since boot.
    start_us: u64,
}

/// Every process not yet reaped, keyed by pid.
static TABLE: IrqMutex<BTreeMap<u64, Entry>> = IrqMutex::new(BTreeMap::new());

/// Adds process `pid`, child of `ppid`, in its parent's process group and session
/// (its own, for init).
pub fn register(pid: u64, ppid: u64, process: &Arc<Mutex<Process>>) {
    let signals = process.lock().signals.clone();
    let (process, start_us) = (Arc::downgrade(process), arch::now_us());
    let mut table = TABLE.lock();
    let (pgid, sid) = table.get(&ppid).map_or((pid, pid), |e| (e.pgid, e.sid));
    let state = State::Running;
    table.insert(
        pid,
        Entry {
            ppid,
            pgid,
            sid,
            state,
            signals,
            process,
            start_us,
        },
    );
}

/// What /proc shows about a process.
pub struct Info {
    pub ppid: u64,
    pub pgid: u64,
    pub sid: u64,
    /// Linux state letter: R (running), S (sleeping or ready), T (stopped), Z (zombie).
    pub state: char,
    /// CPU it runs on, or last ran on.
    pub cpu: usize,
    pub start_us: u64,
    /// None once it has exited (its memory and files are gone).
    pub process: Option<Arc<Mutex<Process>>>,
    pub signals: Arc<SigState>,
}

/// Every process not yet reaped.
pub fn pids() -> Vec<u64> {
    TABLE.lock().keys().copied().collect()
}

pub fn info(pid: u64) -> Option<Info> {
    let (cpu, running) = sched::whereabouts(pid).unwrap_or((0, false));
    let table = TABLE.lock();
    let e = table.get(&pid)?;
    let state = match e.state {
        State::Zombie(_) => 'Z',
        State::Stopped { .. } => 'T',
        _ if running => 'R',
        _ => 'S',
    };
    Some(Info {
        ppid: e.ppid,
        pgid: e.pgid,
        sid: e.sid,
        state,
        cpu,
        start_us: e.start_us,
        process: e.process.upgrade(),
        signals: e.signals.clone(),
    })
}

pub fn ppid(pid: u64) -> u64 {
    TABLE.lock().get(&pid).map_or(0, |e| e.ppid)
}

/// Process group and session of `pid`.
pub fn group(pid: u64) -> Result<(u64, u64), usize> {
    TABLE.lock().get(&pid).map(|e| (e.pgid, e.sid)).ok_or(ESRCH)
}

/// setpgid: moves `pid` (0: the caller, or one of its children) into group `pgid`
/// (0: its own), which must be in the same session.
pub fn setpgid(caller: u64, pid: u64, pgid: u64) -> Result<(), usize> {
    let pid = if pid == 0 { caller } else { pid };
    let pgid = if pgid == 0 { pid } else { pgid };
    let mut table = TABLE.lock();
    let e = table.get(&pid).ok_or(ESRCH)?;
    if pid != caller && e.ppid != caller {
        return Err(ESRCH);
    }
    let sid = e.sid;
    let group_exists = table.values().any(|x| x.pgid == pgid && x.sid == sid);
    if sid == pid || (pgid != pid && !group_exists) {
        return Err(EPERM);
    }
    table.get_mut(&pid).unwrap().pgid = pgid;
    Ok(())
}

/// setsid: makes the caller the leader of a new session and process group.
pub fn setsid(caller: u64) -> Result<u64, usize> {
    let mut table = TABLE.lock();
    if table.values().any(|e| e.pgid == caller) {
        return Err(EPERM);
    }
    let e = table.get_mut(&caller).ok_or(ESRCH)?;
    (e.pgid, e.sid) = (caller, caller);
    Ok(caller)
}

/// Sends `sig` (0: none, just check) to the live processes selected as kill(2) does:
/// `pid` > 0 that process, 0 the caller's group, -1 all but init and the caller,
/// < -1 group `-pid`.
pub fn kill(caller: u64, pid: isize, sig: usize) -> Result<(), usize> {
    if sig > signal::NSIG {
        return Err(EINVAL);
    }
    let table = TABLE.lock();
    let my_group = table.get(&caller).map_or(0, |e| e.pgid);
    let mut found = false;
    for (&id, e) in table.iter() {
        let hit = match pid {
            p if p > 0 => id == p as u64,
            0 => e.pgid == my_group,
            -1 => id != 1 && id != caller,
            p => e.pgid == p.unsigned_abs() as u64,
        };
        if hit && !matches!(e.state, State::Zombie(_)) {
            found = true;
            if sig != 0 {
                signal::send(id, &e.signals, sig);
            }
        }
    }
    if found { Ok(()) } else { Err(ESRCH) }
}

/// tkill/tgkill: sends `sig` (0: none, just check) to thread `tid`, of process `tgid` if
/// given.
pub fn kill_thread(tgid: Option<u64>, tid: u64, sig: usize) -> Result<(), usize> {
    if sig > signal::NSIG {
        return Err(EINVAL);
    }
    let groups: Vec<Arc<SigState>> = TABLE
        .lock()
        .iter()
        .filter(|&(&id, _)| tgid.is_none_or(|g| g == id))
        .map(|(_, e)| e.signals.clone())
        .collect();
    let task = groups.iter().find_map(|g| g.task(tid)).ok_or(ESRCH)?;
    if sig != 0 {
        signal::send_thread(&task, sig);
    }
    Ok(())
}

/// Sends `sig` to every live process in group `pgid` (the terminal's foreground group).
pub fn kill_group(pgid: u64, sig: usize) {
    let table = TABLE.lock();
    for (&id, e) in table.iter() {
        if e.pgid == pgid && !matches!(e.state, State::Zombie(_)) {
            signal::send(id, &e.signals, sig);
        }
    }
}

/// Records that `pid` stopped with `sig` (None: continued) and tells its parent.
pub fn set_stopped(pid: u64, sig: Option<i32>) {
    let mut table = TABLE.lock();
    let Some(e) = table.get_mut(&pid) else { return };
    e.state = match sig {
        Some(sig) => State::Stopped {
            sig,
            reported: false,
        },
        None => State::Continued { reported: false },
    };
    let ppid = e.ppid;
    if let Some(parent) = table.get(&ppid)
        && parent.signals.wants_stop_notice()
    {
        signal::send(ppid, &parent.signals, SIGCHLD);
    }
}

/// Turns the calling kernel thread into PID 1 with the console on fds 0-2, then execs `path`.
/// Returns only on failure, with the errno.
pub fn start_init(path: &str, env: &[&str]) -> usize {
    let console = Fd {
        file: OpenFile::console(),
        cloexec: false,
    };
    let process = Arc::new(Mutex::new(Process {
        brk_start: 0,
        brk: 0,
        mmap_next: MMAP_BASE,
        fds: vec![Some(console.clone()), Some(console.clone()), Some(console)],
        cwd: "/".into(),
        exe: String::new(),
        comm: String::new(),
        args: Vec::new(),
        root: 0,
        umask: 0o022,
        signals: SigState::new(),
    }));
    let pid = sched::current_id();
    let task = Task::new(pid, pid, process.lock().signals.clone(), 0);
    register(pid, 0, &process);
    sched::become_user(process, task);
    let env = env.iter().map(|s| s.to_string()).collect();
    execve(path, vec![path.to_string()], env)
}

/// wait4: waits for a child of `parent` selected by `pid` (as in kill(2), but -1 is any
/// child) to exit, or with WUNTRACED/WCONTINUED to stop or continue. Returns
/// `(pid, wait status)`, or `(0, 0)` with WNOHANG if none has changed yet.
pub fn wait(parent: u64, pid: isize, options: usize) -> Result<(u64, i32), usize> {
    const WNOHANG: usize = 1;
    const WUNTRACED: usize = 2;
    const WCONTINUED: usize = 8;
    loop {
        {
            let mut table = TABLE.lock();
            let my_group = table.get(&parent).map_or(0, |e| e.pgid);
            let mut any = false;
            let mut found = None;
            for (&id, e) in table.iter_mut() {
                let selected = e.ppid == parent
                    && match pid {
                        p if p > 0 => id == p as u64,
                        0 => e.pgid == my_group,
                        -1 => true,
                        p => e.pgid == p.unsigned_abs() as u64,
                    };
                if !selected {
                    continue;
                }
                any = true;
                found = match e.state {
                    State::Zombie(status) => Some((id, status, true)),
                    State::Stopped {
                        sig,
                        reported: false,
                    } if options & WUNTRACED != 0 => {
                        e.state = State::Stopped {
                            sig,
                            reported: true,
                        };
                        Some((id, sig << 8 | 0x7f, false))
                    }
                    State::Continued { reported: false } if options & WCONTINUED != 0 => {
                        e.state = State::Continued { reported: true };
                        Some((id, 0xffff, false))
                    }
                    _ => continue,
                };
                break;
            }
            if let Some((id, status, reap)) = found {
                if reap {
                    table.remove(&id);
                }
                return Ok((id, status));
            }
            if !any {
                return Err(ECHILD);
            }
            if options & WNOHANG != 0 {
                return Ok((0, 0));
            }
        }
        if signal::interrupted() {
            return Err(ERESTARTSYS);
        }
        // shortcut: polls by yielding; add a wait queue woken on child exit.
        sched::yield_now();
    }
}

/// Ends the whole process with wait status `status` (exit_group, fatal signals): every
/// thread exits, this one now and the others on their way back to user mode.
pub fn exit_group(status: i32) -> ! {
    if let Some(t) = sched::current_task() {
        t.group.exit_group(status);
    }
    exit_thread(status)
}

/// Ends the calling thread. Its clear_tid word is zeroed and woken, for pthread_join. The
/// last thread to go ends the process with the group's exit status, or else `status`: it
/// closes the files, frees the memory, hands the children to init and leaves a zombie for
/// the parent to reap (unless the parent ignores SIGCHLD), then sends the parent SIGCHLD.
pub fn exit_thread(status: i32) -> ! {
    let task = sched::current_task().expect("exit from a kernel thread");
    let tid_word = task.clear_tid.swap(0, Ordering::SeqCst);
    if tid_word != 0 && crate::syscall::copy_out(tid_word, &0u32.to_le_bytes()).is_ok() {
        crate::futex::wake(arch::current_root(), tid_word, 1, u32::MAX);
    }
    // Off the address space first: the last thread frees it.
    let root = sched::replace_root(0);
    if !task.group.remove_task(task.tid) {
        drop(task);
        sched::exit();
    }
    let status = task.group.exit_status().unwrap_or(status);
    let pid = task.tgid;
    drop(task);
    if let Some(p) = sched::current_process() {
        p.lock().fds.clear();
    }
    arch::free_address_space(root);
    {
        let mut table = TABLE.lock();
        for e in table.values_mut().filter(|e| e.ppid == pid) {
            e.ppid = 1;
        }
        let ppid = table.get(&pid).map_or(0, |e| e.ppid);
        match table.get(&ppid).map(|p| p.signals.clone()) {
            Some(parent) => {
                if parent.reaps_children() {
                    table.remove(&pid);
                } else if let Some(e) = table.get_mut(&pid) {
                    e.state = State::Zombie(status);
                }
                signal::send(ppid, &parent, SIGCHLD);
            }
            None => {
                table.remove(&pid); // no parent left to reap it
            }
        }
    }
    sched::exit()
}

pub fn page_up(x: usize) -> usize {
    x.next_multiple_of(PAGE)
}

/// Maps `[vaddr, vaddr + len)` in `root`, reusing pages already mapped there and
/// zero-filling new ones, then copies `data` (at most `len` bytes) to `vaddr`.
pub fn map(
    root: u64,
    vaddr: usize,
    len: usize,
    data: &[u8],
    prot: Prot,
) -> Result<(), &'static str> {
    let end = vaddr
        .checked_add(len)
        .filter(|&e| e <= arch::USER_END)
        .ok_or("address outside user space")?;
    let mut page = vaddr & !(PAGE - 1);
    while page < end {
        let phys = match arch::mapped_page(root, page) {
            Some(phys) => phys,
            None => {
                let frame = mm::alloc_frame().ok_or("out of memory")?;
                unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, PAGE) };
                if let Err(e) = arch::map_user(root, page, frame, prot) {
                    unsafe { mm::free_frame(frame) };
                    return Err(e);
                }
                frame
            }
        };
        let (lo, hi) = (page.max(vaddr), (page + PAGE).min(vaddr + data.len()));
        if lo < hi {
            let dst = (mm::phys_to_virt(phys) as usize + (lo - page)) as *mut u8;
            unsafe { core::ptr::copy_nonoverlapping(data[lo - vaddr..].as_ptr(), dst, hi - lo) };
        }
        page += PAGE;
    }
    Ok(())
}

/// Unmaps `[start, start + len)` in `root` and frees its pages; unmapped holes are fine.
/// The caller holds the process lock, which guards page table edits.
pub fn unmap(root: u64, start: usize, len: usize) {
    let frames: Vec<u64> = (start..start.saturating_add(len))
        .step_by(PAGE)
        .filter_map(|page| arch::unmap_user(root, page))
        .collect();
    if !frames.is_empty() {
        arch::flush_tlb(root); // another thread's CPU may still reach the frames
    }
    for frame in frames {
        unsafe { mm::free_frame(frame) };
    }
}

/// Replaces the current process's program with the one at `path`, like execve(): ELF
/// executables, and `#!` scripts run by their interpreter. Returns only on failure, with the
/// errno; the process is unchanged then.
pub fn execve(path: &str, args: Vec<String>, env: Vec<String>) -> usize {
    match prepare_exec(path, args, env) {
        Ok((entry, sp)) => unsafe { arch::enter_user(entry, sp) },
        Err(e) => e,
    }
}

/// Everything up to the jump to user mode, so all of it is dropped before that jump.
fn prepare_exec(
    path: &str,
    mut args: Vec<String>,
    env: Vec<String>,
) -> Result<(usize, usize), usize> {
    let p = sched::current_process().ok_or(EINVAL)?;
    let task = sched::current_task().ok_or(EINVAL)?;
    let cwd = p.lock().cwd.clone();
    let comm = path
        .rsplit('/')
        .next()
        .unwrap_or("")
        .chars()
        .take(15)
        .collect();
    let mut path = path.to_string();
    // A script's interpreter may itself be a script, up to Linux's limit of 4 levels.
    for _ in 0..5 {
        let (node, real) = fs::resolve_path(&cwd, &path, true)?;
        let mode = node.mode();
        let data = node.contents().filter(|_| mode & S_IFMT == S_IFREG);
        let Some(data) = data.filter(|_| mode & 0o111 != 0) else {
            return Err(EACCES);
        };
        if let Some(rest) = data.strip_prefix(b"#!") {
            args = shebang(rest, path, args)?;
            path = args[0].clone();
            continue;
        }
        let img = load(&data, &path, &args, &env)?;
        // Point of no return: the old program is gone from here on, with its other threads.
        // shortcut: the calling thread keeps its id; Linux gives it the process id.
        if !task.group.kill_other_threads(task.tid) {
            arch::free_address_space(img.root);
            exit_thread(0); // another thread is ending the process
        }
        arch::free_address_space(sched::replace_root(img.root));
        sched::set_tls(0);
        let mut p = p.lock();
        (p.brk_start, p.brk, p.mmap_next) = (img.brk, img.brk, img.mmap_next);
        p.exe = real;
        p.comm = comm;
        p.root = img.root;
        p.args = args;
        p.signals.exec(&task);
        for fd in p.fds.iter_mut() {
            if fd.as_ref().is_some_and(|f| f.cloexec) {
                *fd = None;
            }
        }
        arch::restore_fpu(&arch::FpuState::default());
        return Ok((img.entry, img.sp));
    }
    Err(ELOOP)
}

/// Arguments for running script `path` (whose first line, after `#!`, is `line`) with
/// `args`: interpreter, its optional single argument, the script path, then `args[1..]`.
fn shebang(line: &[u8], path: String, args: Vec<String>) -> Result<Vec<String>, usize> {
    let end = line.iter().position(|&b| b == b'\n').unwrap_or(line.len());
    let line = core::str::from_utf8(&line[..end]).map_err(|_| ENOEXEC)?;
    let line = line.trim_matches([' ', '\t', '\r']);
    let (interp, arg) = match line.split_once([' ', '\t']) {
        Some((i, a)) => (i, a.trim_matches([' ', '\t'])),
        None => (line, ""),
    };
    if interp.is_empty() {
        return Err(ENOEXEC);
    }
    let mut new = vec![interp.to_string()];
    if !arg.is_empty() {
        new.push(arg.to_string());
    }
    new.push(path);
    new.extend(args.into_iter().skip(1));
    Ok(new)
}

struct Image {
    root: u64,
    entry: usize,
    sp: usize,
    brk: usize,
    mmap_next: usize,
}

/// Builds a new address space holding the ELF `image` and its initial stack.
fn load(image: &[u8], path: &str, args: &[String], env: &[String]) -> Result<Image, usize> {
    let elf = elf::parse(image).map_err(|_| ENOEXEC)?;
    let root = arch::new_address_space().ok_or(ENOMEM)?;
    let img = build(&elf, image, root, path, args, env);
    if img.is_err() {
        arch::free_address_space(root);
    }
    img
}

fn build(
    elf: &elf::Elf,
    image: &[u8],
    root: u64,
    path: &str,
    args: &[String],
    env: &[String],
) -> Result<Image, usize> {
    let base = if elf.pie { PIE_BASE } else { 0 };
    let end = load_segments(elf, image, root, base, MMAP_BASE)?;
    // Program headers: PT_PHDR, else wherever the segment holding them was loaded.
    let phdr_addr = elf
        .phdrs
        .iter()
        .find(|p| p.kind == PT_PHDR)
        .map(|p| base + p.vaddr);
    let phdr_addr = phdr_addr.or_else(|| {
        let p = elf.phdrs.iter().find(|p| {
            p.kind == PT_LOAD && p.offset <= elf.phoff && elf.phoff < p.offset + p.filesz
        })?;
        Some(base + p.vaddr + (elf.phoff - p.offset))
    });

    // Dynamically linked: load the interpreter (ld.so) too and start there; it loads the
    // libraries and then jumps to the program's entry (AT_ENTRY).
    let (entry, interp_base, mmap_next) = match elf.phdrs.iter().find(|p| p.kind == PT_INTERP) {
        Some(p) => {
            let name = image.get(p.offset..p.offset + p.filesz).ok_or(ENOEXEC)?;
            let name = name.strip_suffix(&[0]).unwrap_or(name);
            let name = core::str::from_utf8(name).map_err(|_| ENOEXEC)?;
            let ld_image = fs::resolve("/", name, true)?.contents().ok_or(EACCES)?;
            let ld = elf::parse(&ld_image).map_err(|_| ENOEXEC)?;
            if !ld.pie || ld.phdrs.iter().any(|p| p.kind == PT_INTERP) {
                return Err(ENOEXEC);
            }
            let ld_end = load_segments(&ld, &ld_image, root, INTERP_BASE, MMAP_END)?;
            (INTERP_BASE + ld.entry, INTERP_BASE, page_up(ld_end))
        }
        None => (base + elf.entry, 0, MMAP_BASE),
    };

    // Initial stack, top down: strings and random bytes, then (16-byte aligned)
    // argc, argv[], NULL, envp[], NULL, auxv pairs, AT_NULL.
    let mut strings = Vec::new();
    let random_at = strings.len();
    for _ in 0..2 {
        strings.extend_from_slice(&arch::random_u64().to_le_bytes());
    }
    let mut add = |s: &str| {
        let at = strings.len();
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        at
    };
    let execfn_at = add(path);
    let arg_at: Vec<usize> = args.iter().map(|s| add(s)).collect();
    let env_at: Vec<usize> = env.iter().map(|s| add(s)).collect();
    let strings_base = (STACK_TOP - strings.len()) & !15;

    let auxv = [
        (AT_PHDR, phdr_addr.unwrap_or(0)),
        (AT_PHENT, elf::PHDR_SIZE),
        (AT_PHNUM, elf.phdrs.len()),
        (AT_PAGESZ, PAGE),
        (AT_BASE, interp_base),
        (AT_ENTRY, base + elf.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, strings_base + random_at),
        (AT_EXECFN, strings_base + execfn_at),
        (AT_NULL, 0),
    ];
    let mut words = Vec::new();
    words.push(args.len());
    words.extend(arg_at.iter().map(|o| strings_base + o));
    words.push(0);
    words.extend(env_at.iter().map(|o| strings_base + o));
    words.push(0);
    words.extend(auxv.iter().flat_map(|&(k, v)| [k, v]));
    let sp = (strings_base - words.len() * 8) & !15;
    if STACK_TOP - sp > STACK_SIZE / 4 {
        return Err(E2BIG);
    }

    let mut stack = Vec::with_capacity(STACK_TOP - sp);
    stack.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    stack.resize(strings_base - sp, 0);
    stack.extend_from_slice(&strings);
    map(root, STACK_TOP - STACK_SIZE, STACK_SIZE, &[], RW).map_err(|_| ENOMEM)?;
    map(root, sp, stack.len(), &stack, RW).map_err(|_| ENOMEM)?;

    Ok(Image {
        root,
        entry,
        sp,
        brk: page_up(end),
        mmap_next,
    })
}

/// Maps the PT_LOAD segments of `elf` at `base`, all below `limit`; returns their end.
fn load_segments(
    elf: &elf::Elf,
    image: &[u8],
    root: u64,
    base: usize,
    limit: usize,
) -> Result<usize, usize> {
    let mut end = 0;
    for p in elf.phdrs.iter().filter(|p| p.kind == PT_LOAD) {
        let start = base.checked_add(p.vaddr).ok_or(ENOEXEC)?;
        let seg_end = start.checked_add(p.memsz).filter(|&e| e <= limit);
        end = end.max(seg_end.ok_or(ENOEXEC)?);
        let prot = Prot {
            read: p.flags & PF_R != 0,
            write: p.flags & PF_W != 0,
            exec: p.flags & PF_X != 0,
        };
        let data = &image[p.offset..p.offset + p.filesz];
        map(root, start, p.memsz, data, prot).map_err(|_| ENOMEM)?;
    }
    Ok(end)
}
