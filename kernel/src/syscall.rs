//! Linux system calls. Numbers, arguments, structures and errno values follow the Linux ABI
//! exactly so unmodified Linux binaries run. Unknown calls are logged and return -ENOSYS.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use limine::request::DateAtBootRequest;

use crate::arch::{self, Prot, UserRegs, nr};
use crate::file::{Fd, O_NONBLOCK, OpenFile, Target};
use crate::fs::{self, Kind, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::process::{self, MAX_FDS, PAGE, Process, Task};
use crate::sync::ProcessMutex;
use crate::vm::{Area, FileData, Mm, Source};
use crate::{mm, sched, signal};

mod event;
mod socket;
mod vfs;

/// errno values (include/uapi/asm-generic/errno-base.h and errno.h).
pub mod errno {
    pub const EPERM: usize = 1;
    pub const ENOENT: usize = 2;
    pub const ESRCH: usize = 3;
    pub const EINTR: usize = 4;
    pub const EIO: usize = 5;
    pub const E2BIG: usize = 7;
    pub const ENOEXEC: usize = 8;
    pub const EBADF: usize = 9;
    pub const ECHILD: usize = 10;
    pub const EAGAIN: usize = 11;
    pub const ENOMEM: usize = 12;
    pub const EACCES: usize = 13;
    pub const EFAULT: usize = 14;
    pub const ENOTBLK: usize = 15;
    pub const EBUSY: usize = 16;
    pub const EEXIST: usize = 17;
    pub const EXDEV: usize = 18;
    pub const ENODEV: usize = 19;
    pub const ENOTDIR: usize = 20;
    pub const EISDIR: usize = 21;
    pub const EINVAL: usize = 22;
    pub const EMFILE: usize = 24;
    pub const ENOTTY: usize = 25;
    pub const EFBIG: usize = 27;
    pub const ENOSPC: usize = 28;
    pub const ESPIPE: usize = 29;
    pub const EROFS: usize = 30;
    pub const EMLINK: usize = 31;
    pub const EPIPE: usize = 32;
    pub const ERANGE: usize = 34;
    pub const ENAMETOOLONG: usize = 36;
    pub const ENOSYS: usize = 38;
    pub const ENOTEMPTY: usize = 39;
    pub const ELOOP: usize = 40;
    pub const ENOTSOCK: usize = 88;
    pub const EDESTADDRREQ: usize = 89;
    pub const EMSGSIZE: usize = 90;
    pub const EPROTOTYPE: usize = 91;
    pub const ENOPROTOOPT: usize = 92;
    pub const EPROTONOSUPPORT: usize = 93;
    pub const ESOCKTNOSUPPORT: usize = 94;
    pub const EOPNOTSUPP: usize = 95;
    pub const EAFNOSUPPORT: usize = 97;
    pub const EADDRINUSE: usize = 98;
    pub const EADDRNOTAVAIL: usize = 99;
    pub const ENETUNREACH: usize = 101;
    pub const EISCONN: usize = 106;
    pub const ENOBUFS: usize = 105;
    pub const ENOTCONN: usize = 107;
    pub const ECONNREFUSED: usize = 111;
    pub const EALREADY: usize = 114;
    pub const EINPROGRESS: usize = 115;
    pub const ETIMEDOUT: usize = 110;
    /// The filesystem is corrupted (Linux's EFSCORRUPTED).
    pub const EUCLEAN: usize = 117;
    /// Kernel-internal (never seen by programs): restart the call after a signal unless its
    /// handler lacks SA_RESTART, in which case the call fails with EINTR.
    pub const ERESTARTSYS: usize = 512;
    /// Kernel-internal: restart only if no handler ran, else fail with EINTR.
    pub const ERESTARTNOHAND: usize = 514;
}
use errno::*;

type Res<T> = core::result::Result<T, usize>;
type Result = Res<usize>;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: usize = 0x100;
const NOFOLLOW: usize = AT_SYMLINK_NOFOLLOW;
const AT_EMPTY_PATH: usize = 0x1000;
const O_ACCMODE: usize = 3;
const O_WRONLY: usize = 1;
const O_CREAT: usize = 0o100;
const O_EXCL: usize = 0o200;
const O_TRUNC: usize = 0o1000;
const O_APPEND: usize = 0o2000;
const O_DIRECTORY: usize = 0o200000;
const O_NOFOLLOW: usize = 0o400000;
const O_CLOEXEC: usize = 0o2000000;
const PATH_MAX: usize = 4096;
/// Total bytes of argv + envp execve accepts (Linux: a quarter of the stack limit).
const ARG_MAX: usize = 128 * 1024;

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOT_DATE: DateAtBootRequest = DateAtBootRequest::new();

pub fn dispatch(n: usize, a: [usize; 6], regs: &mut UserRegs) -> isize {
    let cwd = AT_FDCWD as usize;
    let r = match n {
        nr::READ => read(a[0], a[1], a[2]),
        nr::WRITE => write(a[0], a[1], a[2]),
        nr::READV => vector(a[0], a[1], a[2], read),
        nr::WRITEV => vector(a[0], a[1], a[2], write),
        nr::OPEN => vfs::openat(cwd, a[0], a[1], a[2]),
        nr::OPENAT => vfs::openat(a[0], a[1], a[2], a[3]),
        nr::CREAT => vfs::openat(cwd, a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1]),
        nr::CLOSE => close(a[0]),
        nr::LSEEK => with_file(a[0], |f| f.seek(a[1] as i64, a[2])),
        nr::STAT => user_path(a[0]).and_then(|p| stat(cwd, &p, 0, a[1], false)),
        nr::LSTAT => user_path(a[0]).and_then(|p| stat(cwd, &p, NOFOLLOW, a[1], false)),
        nr::FSTAT => stat(a[0], "", AT_EMPTY_PATH, a[1], false),
        nr::NEWFSTATAT => user_path(a[1]).and_then(|p| stat(a[0], &p, a[3], a[2], false)),
        nr::STATX => user_path(a[1]).and_then(|p| stat(a[0], &p, a[2], a[4], true)),
        nr::PREAD64 => pread(a[0], a[1], a[2], a[3]),
        nr::PWRITE64 => pwrite(a[0], a[1], a[2], a[3]),
        nr::SENDFILE => vfs::sendfile(a[0], a[1], a[2], a[3]),
        nr::STATFS => vfs::statfs(Some(a[0]), None, a[1]),
        nr::FSTATFS => vfs::statfs(None, Some(a[0]), a[1]),
        nr::MKDIR => vfs::mkdirat(cwd, a[0], a[1]),
        nr::MKDIRAT => vfs::mkdirat(a[0], a[1], a[2]),
        nr::RMDIR => vfs::unlinkat(cwd, a[0], 0x200),
        nr::UNLINK => vfs::unlinkat(cwd, a[0], 0),
        nr::UNLINKAT => vfs::unlinkat(a[0], a[1], a[2]),
        nr::RENAME => vfs::renameat2(cwd, a[0], cwd, a[1], 0),
        nr::RENAMEAT => vfs::renameat2(a[0], a[1], a[2], a[3], 0),
        nr::RENAMEAT2 => vfs::renameat2(a[0], a[1], a[2], a[3], a[4]),
        nr::LINK => vfs::linkat(cwd, a[0], cwd, a[1], 0),
        nr::LINKAT => vfs::linkat(a[0], a[1], a[2], a[3], a[4]),
        nr::SYMLINK => vfs::symlinkat(a[0], cwd, a[1]),
        nr::SYMLINKAT => vfs::symlinkat(a[0], a[1], a[2]),
        nr::TRUNCATE => vfs::truncate(a[0], a[1]),
        nr::FTRUNCATE => vfs::ftruncate(a[0], a[1]),
        nr::CHMOD => vfs::chmod(cwd, a[0], a[1], 0),
        nr::FCHMOD => vfs::chmod(a[0], 0, a[1], 0),
        nr::FCHMODAT => vfs::chmod(a[0], a[1], a[2], 0), // the syscall has no flags argument
        nr::CHOWN => vfs::chown(cwd, a[0], a[1], a[2], 0),
        nr::LCHOWN => vfs::chown(cwd, a[0], a[1], a[2], NOFOLLOW),
        nr::FCHOWN => vfs::chown(a[0], 0, a[1], a[2], 0),
        nr::FCHOWNAT => vfs::chown(a[0], a[1], a[2], a[3], a[4]),
        nr::UTIMENSAT => vfs::utimensat(a[0], a[1], a[2], a[3]),
        // shortcut: everything is in memory, so there is nothing to flush.
        nr::FSYNC | nr::FDATASYNC => with_file(a[0], |f| f.inode().map_or(Ok(0), |n| n.sync())),
        nr::SYNCFS => with_file(a[0], |f| f.inode().map_or(Ok(0), |n| n.sync_fs())),
        nr::SYNC => {
            fs::sync_all();
            Ok(0)
        }
        nr::MOUNT => vfs::mount(a[0], a[1], a[2], a[3]),
        nr::UMOUNT2 => vfs::umount2(a[0]),
        nr::FCHDIR => vfs::fchdir(a[0]),
        nr::FADVISE64 => with_file(a[0], |_| Ok(0)), // advice only
        nr::NANOSLEEP => nanosleep(0, 0, a[0], a[1]),
        nr::CLOCK_NANOSLEEP => nanosleep(a[0], a[1], a[2], a[3]),
        nr::GETDENTS64 => getdents64(a[0], a[1], a[2]),
        nr::PIPE => pipe(a[0], 0),
        nr::PIPE2 => pipe(a[0], a[1]),
        nr::DUP => dup(a[0], None, 0),
        nr::DUP2 => dup(a[0], Some(a[1]), 0),
        nr::DUP3 if a[0] == a[1] => Err(EINVAL),
        nr::DUP3 => dup(a[0], Some(a[1]), a[2]),
        nr::FCNTL => fcntl(a[0], a[1], a[2]),
        nr::GETCWD => getcwd(a[0], a[1]),
        nr::CHDIR => chdir(a[0]),
        nr::ACCESS => access(cwd, a[0], a[1]),
        nr::FACCESSAT | nr::FACCESSAT2 => access(a[0], a[1], a[2]),
        nr::READLINK => readlinkat(cwd, a[0], a[1], a[2]),
        nr::READLINKAT => readlinkat(a[0], a[1], a[2], a[3]),
        nr::POLL => event::poll(a[0], a[1], event::ms_deadline(a[2]), None),
        nr::PPOLL => event::ppoll(a[0], a[1], a[2], a[3], a[4]),
        nr::SELECT => event::select_timeval(a[0], [a[1], a[2], a[3]], a[4]),
        nr::PSELECT6 => event::pselect6(a[0], [a[1], a[2], a[3]], a[4], a[5]),
        nr::EPOLL_CREATE if a[0] as i32 <= 0 => Err(EINVAL),
        nr::EPOLL_CREATE => event::epoll_create(0),
        nr::EPOLL_CREATE1 => event::epoll_create(a[0]),
        nr::EPOLL_CTL => event::epoll_ctl(a[0], a[1], a[2], a[3]),
        nr::EPOLL_WAIT => event::epoll_wait(a[0], a[1], a[2], event::ms_deadline(a[3]), None),
        nr::EPOLL_PWAIT => event::sigmask(a[4], a[5])
            .and_then(|m| event::epoll_wait(a[0], a[1], a[2], event::ms_deadline(a[3]), m)),
        nr::EPOLL_PWAIT2 => event::epoll_pwait2(a[0], a[1], a[2], a[3], a[4], a[5]),
        nr::SOCKET => socket::socket(a[0], a[1], a[2]),
        nr::SOCKETPAIR => socket::socketpair(a[0], a[1], a[2], a[3]),
        nr::BIND => socket::bind(a[0], a[1], a[2]),
        nr::CONNECT => socket::connect(a[0], a[1], a[2]),
        nr::LISTEN => socket::listen(a[0], a[1]),
        nr::ACCEPT => socket::accept4(a[0], a[1], a[2], 0),
        nr::ACCEPT4 => socket::accept4(a[0], a[1], a[2], a[3]),
        nr::GETSOCKNAME => socket::getsockname(a[0], a[1], a[2]),
        nr::GETPEERNAME => socket::getpeername(a[0], a[1], a[2]),
        nr::SHUTDOWN => socket::shutdown(a[0], a[1]),
        nr::SETSOCKOPT => socket::setsockopt(a[0], a[1], a[2], a[3], a[4]),
        nr::GETSOCKOPT => socket::getsockopt(a[0], a[1], a[2], a[3], a[4]),
        nr::SENDTO => socket::sendto(a[0], a[1], a[2], a[3], a[4], a[5]),
        nr::RECVFROM => socket::recvfrom(a[0], a[1], a[2], a[3], a[4], a[5]),
        nr::SENDMSG => socket::sendmsg(a[0], a[1], a[2]),
        nr::RECVMSG => socket::recvmsg(a[0], a[1], a[2]),
        nr::EVENTFD => event::eventfd(a[0], 0),
        nr::EVENTFD2 => event::eventfd(a[0], a[1]),
        nr::TIMERFD_CREATE => event::timerfd_create(a[0], a[1]),
        nr::TIMERFD_SETTIME => event::timerfd_settime(a[0], a[1], a[2], a[3]),
        nr::TIMERFD_GETTIME => event::timerfd_gettime(a[0], a[1]),
        nr::ALARM => event::alarm(a[0]),
        nr::SETITIMER => event::setitimer(a[0], a[1], a[2]),
        nr::GETITIMER => event::getitimer(a[0], a[1]),
        nr::SIGNALFD => event::signalfd(a[0], a[1], a[2], 0),
        nr::SIGNALFD4 => event::signalfd(a[0], a[1], a[2], a[3]),
        nr::IOCTL => ioctl(a[0], a[1], a[2]),
        nr::BRK => Ok(brk(a[0])),
        nr::MMAP => mmap(a[0], a[1], a[2], a[3], a[4], a[5]),
        nr::MUNMAP => munmap(a[0], a[1]),
        nr::MPROTECT => mprotect(a[0], a[1], a[2]),
        nr::MADVISE => madvise(a[0], a[1], a[2]),
        nr::RT_SIGACTION => sigaction(a[0], a[1], a[2], a[3]),
        nr::RT_SIGPROCMASK => sigprocmask(a[0], a[1], a[2], a[3]),
        nr::RT_SIGRETURN => Ok(signal::sigreturn(regs)),
        nr::RT_SIGSUSPEND => read_sigset(a[0], a[1]).and_then(|m| Err(signal::suspend(Some(m)))),
        nr::PAUSE => Err(signal::suspend(None)),
        nr::RT_SIGPENDING => copy_out(a[0], &signal::pending().to_le_bytes()[..a[1].min(8)]),
        // shortcut: no alternate signal stacks; SA_ONSTACK handlers run on the normal stack.
        nr::SIGALTSTACK => sigaltstack(a[1]),
        nr::KILL => process::kill(caller(), a[0] as i32 as isize, a[1]).map(|_| 0),
        nr::TKILL => thread_kill(None, a[0], a[1]),
        nr::TGKILL => thread_kill(Some(a[0]), a[1], a[2]),
        nr::CLONE => fork(regs, a[0], a[1], a[2], a[3], a[4]),
        nr::CLONE3 => clone3(regs, a[0], a[1]),
        nr::FUTEX => crate::futex::futex(a[0], a[1], a[2], a[3], a[4], a[5]),
        nr::FORK | nr::VFORK => fork(regs, 0, 0, 0, 0, 0),
        nr::EXECVE => execve(a[0], a[1], a[2]),
        nr::WAIT4 => wait4(a[0] as i32 as isize, a[1], a[2], a[3]),
        nr::EXIT => exit(a[0] as i32 & 0xff, false),
        nr::EXIT_GROUP => exit(a[0] as i32 & 0xff, true),
        nr::GETPID => Ok(caller() as usize),
        nr::GETTID => Ok(sched::current_id() as usize),
        nr::SET_TID_ADDRESS => set_tid_address(a[0]),
        nr::GETPGRP => process::group(caller()).map(|g| g.0 as usize),
        nr::GETPGID => process::group(pid_or_caller(a[0])).map(|g| g.0 as usize),
        nr::GETSID => process::group(pid_or_caller(a[0])).map(|g| g.1 as usize),
        nr::SETPGID => process::setpgid(caller(), a[0] as u64, a[1] as u64).map(|_| 0),
        nr::SETSID => process::setsid(caller()).map(|s| s as usize),
        nr::GETPPID => Ok(process::ppid(caller()) as usize),
        nr::GETUID | nr::GETGID | nr::GETEUID | nr::GETEGID => Ok(0), // shortcut: everyone is root
        nr::UMASK => vfs::set_umask(a[0]),
        nr::UNAME => uname(a[0]),
        nr::SYSINFO => sysinfo(a[0]),
        nr::SCHED_YIELD => {
            sched::yield_now();
            Ok(0)
        }
        nr::SCHED_GETAFFINITY => cpu_mask(a[1], a[2]),
        // shortcut: affinity is accepted and ignored; every thread may run on every CPU.
        nr::SCHED_SETAFFINITY => Ok(0),
        nr::GETCPU => getcpu(a[0], a[1]),
        nr::REBOOT => reboot(a[0], a[1], a[2]),
        nr::GETRLIMIT => rlimit(a[0], a[1]),
        nr::PRLIMIT64 => rlimit(a[1], a[3]),
        nr::CLOCK_GETTIME => clock_gettime(a[0], a[1]),
        nr::TIME => time(a[0]),
        nr::GETRANDOM => getrandom(a[0], a[1]),
        nr::SET_ROBUST_LIST => Ok(0),
        nr::PRCTL => Ok(0), // shortcut: thread names and other process attributes are ignored
        nr::RSEQ => Err(ENOSYS), // glibc probes it and copes without; not worth a log line
        #[cfg(target_arch = "x86_64")]
        nr::ARCH_PRCTL => arch_prctl(a[0], a[1]),
        _ => {
            println!("syscall: {n} not implemented");
            Err(ENOSYS)
        }
    };
    match r {
        Ok(v) => v as isize,
        Err(e) => -(e as isize),
    }
}

/// The calling process's id.
fn caller() -> u64 {
    process::current_pid()
}

fn pid_or_caller(pid: usize) -> u64 {
    if pid as i32 == 0 {
        caller()
    } else {
        pid as i32 as u64
    }
}

/// tkill/tgkill: `sig` to thread `tid` (of process `tgid`, for tgkill).
fn thread_kill(tgid: Option<usize>, tid: usize, sig: usize) -> Result {
    if tid as i32 <= 0 || tgid.is_some_and(|g| g as i32 <= 0) {
        return Err(EINVAL);
    }
    process::kill_thread(tgid.map(|g| g as u64), tid as u64, sig).map(|_| 0)
}

fn set_tid_address(addr: usize) -> Result {
    let task = sched::current_task().ok_or(EINVAL)?;
    task.clear_tid.store(addr, Ordering::SeqCst);
    Ok(task.tid as usize)
}

fn read_sigset(ptr: usize, size: usize) -> core::result::Result<u64, usize> {
    if size != 8 {
        return Err(EINVAL);
    }
    Ok(u64::from_le_bytes(user_bytes(ptr, 8)?.try_into().unwrap()))
}

fn sigaction(sig: usize, act: usize, old: usize, size: usize) -> Result {
    if size != 8 {
        return Err(EINVAL);
    }
    let new = match act {
        0 => None,
        _ => {
            let b = user_bytes(act, 32)?;
            let w = |i: usize| usize::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
            Some(signal::Action {
                handler: w(0),
                flags: w(1),
                restorer: w(2),
                mask: w(3) as u64,
            })
        }
    };
    let prev = signal::set_action(sig, new)?;
    if old != 0 {
        let mut b = [0u8; 32];
        for (i, w) in [prev.handler, prev.flags, prev.restorer, prev.mask as usize]
            .into_iter()
            .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        copy_out(old, &b)?;
    }
    Ok(0)
}

fn sigprocmask(how: usize, set: usize, old: usize, size: usize) -> Result {
    let set = match set {
        0 => None,
        _ => Some(read_sigset(set, size)?),
    };
    let prev = signal::set_mask(how, set)?;
    if old != 0 {
        copy_out(old, &prev.to_le_bytes())?;
    }
    Ok(0)
}

/// exit (this thread) and exit_group (every thread of the process).
fn exit(status: i32, group: bool) -> ! {
    let last = sched::current_task().is_some_and(|t| t.group.thread_count() == 1);
    if caller() == 1 && (group || last) {
        println!("user: pid 1 exited with status {status}");
    }
    match group {
        true => process::exit_group(status << 8),
        false => process::exit_thread(status << 8),
    }
}

fn current() -> core::result::Result<Arc<ProcessMutex<Process>>, usize> {
    sched::current_process().ok_or(EINVAL)
}

/// Checks `[ptr, ptr + len)` is user memory, so a process can't make the kernel read or
/// write kernel memory, and that it is mapped (writable if `write`). Another thread may
/// still unmap it before the copy, which `arch::copy_user` survives.
fn check_user(ptr: usize, len: usize, write: bool) -> core::result::Result<(), usize> {
    let end = ptr
        .checked_add(len)
        .filter(|&e| e <= arch::USER_END)
        .ok_or(EFAULT)?;
    // With interrupts off (under an IrqMutex) page faults aren't served and the address space
    // can't be locked: the copy itself then fails on any page not yet present.
    if !arch::irqs_enabled() {
        return Ok(());
    }
    let mm = sched::current_mm().ok_or(EFAULT)?;
    let ok = mm.vm.lock().accessible(ptr, end, write);
    if ok { Ok(()) } else { Err(EFAULT) }
}

fn current_mm() -> core::result::Result<Arc<Mm>, usize> {
    sched::current_mm().ok_or(EINVAL)
}

/// Copies `len` bytes of user memory at `ptr` into the kernel.
pub(crate) fn user_bytes(ptr: usize, len: usize) -> Res<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    check_user(ptr, len, false)?; // before allocating: `len` comes from the program
    let mut buf = vec![0u8; len];
    match unsafe { arch::copy_user(buf.as_mut_ptr(), ptr as *const u8, len) } {
        0 => Ok(buf),
        _ => Err(EFAULT),
    }
}

/// Copies `data` to user memory at `ptr`.
pub(crate) fn copy_out(ptr: usize, data: &[u8]) -> Result {
    if data.is_empty() {
        return Ok(0);
    }
    check_user(ptr, data.len(), true)?;
    match unsafe { arch::copy_user(ptr as *mut u8, data.as_ptr(), data.len()) } {
        0 => Ok(0),
        _ => Err(EFAULT),
    }
}

/// Zero-fills a user buffer unless `ptr` is NULL.
fn zero_out(ptr: usize, len: usize) -> Result {
    if ptr != 0 {
        copy_out(ptr, &vec![0; len])?;
    }
    Ok(0)
}

/// NUL-terminated user string shorter than `max` bytes.
// shortcut: strings must be UTF-8; Linux paths and arguments are arbitrary bytes.
fn user_str(ptr: usize, max: usize) -> core::result::Result<String, usize> {
    let mut out = Vec::new();
    let mut at = ptr;
    loop {
        let chunk = user_bytes(at, PAGE - at % PAGE)?;
        if let Some(n) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..n]);
            break;
        }
        out.extend_from_slice(&chunk);
        at += chunk.len();
        if out.len() >= max {
            return Err(ENAMETOOLONG);
        }
    }
    if out.len() >= max {
        return Err(ENAMETOOLONG);
    }
    String::from_utf8(out).map_err(|_| EINVAL)
}

fn user_path(ptr: usize) -> core::result::Result<String, usize> {
    user_str(ptr, PATH_MAX)
}

/// NULL-terminated array of user strings (argv, envp), using up to `budget` bytes in total.
fn user_strings(ptr: usize, budget: &mut usize) -> core::result::Result<Vec<String>, usize> {
    let mut out = Vec::new();
    if ptr == 0 {
        return Ok(out);
    }
    loop {
        let at = ptr.checked_add(out.len() * 8).ok_or(EFAULT)?;
        let p = usize::from_le_bytes(user_bytes(at, 8)?.try_into().unwrap());
        if p == 0 {
            return Ok(out);
        }
        let s = user_str(p, *budget).map_err(|e| if e == ENAMETOOLONG { E2BIG } else { e })?;
        *budget = budget.checked_sub(s.len() + 1 + 8).ok_or(E2BIG)?;
        out.push(s);
    }
}

fn with_file(fd: usize, f: impl FnOnce(&OpenFile) -> Result) -> Result {
    let file = current()?.lock().file(fd)?; // unlocked before the I/O, which may block
    f(&file)
}

/// Largest piece of a read or write staged in kernel memory at once.
const CHUNK: usize = 64 * 1024;

fn read(fd: usize, buf: usize, len: usize) -> Result {
    with_file(fd, |f| read_to_user(f, buf, len, None))
}

fn write(fd: usize, buf: usize, len: usize) -> Result {
    with_file(fd, |f| write_from_user(f, buf, len, None))
}

/// read and pread (at `offset`), through a kernel buffer a chunk at a time. Regular files go
/// on until `len` or end of file; pipes and terminals return what the first chunk got.
fn read_to_user(f: &OpenFile, buf: usize, len: usize, offset: Option<usize>) -> Result {
    check_user(buf, len, true)?; // fail before consuming input
    let mut chunk = vec![0u8; len.min(CHUNK)];
    let mut done = 0;
    loop {
        let want = (len - done).min(CHUNK);
        let r = match offset {
            Some(at) => f.pread(&mut chunk[..want], at + done),
            None => f.read(&mut chunk[..want]),
        };
        let n = match r {
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
            Ok(n) => n,
        };
        copy_out(buf + done, &chunk[..n])?;
        done += n;
        if n < want || done == len || !f.is_regular() {
            break;
        }
    }
    Ok(done)
}

/// write and pwrite (at `offset`), a chunk at a time, until all is written or one falls short.
fn write_from_user(f: &OpenFile, buf: usize, len: usize, offset: Option<usize>) -> Result {
    let mut done = 0;
    loop {
        let want = (len - done).min(CHUNK);
        let r = user_bytes(buf + done, want).and_then(|data| match offset {
            Some(at) => f.pwrite(&data, at + done),
            None => f.write(&data),
        });
        let n = match r {
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
            Ok(n) => n,
        };
        done += n;
        if n < want || done == len {
            break;
        }
    }
    Ok(done)
}

/// readv/writev: `op` on each iovec in turn, stopping at a short transfer.
fn vector(fd: usize, iov: usize, count: usize, op: fn(usize, usize, usize) -> Result) -> Result {
    const IOV_MAX: usize = 1024;
    if count > IOV_MAX {
        return Err(EINVAL);
    }
    let iov = user_bytes(iov, count * 16)?;
    let mut total = 0;
    for v in iov.as_chunks::<16>().0 {
        let base = usize::from_le_bytes(v[..8].try_into().unwrap());
        let len = usize::from_le_bytes(v[8..].try_into().unwrap());
        let n = match op(fd, base, len) {
            Err(e) if total == 0 => return Err(e),
            r => r.unwrap_or(0),
        };
        total += n;
        if n < len {
            break;
        }
    }
    Ok(total)
}

/// Directory that relative `path` is looked up from: the cwd, or open directory `dirfd`.
/// Path lookups run after the process lock is released: procfs lookups take it.
fn base_dir(dirfd: usize, path: &str) -> Res<String> {
    let p = current()?;
    let p = p.lock();
    if path.starts_with('/') || dirfd as i32 == AT_FDCWD {
        return Ok(p.cwd.clone());
    }
    let file = p.file(dirfd)?;
    match file.inode() {
        Some(node) if node.is_dir() => Ok(file.path.clone()),
        _ => Err(ENOTDIR),
    }
}

fn ioctl(fd: usize, cmd: usize, arg: usize) -> Result {
    const FIONBIO: usize = 0x5421;
    let file = current()?.lock().file(fd)?;
    if cmd == FIONBIO {
        let on = u32::from_le_bytes(user_bytes(arg, 4)?.try_into().unwrap()) != 0;
        let mut flags = file.flags.lock();
        *flags = if on {
            *flags | O_NONBLOCK
        } else {
            *flags & !O_NONBLOCK
        };
        return Ok(0);
    }
    if file.stream().and_then(|s| s.socket()).is_some() {
        return socket::ioctl(cmd, arg);
    }
    match file.inode().map(|n| &n.kind) {
        Some(Kind::Device(crate::fs::Device::Console)) => crate::tty::ioctl(
            cmd,
            arg,
            |len| user_bytes(arg, len),
            |data| copy_out(arg, data),
        ),
        _ => Err(ENOTTY),
    }
}

fn close(fd: usize) -> Result {
    let p = current()?;
    let mut p = p.lock();
    p.file(fd)?;
    p.set_fd(fd, None);
    Ok(0)
}

/// All the stat calls: `path` relative to `dirfd` (an empty path with AT_EMPTY_PATH means
/// `dirfd` itself). Writes `struct statx` if `statx`, else `struct stat`.
fn stat(dirfd: usize, path: &str, flags: usize, buf: usize, statx: bool) -> Result {
    let node = vfs::node_at(dirfd, path, flags)?;
    if statx {
        copy_out(buf, &crate::file::statx_bytes(node.as_deref()))
    } else {
        copy_out(buf, &crate::file::stat_bytes(node.as_deref()))
    }
}

fn pread(fd: usize, buf: usize, len: usize, offset: usize) -> Result {
    if (offset as i64) < 0 {
        return Err(EINVAL);
    }
    with_file(fd, |f| read_to_user(f, buf, len, Some(offset)))
}

fn pwrite(fd: usize, buf: usize, len: usize, offset: usize) -> Result {
    if (offset as i64) < 0 {
        return Err(EINVAL);
    }
    with_file(fd, |f| write_from_user(f, buf, len, Some(offset)))
}

/// nanosleep and clock_nanosleep (TIMER_ABSTIME: `req` is a deadline on `clock`).
fn nanosleep(clock: usize, flags: usize, req: usize, rem: usize) -> Result {
    const CLOCK_REALTIME: usize = 0;
    const TIMER_ABSTIME: usize = 1;
    let t = user_bytes(req, 16)?;
    let secs = i64::from_le_bytes(t[..8].try_into().unwrap());
    let nsecs = i64::from_le_bytes(t[8..].try_into().unwrap());
    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
        return Err(EINVAL);
    }
    let us = (secs as u64)
        .saturating_mul(1_000_000)
        .saturating_add(nsecs as u64 / 1000);
    let now = || {
        if clock == CLOCK_REALTIME {
            realtime_us()
        } else {
            arch::now_us()
        }
    };
    let deadline = if flags & TIMER_ABSTIME != 0 {
        us
    } else {
        now().saturating_add(us)
    };
    // shortcut: an interrupted sleep fails with EINTR even when no handler runs; Linux
    // restarts it with the remaining time.
    while now() < deadline {
        if signal::interrupted() {
            if flags & TIMER_ABSTIME == 0 && rem != 0 {
                let left = deadline - now().min(deadline);
                let mut t = [0u8; 16];
                t[..8].copy_from_slice(&(left / 1_000_000).to_le_bytes());
                t[8..].copy_from_slice(&(left % 1_000_000 * 1000).to_le_bytes());
                copy_out(rem, &t)?;
            }
            return Err(EINTR);
        }
        // The deadline on the monotonic clock the scheduler's timers use.
        let wake_at = arch::now_us() + (deadline - now().min(deadline));
        let _ = crate::wait::until(Some(wake_at), true, || now() >= deadline);
    }
    Ok(0)
}

fn getdents64(fd: usize, buf: usize, len: usize) -> Result {
    const DT_CHR: u8 = 2;
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;
    let file = current()?.lock().file(fd)?;
    let Some(node) = file.inode() else {
        return Err(ENOTDIR);
    };
    let mut list: Vec<(String, u64, u32)> = vec![
        (".".into(), node.ino, S_IFDIR),
        ("..".into(), node.ino, S_IFDIR), // shortcut: ".." reports the directory's own inode
    ];
    // shortcut: offsets index a fresh listing, so changes between calls can skip entries.
    list.extend(node.list()?);
    let mut out = vec![0u8; len.min(CHUNK)]; // a short buffer just returns fewer entries
    let start = *file.offset.lock();
    let (mut pos, mut next) = (0, start);
    for (i, (name, ino, mode)) in list.iter().enumerate().skip(start) {
        // struct linux_dirent64: ino, next offset, record length, type, NUL-terminated name.
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        if pos + reclen > len {
            if pos == 0 {
                return Err(EINVAL);
            }
            break;
        }
        let rec = &mut out[pos..pos + reclen];
        rec.fill(0);
        rec[0..8].copy_from_slice(&ino.to_le_bytes());
        rec[8..16].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        rec[18] = match mode & S_IFMT {
            S_IFDIR => DT_DIR,
            S_IFREG => DT_REG,
            S_IFLNK => DT_LNK,
            S_IFCHR => DT_CHR,
            _ => 0,
        };
        rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
        pos += reclen;
        next = i + 1;
    }
    copy_out(buf, &out[..pos])?; // not under the offset lock: it masks interrupts
    *file.offset.lock() = next;
    Ok(pos)
}

fn pipe(fds: usize, flags: usize) -> Result {
    check_user(fds, 8, true)?;
    let (r, w) = OpenFile::pipe();
    for f in [&r, &w] {
        *f.flags.lock() |= flags as u32 & O_NONBLOCK;
    }
    let cloexec = flags & O_CLOEXEC != 0;
    let p = current()?;
    let mut p = p.lock();
    let rfd = p.add_fd(Fd { file: r, cloexec }, 0)?;
    let wfd = match p.add_fd(Fd { file: w, cloexec }, 0) {
        Ok(fd) => fd,
        Err(e) => {
            p.set_fd(rfd, None);
            return Err(e);
        }
    };
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    out[4..].copy_from_slice(&(wfd as i32).to_le_bytes());
    copy_out(fds, &out)
}

/// dup (lowest free fd), dup2/dup3 (exactly `new`, closing what was there).
fn dup(old: usize, new: Option<usize>, flags: usize) -> Result {
    let p = current()?;
    let mut p = p.lock();
    let fd = Fd {
        file: p.file(old)?,
        cloexec: flags & O_CLOEXEC != 0,
    };
    match new {
        None => p.add_fd(fd, 0),
        Some(new) if new == old => Ok(new),
        Some(new) if new >= MAX_FDS => Err(EBADF),
        Some(new) => {
            p.set_fd(new, Some(fd));
            Ok(new)
        }
    }
}

fn fcntl(fd: usize, cmd: usize, arg: usize) -> Result {
    const F_DUPFD: usize = 0;
    const F_GETFD: usize = 1;
    const F_SETFD: usize = 2;
    const F_GETFL: usize = 3;
    const F_SETFL: usize = 4;
    const F_DUPFD_CLOEXEC: usize = 1030;
    const FD_CLOEXEC: usize = 1;
    let p = current()?;
    let mut p = p.lock();
    let file = p.file(fd)?;
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => p.add_fd(
            Fd {
                file,
                cloexec: cmd == F_DUPFD_CLOEXEC,
            },
            arg,
        ),
        F_GETFD => Ok(usize::from(p.fds[fd].as_ref().unwrap().cloexec)),
        F_SETFD => {
            p.fds[fd].as_mut().unwrap().cloexec = arg & FD_CLOEXEC != 0;
            Ok(0)
        }
        F_GETFL => Ok(*file.flags.lock() as usize),
        F_SETFL => {
            let mut flags = file.flags.lock();
            *flags = (*flags & !O_NONBLOCK) | (arg as u32 & O_NONBLOCK);
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

fn getcwd(buf: usize, size: usize) -> Result {
    let mut cwd = current()?.lock().cwd.clone().into_bytes();
    cwd.push(0);
    if cwd.len() > size {
        return Err(ERANGE);
    }
    copy_out(buf, &cwd)?;
    Ok(cwd.len())
}

fn chdir(path: usize) -> Result {
    let path = user_path(path)?;
    let cwd = base_dir(AT_FDCWD as usize, &path)?;
    if !fs::resolve(&cwd, &path, true)?.is_dir() {
        return Err(ENOTDIR);
    }
    current()?.lock().cwd = fs::normalize(&cwd, &path);
    Ok(0)
}

fn access(dirfd: usize, path: usize, mode: usize) -> Result {
    const X_OK: usize = 1;
    let path = user_path(path)?;
    let node = fs::resolve(&base_dir(dirfd, &path)?, &path, true)?;
    // shortcut: everyone is root, so only execute permission can be missing.
    match mode & X_OK != 0 && node.mode() & 0o111 == 0 {
        true => Err(EACCES),
        false => Ok(0),
    }
}

fn readlinkat(dirfd: usize, path: usize, buf: usize, size: usize) -> Result {
    let path = user_path(path)?;
    let node = fs::resolve(&base_dir(dirfd, &path)?, &path, false)?;
    let target = node.link_target().ok_or(EINVAL)?;
    let n = target.len().min(size);
    copy_out(buf, &target.as_bytes()[..n])?;
    Ok(n)
}

fn sigaltstack(old: usize) -> Result {
    const SS_DISABLE: i32 = 2;
    if old != 0 {
        let mut ss = [0u8; 24];
        ss[8..12].copy_from_slice(&SS_DISABLE.to_le_bytes());
        copy_out(old, &ss)?;
    }
    Ok(0)
}

/// fork, vfork and clone: a new thread in the caller's process (CLONE_THREAD), or else a
/// child process with a copy of the caller.
// shortcut: CLONE_VM/CLONE_VFORK children without CLONE_THREAD get a copy too and the parent
// doesn't wait; fine for vfork-then-exec, which is what programs use them for. Threads
// share files and the working directory even without CLONE_FILES/CLONE_FS.
fn fork(regs: &UserRegs, flags: usize, sp: usize, ptid: usize, ctid: usize, tls: usize) -> Result {
    const CLONE_VM: usize = 0x100;
    const CLONE_SIGHAND: usize = 0x800;
    const CLONE_PIDFD: usize = 0x1000;
    const CLONE_THREAD: usize = 0x10000;
    const CLONE_SETTLS: usize = 0x80000;
    const CLONE_PARENT_SETTID: usize = 0x100000;
    const CLONE_CHILD_CLEARTID: usize = 0x200000;
    const CLONE_CHILD_SETTID: usize = 0x1000000;
    let thread = flags & CLONE_THREAD != 0;
    if (thread && flags & (CLONE_VM | CLONE_SIGHAND) != CLONE_VM | CLONE_SIGHAND)
        || flags & CLONE_PIDFD != 0
    {
        return Err(EINVAL); // shortcut: no pidfds
    }
    let parent = current()?;
    let me = sched::current_task().ok_or(EINVAL)?;
    let id = sched::alloc_id();
    let (process, mm, task) = if thread {
        let task = Task::new(id, me.tgid, me.group.clone(), me.sig.blocked());
        (parent, current_mm()?, task)
    } else {
        let mm = current_mm()?.fork().ok_or(ENOMEM)?;
        let child = parent.lock().fork(mm.clone());
        let task = Task::new(id, id, child.signals.clone(), me.sig.blocked());
        (Arc::new(ProcessMutex::new(child)), mm, task)
    };
    let mut regs = regs.clone();
    regs.set_return(0);
    if sp != 0 {
        regs.set_stack(sp);
    }
    let tid = (id as u32).to_le_bytes();
    if flags & CLONE_CHILD_SETTID != 0 {
        // In the child's memory, which for a thread is ours.
        let _ = match thread {
            true => copy_out(ctid, &tid).map(drop),
            false => mm.poke(ctid, &tid).map_err(|_| EFAULT),
        };
    }
    if flags & CLONE_CHILD_CLEARTID != 0 {
        task.clear_tid.store(ctid, Ordering::SeqCst);
    }
    if flags & CLONE_PARENT_SETTID != 0 {
        let _ = copy_out(ptid, &tid);
    }
    let tls = if flags & CLONE_SETTLS != 0 {
        tls as u64
    } else {
        sched::tls()
    };
    if !thread {
        process::register(id, me.tgid, &process);
    }
    sched::spawn_user(&regs, mm, tls, process, task);
    Ok(id as usize)
}

/// clone3: clone with its arguments in a `struct clone_args`.
fn clone3(regs: &UserRegs, args: usize, size: usize) -> Result {
    const CSIGNAL: usize = 0xff;
    if size < 64 {
        return Err(EINVAL);
    }
    // flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls.
    let a = user_bytes(args, 64)?;
    let w = |i: usize| usize::from_le_bytes(a[i * 8..i * 8 + 8].try_into().unwrap());
    let (flags, stack, stack_size) = (w(0), w(5), w(6));
    if flags & CSIGNAL != 0 {
        return Err(EINVAL);
    }
    let sp = if stack != 0 { stack + stack_size } else { 0 };
    fork(regs, flags | w(4) & CSIGNAL, sp, w(3), w(2), w(7))
}

fn execve(path: usize, argv: usize, envp: usize) -> Result {
    let path = user_path(path)?;
    let mut budget = ARG_MAX;
    let args = user_strings(argv, &mut budget)?;
    let env = user_strings(envp, &mut budget)?;
    Err(process::execve(&path, args, env))
}

fn wait4(pid: isize, status: usize, options: usize, rusage: usize) -> Result {
    let (child, st) = process::wait(caller(), pid, options)?;
    if child != 0 {
        if status != 0 {
            copy_out(status, &st.to_le_bytes())?;
        }
        zero_out(rusage, 144)?;
    }
    Ok(child as usize)
}

fn uname(buf: usize) -> Result {
    // struct utsname: six NUL-terminated 65-byte fields.
    #[cfg(target_arch = "x86_64")]
    let machine = "x86_64";
    #[cfg(target_arch = "aarch64")]
    let machine = "aarch64";
    #[cfg(target_arch = "riscv64")]
    let machine = "riscv64";
    let fields = [
        "Linux",
        "rustos",
        "6.6.0-rustos",
        "#1 SMP",
        machine,
        "(none)",
    ];
    let mut u = [0u8; 6 * 65];
    for (i, f) in fields.iter().enumerate() {
        u[i * 65..i * 65 + f.len()].copy_from_slice(f.as_bytes());
    }
    copy_out(buf, &u)
}

/// reboot(2): power off, restart or halt the machine.
fn reboot(magic1: usize, magic2: usize, cmd: usize) -> Result {
    const MAGIC1: u32 = 0xfee1_dead;
    const MAGIC2: [u32; 4] = [0x2812_1969, 0x0512_1996, 0x1604_1998, 0x2011_2000];
    if magic1 as u32 != MAGIC1 || !MAGIC2.contains(&(magic2 as u32)) {
        return Err(EINVAL);
    }
    const CAD_ON: u32 = 0x89AB_CDEF;
    if ![CAD_ON, 0].contains(&(cmd as u32)) {
        fs::shutdown(); // Linux leaves syncing to the caller; data loss is worse than a delay
    }
    match cmd as u32 {
        0x4321_FEDC => {
            println!("reboot: Power down");
            arch::poweroff()
        }
        0x0123_4567 => {
            println!("reboot: Restarting system");
            arch::reboot()
        }
        0xCDEF_0123 => {
            println!("reboot: System halted");
            arch::halt()
        }
        CAD_ON | 0 => Ok(0), // Ctrl-Alt-Del on/off: there is no such key on a serial line
        _ => Err(EINVAL),
    }
}

/// sched_getaffinity: every online CPU. Returns the size of the kernel's CPU mask.
fn cpu_mask(len: usize, mask: usize) -> Result {
    const MASK_BYTES: usize = 8; // up to 64 CPUs
    if len < MASK_BYTES {
        return Err(EINVAL);
    }
    let bits = u64::MAX >> (64 - arch::cpu_count());
    copy_out(mask, &bits.to_le_bytes())?;
    Ok(MASK_BYTES)
}

fn getcpu(cpu: usize, node: usize) -> Result {
    if cpu != 0 {
        copy_out(cpu, &(arch::cpu_index() as u32).to_le_bytes())?;
    }
    if node != 0 {
        copy_out(node, &0u32.to_le_bytes())?;
    }
    Ok(0)
}

fn sysinfo(buf: usize) -> Result {
    // struct sysinfo: uptime, loads[3], totalram, freeram, sharedram, bufferram, totalswap,
    // freeswap, procs (u16), totalhigh, freehigh, mem_unit (u32).
    let total = mm::usable_bytes();
    let mut s = [0u8; 112];
    for (at, v) in [
        (0, arch::now_us() / 1_000_000),
        (32, total),
        (40, total.saturating_sub(mm::used_bytes())),
    ] {
        s[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    s[80..82].copy_from_slice(&(process::pids().len() as u16).to_le_bytes());
    s[104..108].copy_from_slice(&1u32.to_le_bytes());
    copy_out(buf, &s)
}

fn rlimit(resource: usize, old: usize) -> Result {
    const RLIMIT_STACK: usize = 3;
    const RLIMIT_NOFILE: usize = 7;
    let (cur, max) = match resource {
        RLIMIT_STACK => (8 << 20, u64::MAX),
        RLIMIT_NOFILE => (MAX_FDS as u64, MAX_FDS as u64),
        0..16 => (u64::MAX, u64::MAX),
        _ => return Err(EINVAL),
    };
    if old != 0 {
        let mut r = [0u8; 16];
        r[..8].copy_from_slice(&cur.to_le_bytes());
        r[8..].copy_from_slice(&max.to_le_bytes());
        copy_out(old, &r)?;
    }
    Ok(0) // shortcut: new limits are accepted and ignored
}

/// Microseconds since the Unix epoch.
// shortcut: the TSC counts from reset, so this runs ahead by the firmware's boot time.
pub(crate) fn realtime_us() -> u64 {
    let boot = BOOT_DATE
        .response()
        .map_or(0, |d| d.timestamp.max(0) as u64);
    boot * 1_000_000 + arch::now_us()
}

fn time(out: usize) -> Result {
    let secs = realtime_us() / 1_000_000;
    if out != 0 {
        copy_out(out, &secs.to_le_bytes())?;
    }
    Ok(secs as usize)
}

fn clock_gettime(clock: usize, ts: usize) -> Result {
    const CLOCK_REALTIME: usize = 0;
    let us = if clock == CLOCK_REALTIME {
        realtime_us()
    } else {
        arch::now_us()
    };
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
    t[8..].copy_from_slice(&(us % 1_000_000 * 1000).to_le_bytes());
    copy_out(ts, &t)
}

fn getrandom(buf: usize, len: usize) -> Result {
    let mut out = vec![0u8; len.min(CHUNK)]; // larger requests get a short count, as on Linux
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&arch::random_u64().to_le_bytes()[..chunk.len()]);
    }
    copy_out(buf, &out)?;
    Ok(out.len())
}

/// Linux semantics: returns the new break, or the old one if the request can't be met.
fn brk(addr: usize) -> usize {
    sched::current_mm().map_or(0, |mm| mm.vm.lock().brk(addr))
}

fn prot(bits: usize) -> Prot {
    Prot {
        read: bits & 1 != 0,
        write: bits & 2 != 0,
        exec: bits & 4 != 0,
    }
}

/// Checks `[addr, addr + len)` is page-aligned user space; returns `len` rounded up to pages.
fn user_range(addr: usize, len: usize) -> Result {
    let len = len.checked_next_multiple_of(PAGE).ok_or(ENOMEM)?;
    if !addr.is_multiple_of(PAGE) || len == 0 {
        return Err(EINVAL);
    }
    addr.checked_add(len)
        .filter(|&e| e <= arch::USER_END)
        .ok_or(ENOMEM)?;
    Ok(len)
}

// shortcut: MAP_SHARED file mappings are shared only with forked children; writes reach no
// file until there is a page cache.
fn mmap(addr: usize, len: usize, prot_bits: usize, flags: usize, fd: usize, off: usize) -> Result {
    const MAP_SHARED: usize = 0x01;
    const MAP_FIXED: usize = 0x10;
    const MAP_ANONYMOUS: usize = 0x20;
    const MAP_FIXED_NOREPLACE: usize = 0x100000;
    let len = user_range(0, len)?;
    if !off.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let file = if flags & MAP_ANONYMOUS != 0 {
        None
    } else {
        let file = current()?.lock().file(fd)?;
        match file.inode().map(|n| (n, &n.kind)) {
            Some((n, Kind::File(_) | Kind::Disk(_))) if n.is_regular() => Source::of(n),
            Some((n, _)) if n.is_dir() => return Err(EACCES),
            None => return Err(EACCES),
            Some(_) => return Err(ENODEV),
        }
    };
    let (prot, shared) = (prot(prot_bits), flags & MAP_SHARED != 0);
    // Linux's default overcommit check: no single private writable mapping beyond all RAM.
    if prot.write && !(shared && file.is_some()) && len as u64 > mm::usable_bytes() {
        return Err(ENOMEM);
    }
    let mm = current_mm()?;
    let mut vm = mm.vm.lock();
    let addr = if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
        user_range(addr, len)?;
        if flags & MAP_FIXED_NOREPLACE != 0 && !vm.is_free(addr, addr + len) {
            return Err(EEXIST);
        }
        addr
    } else if addr >= PAGE && user_range(addr, len).is_ok() && vm.is_free(addr, addr + len) {
        addr // the hint is free
    } else {
        let at = vm.gap(vm.mmap_next, len).ok_or(ENOMEM)?;
        vm.mmap_next = at + len;
        at
    };
    let file = file.map(|data| FileData {
        data,
        offset: off,
        end: usize::MAX,
    });
    let area = Area {
        end: addr + len,
        prot,
        shared,
        file,
    };
    vm.insert(addr, area);
    // shortcut: shared pages exist only in page tables, so they are filled in now for fork
    // to share them all (PROT_NONE ones aren't); give them a shared memory object instead.
    if shared && (prot.read || prot.write || prot.exec) && vm.populate(addr, addr + len).is_err() {
        vm.unmap(addr, addr + len);
        return Err(ENOMEM);
    }
    Ok(addr)
}

fn munmap(addr: usize, len: usize) -> Result {
    let len = user_range(addr, len)?;
    current_mm()?.vm.lock().unmap(addr, addr + len);
    Ok(0)
}

fn mprotect(addr: usize, len: usize, prot_bits: usize) -> Result {
    let len = user_range(addr, len)?;
    let mm = current_mm()?;
    let ok = mm.vm.lock().protect(addr, addr + len, prot(prot_bits));
    if ok { Ok(0) } else { Err(ENOMEM) }
}

/// Only MADV_DONTNEED does anything: private pages start over, as zeros or file data.
/// Other advice is accepted and ignored.
fn madvise(addr: usize, len: usize, advice: usize) -> Result {
    const MADV_DONTNEED: usize = 4;
    if len == 0 && addr.is_multiple_of(PAGE) {
        return Ok(0);
    }
    let len = user_range(addr, len)?;
    if advice == MADV_DONTNEED {
        current_mm()?.vm.lock().discard(addr, addr + len);
    }
    Ok(0)
}

#[cfg(target_arch = "x86_64")]
fn arch_prctl(code: usize, addr: usize) -> Result {
    const ARCH_SET_FS: usize = 0x1002;
    match code {
        // Must be a user address: a non-canonical FS base would fault inside the kernel.
        ARCH_SET_FS if addr < arch::USER_END => {
            sched::set_tls(addr as u64);
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
