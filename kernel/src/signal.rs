//! POSIX signals with Linux numbers, default actions and handler semantics, for processes
//! with any number of threads.
//!
//! Handlers and process-wide pending signals belong to the thread group (`SigState`); each
//! thread has its own mask and its own pending signals (from tkill/tgkill, and faults). A
//! process-directed signal is taken by whichever thread doesn't block it first.
//!
//! Signals are delivered when a thread returns to user mode from a system call. A timer
//! interrupt in user mode applies default actions (terminate, stop) so a looping process
//! can still be killed.
// shortcut: handlers run only on syscall return; a thread spinning in user mode runs its
// handler at its next system call. Deliver from interrupts once they save full registers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use crate::arch::{self, UserRegs, nr};
use crate::process::{self, Task};
use crate::sync::IrqMutex;
use crate::syscall::errno::{EINTR, EINVAL, ERESTARTNOHAND, ERESTARTSYS};
use crate::{sched, syscall, wait};

pub const SIGINT: usize = 2;
pub const SIGQUIT: usize = 3;
pub const SIGILL: usize = 4;
pub const SIGFPE: usize = 8;
pub const SIGKILL: usize = 9;
pub const SIGSEGV: usize = 11;
pub const SIGPIPE: usize = 13;
pub const SIGCHLD: usize = 17;
pub const SIGCONT: usize = 18;
pub const SIGSTOP: usize = 19;
pub const SIGTSTP: usize = 20;
const SIGTTIN: usize = 21;
const SIGTTOU: usize = 22;
const SIGURG: usize = 23;
pub const SIGWINCH: usize = 28;
pub const NSIG: usize = 64;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
pub const SA_NOCLDSTOP: usize = 1;
const SA_NOCLDWAIT: usize = 2;
const SA_RESTORER: usize = 0x0400_0000;
const SA_RESTART: usize = 0x1000_0000;
const SA_NODEFER: usize = 0x4000_0000;
const SA_RESETHAND: usize = 0x8000_0000;

const fn bit(sig: usize) -> u64 {
    1 << (sig - 1)
}

const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
const STOPS: u64 = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);

/// `struct sigaction` as the kernel sees it (handler, flags, restorer, mask).
#[derive(Clone, Copy, Default)]
pub struct Action {
    pub handler: usize,
    pub flags: usize,
    pub restorer: usize,
    pub mask: u64,
}

#[derive(PartialEq)]
enum Default {
    Terminate,
    Ignore,
    Stop,
    Continue,
}

fn default_action(sig: usize) -> Default {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH => Default::Ignore,
        SIGCONT => Default::Continue,
        _ if STOPS & bit(sig) != 0 => Default::Stop,
        _ => Default::Terminate,
    }
}

/// A thread's own signal state.
pub struct ThreadSig {
    /// Signals sent to this thread alone.
    pending: AtomicU64,
    blocked: AtomicU64,
    /// The mask sigsuspend replaced, restored when the handler it waited for returns.
    suspend_mask: IrqMutex<Option<u64>>,
}

impl ThreadSig {
    pub fn new(blocked: u64) -> ThreadSig {
        ThreadSig {
            pending: AtomicU64::new(0),
            blocked: AtomicU64::new(blocked),
            suspend_mask: IrqMutex::new(None),
        }
    }

    pub fn blocked(&self) -> u64 {
        self.blocked.load(SeqCst)
    }
}

/// How a whole thread group is ending: with `status`, all threads but `keep` (0: all of
/// them; an exec keeps the thread that calls it).
#[derive(Clone, Copy)]
struct GroupExit {
    status: i32,
    keep: u64,
}

/// A thread group's (process's) shared signal state, shared with the process table so
/// others can signal it: handlers, process-wide pending signals, and its live threads.
pub struct SigState {
    pending: AtomicU64,
    actions: IrqMutex<[Action; NSIG]>,
    tasks: IrqMutex<Vec<Arc<Task>>>,
    exit: IrqMutex<Option<GroupExit>>,
    /// Stopped by a signal: every thread waits on its way back to user mode.
    stopped: AtomicBool,
}

impl SigState {
    pub fn new() -> Arc<SigState> {
        Arc::new(SigState {
            pending: AtomicU64::new(0),
            actions: IrqMutex::new([Action::default(); NSIG]),
            tasks: IrqMutex::new(Vec::new()),
            exit: IrqMutex::new(None),
            stopped: AtomicBool::new(false),
        })
    }

    /// The child's state at fork: same handlers, nothing pending, no threads yet.
    pub fn fork(&self) -> Arc<SigState> {
        let child = SigState::new();
        *child.actions.lock() = *self.actions.lock();
        child
    }

    /// At execve handlers are reset to the default (the code is gone); ignored stays ignored.
    pub fn exec(&self, task: &Task) {
        for a in self.actions.lock().iter_mut() {
            if a.handler != SIG_IGN {
                *a = Action::default();
            }
        }
        *task.sig.suspend_mask.lock() = None;
    }

    pub fn add_task(&self, task: Arc<Task>) {
        self.tasks.lock().push(task);
    }

    /// Removes thread `tid`; returns whether it was the last one.
    pub fn remove_task(&self, tid: u64) -> bool {
        let mut tasks = self.tasks.lock();
        tasks.retain(|t| t.tid != tid);
        for t in tasks.iter() {
            sched::wake(t.tid); // an exec may be waiting for the others to go
        }
        tasks.is_empty()
    }

    /// Wakes every thread, to look at a signal or a group exit or stop.
    fn wake_all(&self) {
        for t in self.tasks.lock().iter() {
            sched::wake(t.tid);
        }
    }

    pub fn task(&self, tid: u64) -> Option<Arc<Task>> {
        self.tasks.lock().iter().find(|t| t.tid == tid).cloned()
    }

    pub fn thread_count(&self) -> usize {
        self.tasks.lock().len()
    }

    /// Starts ending every thread with `status` (unless an exit is already under way).
    pub fn exit_group(&self, status: i32) {
        self.exit
            .lock()
            .get_or_insert(GroupExit { status, keep: 0 });
        self.stopped.store(false, SeqCst);
        self.wake_all();
    }

    /// The group's exit status, if it is exiting as a whole.
    pub fn exit_status(&self) -> Option<i32> {
        self.exit.lock().filter(|e| e.keep == 0).map(|e| e.status)
    }

    /// Whether thread `tid` must exit now.
    pub fn must_exit(&self, tid: u64) -> bool {
        self.exit.lock().is_some_and(|e| e.keep != tid)
    }

    /// Execve: ends every other thread, waits until they are gone, and returns true; false
    /// if the group is already exiting (the caller must exit too).
    pub fn kill_other_threads(&self, tid: u64) -> bool {
        {
            let mut exit = self.exit.lock();
            if exit.is_some() {
                return false;
            }
            *exit = Some(GroupExit {
                status: 0,
                keep: tid,
            });
        }
        self.stopped.store(false, SeqCst);
        self.wake_all();
        let _ = wait::until(None, false, || self.thread_count() <= 1);
        *self.exit.lock() = None;
        true
    }

    /// Pending, blocked, ignored and caught (handled) signal sets, as /proc shows them (the
    /// first thread's mask and pending signals).
    pub fn sets(&self) -> [u64; 4] {
        let (mut ignored, mut caught) = (0, 0);
        for (i, a) in self.actions.lock().iter().enumerate() {
            match a.handler {
                SIG_DFL => {}
                SIG_IGN => ignored |= 1 << i,
                _ => caught |= 1 << i,
            }
        }
        let first = self.tasks.lock().first().cloned();
        let (own, blocked) = first.map_or((0, 0), |t| {
            (t.sig.pending.load(SeqCst), t.sig.blocked.load(SeqCst))
        });
        [self.pending.load(SeqCst) | own, blocked, ignored, caught]
    }

    fn action(&self, sig: usize) -> Action {
        self.actions.lock()[sig - 1]
    }

    fn ignores(&self, sig: usize) -> bool {
        match self.action(sig).handler {
            SIG_IGN => true,
            SIG_DFL => default_action(sig) == Default::Ignore,
            _ => false,
        }
    }

    /// Whether exited children are reaped at once instead of left for wait().
    pub fn reaps_children(&self) -> bool {
        let a = self.action(SIGCHLD);
        a.handler == SIG_IGN || a.flags & SA_NOCLDWAIT != 0
    }

    /// Whether the parent wants SIGCHLD when a child stops or continues.
    pub fn wants_stop_notice(&self) -> bool {
        self.action(SIGCHLD).flags & SA_NOCLDSTOP == 0
    }

    /// Signals thread `t` would act on now.
    fn deliverable(&self, t: &ThreadSig) -> u64 {
        let blocked = t.blocked.load(SeqCst) & !UNBLOCKABLE;
        (self.pending.load(SeqCst) | t.pending.load(SeqCst)) & !blocked
    }

    /// Takes `sig` off thread `t`'s pending signals, or else the process's.
    fn take(&self, t: &ThreadSig, sig: usize) {
        if t.pending.fetch_and(!bit(sig), SeqCst) & bit(sig) == 0 {
            self.pending.fetch_and(!bit(sig), SeqCst);
        }
    }

    /// Whether every thread blocks `sig` (then even an ignored signal stays pending).
    fn all_block(&self, sig: usize) -> bool {
        let tasks = self.tasks.lock();
        !tasks.is_empty()
            && tasks
                .iter()
                .all(|t| t.sig.blocked.load(SeqCst) & bit(sig) != 0)
    }
}

/// Whether `sig` sent to process `pid` is dropped on arrival: ignored signals, as in Linux,
/// and anything init has no handler for. SIGSTOP/SIGCONT/SIGKILL also act on arrival.
fn filter(pid: u64, target: &SigState, sig: usize) -> bool {
    if sig == SIGCONT || sig == SIGKILL {
        target.stopped.store(false, SeqCst); // what wakes a stopped process
    }
    let stops = |p: &AtomicU64| {
        if sig == SIGCONT {
            p.fetch_and(!STOPS, SeqCst);
        } else if STOPS & bit(sig) != 0 {
            p.fetch_and(!bit(SIGCONT), SeqCst);
        }
    };
    stops(&target.pending);
    target
        .tasks
        .lock()
        .iter()
        .for_each(|t| stops(&t.sig.pending));
    let default = target.action(sig).handler == SIG_DFL;
    // SIGCONT is kept even when ignored: it is also what wakes a stopped process.
    (pid == 1 && default) || (sig != SIGCONT && !target.all_block(sig) && target.ignores(sig))
}

/// Marks `sig` pending for process `pid` (any of its threads may take it).
pub fn send(pid: u64, target: &SigState, sig: usize) {
    if !filter(pid, target, sig) {
        target.pending.fetch_or(bit(sig), SeqCst);
    }
    target.wake_all(); // also for SIGCONT and SIGKILL, which act even when dropped
}

/// Marks `sig` pending for thread `task` alone.
pub fn send_thread(task: &Task, sig: usize) {
    if !filter(task.tgid, &task.group, sig) {
        task.sig.pending.fetch_or(bit(sig), SeqCst);
    }
    task.group.wake_all(); // a stop or kill concerns them all
}

pub fn send_self(sig: usize) {
    if let Some(t) = sched::current_task() {
        send_thread(&t, sig);
    }
}

/// Whether a blocking call should give up so a signal can be handled or the thread exit.
pub fn interrupted() -> bool {
    sched::current_task()
        .is_some_and(|t| t.group.deliverable(&t.sig) != 0 || t.group.must_exit(t.tid))
}

/// Kills the current process with `sig` after a fault it can't recover from.
// shortcut: faults always take the default action; handlers for SIGSEGV etc. need the
// faulting context, which exception entry doesn't save yet.
pub fn fatal(sig: usize, why: core::fmt::Arguments) -> ! {
    println!("user: pid {} killed: {why}", process::current_pid());
    process::exit_group(sig as i32)
}

fn terminate(sig: usize) -> ! {
    if process::current_pid() == 1 {
        println!("user: pid 1 killed by signal {sig}");
    }
    process::exit_group(sig as i32)
}

/// Group-wide events every thread obeys on its way back to user mode: a group exit, and a
/// group stop (it waits until SIGCONT or SIGKILL).
fn obey_group(task: &Task) {
    let group = &task.group;
    let _ = wait::until(None, false, || {
        !group.stopped.load(SeqCst) || group.must_exit(task.tid)
    });
    if group.must_exit(task.tid) {
        process::exit_thread(0); // the status is the group's
    }
}

/// Stops the current process until SIGCONT or SIGKILL arrives.
fn stop(task: &Task, sig: usize) {
    let pid = task.tgid;
    task.group.stopped.store(true, SeqCst);
    process::set_stopped(pid, Some(sig as i32));
    obey_group(task);
    process::set_stopped(pid, None);
}

/// Applies a pending default action; returns false for signals that need a handler.
fn apply_default(task: &Task, sig: usize) -> bool {
    match task.group.action(sig).handler {
        SIG_IGN => true,
        SIG_DFL => {
            match default_action(sig) {
                Default::Terminate => terminate(sig),
                Default::Stop => stop(task, sig),
                Default::Ignore | Default::Continue => {}
            }
            true
        }
        _ => false,
    }
}

/// Called before returning from system call `nr` to user mode: runs the first deliverable
/// signal's handler (by redirecting `regs`) or its default action, and restarts or fails
/// with EINTR a call that a signal interrupted.
pub fn on_syscall_return(regs: &mut UserRegs, nr: usize) {
    let Some(task) = sched::current_task() else {
        return;
    };
    obey_group(&task);
    let (state, sig_state) = (&task.group, &task.sig);
    let ret = regs.ret().wrapping_neg();
    let interrupted = nr != nr::RT_SIGRETURN && (ret == ERESTARTSYS || ret == ERESTARTNOHAND);
    loop {
        let ready = state.deliverable(sig_state);
        if ready == 0 {
            break;
        }
        let sig = ready.trailing_zeros() as usize + 1;
        state.take(sig_state, sig);
        if apply_default(&task, sig) {
            continue;
        }
        let action = state.action(sig);
        if interrupted {
            if ret == ERESTARTSYS && action.flags & SA_RESTART != 0 {
                regs.restart(nr);
            } else {
                regs.set_return(EINTR.wrapping_neg());
            }
        }
        if action.flags & SA_RESTORER == 0 {
            terminate(SIGSEGV); // nowhere to return to; libcs always set a restorer
        }
        let blocked = sig_state.blocked.load(SeqCst);
        let saved = sig_state.suspend_mask.lock().take().unwrap_or(blocked);
        let write = |addr: usize, bytes: &[u8]| syscall::copy_out(addr, bytes).is_ok();
        let ok =
            arch::enter_signal_handler(regs, sig, action.handler, action.restorer, saved, write);
        if !ok {
            terminate(SIGSEGV); // the user stack can't take the frame
        }
        let mut mask = blocked | action.mask;
        if action.flags & SA_NODEFER == 0 {
            mask |= bit(sig);
        }
        sig_state.blocked.store(mask & !UNBLOCKABLE, SeqCst);
        if action.flags & SA_RESETHAND != 0 {
            state.actions.lock()[sig - 1] = Action::default();
        }
        return;
    }
    // No handler ran: the interrupted call starts over, as if nothing happened.
    if interrupted {
        regs.restart(nr);
    }
    if let Some(mask) = sig_state.suspend_mask.lock().take() {
        sig_state.blocked.store(mask, SeqCst);
    }
}

/// Timer interrupt in user mode: obeys group events, and terminates or stops a process
/// whose pending signal does that by default, even if it never makes a system call.
pub fn on_user_tick() {
    let Some(task) = sched::current_task() else {
        return;
    };
    obey_group(&task);
    let mut ready = task.group.deliverable(&task.sig);
    while ready != 0 {
        let sig = ready.trailing_zeros() as usize + 1;
        ready &= !bit(sig);
        let action = task.group.action(sig);
        let acts = action.handler == SIG_DFL
            && matches!(default_action(sig), Default::Terminate | Default::Stop);
        if acts {
            task.group.take(&task.sig, sig);
            apply_default(&task, sig);
        }
    }
}

/// rt_sigreturn: restores the context saved when the handler was entered.
pub fn sigreturn(regs: &mut UserRegs) -> usize {
    let read = |addr: usize, buf: &mut [u8]| {
        syscall::user_bytes(addr, buf.len())
            .map(|b| buf.copy_from_slice(&b))
            .is_ok()
    };
    let Some(mask) = arch::return_from_signal_handler(regs, read) else {
        fatal(SIGSEGV, format_args!("bad signal frame"))
    };
    if let Some(t) = sched::current_task() {
        t.sig.blocked.store(mask & !UNBLOCKABLE, SeqCst);
    }
    regs.ret()
}

/// rt_sigaction: installs `new` (if any) for `sig`; returns the previous action.
pub fn set_action(sig: usize, new: Option<Action>) -> Result<Action, usize> {
    let task = sched::current_task().ok_or(EINVAL)?;
    let state = &task.group;
    if !(1..=NSIG).contains(&sig) || (new.is_some() && UNBLOCKABLE & bit(sig) != 0) {
        return Err(EINVAL);
    }
    let old = state.action(sig);
    if let Some(new) = new {
        state.actions.lock()[sig - 1] = new;
        if state.ignores(sig) {
            state.pending.fetch_and(!bit(sig), SeqCst);
            for t in state.tasks.lock().iter() {
                t.sig.pending.fetch_and(!bit(sig), SeqCst);
            }
        }
    }
    Ok(old)
}

/// rt_sigprocmask: changes the calling thread's blocked set; returns the previous one.
pub fn set_mask(how: usize, set: Option<u64>) -> Result<u64, usize> {
    const SIG_BLOCK: usize = 0;
    const SIG_UNBLOCK: usize = 1;
    const SIG_SETMASK: usize = 2;
    let task = sched::current_task().ok_or(EINVAL)?;
    let old = task.sig.blocked.load(SeqCst);
    if let Some(set) = set {
        let new = match how {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return Err(EINVAL),
        };
        task.sig.blocked.store(new & !UNBLOCKABLE, SeqCst);
    }
    Ok(old)
}

/// Signals pending for the calling thread: its own and its process's.
pub fn pending() -> u64 {
    sched::current_task().map_or(0, |t| {
        t.group.pending.load(SeqCst) | t.sig.pending.load(SeqCst)
    })
}

/// rt_sigsuspend and pause: waits with `mask` blocked (None: the current mask) until a
/// signal is acted on.
pub fn suspend(mask: Option<u64>) -> usize {
    let Some(task) = sched::current_task() else {
        return EINVAL;
    };
    if let Some(mask) = mask {
        let old = task.sig.blocked.swap(mask & !UNBLOCKABLE, SeqCst);
        *task.sig.suspend_mask.lock() = Some(old);
    }
    let _ = wait::until(None, false, interrupted);
    ERESTARTNOHAND
}

/// ppoll, pselect6 and epoll_pwait: blocks `mask` instead for the wait. The old mask comes
/// back on return from the call, after any handler the wait let in (see `end_wait_mask`).
pub fn set_wait_mask(mask: u64) {
    if let Some(task) = sched::current_task() {
        let old = task.sig.blocked.swap(mask & !UNBLOCKABLE, SeqCst);
        *task.sig.suspend_mask.lock() = Some(old);
    }
}

/// Ends a `set_wait_mask` wait: unless a signal interrupted it (its handler then runs with
/// the wait mask, as in Linux), the old mask comes back now.
pub fn end_wait_mask() {
    if let Some(task) = sched::current_task()
        && !interrupted()
        && let Some(old) = task.sig.suspend_mask.lock().take()
    {
        task.sig.blocked.store(old, SeqCst);
    }
}

/// signalfd: takes the lowest pending signal in `mask`, the thread's own first.
pub fn dequeue(mask: u64) -> Option<usize> {
    let task = sched::current_task()?;
    let ready =
        (task.group.pending.load(SeqCst) | task.sig.pending.load(SeqCst)) & mask & !UNBLOCKABLE;
    if ready == 0 {
        return None;
    }
    let sig = ready.trailing_zeros() as usize + 1;
    task.group.take(&task.sig, sig);
    Some(sig)
}
