//! POSIX signals with Linux numbers, default actions and handler semantics.
//!
//! Signals are delivered when a process returns to user mode from a system call. A timer
//! interrupt in user mode applies default actions (terminate, stop) so a looping process
//! can still be killed.
// shortcut: handlers run only on syscall return; a process spinning in user mode runs its
// handler at its next system call. Deliver from interrupts once they save full registers.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{self, UserRegs, nr};
use crate::sync::IrqMutex;
use crate::syscall::errno::{EINTR, EINVAL, ERESTARTNOHAND, ERESTARTSYS};
use crate::{process, sched, syscall};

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

/// A process's signal state; shared with the process table so others can signal it.
pub struct SigState {
    pending: AtomicU64,
    blocked: AtomicU64,
    actions: IrqMutex<[Action; NSIG]>,
    /// The mask sigsuspend replaced, restored when the handler it waited for returns.
    suspend_mask: IrqMutex<Option<u64>>,
}

impl SigState {
    pub fn new() -> Arc<SigState> {
        Arc::new(SigState {
            pending: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            actions: IrqMutex::new([Action::default(); NSIG]),
            suspend_mask: IrqMutex::new(None),
        })
    }

    /// The child's state at fork: same handlers and mask, nothing pending.
    pub fn fork(&self) -> Arc<SigState> {
        let child = SigState::new();
        child
            .blocked
            .store(self.blocked.load(Ordering::SeqCst), Ordering::SeqCst);
        *child.actions.lock() = *self.actions.lock();
        child
    }

    /// At execve handlers are reset to the default (the code is gone); ignored stays ignored.
    pub fn exec(&self) {
        for a in self.actions.lock().iter_mut() {
            if a.handler != SIG_IGN {
                *a = Action::default();
            }
        }
        *self.suspend_mask.lock() = None;
    }

    /// Pending, blocked, ignored and caught (handled) signal sets, as /proc shows them.
    pub fn sets(&self) -> [u64; 4] {
        let (mut ignored, mut caught) = (0, 0);
        for (i, a) in self.actions.lock().iter().enumerate() {
            match a.handler {
                SIG_DFL => {}
                SIG_IGN => ignored |= 1 << i,
                _ => caught |= 1 << i,
            }
        }
        let pending = self.pending.load(Ordering::SeqCst);
        [
            pending,
            self.blocked.load(Ordering::SeqCst),
            ignored,
            caught,
        ]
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

    /// Signals that would be acted on now.
    fn deliverable(&self) -> u64 {
        let blocked = self.blocked.load(Ordering::SeqCst) & !UNBLOCKABLE;
        self.pending.load(Ordering::SeqCst) & !blocked
    }
}

/// Marks `sig` pending for process `pid`. Ignored signals are dropped, as in Linux, and
/// so is anything init has no handler for.
pub fn send(pid: u64, target: &SigState, sig: usize) {
    if sig == SIGCONT {
        target.pending.fetch_and(!STOPS, Ordering::SeqCst);
    } else if STOPS & bit(sig) != 0 {
        target.pending.fetch_and(!bit(SIGCONT), Ordering::SeqCst);
    }
    let blocked = target.blocked.load(Ordering::SeqCst) & bit(sig) != 0;
    let default = target.action(sig).handler == SIG_DFL;
    // SIGCONT is kept even when ignored: it is also what wakes a stopped process.
    if (pid == 1 && default) || (sig != SIGCONT && !blocked && target.ignores(sig)) {
        return;
    }
    target.pending.fetch_or(bit(sig), Ordering::SeqCst);
}

fn current() -> Option<Arc<SigState>> {
    Some(sched::current_process()?.lock().signals.clone())
}

pub fn send_self(sig: usize) {
    if let Some(s) = current() {
        send(sched::current_id(), &s, sig);
    }
}

/// Whether a blocking call should give up so a signal can be handled.
pub fn interrupted() -> bool {
    current().is_some_and(|s| s.deliverable() != 0)
}

/// Kills the current process with `sig` after a fault it can't recover from.
// shortcut: faults always take the default action; handlers for SIGSEGV etc. need the
// faulting context, which exception entry doesn't save yet.
pub fn fatal(sig: usize, why: core::fmt::Arguments) -> ! {
    println!("user: pid {} killed: {why}", sched::current_id());
    process::exit(sig as i32)
}

fn terminate(sig: usize) -> ! {
    if sched::current_id() == 1 {
        println!("user: pid 1 killed by signal {sig}");
    }
    process::exit(sig as i32)
}

/// Stops the current process until SIGCONT or SIGKILL arrives.
fn stop(state: &SigState, sig: usize) {
    let pid = sched::current_id();
    process::set_stopped(pid, Some(sig as i32));
    // shortcut: polls by yielding; a wait queue would let it sleep.
    while state.pending.load(Ordering::SeqCst) & (bit(SIGCONT) | bit(SIGKILL)) == 0 {
        sched::yield_now();
    }
    process::set_stopped(pid, None);
}

/// Applies a pending default action; returns false for signals that need a handler.
fn apply_default(state: &SigState, sig: usize) -> bool {
    match state.action(sig).handler {
        SIG_IGN => true,
        SIG_DFL => {
            match default_action(sig) {
                Default::Terminate => terminate(sig),
                Default::Stop => stop(state, sig),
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
    let Some(state) = current() else { return };
    let ret = regs.ret().wrapping_neg();
    let interrupted = nr != nr::RT_SIGRETURN && (ret == ERESTARTSYS || ret == ERESTARTNOHAND);
    loop {
        let ready = state.deliverable();
        if ready == 0 {
            break;
        }
        let sig = ready.trailing_zeros() as usize + 1;
        state.pending.fetch_and(!bit(sig), Ordering::SeqCst);
        if apply_default(&state, sig) {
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
        let blocked = state.blocked.load(Ordering::SeqCst);
        let saved = state.suspend_mask.lock().take().unwrap_or(blocked);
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
        state.blocked.store(mask & !UNBLOCKABLE, Ordering::SeqCst);
        if action.flags & SA_RESETHAND != 0 {
            state.actions.lock()[sig - 1] = Action::default();
        }
        return;
    }
    // No handler ran: the interrupted call starts over, as if nothing happened.
    if interrupted {
        regs.restart(nr);
    }
    if let Some(mask) = state.suspend_mask.lock().take() {
        state.blocked.store(mask, Ordering::SeqCst);
    }
}

/// Timer interrupt in user mode: terminates or stops a process whose pending signal
/// does that by default, even if it never makes a system call.
pub fn on_user_tick() {
    let Some(state) = current() else { return };
    let mut ready = state.deliverable();
    while ready != 0 {
        let sig = ready.trailing_zeros() as usize + 1;
        ready &= !bit(sig);
        let action = state.action(sig);
        let acts = action.handler == SIG_DFL
            && matches!(default_action(sig), Default::Terminate | Default::Stop);
        if acts {
            state.pending.fetch_and(!bit(sig), Ordering::SeqCst);
            apply_default(&state, sig);
        }
    }
}

/// rt_sigreturn: restores the context saved when the handler was entered.
pub fn sigreturn(regs: &mut UserRegs) -> usize {
    let read = |addr: usize, buf: &mut [u8]| {
        syscall::user_bytes(addr, buf.len())
            .map(|b| buf.copy_from_slice(b))
            .is_ok()
    };
    let Some(mask) = arch::return_from_signal_handler(regs, read) else {
        fatal(SIGSEGV, format_args!("bad signal frame"))
    };
    if let Some(s) = current() {
        s.blocked.store(mask & !UNBLOCKABLE, Ordering::SeqCst);
    }
    regs.ret()
}

/// rt_sigaction: installs `new` (if any) for `sig`; returns the previous action.
pub fn set_action(sig: usize, new: Option<Action>) -> Result<Action, usize> {
    let state = current().ok_or(EINVAL)?;
    if !(1..=NSIG).contains(&sig) || (new.is_some() && UNBLOCKABLE & bit(sig) != 0) {
        return Err(EINVAL);
    }
    let old = state.action(sig);
    if let Some(new) = new {
        state.actions.lock()[sig - 1] = new;
        if state.ignores(sig) {
            state.pending.fetch_and(!bit(sig), Ordering::SeqCst);
        }
    }
    Ok(old)
}

/// rt_sigprocmask: changes the blocked set; returns the previous one.
pub fn set_mask(how: usize, set: Option<u64>) -> Result<u64, usize> {
    const SIG_BLOCK: usize = 0;
    const SIG_UNBLOCK: usize = 1;
    const SIG_SETMASK: usize = 2;
    let state = current().ok_or(EINVAL)?;
    let old = state.blocked.load(Ordering::SeqCst);
    if let Some(set) = set {
        let new = match how {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return Err(EINVAL),
        };
        state.blocked.store(new & !UNBLOCKABLE, Ordering::SeqCst);
    }
    Ok(old)
}

pub fn pending() -> u64 {
    current().map_or(0, |s| s.pending.load(Ordering::SeqCst))
}

/// rt_sigsuspend and pause: waits with `mask` blocked (None: the current mask) until a
/// signal is acted on.
pub fn suspend(mask: Option<u64>) -> usize {
    let Some(state) = current() else {
        return EINVAL;
    };
    if let Some(mask) = mask {
        let old = state.blocked.swap(mask & !UNBLOCKABLE, Ordering::SeqCst);
        *state.suspend_mask.lock() = Some(old);
    }
    // shortcut: polls by yielding; a wait queue would let it sleep.
    while state.deliverable() == 0 {
        sched::yield_now();
    }
    ERESTARTNOHAND
}
