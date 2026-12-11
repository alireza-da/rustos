//! Preemptive round-robin scheduler for kernel and user threads (single CPU).
//!
//! The boot thread becomes the idle thread: it runs only when nothing else is ready.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::ProcessMutex as Mutex;

use crate::arch;
use crate::process::Process;
use crate::sync::IrqMutex;

// shortcut: stacks come from the heap with no guard page, so an overflow corrupts the heap silently; map stacks with guard pages once there is a kernel virtual allocator.
const STACK_SIZE: usize = 64 * 1024;
/// Timer ticks a thread runs before being preempted (10 ms at 1000 Hz).
const TIME_SLICE: u64 = 10;
const IDLE_ID: u64 = 0;

struct Thread {
    id: u64,
    /// Saved stack pointer while switched out.
    rsp: usize,
    /// Kernel stack top, used on entry from user mode. 0 for the idle thread.
    kstack_top: usize,
    /// User address space (page table root); 0 for kernel threads, which run in any.
    root: u64,
    /// User thread-local storage base (FS on x86_64).
    tls: u64,
    process: Option<Arc<Mutex<Process>>>,
    /// User FPU/SSE registers while switched out.
    fpu: Box<arch::FpuState>,
    /// `None` for the idle thread, which runs on the bootloader's stack.
    _stack: Option<Box<[MaybeUninit<u8>]>>,
}

/// Threads are boxed so their address is stable: `switch_context` writes the saved rsp
/// after the lock is released, when the queues may already have reallocated.
#[allow(clippy::vec_box)]
struct Sched {
    current: Option<Box<Thread>>,
    ready: VecDeque<Box<Thread>>,
    idle: Option<Box<Thread>>,
    /// Exited threads; freed on the next switch, once they are no longer on the CPU.
    dead: Vec<Box<Thread>>,
    slice_left: u64,
}

static SCHED: IrqMutex<Sched> = IrqMutex::new(Sched {
    current: None,
    ready: VecDeque::new(),
    idle: None,
    dead: Vec::new(),
    slice_left: TIME_SLICE,
});
static NEXT_ID: AtomicU64 = AtomicU64::new(IDLE_ID + 1);

/// Turns the calling (boot) thread into the idle thread.
pub fn init() {
    SCHED.lock().current = Some(Box::new(Thread {
        id: IDLE_ID,
        rsp: 0,
        kstack_top: 0,
        root: 0,
        tls: 0,
        process: None,
        fpu: Box::default(),
        _stack: None,
    }));
}

pub fn alloc_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Kernel thread running `f`.
pub fn spawn(f: impl FnOnce() + Send + 'static) {
    let arg = Box::into_raw(Box::new(Box::new(f) as Box<dyn FnOnce() + Send>));
    let mut t = new_thread(alloc_id(), Box::default());
    t.rsp = arch::init_thread_stack(t.kstack_top, arg as usize);
    SCHED.lock().ready.push_back(t);
}

/// User thread `id` of `process` in address space `root`, starting in user mode with `regs`
/// and the caller's FPU state (fork).
pub fn spawn_user(
    id: u64,
    regs: &arch::UserRegs,
    root: u64,
    tls: u64,
    process: Arc<Mutex<Process>>,
) {
    let mut fpu = Box::<arch::FpuState>::default();
    arch::save_fpu(&mut fpu);
    let mut t = new_thread(id, fpu);
    t.rsp = arch::init_user_thread_stack(t.kstack_top, regs);
    (t.root, t.tls, t.process) = (root, tls, Some(process));
    SCHED.lock().ready.push_back(t);
}

fn new_thread(id: u64, fpu: Box<arch::FpuState>) -> Box<Thread> {
    let mut stack = Box::new_uninit_slice(STACK_SIZE);
    let top = (stack.as_mut_ptr() as usize + STACK_SIZE) & !15;
    Box::new(Thread {
        id,
        rsp: 0,
        kstack_top: top,
        root: 0,
        tls: 0,
        process: None,
        fpu,
        _stack: Some(stack),
    })
}

pub fn current_id() -> u64 {
    SCHED.lock().current.as_ref().map_or(IDLE_ID, |t| t.id)
}

pub fn current_process() -> Option<Arc<Mutex<Process>>> {
    SCHED.lock().current.as_ref()?.process.clone()
}

/// Makes the current kernel thread a process (with no address space until it execs).
pub fn become_user(process: Arc<Mutex<Process>>) {
    let mut s = SCHED.lock();
    let t = s.current.as_mut().expect("scheduler not initialized");
    t.process = Some(process);
}

/// Switches the current thread to address space `root` (0: none) and returns the old one,
/// which the caller frees.
pub fn replace_root(root: u64) -> u64 {
    let mut s = SCHED.lock();
    let t = s.current.as_mut().expect("scheduler not initialized");
    let old = core::mem::replace(&mut t.root, root);
    arch::activate(t.kstack_top, t.root, t.tls);
    old
}

pub fn tls() -> u64 {
    SCHED.lock().current.as_ref().map_or(0, |t| t.tls)
}

pub fn set_tls(tls: u64) {
    let mut s = SCHED.lock();
    let t = s.current.as_mut().expect("scheduler not initialized");
    t.tls = tls;
    arch::activate(t.kstack_top, t.root, t.tls);
}

pub fn yield_now() {
    reschedule(false);
}

pub fn exit() -> ! {
    reschedule(true);
    unreachable!("exited thread was scheduled again");
}

/// Called from the timer interrupt, after EOI.
pub fn tick() {
    let switch = {
        let mut s = SCHED.lock();
        let Some(cur) = &s.current else { return };
        let idle = cur.id == IDLE_ID;
        s.slice_left = s.slice_left.saturating_sub(1);
        // Idle gives way at the first tick after work arrives.
        idle || s.slice_left == 0
    };
    if switch {
        reschedule(false);
    }
}

/// Entry point of every new thread; `switch_context` returns into it via the arch trampoline.
pub(crate) extern "C" fn thread_start(arg: usize) -> ! {
    // A new thread is first entered from inside `reschedule`, where interrupts are off.
    arch::irq_restore(true);
    let f = unsafe { Box::from_raw(arg as *mut Box<dyn FnOnce() + Send>) };
    f();
    exit()
}

fn reschedule(exiting: bool) {
    // Interrupts stay off from here until this thread is switched back in.
    let irqs = arch::irq_save();
    let mut s = SCHED.lock();
    s.dead.clear();
    s.slice_left = TIME_SLICE;
    let next = match s.ready.pop_front() {
        Some(t) => t,
        None if exiting => s.idle.take().expect("idle thread missing"),
        None => {
            drop(s);
            arch::irq_restore(irqs);
            return; // nothing else to run
        }
    };
    let (new_rsp, kstack_top, root, tls) = (next.rsp, next.kstack_top, next.root, next.tls);
    let mut old = s.current.replace(next).expect("scheduler not initialized");
    arch::save_fpu(&mut old.fpu);
    arch::restore_fpu(&s.current.as_ref().unwrap().fpu);
    // Park the old thread first, then point at its final home so the saved rsp lands there.
    let old_rsp: *mut usize = if exiting {
        s.dead.push(old);
        &mut s.dead.last_mut().unwrap().rsp
    } else if old.id == IDLE_ID {
        &mut s.idle.insert(old).rsp
    } else {
        s.ready.push_back(old);
        &mut s.ready.back_mut().unwrap().rsp
    };
    drop(s);
    arch::activate(kstack_top, root, tls);
    unsafe { arch::switch_context(old_rsp, new_rsp) };
    arch::irq_restore(irqs);
}
