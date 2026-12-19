//! Preemptive round-robin scheduler for kernel and user threads, on every CPU.
//!
//! All CPUs share one ready queue. Each CPU's boot thread becomes its idle thread: it runs
//! only when nothing else is ready.
// shortcut: one queue and one lock for all CPUs; give each CPU its own queue (with work
// stealing) when lock contention shows up beyond a few CPUs.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::ProcessMutex as Mutex;

use crate::arch;
use crate::process::{Process, Task};
use crate::sync::IrqMutex;
use crate::vm::Mm;

// shortcut: stacks come from the heap with no guard page, so an overflow corrupts the heap silently; map stacks with guard pages once there is a kernel virtual allocator.
const STACK_SIZE: usize = 64 * 1024;
/// Timer ticks a thread runs before being preempted (10 ms at 1000 Hz).
const TIME_SLICE: u64 = 10;
const IDLE_ID: u64 = 0;

struct Thread {
    id: u64,
    /// Saved stack pointer while switched out.
    rsp: usize,
    /// Kernel stack top, used on entry from user mode. 0 for idle threads.
    kstack_top: usize,
    /// User address space; none for kernel threads.
    mm: Option<Arc<Mm>>,
    /// User thread-local storage base (FS on x86_64).
    tls: u64,
    process: Option<Arc<Mutex<Process>>>,
    task: Option<Arc<Task>>,
    /// User FPU/SSE registers while switched out.
    fpu: Box<arch::FpuState>,
    /// CPU it last ran on.
    cpu: usize,
    /// Going to sleep (see `prepare_sleep`); a `wake` clears it.
    sleeping: bool,
    /// When a timed sleep ends, in `arch::now_us` time.
    deadline: Option<u64>,
    /// `None` for idle threads, which run on the bootloader's stacks.
    _stack: Option<Box<[MaybeUninit<u8>]>>,
}

/// One CPU's view. Threads are boxed so their address is stable: `switch_context` writes
/// the saved rsp after the lock is released.
#[derive(Default)]
struct Cpu {
    current: Option<Box<Thread>>,
    idle: Option<Box<Thread>>,
    /// The thread just switched away from, and why. Another CPU must not pick it up
    /// before its registers are saved, so it joins the ready queue (or goes to sleep, or
    /// is freed) only in `finish_switch`, run by the next thread on this CPU.
    prev: Option<(Box<Thread>, Why)>,
    slice_left: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum Why {
    Yield,
    Sleep,
    Exit,
}

struct Sched {
    ready: VecDeque<Box<Thread>>,
    cpus: Vec<Cpu>,
    /// Threads waiting for a `wake`, by id.
    asleep: BTreeMap<u64, Box<Thread>>,
    /// Timed sleeps: (deadline, thread id).
    timers: BTreeSet<(u64, u64)>,
}

impl Sched {
    /// This CPU's state; the lock (interrupts off) keeps the thread on this CPU.
    fn cpu(&mut self) -> &mut Cpu {
        &mut self.cpus[arch::cpu_index()]
    }

    fn current(&mut self) -> &mut Thread {
        self.cpu()
            .current
            .as_mut()
            .expect("scheduler not initialized")
    }
}

static SCHED: IrqMutex<Sched> = IrqMutex::new(Sched {
    ready: VecDeque::new(),
    cpus: Vec::new(),
    asleep: BTreeMap::new(),
    timers: BTreeSet::new(),
});
static NEXT_ID: AtomicU64 = AtomicU64::new(IDLE_ID + 1);

/// Turns the calling (boot) thread of this CPU into its idle thread.
pub fn init_cpu() {
    let mut s = SCHED.lock();
    let i = arch::cpu_index();
    if s.cpus.len() <= i {
        s.cpus.resize_with(i + 1, Cpu::default);
    }
    s.cpus[i].current = Some(Box::new(Thread {
        id: IDLE_ID,
        rsp: 0,
        kstack_top: 0,
        mm: None,
        tls: 0,
        process: None,
        task: None,
        fpu: Box::default(),
        cpu: i,
        sleeping: false,
        deadline: None,
        _stack: None,
    }));
}

pub fn alloc_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Kernel thread running `f`.
pub fn spawn(f: impl FnOnce() + Send + 'static) {
    arch::putc(b'S');
    arch::putc(b'P');
    arch::putc(b'A');
    arch::putc(b'W');
    arch::putc(b'\n');
    let arg = Box::into_raw(Box::new(Box::new(f) as Box<dyn FnOnce() + Send>));
    arch::putc(b'S');
    arch::putc(b'1');
    arch::putc(b'\n');
    let mut t = new_thread(alloc_id(), Box::default());
    arch::putc(b'S');
    arch::putc(b'2');
    arch::putc(b'\n');
    t.rsp = arch::init_thread_stack(t.kstack_top, arg as usize);
    arch::putc(b'S');
    arch::putc(b'3');
    arch::putc(b'\n');
    SCHED.lock().ready.push_back(t);
    arch::putc(b'S');
    arch::putc(b'4');
    arch::putc(b'\n');
}

/// User thread `task` of `process` in address space `mm`, starting in user mode with
/// `regs` and the caller's FPU state (fork, clone).
pub fn spawn_user(
    regs: &arch::UserRegs,
    mm: Arc<Mm>,
    tls: u64,
    process: Arc<Mutex<Process>>,
    task: Arc<Task>,
) {
    let mut fpu = Box::<arch::FpuState>::default();
    arch::save_fpu(&mut fpu);
    let mut t = new_thread(task.tid, fpu);
    t.rsp = arch::init_user_thread_stack(t.kstack_top, regs);
    (t.mm, t.tls, t.process, t.task) = (Some(mm), tls, Some(process), Some(task));
    SCHED.lock().ready.push_back(t);
}

fn new_thread(id: u64, fpu: Box<arch::FpuState>) -> Box<Thread> {
    let mut stack = Box::new_uninit_slice(STACK_SIZE);
    let top = (stack.as_mut_ptr() as usize + STACK_SIZE) & !15;
    Box::new(Thread {
        id,
        rsp: 0,
        kstack_top: top,
        mm: None,
        tls: 0,
        process: None,
        task: None,
        fpu,
        cpu: 0,
        sleeping: false,
        deadline: None,
        _stack: Some(stack),
    })
}

pub fn current_id() -> u64 {
    SCHED.lock().current().id
}

pub fn current_process() -> Option<Arc<Mutex<Process>>> {
    SCHED.lock().current().process.clone()
}

pub fn current_task() -> Option<Arc<Task>> {
    SCHED.lock().current().task.clone()
}

pub fn current_mm() -> Option<Arc<Mm>> {
    SCHED.lock().current().mm.clone()
}

fn root(t: &Thread) -> u64 {
    t.mm.as_ref().map_or(0, |mm| mm.root)
}

/// Where thread `id` is: the CPU it runs on or last ran on, and whether it is running now.
pub fn whereabouts(id: u64) -> Option<(usize, bool)> {
    let s = SCHED.lock();
    let running = s.cpus.iter().flat_map(|c| &c.current);
    let prev = s.cpus.iter().filter_map(|c| c.prev.as_ref().map(|p| &p.0));
    let waiting = s.ready.iter().chain(prev).chain(s.asleep.values());
    let mut found = running
        .map(|t| (t, true))
        .chain(waiting.map(|t| (t, false)));
    found
        .find(|(t, _)| t.id == id && id != IDLE_ID)
        .map(|(t, running)| (t.cpu, running))
}

/// Makes the current kernel thread a process (with no address space until it execs).
pub fn become_user(process: Arc<Mutex<Process>>, task: Arc<Task>) {
    let mut s = SCHED.lock();
    let t = s.current();
    (t.process, t.task) = (Some(process), Some(task));
}

/// Switches the current thread to address space `mm` and returns the old one.
pub fn replace_mm(mm: Option<Arc<Mm>>) -> Option<Arc<Mm>> {
    let mut s = SCHED.lock();
    let t = s.current();
    let old = core::mem::replace(&mut t.mm, mm);
    arch::activate(t.kstack_top, root(t), t.tls);
    old
}

pub fn tls() -> u64 {
    SCHED.lock().current().tls
}

pub fn set_tls(tls: u64) {
    let mut s = SCHED.lock();
    let t = s.current();
    t.tls = tls;
    arch::activate(t.kstack_top, root(t), t.tls);
}

pub fn yield_now() {
    reschedule(Why::Yield);
}

pub fn exit() -> ! {
    reschedule(Why::Exit);
    unreachable!("exited thread was scheduled again");
}

/// First step of sleeping: from here on, a `wake` of this thread cancels the coming
/// `sleep`. Check the condition waited for after this, so no wake-up is missed.
pub fn prepare_sleep() {
    SCHED.lock().current().sleeping = true;
}

/// Undoes `prepare_sleep` (the condition already holds).
pub fn cancel_sleep() {
    SCHED.lock().current().sleeping = false;
}

/// Sleeps until woken, or until `deadline` (`arch::now_us` time), unless woken since
/// `prepare_sleep`. Wake-ups may be spurious: callers check their condition again.
pub fn sleep(deadline: Option<u64>) {
    {
        let mut s = SCHED.lock();
        let t = s.current();
        if !t.sleeping {
            return;
        }
        if let Some(d) = deadline {
            if d <= arch::now_us() {
                t.sleeping = false;
                return;
            }
            let id = t.id;
            t.deadline = Some(d);
            s.timers.insert((d, id));
        }
    }
    reschedule(Why::Sleep);
}

/// Wakes thread `id` if it sleeps, or cancels the sleep it is preparing.
pub fn wake(id: u64) {
    let mut s = SCHED.lock();
    if let Some(mut t) = s.asleep.remove(&id) {
        t.sleeping = false;
        if let Some(d) = t.deadline.take() {
            s.timers.remove(&(d, id));
        }
        s.ready.push_back(t);
        return;
    }
    // Not parked yet: running, just switched away from, or preempted while preparing.
    let s = &mut *s;
    let cpus = s.cpus.iter_mut().flat_map(|c| {
        c.current
            .iter_mut()
            .chain(c.prev.iter_mut().map(|p| &mut p.0))
    });
    if let Some(t) = cpus.chain(s.ready.iter_mut()).find(|t| t.id == id) {
        t.sleeping = false;
    }
}

/// Wakes the threads whose timed sleep is over.
fn wake_expired(s: &mut Sched) {
    let now = arch::now_us();
    while let Some(&(d, id)) = s.timers.first()
        && d <= now
    {
        s.timers.pop_first();
        if let Some(mut t) = s.asleep.remove(&id) {
            t.sleeping = false;
            t.deadline = None;
            s.ready.push_back(t);
        }
    }
}

/// Called from the timer interrupt, after EOI.
pub fn tick() {
    let switch = {
        let mut s = SCHED.lock();
        wake_expired(&mut s);
        let cpu = s.cpu();
        let Some(cur) = &cpu.current else { return };
        let idle = cur.id == IDLE_ID;
        cpu.slice_left = cpu.slice_left.saturating_sub(1);
        // Idle gives way at the first tick after work arrives.
        idle || cpu.slice_left == 0
    };
    if switch {
        reschedule(Why::Yield);
    }
}

/// Entry point of every new kernel thread; `switch_context` returns into it via the arch
/// trampoline.
pub(crate) extern "C" fn thread_start(arg: usize) -> ! {
    arch::putc(b'T');
    arch::putc(b'1');
    arch::putc(b'\n');
    arch::putc(b'T');
    arch::putc(b'2');
    arch::putc(b'\n');
    finish_switch();
    arch::irq_restore(true);
    let f = unsafe { Box::from_raw(arg as *mut Box<dyn FnOnce() + Send>) };
    arch::putc(b'T');
    arch::putc(b'3');
    arch::putc(b'\n');
    f();
    exit()
}

fn reschedule(why: Why) {
    // Interrupts stay off from here until this thread is switched back in.
    let irqs = arch::irq_save();
    let mut s = SCHED.lock();
    let next = match s.ready.pop_front() {
        Some(t) => t,
        None if why != Why::Yield => s.cpu().idle.take().expect("idle thread missing"),
        None => {
            s.cpu().slice_left = TIME_SLICE;
            drop(s);
            arch::irq_restore(irqs);
            return; // nothing else to run
        }
    };
    let index = arch::cpu_index();
    let cpu = s.cpu();
    cpu.slice_left = TIME_SLICE;
    let mut old = cpu.current.replace(next).unwrap();
    let new = cpu.current.as_mut().unwrap();
    new.cpu = index;
    let (new_rsp, kstack_top, root, tls) = (new.rsp, new.kstack_top, root(new), new.tls);
    arch::save_fpu(&mut old.fpu);
    arch::restore_fpu(&new.fpu);
    let old_rsp: *mut usize = &mut old.rsp;
    cpu.prev = Some((old, why));
    drop(s);
    arch::activate(kstack_top, root, tls);
    unsafe { arch::switch_context(old_rsp, new_rsp) };
    finish_switch();
    arch::irq_restore(irqs);
}

/// Completes a switch on this CPU (interrupts off): the thread switched away from is saved
/// now, so it can be queued again, or freed if it exited.
pub(crate) extern "C" fn finish_switch() {
    let mut s = SCHED.lock();
    let Some((t, why)) = s.cpu().prev.take() else {
        return;
    };
    let dead = if why == Why::Exit {
        Some(t) // its stack is no longer in use: we are on the next thread's
    } else if t.id == IDLE_ID {
        s.cpu().idle = Some(t);
        None
    } else if why == Why::Sleep && t.sleeping {
        s.asleep.insert(t.id, t);
        None
    } else {
        s.ready.push_back(t);
        None
    };
    drop(s);
    drop(dead);
}
