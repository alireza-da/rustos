//! Sleeping until something happens: wait queues, woken by whatever changes the state
//! waited for (data arriving in a pipe, a device finishing, a child exiting).

use alloc::vec::Vec;

use crate::sync::IrqMutex;
use crate::{arch, sched, signal};

/// Threads waiting for one kind of event.
pub struct WaitQueue(IrqMutex<Vec<u64>>);

/// Why a wait ended without its condition.
#[derive(Debug, PartialEq)]
pub enum Stop {
    /// A signal is pending (or the process is exiting).
    Interrupted,
    TimedOut,
}

impl WaitQueue {
    pub const fn new() -> WaitQueue {
        WaitQueue(IrqMutex::new(Vec::new()))
    }

    fn add(&self, id: u64) {
        let mut ids = self.0.lock();
        if !ids.contains(&id) {
            ids.push(id);
        }
    }

    fn remove(&self, id: u64) {
        self.0.lock().retain(|&x| x != id);
    }

    /// Wakes every waiter; they check their conditions again.
    pub fn wake_all(&self) {
        let ids = core::mem::take(&mut *self.0.lock());
        for id in ids {
            sched::wake(id);
        }
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Sleeps on `queues` until `ready` gives a value, a signal arrives (if `interruptible`),
/// or `deadline` (`arch::now_us` time) passes.
pub fn wait<T>(
    queues: &[&WaitQueue],
    deadline: Option<u64>,
    interruptible: bool,
    mut ready: impl FnMut() -> Option<T>,
) -> Result<T, Stop> {
    let id = sched::current_id();
    let result = loop {
        sched::prepare_sleep();
        for q in queues {
            q.add(id);
        }
        if let Some(v) = ready() {
            break Ok(v);
        }
        if interruptible && signal::interrupted() {
            break Err(Stop::Interrupted);
        }
        if deadline.is_some_and(|d| arch::now_us() >= d) {
            break Err(Stop::TimedOut);
        }
        sched::sleep(deadline);
    };
    sched::cancel_sleep();
    for q in queues {
        q.remove(id);
    }
    result
}

/// `wait` with no queue, for conditions whose changers wake this thread by id (signals,
/// thread exits); `None` if a signal arrived or the deadline passed.
pub fn until_some<T>(
    deadline: Option<u64>,
    interruptible: bool,
    ready: impl FnMut() -> Option<T>,
) -> Option<T> {
    wait(&[], deadline, interruptible, ready).ok()
}

/// Sleeps until `ready` holds, a signal arrives (if `interruptible`) or `deadline`, for
/// conditions whose changers wake this thread by id (signals, thread exits).
pub fn until(
    deadline: Option<u64>,
    interruptible: bool,
    mut ready: impl FnMut() -> bool,
) -> Result<(), Stop> {
    wait(&[], deadline, interruptible, || ready().then_some(()))
}
