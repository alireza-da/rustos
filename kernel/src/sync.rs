//! Spinlock that masks interrupts while held, so data can be shared between threads and
//! interrupt handlers without deadlock (an IRQ can never interrupt its own CPU's lock holder),
//! and the process lock, which catches a thread locking it twice.

use core::hint::spin_loop;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicU64};

use lock_api::{GuardNoSend, RawMutex};

use crate::{arch, sched};

pub type IrqMutex<T> = lock_api::Mutex<RawIrqSpinlock, T>;

pub struct RawIrqSpinlock {
    locked: AtomicBool,
    /// Interrupt state at lock time, restored on unlock. Only written by the holder.
    irqs_were_on: AtomicBool,
}

unsafe impl RawMutex for RawIrqSpinlock {
    const INIT: Self = Self {
        locked: AtomicBool::new(false),
        irqs_were_on: AtomicBool::new(false),
    };
    // Interrupt state is per CPU, so the guard must be dropped where it was taken.
    type GuardMarker = GuardNoSend;

    fn lock(&self) {
        let on = arch::irq_save();
        while self
            .locked
            .compare_exchange_weak(false, true, Acquire, Relaxed)
            .is_err()
        {
            spin_loop();
        }
        self.irqs_were_on.store(on, Relaxed);
    }

    fn try_lock(&self) -> bool {
        let on = arch::irq_save();
        if self
            .locked
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_ok()
        {
            self.irqs_were_on.store(on, Relaxed);
            true
        } else {
            arch::irq_restore(on);
            false
        }
    }

    unsafe fn unlock(&self) {
        let on = self.irqs_were_on.load(Relaxed);
        self.locked.store(false, Release);
        arch::irq_restore(on);
    }
}

/// Lock for a process's state. Taking it again on the thread that holds it panics instead of
/// spinning forever: the usual cause is a path lookup (procfs locks the process) made while
/// holding it. Release it before calling into the filesystem.
pub type ProcessMutex<T> = lock_api::Mutex<RawProcessLock, T>;

/// The same lock for state guarded across device I/O (filesystems, drivers, the page
/// cache): interrupts stay on while held, and waiters yield to other threads.
pub type Lock<T> = ProcessMutex<T>;

pub struct RawProcessLock {
    locked: AtomicBool,
    /// Thread id of the holder, or NO_OWNER. Only the holder stores its own id.
    owner: AtomicU64,
}

const NO_OWNER: u64 = u64::MAX;

impl RawProcessLock {
    fn acquire(&self) -> bool {
        self.locked
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_ok()
    }
}

unsafe impl RawMutex for RawProcessLock {
    const INIT: Self = Self {
        locked: AtomicBool::new(false),
        owner: AtomicU64::new(NO_OWNER),
    };
    // The owner is a thread, so the guard must stay on the thread that took it.
    type GuardMarker = GuardNoSend;

    fn lock(&self) {
        let me = sched::current_id();
        assert!(
            self.owner.load(Relaxed) != me,
            "deadlock: thread {me} locked a process it already holds"
        );
        let mut spins = 0u32;
        while !self.acquire() {
            spins += 1;
            if spins > 100 && arch::irqs_enabled() {
                sched::yield_now(); // the holder may be waiting for a disk
            } else {
                spin_loop();
            }
        }
        self.owner.store(me, Relaxed);
    }

    fn try_lock(&self) -> bool {
        let ok = self.acquire();
        if ok {
            self.owner.store(sched::current_id(), Relaxed);
        }
        ok
    }

    unsafe fn unlock(&self) {
        self.owner.store(NO_OWNER, Relaxed);
        self.locked.store(false, Release);
    }
}
