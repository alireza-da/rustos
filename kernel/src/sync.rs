//! Spinlock that masks interrupts while held, so data can be shared between threads and
//! interrupt handlers without deadlock (an IRQ can never interrupt its own CPU's lock holder).

use core::hint::spin_loop;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

use lock_api::{GuardNoSend, RawMutex};

use crate::arch;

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
