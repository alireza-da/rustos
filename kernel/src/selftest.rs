//! Debug-build boot checks for the core subsystems. Release builds skip them to keep boot fast.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};

use crate::{arch, mm, sched};

pub fn run() {
    // Exception path: the breakpoint handler must return here.
    #[cfg(target_arch = "x86_64")]
    x86_64::instructions::interrupts::int3();

    // 800 KB forces the heap to grow several times past its first 64 KiB.
    let v: Vec<u64> = (0..100_000).collect();
    assert_eq!(v.iter().sum::<u64>(), 100_000 * 99_999 / 2);
    assert_eq!(*Box::new(42u32), 42);

    let a = mm::alloc_frame().expect("out of frames");
    let b = mm::alloc_frame().expect("out of frames");
    assert_ne!(a, b);
    unsafe { mm::free_frame(b) };
    assert_eq!(mm::alloc_frame(), Some(b), "freed frame not reused");
    unsafe {
        mm::free_frame(a);
        mm::free_frame(b);
    }

    // A user copy from an unmapped address stops at the fault instead of crashing.
    // riscv64 has no copy_user fault fixup yet.
    #[cfg(not(target_arch = "riscv64"))]
    {
        let mut buf = [0u8; 8];
        let left = unsafe { arch::copy_user(buf.as_mut_ptr(), 0x1000_0000 as *const u8, 8) };
        assert_eq!(left, 8, "faulting user copy");
    }

    #[cfg(target_arch = "aarch64")]
    assert!(arch::selftest_signal(), "aarch64 signal frame");

    let t = arch::ticks();
    while arch::ticks() < t + 3 {
        arch::wait_for_interrupt();
    }

    // Threads. The spinner never yields, so it only finishes if the timer preempts it
    // and lets the setter run.
    static GO: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicU32 = AtomicU32::new(0);
    sched::spawn(|| {
        while !GO.load(SeqCst) {
            core::hint::spin_loop();
        }
        DONE.fetch_add(1, SeqCst);
    });
    sched::spawn(|| {
        GO.store(true, SeqCst);
        DONE.fetch_add(1, SeqCst);
    });
    sched::spawn(|| {
        for _ in 0..3 {
            sched::yield_now();
        }
        DONE.fetch_add(1, SeqCst);
    });
    while DONE.load(SeqCst) < 3 {
        sched::yield_now();
    }

    println!("selftest: ok");
}
