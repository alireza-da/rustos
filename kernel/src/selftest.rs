//! Debug-build boot checks for the core subsystems. Release builds skip them to keep boot fast.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::{arch, mm};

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

    let t = arch::ticks();
    while arch::ticks() < t + 3 {
        arch::wait_for_interrupt();
    }

    println!("selftest: ok");
}
