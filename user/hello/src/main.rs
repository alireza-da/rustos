//! Ordinary Linux program (static musl build), booted as /init to prove Linux binaries run.
//! Every check here also passes on real Linux.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // 800 KB: forces the allocator to grow the heap through brk/mmap.
    let v: Vec<u64> = (0..100_000).collect();
    assert_eq!(v.iter().sum::<u64>(), 4_999_950_000);

    #[cfg(target_arch = "x86_64")]
    {
        const EFAULT: isize = -14;
        const ENOSYS: isize = -38;
        assert_eq!(
            syscall3(1, 1, 0xffff_8000_0000_0000, 8),
            EFAULT,
            "write from kernel memory"
        );
        assert_eq!(
            syscall3(1, 1, 0x10, 8),
            EFAULT,
            "write from unmapped memory"
        );
        assert_eq!(syscall3(999, 0, 0, 0), ENOSYS, "unknown syscall");
    }

    threads();
    println!("hello from Linux userspace: args={args:?}");
}

/// Threads contend on a mutex (futex wait and wake), get joined (the kernel clears and wakes
/// their tid word on exit) and run in parallel. One is left running: returning from main must
/// end it along with the process.
fn threads() {
    let pid = std::process::id();
    let total = Arc::new(Mutex::new(0u64));
    let cpus = Arc::new(Mutex::new(BTreeSet::new()));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (total, cpus) = (total.clone(), cpus.clone());
            thread::spawn(move || {
                assert_eq!(std::process::id(), pid, "threads share the pid");
                for _ in 0..20_000 {
                    *total.lock().unwrap() += 1;
                }
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(100) {
                    cpus.lock().unwrap().insert(cpu()); // busy, so the threads spread out
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(*total.lock().unwrap(), 80_000);
    let cpus = cpus.lock().unwrap().len();
    let parallel = thread::available_parallelism().map_or(1, |n| n.get());
    assert!(
        cpus >= 2.min(parallel),
        "threads ran on {cpus} of {parallel} CPUs"
    );
    thread::spawn(|| {
        loop {
            std::hint::spin_loop();
        }
    });
    println!("hello: 4 threads ran on {cpus} of {parallel} CPUs");
}

fn cpu() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let mut cpu = 0u32;
        assert_eq!(syscall3(309, &raw mut cpu as usize, 0, 0), 0, "getcpu");
        cpu as usize
    }
    #[cfg(not(target_arch = "x86_64"))]
    0
}

#[cfg(target_arch = "x86_64")]
fn syscall3(n: usize, a: usize, b: usize, c: usize) -> isize {
    let ret: isize;
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b, in("rdx") c,
            lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    ret
}
