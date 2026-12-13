//! Ordinary Linux program (static musl build), booted as /init to prove Linux binaries run.
//! Every check here also passes on real Linux.

use std::collections::BTreeSet;
use std::hint::black_box;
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

    #[cfg(target_arch = "x86_64")]
    memory();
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

/// Memory is spent on first touch only, fork shares it copy-on-write (or for real with
/// MAP_SHARED), and the main stack grows well past its first pages.
#[cfg(target_arch = "x86_64")]
fn memory() {
    const PAGE: usize = 4096;
    const RW: usize = 3;
    const MAP_SHARED: usize = 0x01;
    const MAP_PRIVATE: usize = 0x02;
    const MAP_ANONYMOUS: usize = 0x20;
    let mmap = |len, prot, flags| syscall6(9, 0, len, prot, flags, usize::MAX, 0);

    // A 1 GiB reservation with a few pages made usable and touched.
    let base = mmap(1 << 30, 0, MAP_PRIVATE | MAP_ANONYMOUS);
    assert!(base > 0, "reserve 1 GiB: {base}");
    let base = base as usize;
    assert_eq!(syscall3(10, base, 16 * PAGE, RW), 0, "mprotect");
    for i in 0..16 {
        unsafe { ((base + i * PAGE) as *mut u8).write_volatile(1) };
    }
    let (size, rss) = (status_kb("VmSize"), status_kb("VmRSS"));
    assert!(size >= 1 << 20, "VmSize {size} kB");
    assert!(
        rss < 64 << 10,
        "VmRSS {rss} kB after touching 16 pages of 1 GiB"
    );

    // fork: the child's writes reach the parent only through the shared mapping.
    let shared = mmap(PAGE, RW, MAP_SHARED | MAP_ANONYMOUS);
    assert!(shared > 0, "shared mmap: {shared}");
    let shared = shared as *mut u64;
    let private = Box::new(1u64);
    let pid = syscall3(57, 0, 0, 0);
    if pid == 0 {
        unsafe { shared.write_volatile(42) };
        unsafe { (&*private as *const u64 as *mut u64).write_volatile(2) };
        syscall3(231, (*private == 2) as usize ^ 1, 0, 0); // exit_group
    }
    assert!(pid > 0, "fork: {pid}");
    let mut wstatus = 0i32;
    assert_eq!(
        syscall6(61, pid as usize, &raw mut wstatus as usize, 0, 0, 0, 0),
        pid
    );
    assert_eq!(wstatus, 0, "child status");
    assert_eq!(
        **black_box(&private),
        1,
        "child write leaked into the parent"
    );
    assert_eq!(
        unsafe { shared.read_volatile() },
        42,
        "shared page not shared"
    );

    // About 2 MiB of stack, far beyond what is mapped at start.
    assert_eq!(deep(2048), 8 * (0..256).sum::<usize>());
    println!("hello: 1 GiB mapped, {rss} kB resident; fork copy-on-write and shared; deep stack");
}

/// Recursion with 1 KiB frames; returns the sum of `k % 256` for k in 0..=n.
#[inline(never)]
fn deep(n: usize) -> usize {
    let buf = black_box([n as u8; 1024]);
    let below = if n == 0 { 0 } else { black_box(deep(n - 1)) };
    below + black_box(&buf)[1023] as usize
}

/// A `kB` field of /proc/self/status.
fn status_kb(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[cfg(target_arch = "x86_64")]
fn syscall6(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize, f: usize) -> isize {
    let ret: isize;
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b,
            in("rdx") c, in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    ret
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
