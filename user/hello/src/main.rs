//! Ordinary Linux program (static musl build), booted as /init to prove Linux binaries run.
//! Every check here also passes on real Linux.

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

    println!("hello from Linux userspace: args={args:?}");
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
