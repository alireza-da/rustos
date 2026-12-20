//! Minimal Linux user program booted as /init on aarch64, exercising syscalls, paging,
//! fork/CoW, wait and the signal frame ABI. It powers the machine off when all pass.
#![no_std]
#![no_main]

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

const SYS_WRITE: usize = 64;
const SYS_EXIT_GROUP: usize = 94;
const SYS_KILL: usize = 129;
const SYS_RT_SIGACTION: usize = 134;
const SYS_REBOOT: usize = 142;
const SYS_UNAME: usize = 160;
const SYS_GETPID: usize = 172;
const SYS_BRK: usize = 214;
const SYS_CLONE: usize = 220;
const SYS_WAIT4: usize = 260;
const SA_RESTORER: usize = 0x0400_0000;
const SIGUSR1: usize = 10;

static HANDLED: AtomicU32 = AtomicU32::new(0);
static mut COW_WORD: u64 = 5;

unsafe fn syscall(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let mut ret = a0;
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inlateout("x0") ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack)
        );
    }
    ret as isize
}

fn write_bytes(buf: &[u8]) -> isize {
    unsafe { syscall(SYS_WRITE, 1, buf.as_ptr() as usize, buf.len(), 0, 0, 0) }
}

fn puts(s: &[u8]) {
    let _ = write_bytes(s);
}

fn fail(msg: &[u8]) -> ! {
    puts(b"user: FAIL ");
    puts(msg);
    puts(b"\n");
    unsafe {
        syscall(SYS_EXIT_GROUP, 101, 0, 0, 0, 0, 0);
    }
    loop {}
}

fn check(ok: bool, msg: &[u8]) {
    if !ok {
        fail(msg);
    }
}

extern "C" fn handler(_sig: usize) {
    HANDLED.store(1, Ordering::SeqCst);
}

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    core::arch::naked_asm!("mov x8, #139", "svc #0", "brk #1");
}

fn reboot_off() -> ! {
    unsafe {
        syscall(SYS_REBOOT, 0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0, 0, 0);
    }
    fail(b"reboot");
}

#[unsafe(no_mangle)]
extern "C" fn rust_main() -> ! {
    puts(b"init: aarch64 userland running\n");
    check(
        unsafe { syscall(SYS_GETPID, 0, 0, 0, 0, 0, 0) } == 1,
        b"getpid",
    );

    let mut uts = [0u8; 390];
    let r = unsafe { syscall(SYS_UNAME, uts.as_mut_ptr() as usize, 0, 0, 0, 0, 0) };
    check(r == 0 && &uts[4 * 65..4 * 65 + 8] == b"aarch64\0", b"uname");

    // brk extends the heap; touch the new pages through demand paging.
    let old = unsafe { syscall(SYS_BRK, 0, 0, 0, 0, 0, 0) } as usize;
    check(old >= 0x400000, b"brk start");
    let new = unsafe { syscall(SYS_BRK, old + 8192, 0, 0, 0, 0, 0) } as usize;
    check(new >= old + 8192, b"brk grow");
    unsafe {
        let p = (old + 4096) as *mut u64;
        write_volatile(p, 0x1234_5678_9abc_def0);
        check(read_volatile(p) == 0x1234_5678_9abc_def0, b"brk write");
    }

    // fork via clone and wait: the child's write must copy-on-write.
    let pid = unsafe { syscall(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    check(pid >= 0, b"clone");
    if pid == 0 {
        unsafe { write_volatile(addr_of_mut!(COW_WORD), 9) };
        unsafe { syscall(SYS_EXIT_GROUP, 7, 0, 0, 0, 0, 0) };
        loop {}
    }
    let mut status = 0u32;
    let w = unsafe {
        syscall(
            SYS_WAIT4,
            pid as usize,
            addr_of_mut!(status) as usize,
            0,
            0,
            0,
            0,
        )
    };
    check(w == pid && status == (7 << 8), b"wait4");
    check(unsafe { read_volatile(addr_of!(COW_WORD)) } == 5, b"cow");

    // Signal frame: the handler runs, returns through rt_sigreturn, and the syscall
    // result and registers come back intact.
    let act: [usize; 4] = [
        handler as *const () as usize,
        SA_RESTORER,
        restorer as *const () as usize,
        0,
    ];
    let r = unsafe { syscall(SYS_RT_SIGACTION, SIGUSR1, act.as_ptr() as usize, 0, 8, 0, 0) };
    check(r == 0, b"rt_sigaction");
    let pid = unsafe { syscall(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
    check(pid == 1, b"getpid 2");
    let r = unsafe { syscall(SYS_KILL, pid as usize, SIGUSR1, 0, 0, 0, 0) };
    check(r == 0, b"kill");
    check(HANDLED.load(Ordering::SeqCst) == 1, b"signal handler");

    puts(b"aarch64: user ok\n");
    reboot_off();
}

#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "bl {main}",
        "mov x8, #94",
        "svc #0",
        "brk #1",
        main = sym rust_main,
    );
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    fail(b"panic");
}
