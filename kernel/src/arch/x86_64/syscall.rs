//! SYSCALL/SYSRET entry (Linux x86_64 ABI) and the first jump to user mode.

use core::arch::naked_asm;

use x86_64::VirtAddr;
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;

use super::gdt;

/// Linux x86_64 syscall numbers (arch/x86/entry/syscalls/syscall_64.tbl).
pub mod nr {
    pub const WRITE: usize = 1;
    pub const POLL: usize = 7;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MUNMAP: usize = 11;
    pub const BRK: usize = 12;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGPROCMASK: usize = 14;
    pub const IOCTL: usize = 16;
    pub const WRITEV: usize = 20;
    pub const GETPID: usize = 39;
    pub const EXIT: usize = 60;
    pub const SIGALTSTACK: usize = 131;
    pub const ARCH_PRCTL: usize = 158;
    pub const GETTID: usize = 186;
    pub const SET_TID_ADDRESS: usize = 218;
    pub const EXIT_GROUP: usize = 231;
}

// Scratch used before the entry code reaches the kernel stack (interrupts are masked then).
// shortcut: single CPU; move these to a per-CPU area reached with swapgs for SMP.
pub(super) static mut KERNEL_RSP: usize = 0;
static mut USER_RSP: usize = 0;

/// User registers saved by `entry`, in push order reversed.
#[repr(C)]
#[allow(dead_code)] // most fields are only touched by the entry asm
struct Frame {
    r15: usize,
    r14: usize,
    r13: usize,
    r12: usize,
    rbp: usize,
    rbx: usize,
    r9: usize,
    r8: usize,
    r10: usize,
    rdx: usize,
    rsi: usize,
    rdi: usize,
    rax: usize,
    rflags: usize,
    rip: usize,
    rsp: usize,
}

pub fn init() {
    let s = &gdt::GDT.1;
    Star::write(s.user_code, s.user_data, s.kernel_code, s.kernel_data)
        .expect("GDT order breaks SYSRET");
    LStar::write(VirtAddr::new(entry as *const () as u64));
    // Entered with interrupts off, so the stack switch below can't be interrupted.
    SFMask::write(
        RFlags::INTERRUPT_FLAG
            | RFlags::DIRECTION_FLAG
            | RFlags::TRAP_FLAG
            | RFlags::ALIGNMENT_CHECK,
    );
    unsafe { Efer::update(|f| f.insert(EferFlags::SYSTEM_CALL_EXTENSIONS)) };
}

#[unsafe(naked)]
unsafe extern "C" fn entry() {
    naked_asm!(
        "mov [rip + {user_rsp}], rsp",
        "mov rsp, [rip + {kernel_rsp}]",
        "push qword ptr [rip + {user_rsp}]",
        "push rcx", // user rip
        "push r11", // user rflags
        "push rax", "push rdi", "push rsi", "push rdx", "push r10", "push r8", "push r9",
        "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
        "mov rdi, rsp",
        "call {handler}",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx",
        "pop r9", "pop r8", "pop r10", "pop rdx", "pop rsi", "pop rdi", "pop rax",
        "pop r11",
        "pop rcx",
        "pop rsp",
        "sysretq",
        user_rsp = sym USER_RSP,
        kernel_rsp = sym KERNEL_RSP,
        handler = sym handler,
    )
}

extern "C" fn handler(f: &mut Frame) {
    x86_64::instructions::interrupts::enable(); // syscalls are preemptible
    let args = [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9];
    f.rax = crate::syscall::dispatch(f.rax, args) as usize;
    // SYSRET to a non-canonical rip faults in ring 0 on the user's stack (CVE-2012-0217).
    if f.rip >= super::USER_END {
        crate::syscall::kill(format_args!("bad return address {:#x}", f.rip));
    }
    // From `pop rsp` until sysretq the CPU is in ring 0 on the user stack: no interrupts.
    x86_64::instructions::interrupts::disable();
}

/// Drops to ring 3 at `entry` with stack `sp`. All registers are zeroed so no kernel
/// data leaks; rdx = 0 tells the program there is no dynamic-linker exit hook.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user(entry: usize, sp: usize) -> ! {
    naked_asm!(
        "cli",
        "push {udata}",
        "push rsi",
        "push 0x202", // rflags: interrupts on
        "push {ucode}",
        "push rdi",
        "fninit",
        "xor eax, eax", "xor ebx, ebx", "xor ecx, ecx", "xor edx, edx",
        "xor esi, esi", "xor edi, edi", "xor ebp, ebp",
        "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d",
        "xor r12d, r12d", "xor r13d, r13d", "xor r14d, r14d", "xor r15d, r15d",
        "iretq",
        udata = const gdt::USER_DATA,
        ucode = const gdt::USER_CODE,
    )
}
