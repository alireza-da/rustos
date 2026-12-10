//! The x86_64 Linux signal frame (`struct rt_sigframe`), as glibc and musl expect it.
//!
//! Layout from the frame address F, which the handler sees as its rsp:
//! F+0 return address (sa_restorer, which calls rt_sigreturn), F+8 `struct ucontext`
//! (flags, link, stack, sigcontext, mask), F+312 `siginfo_t`, F+440 FXSAVE area.

use super::syscall::UserRegs;
use super::{FpuState, gdt, restore_fpu, save_fpu};

const UCONTEXT: usize = 8;
const STACK_FLAGS: usize = UCONTEXT + 24;
const MCONTEXT: usize = UCONTEXT + 40;
const MASK: usize = UCONTEXT + 296;
const SIGINFO: usize = 312;
const FPSTATE: usize = 440;
const FRAME_SIZE: usize = FPSTATE + 512;
/// sigcontext offsets of rip, rflags, cs and the fpstate pointer.
const RIP: usize = MCONTEXT + 128;
const RFLAGS: usize = MCONTEXT + 136;
const CS: usize = MCONTEXT + 144;
const FPSTATE_PTR: usize = MCONTEXT + 184;
/// Flags user code may change: CF, PF, AF, ZF, SF, DF, OF, AC.
const USER_FLAGS: usize = 0x4_0CD5;
const DF: usize = 0x400;
const SS_DISABLE: u32 = 2;

/// The sigcontext general registers in order (r11 and rcx hold rflags and rip, as the
/// syscall instruction left them).
fn gprs(r: &UserRegs) -> [usize; 16] {
    [
        r.r8, r.r9, r.r10, r.rflags, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx, r.rdx,
        r.rax, r.rip, r.rsp,
    ]
}

fn put(buf: &mut [u8], at: usize, v: usize) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(buf: &[u8], at: usize) -> usize {
    usize::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

/// Saves the interrupted context in a frame below the user stack (via `write`, which
/// checks the memory) and points `regs` at `handler(sig, info, ucontext)`.
/// Returns false if the frame can't be written.
pub fn enter_signal_handler(
    regs: &mut UserRegs,
    sig: usize,
    handler: usize,
    restorer: usize,
    mask: u64,
    write: impl FnOnce(usize, &[u8]) -> bool,
) -> bool {
    // Below the 128-byte red zone; F + 8 is 16-byte aligned, as after a call.
    let frame = (regs.rsp.wrapping_sub(128 + FRAME_SIZE) & !15).wrapping_sub(8);
    let mut b = [0u8; FRAME_SIZE];
    put(&mut b, 0, restorer);
    b[STACK_FLAGS..STACK_FLAGS + 4].copy_from_slice(&SS_DISABLE.to_le_bytes());
    for (i, v) in gprs(regs).into_iter().enumerate() {
        put(&mut b, MCONTEXT + i * 8, v);
    }
    put(&mut b, RIP, regs.rip);
    put(&mut b, RFLAGS, regs.rflags);
    b[CS..CS + 2].copy_from_slice(&gdt::USER_CODE.to_le_bytes());
    b[CS + 6..CS + 8].copy_from_slice(&gdt::USER_DATA.to_le_bytes());
    put(&mut b, FPSTATE_PTR, frame + FPSTATE);
    put(&mut b, MASK, mask as usize);
    b[SIGINFO..SIGINFO + 4].copy_from_slice(&(sig as u32).to_le_bytes()); // si_code 0: SI_USER
    let mut fpu = FpuState::default();
    save_fpu(&mut fpu);
    b[FPSTATE..].copy_from_slice(&fpu.0);
    if !write(frame, &b) {
        return false;
    }
    restore_fpu(&FpuState::default()); // handlers start with a clean FPU, as on Linux
    regs.rsp = frame;
    regs.rip = handler;
    (regs.rdi, regs.rsi, regs.rdx, regs.rax) = (sig, frame + SIGINFO, frame + UCONTEXT, 0);
    regs.rflags &= !DF;
    true
}

/// rt_sigreturn: restores registers and FPU state from the frame the handler returned
/// through (just below its stack pointer). Returns the saved signal mask, or None if the
/// frame can't be read.
pub fn return_from_signal_handler(
    regs: &mut UserRegs,
    read: impl Fn(usize, &mut [u8]) -> bool,
) -> Option<u64> {
    let frame = regs.rsp.checked_sub(8)?;
    let mut b = [0u8; FPSTATE];
    if !read(frame, &mut b) {
        return None;
    }
    let v = |i: usize| get(&b, MCONTEXT + i * 8);
    (
        regs.r8, regs.r9, regs.r10, regs.r12, regs.r13, regs.r14, regs.r15,
    ) = (v(0), v(1), v(2), v(4), v(5), v(6), v(7));
    (
        regs.rdi, regs.rsi, regs.rbp, regs.rbx, regs.rdx, regs.rax, regs.rsp,
    ) = (v(8), v(9), v(10), v(11), v(12), v(13), v(15));
    regs.rip = get(&b, RIP); // checked against USER_END before sysret
    regs.rflags = 0x202 | (get(&b, RFLAGS) & USER_FLAGS);
    let fp = get(&b, FPSTATE_PTR);
    if fp != 0 {
        let mut fpu = FpuState::default();
        if !read(fp, &mut fpu.0) {
            return None;
        }
        // Reserved MXCSR bits would make FXRSTOR fault in the kernel.
        let mut live = FpuState::default();
        save_fpu(&mut live);
        let supported = match u32::from_le_bytes(live.0[28..32].try_into().unwrap()) {
            0 => 0xFFBF,
            m => m,
        };
        let mxcsr = u32::from_le_bytes(fpu.0[24..28].try_into().unwrap()) & supported;
        fpu.0[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        restore_fpu(&fpu);
    }
    Some(get(&b, MASK) as u64)
}
