//! AArch64 exception vectors and a fault dump over the PL011 UART.
//!
//! The vector table saves the full general-purpose register state plus ELR/SPSR/ESR/FAR
//! into an `ExceptionFrame` on the current stack before entering Rust. Sync/SError/FIQ
//! faults print the frame and halt; IRQs are routed to a Rust handler so the timer can be
//! added without touching the assembly.

use core::arch::global_asm;
use core::fmt::Write;

use crate::arch::aarch64::gic;
use crate::syscall;

/// Result of a synchronous exception handler.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExceptionAction {
    Halt = 0,
    ReturnToUser = 1,
}

global_asm!(
    ".section .text",
    ".balign 2048",
    ".global aarch64_vectors",
    "aarch64_vectors:",
    // Current EL with SP0
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    // Current EL with SPx (EL1h)
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    // Lower EL using AArch64
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    // Lower EL using AArch32
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    "b aarch64_vec_sync",
    ".balign 128",
    "",
    ".macro SAVE_FRAME",
    "sub sp, sp, #288",
    "stp x0, x1, [sp, #0]",
    "stp x2, x3, [sp, #16]",
    "stp x4, x5, [sp, #32]",
    "stp x6, x7, [sp, #48]",
    "stp x8, x9, [sp, #64]",
    "stp x10, x11, [sp, #80]",
    "stp x12, x13, [sp, #96]",
    "stp x14, x15, [sp, #112]",
    "stp x16, x17, [sp, #128]",
    "stp x18, x19, [sp, #144]",
    "stp x20, x21, [sp, #160]",
    "stp x22, x23, [sp, #176]",
    "stp x24, x25, [sp, #192]",
    "stp x26, x27, [sp, #208]",
    "stp x28, x29, [sp, #224]",
    "str x30, [sp, #240]",
    "mrs x0, elr_el1",
    "str x0, [sp, #248]",
    "mrs x0, spsr_el1",
    "str x0, [sp, #256]",
    "mrs x0, esr_el1",
    "str x0, [sp, #264]",
    "mrs x0, far_el1",
    "str x0, [sp, #272]",
    "add x0, sp, #288",
    "str x0, [sp, #280]",
    ".endm",
    "",
    ".macro RESTORE_FRAME",
    "ldr x0, [sp, #248]",
    "msr elr_el1, x0",
    "ldr x0, [sp, #256]",
    "msr spsr_el1, x0",
    "ldp x0, x1, [sp, #0]",
    "ldp x2, x3, [sp, #16]",
    "ldp x4, x5, [sp, #32]",
    "ldp x6, x7, [sp, #48]",
    "ldp x8, x9, [sp, #64]",
    "ldp x10, x11, [sp, #80]",
    "ldp x12, x13, [sp, #96]",
    "ldp x14, x15, [sp, #112]",
    "ldp x16, x17, [sp, #128]",
    "ldp x18, x19, [sp, #144]",
    "ldp x20, x21, [sp, #160]",
    "ldp x22, x23, [sp, #176]",
    "ldp x24, x25, [sp, #192]",
    "ldp x26, x27, [sp, #208]",
    "ldp x28, x29, [sp, #224]",
    "ldr x30, [sp, #240]",
    "add sp, sp, #288",
    "eret",
    ".endm",
    "",
    "aarch64_vec_sync:",
    "SAVE_FRAME",
    "mov x0, sp",  // x0 = &ExceptionFrame
    "mov x19, x0", // save &frame in callee-saved x19
    "bl aarch64_sync_exception",
    "cmp x0, #1", // ExceptionAction::ReturnToUser?
    "bne 1f",     // no: halt (dump already printed)
    // yes: restore all registers from stack frame (sp still points to ExceptionFrame)
    // Load x1-x30 (skip x0, loaded last)
    "ldp x1, x2, [sp, #8]",
    "ldp x3, x4, [sp, #24]",
    "ldp x5, x6, [sp, #40]",
    "ldp x7, x8, [sp, #56]",
    "ldp x9, x10, [sp, #72]",
    "ldp x11, x12, [sp, #88]",
    "ldp x13, x14, [sp, #104]",
    "ldp x15, x16, [sp, #120]",
    "ldp x17, x18, [sp, #136]",
    "ldp x19, x20, [sp, #152]",
    "ldp x21, x22, [sp, #168]",
    "ldp x23, x24, [sp, #184]",
    "ldp x25, x26, [sp, #200]",
    "ldp x27, x28, [sp, #216]",
    "ldr x29, [sp, #232]",
    "ldr x30, [sp, #240]",
    "ldr x0, [sp]", // x0 loaded last
    // Restore ELR and SPSR
    "ldr x1, [sp, #248]",
    "msr elr_el1, x1",
    "ldr x1, [sp, #256]",
    "msr spsr_el1, x1",
    "eret",
    "1:",
    "wfi",
    "b 1b",
    "",
    "aarch64_vec_irq:",
    "SAVE_FRAME",
    "mov x0, sp",
    "bl aarch64_irq_exception",
    "RESTORE_FRAME",
);

/// Layout must match the offsets used by SAVE_FRAME/RESTORE_FRAME.
#[repr(C)]
pub struct ExceptionFrame {
    pub x: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    pub esr: u64,
    pub far: u64,
    pub sp: u64,
}

unsafe extern "C" {
    static aarch64_vectors: u8;
}

pub fn init() {
    let base = unsafe { &aarch64_vectors as *const u8 as usize };
    unsafe {
        core::arch::asm!(
            "msr vbar_el1, {base}",
            "isb",
            base = in(reg) base,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Unlocked UART output usable from exception/panic context.
struct RawConsole;

impl Write for RawConsole {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if b == b'\n' {
                super::putc(b'\r');
            }
            super::putc(b);
        }
        Ok(())
    }
}

fn exception_class(esr: u64) -> &'static str {
    match (esr >> 26) & 0x3f {
        0x00 => "unknown",
        0x07 => "SIMD/FP access",
        0x0e => "illegal execution state",
        0x15 => "SVC from AArch64",
        0x16 => "SVC from AArch32",
        0x18 => "MSR/MRS/system instruction",
        0x20 => "instruction abort from lower EL",
        0x21 => "instruction abort from same EL",
        0x22 => "PC alignment fault",
        0x24 => "data abort from lower EL",
        0x25 => "data abort from same EL",
        0x26 => "SP alignment fault",
        0x2f => "SError",
        0x3c => "BRK",
        _ => "exception",
    }
}

fn dump(frame: &ExceptionFrame, banner: &str) {
    let mut out = RawConsole;
    let ec = (frame.esr >> 26) & 0x3f;
    let _ = writeln!(out, "\n!! {banner}");
    let _ = writeln!(
        out,
        "esr={:#010x} ec={:#04x} ({}) far={:#018x}",
        frame.esr,
        ec,
        exception_class(frame.esr),
        frame.far
    );
    if ec == 0x24 || ec == 0x25 {
        let wnr = (frame.esr >> 6) & 1;
        let dfsc = frame.esr & 0x3f;
        let _ = writeln!(
            out,
            "data abort: {} dfsc={:#04x}",
            if wnr != 0 { "write" } else { "read" },
            dfsc
        );
    }
    let _ = writeln!(
        out,
        "elr={:#018x} spsr={:#010x} sp={:#018x}",
        frame.elr, frame.spsr, frame.sp
    );
    for row in 0..8 {
        let base = row * 4;
        let _ = write!(out, "x{:<2}", base);
        for i in 0..4 {
            if let Some(v) = frame.x.get(base + i) {
                let _ = write!(out, "={:#018x}", v);
            }
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "x30={:#018x}", frame.x[30]);
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_sync_exception(frame: &mut ExceptionFrame) -> ExceptionAction {
    let ec = (frame.esr >> 26) & 0x3f;
    match ec {
        0x15 | 0x16 => {
            // SVC from EL0 (AArch64 or AArch32): dispatch Linux syscall.
            // x8 = syscall number, x0-x6 = arguments, x0 = return value on exit.
            handle_svc(frame);
            ExceptionAction::ReturnToUser
        }
        _ => {
            dump(frame, "aarch64 sync exception");
            ExceptionAction::Halt
        }
    }
}

/// Handle an SVC from EL0: dispatch the Linux system call and write the result back
/// into the exception frame so `eret` returns it to user space in x0.
fn handle_svc(frame: &mut ExceptionFrame) {
    let nr = frame.x[8] as usize;
    let args = [
        frame.x[0] as usize,
        frame.x[1] as usize,
        frame.x[2] as usize,
        frame.x[3] as usize,
        frame.x[4] as usize,
        frame.x[5] as usize,
    ];
    // Build a UserRegs view of the frame for the syscall dispatcher.
    let mut regs = crate::arch::UserRegs {
        x: frame.x,
        sp: frame.sp,
        elr: frame.elr,
        spsr: frame.spsr,
    };
    let original_elr = regs.elr;
    let result = syscall::dispatch(nr, args, &mut regs);
    // Write results back into the exception frame for eret.
    frame.x = regs.x;
    frame.x[0] = result as u64;
    frame.sp = regs.sp;
    frame.elr = regs.elr;
    frame.spsr = regs.spsr;
    // Advance ELR past the 4-byte SVC instruction unless restart() was called
    // (restart sets ELR back to the SVC so it is re-executed).
    if regs.elr == original_elr {
        frame.elr = frame.elr.wrapping_add(4);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_irq_exception(frame: &mut ExceptionFrame) -> () {
    let irq = gic::irq_ack();
    if irq != gic::IRQ_SPURIOUS {
        if gic::is_timer_irq(irq) {
            gic::timer_rearm();
        }
        gic::irq_eoi(irq);
    }
    let _ = frame;
}
