//! AArch64 exception vectors and a fault dump over the PL011 UART.
//!
//! The vector table saves the full general-purpose register state plus ELR/SPSR/ESR/FAR
//! and the user stack pointer into an `ExceptionFrame` on the kernel stack before
//! entering Rust. Sync/SError/FIQ faults either return to the interrupted context (SVC,
//! handled page fault, copy_user fixup) or print the frame and halt. IRQs are routed to
//! the GIC/timer handler.

use core::arch::global_asm;
use core::fmt::Write;

use crate::signal::{self, SIGILL, SIGKILL, SIGSEGV};
use crate::syscall;

/// Result of a synchronous exception handler.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExceptionAction {
    Halt = 0,
    Return = 1,
}

global_asm!(
    ".section .text",
    ".balign 2048",
    ".global aarch64_vectors",
    "aarch64_vectors:",
    // Current EL with SP0
    "b aarch64_vec_sync_same",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync_same",
    ".balign 128",
    "b aarch64_vec_sync_same",
    ".balign 128",
    // Current EL with SPx (EL1h)
    "b aarch64_vec_sync_same",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync_same",
    ".balign 128",
    "b aarch64_vec_sync_same",
    ".balign 128",
    // Lower EL using AArch64
    "b aarch64_vec_sync_lower",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync_lower",
    ".balign 128",
    "b aarch64_vec_sync_lower",
    ".balign 128",
    // Lower EL using AArch32 (unsupported, but route to the lower sync handler)
    "b aarch64_vec_sync_lower",
    ".balign 128",
    "b aarch64_vec_irq",
    ".balign 128",
    "b aarch64_vec_sync_lower",
    ".balign 128",
    "b aarch64_vec_sync_lower",
    ".balign 128",
    "",
    // Layout: x[0..31] at 0..247, elr=248, spsr=256, esr=264, far=272, sp_el0=280.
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
    "mrs x0, sp_el0",
    "str x0, [sp, #280]",
    ".endm",
    "",
    ".macro RESTORE_FRAME",
    "ldr x0, [sp, #248]",
    "msr elr_el1, x0",
    "ldr x0, [sp, #256]",
    "msr spsr_el1, x0",
    "ldr x0, [sp, #280]",
    "msr sp_el0, x0",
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
    "aarch64_vec_sync_same:",
    "aarch64_vec_sync_lower:",
    "SAVE_FRAME",
    "mov x0, sp",
    "bl aarch64_sync_exception",
    "cmp x0, #1",
    "bne 1f",
    "RESTORE_FRAME",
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

/// Whether `spsr` came from EL0 (AArch64).
fn from_user(spsr: u64) -> bool {
    spsr & 0xf == 0
}

/// Whether interrupts were enabled in the interrupted context.
fn irqs_were_on(spsr: u64) -> bool {
    spsr & (1 << 7) == 0
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_sync_exception(frame: &mut ExceptionFrame) -> ExceptionAction {
    let ec = (frame.esr >> 26) & 0x3f;
    let user = from_user(frame.spsr);
    match ec {
        0x15 | 0x16 if user => {
            handle_svc(frame);
            ExceptionAction::Return
        }
        0x20 | 0x21 | 0x24 | 0x25 => handle_abort(frame, ec, user),
        _ => {
            if user {
                let sig = if ec == 0x07 { SIGILL } else { SIGSEGV };
                signal::fatal(
                    sig,
                    format_args!("{} at elr {:#x}", exception_class(frame.esr), frame.elr),
                );
            }
            dump(frame, "aarch64 sync exception");
            ExceptionAction::Halt
        }
    }
}

/// Demand paging / copy-on-write and copy_user fault fixup for instruction and data aborts.
fn handle_abort(frame: &mut ExceptionFrame, ec: u64, user: bool) -> ExceptionAction {
    let addr = frame.far as usize;
    let exec = ec == 0x20 || ec == 0x21;
    let write = !exec && (frame.esr >> 6) & 1 != 0;
    let user_addr = addr < super::USER_END;
    // Serve demand paging (including copy_user touching a not-yet-present user page) when
    // the interrupted context could take a fault, i.e. wasn't running under an IrqMutex.
    if user_addr && irqs_were_on(frame.spsr) {
        super::irq_restore(true);
        let served = crate::vm::handle_fault(addr, write, exec);
        super::irq_save();
        if user && matches!(served, Err(crate::vm::Fault::NoMemory)) {
            signal::fatal(SIGKILL, format_args!("out of memory, address {addr:#x}"));
        }
        if served.is_ok() {
            return ExceptionAction::Return;
        }
    }
    if !user
        && user_addr
        && let Some(fixup) = super::user_copy_fixup(frame.elr)
    {
        frame.elr = fixup;
        return ExceptionAction::Return;
    }
    if user {
        let what = if exec {
            "instruction abort"
        } else {
            "segmentation fault"
        };
        signal::fatal(
            SIGSEGV,
            format_args!("{what}, address {addr:#x} at elr {:#x}", frame.elr),
        );
    }
    dump(frame, "aarch64 sync exception");
    ExceptionAction::Halt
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
    let mut regs = crate::arch::UserRegs {
        x: frame.x,
        sp: frame.sp,
        elr: frame.elr,
        spsr: frame.spsr,
    };
    // ELR already points past the 4-byte SVC instruction (the SVC preferred return address):
    // fork copies these registers into the child, and restart() subtracts 4 to re-execute it.
    super::irq_restore(true);
    let result = syscall::dispatch(nr, args, &mut regs);
    regs.set_return(result as usize);
    signal::on_syscall_return(&mut regs, nr);
    if regs.elr >= super::USER_END as u64 {
        signal::fatal(SIGSEGV, format_args!("bad return address {:#x}", regs.elr));
    }
    super::irq_save();
    frame.x = regs.x;
    frame.sp = regs.sp;
    frame.elr = regs.elr;
    frame.spsr = regs.spsr;
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_irq_exception(frame: &mut ExceptionFrame) {
    if super::stopping() {
        super::halt();
    }
    let irq = super::gic::irq_ack();
    if irq == super::gic::IRQ_SPURIOUS {
        return;
    }
    let cpu = super::cpu_index();
    if super::gic::is_timer_irq(irq) {
        super::gic::timer_rearm();
        if cpu == 0 {
            super::bump_ticks();
        }
    }
    super::gic::irq_eoi(irq);
    if super::gic::is_timer_irq(irq) {
        if cpu == 0 {
            crate::tty::poll_input();
        }
        crate::sched::tick();
        if from_user(frame.spsr) {
            signal::on_user_tick();
        }
    }
}
