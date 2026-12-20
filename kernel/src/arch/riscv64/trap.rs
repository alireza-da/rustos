//! RISC-V S-mode trap handling: trap vector, fault dump, timer and ecall dispatch.

use core::arch::global_asm;

use crate::syscall;

global_asm!(
    ".section .text",
    ".balign 4096",
    ".global __riscv_trap_vector",
    "__riscv_trap_vector:",
    // Save registers to a trap frame on the current stack.
    "addi sp, sp, -256",
    "sd ra, 0(sp)",
    "sd sp, 8(sp)",
    "sd gp, 16(sp)",
    "sd tp, 24(sp)",
    "sd t0, 32(sp)",
    "sd t1, 40(sp)",
    "sd t2, 48(sp)",
    "sd s0, 56(sp)",
    "sd s1, 64(sp)",
    "sd a0, 72(sp)",
    "sd a1, 80(sp)",
    "sd a2, 88(sp)",
    "sd a3, 96(sp)",
    "sd a4, 104(sp)",
    "sd a5, 112(sp)",
    "sd a6, 120(sp)",
    "sd a7, 128(sp)",
    "sd s2, 136(sp)",
    "sd s3, 144(sp)",
    "sd s4, 152(sp)",
    "sd s5, 160(sp)",
    "sd s6, 168(sp)",
    "sd s7, 176(sp)",
    "sd s8, 184(sp)",
    "sd s9, 192(sp)",
    "sd s10, 200(sp)",
    "sd s11, 208(sp)",
    "csrr t0, scause",
    "sd t0, 216(sp)",
    "csrr t0, stval",
    "sd t0, 224(sp)",
    "csrr t0, sepc",
    "sd t0, 232(sp)",
    "csrr t0, sstatus",
    "sd t0, 240(sp)",
    "mv a0, sp",
    "call riscv_trap_handler",
    // Restore registers and return from the trap.
    "ld ra, 0(sp)",
    "ld sp, 8(sp)",
    "ld gp, 16(sp)",
    "ld tp, 24(sp)",
    "ld t0, 32(sp)",
    "ld t1, 40(sp)",
    "ld t2, 48(sp)",
    "ld s0, 56(sp)",
    "ld s1, 64(sp)",
    "ld a0, 72(sp)",
    "ld a1, 80(sp)",
    "ld a2, 88(sp)",
    "ld a3, 96(sp)",
    "ld a4, 104(sp)",
    "ld a5, 112(sp)",
    "ld a6, 120(sp)",
    "ld a7, 128(sp)",
    "ld s2, 136(sp)",
    "ld s3, 144(sp)",
    "ld s4, 152(sp)",
    "ld s5, 160(sp)",
    "ld s6, 168(sp)",
    "ld s7, 176(sp)",
    "ld s8, 184(sp)",
    "ld s9, 192(sp)",
    "ld s10, 200(sp)",
    "ld s11, 208(sp)",
    "ld t0, 232(sp)",
    "csrw sepc, t0",
    "ld t0, 240(sp)",
    "csrw sstatus, t0",
    "addi sp, sp, 256",
    "sret",
);

/// Trap frame layout must match the save/restore sequence above.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TrapFrame {
    pub ra: u64,
    pub sp: u64,
    pub gp: u64,
    pub tp: u64,
    pub t0: u64,
    pub t1: u64,
    pub t2: u64,
    pub s0: u64,
    pub s1: u64,
    pub a0: u64,
    pub a1: u64,
    pub a2: u64,
    pub a3: u64,
    pub a4: u64,
    pub a5: u64,
    pub a6: u64,
    pub a7: u64,
    pub s2: u64,
    pub s3: u64,
    pub s4: u64,
    pub s5: u64,
    pub s6: u64,
    pub s7: u64,
    pub s8: u64,
    pub s9: u64,
    pub s10: u64,
    pub s11: u64,
    pub scause: u64,
    pub stval: u64,
    pub sepc: u64,
    pub sstatus: u64,
}

unsafe extern "C" {
    static __riscv_trap_vector: u8;
}

/// Trap handling result.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TrapAction {
    Halt = 0,
    ReturnToUser = 1,
}

const SCAUSE_INTERRUPT: u64 = 1 << 63;
const IRQ_S_TIMER: u64 = 5;

pub fn init() {
    let base = unsafe { &__riscv_trap_vector as *const u8 as usize };
    unsafe {
        core::arch::asm!("csrw stvec, {base}", base = in(reg) base, options(nomem));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn riscv_trap_handler(tf: &mut TrapFrame) -> TrapAction {
    if tf.scause & SCAUSE_INTERRUPT != 0 {
        if tf.scause & !SCAUSE_INTERRUPT == IRQ_S_TIMER {
            super::timer_tick();
            crate::sched::tick();
            return TrapAction::ReturnToUser;
        }
        return TrapAction::ReturnToUser;
    }
    match tf.scause {
        // ecall from U-mode = 8 (environment call from user).
        8 => {
            let nr = tf.a7 as usize;
            let args = [
                tf.a0 as usize,
                tf.a1 as usize,
                tf.a2 as usize,
                tf.a3 as usize,
                tf.a4 as usize,
                tf.a5 as usize,
            ];
            let mut regs = crate::arch::UserRegs {
                x: [
                    tf.a0, tf.a1, tf.a2, tf.a3, tf.a4, tf.a5, tf.a6, tf.a7, tf.s0, tf.s1, tf.s2,
                    tf.s3, tf.s4, tf.s5, tf.s6, tf.s7, tf.s8, tf.s9, tf.s10, tf.s11, tf.t0, tf.t1,
                    tf.t2, 0, 0, 0, 0, 0, tf.sp, tf.gp, tf.tp, 0,
                ],
                sepc: tf.sepc,
                sstatus: tf.sstatus,
                sp: tf.sp,
            };
            let result = syscall::dispatch(nr, args, &mut regs);
            tf.a0 = result as u64;
            tf.sepc = regs.sepc.wrapping_add(4);
            TrapAction::ReturnToUser
        }
        // ecall from S-mode = 9: not a syscall, but a software trap.
        9 => {
            tf.sepc = tf.sepc.wrapping_add(4);
            TrapAction::ReturnToUser
        }
        _ => {
            // Page faults from kernel mode at user addresses may come from copy_user:
            // resume at the fixup label instead of halting the kernel.
            let code = tf.scause & 0xfff;
            let from_user = tf.sstatus & (1 << 8) == 0; // SPP bit: 0 = previous mode user
            if !from_user
                && (code == 13 || code == 15)
                && tf.stval < super::USER_END as u64
                && let Some(fixup) = super::user_copy_fixup(tf.sepc)
            {
                tf.sepc = fixup;
                return TrapAction::ReturnToUser;
            }
            trap_dump(tf);
            TrapAction::Halt
        }
    }
}

/// Dump a trap frame over the UART for fault diagnosis.
fn trap_dump(tf: &TrapFrame) {
    use core::fmt::Write;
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
    let scause = tf.scause;
    let is_instr = scause & (1 << 63) != 0;
    let code = scause & 0xfff;
    let mut out = RawConsole;
    let _ = writeln!(out, "\n!! riscv trap");
    let _ = writeln!(
        out,
        "scause={:#x} {} sepc={:#x} stval={:#x}",
        scause,
        if is_instr { "interrupt" } else { "exception" },
        tf.sepc,
        tf.stval
    );
    match code {
        0 => {
            let _ = writeln!(out, "cause: instruction address misaligned");
        }
        1 => {
            let _ = writeln!(out, "cause: instruction access fault");
        }
        2 => {
            let _ = writeln!(out, "cause: illegal instruction");
        }
        3 => {
            let _ = writeln!(out, "cause: breakpoint");
        }
        4 => {
            let _ = writeln!(out, "cause: load address misaligned");
        }
        5 => {
            let _ = writeln!(out, "cause: load access fault");
        }
        6 => {
            let _ = writeln!(out, "cause: store/amo address misaligned");
        }
        7 => {
            let _ = writeln!(out, "cause: store/amo access fault");
        }
        8 => {
            let _ = writeln!(out, "cause: ecall from u-mode");
        }
        9 => {
            let _ = writeln!(out, "cause: ecall from s-mode");
        }
        11 => {
            let _ = writeln!(out, "cause: instruction page fault");
        }
        13 => {
            let _ = writeln!(out, "cause: load page fault");
        }
        15 => {
            let _ = writeln!(out, "cause: store/amo page fault");
        }
        _ => {
            let _ = writeln!(out, "cause: unknown");
        }
    }
    let _ = writeln!(
        out,
        "ra={:#x} sp={:#x} gp={:#x} tp={:#x}",
        tf.ra, tf.sp, tf.gp, tf.tp
    );
    let _ = writeln!(
        out,
        "t0={:#x} t1={:#x} t2={:#x} s0={:#x} s1={:#x}",
        tf.t0, tf.t1, tf.t2, tf.s0, tf.s1
    );
    let _ = writeln!(
        out,
        "a0={:#x} a1={:#x} a2={:#x} a3={:#x} a4={:#x} a5={:#x}",
        tf.a0, tf.a1, tf.a2, tf.a3, tf.a4, tf.a5
    );
    let _ = writeln!(
        out,
        "a6={:#x} a7={:#x} s2={:#x} s3={:#x} s4={:#x}",
        tf.a6, tf.a7, tf.s2, tf.s3, tf.s4
    );
    let _ = writeln!(
        out,
        "s5={:#x} s6={:#x} s7={:#x} s8={:#x} s9={:#x}",
        tf.s5, tf.s6, tf.s7, tf.s8, tf.s9
    );
    let _ = writeln!(out, "s10={:#x} s11={:#x}", tf.s10, tf.s11);
    super::halt();
}
