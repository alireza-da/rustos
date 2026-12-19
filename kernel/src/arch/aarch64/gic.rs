//! ARM Generic Interrupt Controller (GIC) and timer setup for QEMU `virt`.
//!
//! Uses the CPU-interface system registers (ICC_*, CNTP_*), which behave
//! identically for GICv2 and GICv3 at EL1 — no MMIO accesses needed for MVP.
//! The ARM generic physical timer is a per-CPU PPI (IRQ 27) that delivers
//! directly to this CPU's GIC CPU interface.

/// ARM generic physical timer interrupt ID (PPI, per CPU).
pub const IRQ_PHYS_TIMER: u32 = 27;
/// Spurious interrupt ID returned by ICC_IAR_EL1 when nothing is pending.
pub(crate) const IRQ_SPURIOUS: u32 = 1023;

/// Initialise the GIC CPU interface and arm the ARM generic physical timer.
///
/// - Sets the priority mask to 0xff (no priority filtering).
/// - Enables Group 1 interrupts at EL1.
/// - Arms the physical timer to fire every 10 ms (100 Hz).
pub fn init() {
    super::putc(b'G');
    super::putc(b'0');
    super::putc(b'\n');
    // No priority filtering: allow all priorities through.
    unsafe {
        core::arch::asm!("msr icc_pmr_el1, {0}", in(reg) 0xffu8, options(nomem));
    }
    super::putc(b'G');
    super::putc(b'1');
    super::putc(b'\n');
    // Enable Group 1 interrupts at EL1 (the timer is Group 1).
    unsafe {
        core::arch::asm!("msr icc_ctlr_el1, {0}", in(reg) 2u32, options(nomem));
        core::arch::asm!("isb", options(nomem));
    }
    super::putc(b'G');
    super::putc(b'2');
    super::putc(b'\n');

    // Arm the physical timer: fire every 10 ms.
    let freq: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, cntfrq_el0",
            out(reg) freq,
            options(nomem, nostack, preserves_flags)
        );
    }
    super::putc(b'G');
    super::putc(b'3');
    super::putc(b'\n');
    if freq != 0 {
        let interval = freq / 100; // 100 Hz = 10 ms
        unsafe {
            core::arch::asm!(
                "msr cntp_tval_el0, {0}",
                in(reg) interval as u32,
                options(nomem)
            );
            let ctl: u64 = 1; // enable, imask=0
            core::arch::asm!("msr cntp_ctl_el0, {ctl}", ctl = in(reg) ctl, options(nomem));
        }
    }
    super::putc(b'G');
    super::putc(b'4');
    super::putc(b'\n');
}

/// Re-arm the physical timer for the next 10 ms interval.
/// Called from the timer IRQ handler after the interrupt fires.
pub fn timer_rearm() {
    let freq: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, cntfrq_el0",
            out(reg) freq,
            options(nomem, nostack, preserves_flags)
        );
    }
    if freq != 0 {
        let interval = freq / 100;
        unsafe {
            core::arch::asm!(
                "msr cntp_tval_el0, {0}",
                in(reg) interval as u32,
                options(nomem)
            );
        }
    }
}

/// Acknowledge the current interrupt and return its ID.
pub fn irq_ack() -> u32 {
    let irq: u32;
    unsafe {
        core::arch::asm!(
            "mrs {0}, icc_iar1_el1",
            out(reg) irq,
            options(nomem, nostack, preserves_flags)
        );
    }
    irq
}

/// End of interrupt for the given ID.
pub fn irq_eoi(irq: u32) {
    unsafe {
        core::arch::asm!(
            "msr icc_eoir1_el1, {0}",
            in(reg) irq,
            options(nomem)
        );
    }
}

/// Returns `true` if `irq` is the physical timer interrupt.
pub fn is_timer_irq(irq: u32) -> bool {
    irq == IRQ_PHYS_TIMER
}
