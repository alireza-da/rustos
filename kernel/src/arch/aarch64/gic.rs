//! ARM GICv2 (QEMU `virt` default) and the generic physical timer.
//!
//! QEMU's `virt` machine defaults to a GICv2 (`arm,cortex-a15-gic`) at
//! `0x0800_0000` (distributor) and `0x0801_0000` (CPU interface). The physical
//! timer `CNTP` is PPI 30 on that machine.

use core::ptr::{read_volatile, write_volatile};

use super::{MMIO_BASE, paging};

/// ARM generic physical timer interrupt ID (PPI, per CPU).
pub const IRQ_PHYS_TIMER: u32 = 30;
/// Spurious interrupt ID returned when nothing is pending.
pub(crate) const IRQ_SPURIOUS: u32 = 1023;

const GICD_PHYS: u64 = 0x0800_0000;
const GICC_PHYS: u64 = 0x0801_0000;
const GICD_CTLR: usize = 0x000;
const GICD_ISENABLER0: usize = 0x100;
const GICD_SGIR: usize = 0xF00;
const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_IAR: usize = 0x00C;
const GICC_EOIR: usize = 0x010;

fn gicd() -> usize {
    MMIO_BASE + GICD_PHYS as usize
}

fn gicc() -> usize {
    MMIO_BASE + GICC_PHYS as usize
}

/// Initialise the GICv2 distributor, then this CPU's interface and timer.
pub fn init() {
    paging::map_mmio(gicd(), GICD_PHYS).expect("map GICD");
    paging::map_mmio(gicc(), GICC_PHYS).expect("map GICC");
    unsafe {
        write_volatile((gicd() + GICD_CTLR) as *mut u32, 3);
    }
    unsafe { core::arch::asm!("dsb sy", "isb", options(nostack)) };
    init_cpu();
}

/// Per-CPU GICv2 state for an AP: banked PPI enable, CPU interface and physical timer.
pub fn init_cpu() {
    unsafe {
        write_volatile((gicd() + GICD_ISENABLER0) as *mut u32, 1 << IRQ_PHYS_TIMER);
        write_volatile((gicc() + GICC_PMR) as *mut u32, 0xff);
        write_volatile((gicc() + GICC_CTLR) as *mut u32, 3);
    }
    unsafe { core::arch::asm!("dsb sy", "isb", options(nostack)) };
    timer_rearm();
    let ctl: u64 = 1; // ENABLE=1, IMASK=0
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {ctl}", ctl = in(reg) ctl, options(nomem));
    }
}

/// Sends software interrupt `id` to every other CPU (GICv2 target-list filter 1).
pub fn send_sgi_others(id: u32) {
    unsafe {
        write_volatile((gicd() + GICD_SGIR) as *mut u32, (1 << 24) | (id & 0xf));
        core::arch::asm!("dsb ishst", options(nostack));
    }
}

/// Re-arm the physical timer for the next 10 ms interval.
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
        let interval = (freq / 100) as u64; // 100 Hz = 10 ms
        unsafe {
            core::arch::asm!(
                "msr cntp_tval_el0, {0}",
                in(reg) interval,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

/// Acknowledge the current interrupt and return its ID.
pub fn irq_ack() -> u32 {
    unsafe { read_volatile((gicc() + GICC_IAR) as *const u32) }
}

/// End of interrupt for the given ID.
pub fn irq_eoi(irq: u32) {
    unsafe { write_volatile((gicc() + GICC_EOIR) as *mut u32, irq) };
}

/// Returns `true` if `irq` is the physical timer interrupt.
pub fn is_timer_irq(irq: u32) -> bool {
    irq == IRQ_PHYS_TIMER
}
