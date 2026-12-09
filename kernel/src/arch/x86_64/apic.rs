//! Local APIC periodic timer. The legacy 8259 PIC is masked; device IRQs will go through the I/O APIC.

use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicU64};

use x86_64::registers::model_specific::Msr;
use x86_64::structures::paging::PageTableFlags as Flags;

use super::{MMIO_BASE, outb, paging, rdtsc};

pub const PIC_BASE: u8 = 0x20;
pub const TIMER_VECTOR: u8 = 0x30;
pub const SPURIOUS_VECTOR: u8 = 0xFF;
pub const HZ: u64 = 1000;

pub static TICKS: AtomicU64 = AtomicU64::new(0);
/// Firmware may hand over in x2APIC mode (MSR access); otherwise registers are MMIO.
static X2APIC: AtomicBool = AtomicBool::new(false);

const IA32_APIC_BASE: u32 = 0x1B;
const EOI: u32 = 0xB0;
const SVR: u32 = 0xF0;
const LVT_TIMER: u32 = 0x320;
const TIMER_INIT: u32 = 0x380;
const TIMER_CURRENT: u32 = 0x390;
const TIMER_DIVIDE: u32 = 0x3E0;

fn read(reg: u32) -> u32 {
    if X2APIC.load(Relaxed) {
        unsafe { Msr::new(0x800 + (reg >> 4)).read() as u32 }
    } else {
        unsafe { ((MMIO_BASE + reg as usize) as *const u32).read_volatile() }
    }
}

fn write(reg: u32, val: u32) {
    if X2APIC.load(Relaxed) {
        unsafe { Msr::new(0x800 + (reg >> 4)).write(val as u64) }
    } else {
        unsafe { ((MMIO_BASE + reg as usize) as *mut u32).write_volatile(val) }
    }
}

pub fn init(tsc_hz: u64) {
    mask_pic();
    let base = unsafe { Msr::new(IA32_APIC_BASE).read() };
    if base & (1 << 10) != 0 {
        X2APIC.store(true, Relaxed);
    } else {
        let flags = Flags::WRITABLE | Flags::NO_EXECUTE | Flags::NO_CACHE | Flags::WRITE_THROUGH;
        paging::map(MMIO_BASE, base & 0x000F_FFFF_FFFF_F000, flags).expect("cannot map local APIC");
    }
    write(SVR, 0x100 | SPURIOUS_VECTOR as u32); // software-enable the APIC
    write(TIMER_DIVIDE, 0b0011); // bus clock / 16

    // Calibrate against the TSC over 1 ms: long enough for accuracy, short for boot time.
    write(TIMER_INIT, u32::MAX);
    let start = rdtsc();
    while rdtsc() - start < tsc_hz / 1000 {
        core::hint::spin_loop();
    }
    let per_ms = u32::MAX - read(TIMER_CURRENT);
    assert!(per_ms > 0, "APIC timer is not counting");

    write(LVT_TIMER, TIMER_VECTOR as u32 | 1 << 17); // periodic, unmasked
    write(TIMER_INIT, (per_ms as u64 * 1000 / HZ) as u32);
}

pub fn tick() {
    TICKS.fetch_add(1, Relaxed);
    write(EOI, 0);
}

/// Remaps the 8259 PICs away from CPU exception vectors, then masks every line.
fn mask_pic() {
    for (cmd, data, offset, cascade) in [(0x20, 0x21, PIC_BASE, 4), (0xA0, 0xA1, PIC_BASE + 8, 2)] {
        unsafe {
            outb(cmd, 0x11); // ICW1: initialize, ICW4 follows
            outb(data, offset); // ICW2: vector offset
            outb(data, cascade); // ICW3: master has the slave on IRQ2; slave id is 2
            outb(data, 0x01); // ICW4: 8086 mode
            outb(data, 0xFF); // mask all lines
        }
    }
}
