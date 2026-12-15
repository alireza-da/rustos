//! Local APIC: each CPU's periodic timer, and interrupts between CPUs. The legacy 8259 PIC
//! is masked; device IRQs will go through the I/O APIC.

use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};

use x86_64::registers::model_specific::Msr;

use super::{cpu, map_phys, outb, rdtsc};

pub const PIC_BASE: u8 = 0x20;
pub const TIMER_VECTOR: u8 = 0x30;
/// Every device interrupt (MSI): it only wakes the CPU, as drivers poll for completions.
pub const DEVICE_VECTOR: u8 = 0x40;
/// Every legacy (INTx) device interrupt. Level-triggered ones must not share a vector with
/// edge-triggered MSI: coalesced in the local APIC, the I/O APIC never hears the EOI and
/// the line stays blocked.
pub const INTX_VECTOR: u8 = 0x41;
/// Stops a CPU for good (another CPU panicked).
pub const HALT_VECTOR: u8 = 0xF0;
/// Drops this CPU's cached user translations (see `paging::flush_tlb`).
pub const FLUSH_VECTOR: u8 = 0xF1;
pub const SPURIOUS_VECTOR: u8 = 0xFF;
pub const HZ: u64 = 1000;

pub static TICKS: AtomicU64 = AtomicU64::new(0);
/// Firmware may hand over in x2APIC mode (MSR access); otherwise registers are MMIO here.
static X2APIC: AtomicBool = AtomicBool::new(false);
static MMIO: AtomicUsize = AtomicUsize::new(0);
/// Timer count for one tick, measured once on the boot CPU (all CPUs share the bus clock).
static TICK_COUNT: AtomicU32 = AtomicU32::new(0);

const IA32_APIC_BASE: u32 = 0x1B;
const EOI: u32 = 0xB0;
const SVR: u32 = 0xF0;
const ICR_LOW: u32 = 0x300;
const ICR_HIGH: u32 = 0x310;
const LVT_TIMER: u32 = 0x320;
const TIMER_INIT: u32 = 0x380;
const TIMER_CURRENT: u32 = 0x390;
const TIMER_DIVIDE: u32 = 0x3E0;

fn read(reg: u32) -> u32 {
    if X2APIC.load(Relaxed) {
        unsafe { Msr::new(0x800 + (reg >> 4)).read() as u32 }
    } else {
        unsafe { ((MMIO.load(Relaxed) + reg as usize) as *const u32).read_volatile() }
    }
}

fn write(reg: u32, val: u32) {
    if X2APIC.load(Relaxed) {
        unsafe { Msr::new(0x800 + (reg >> 4)).write(val as u64) }
    } else {
        unsafe { ((MMIO.load(Relaxed) + reg as usize) as *mut u32).write_volatile(val) }
    }
}

/// Boot CPU: finds the APIC, calibrates the timer and starts it.
pub fn init(tsc_hz: u64) {
    mask_pic();
    let base = unsafe { Msr::new(IA32_APIC_BASE).read() };
    if base & (1 << 10) != 0 {
        X2APIC.store(true, Relaxed);
    } else {
        let regs = map_phys(base & 0x000F_FFFF_FFFF_F000, 4096, false);
        MMIO.store(regs, Relaxed);
    }
    enable();
    // Calibrate against the TSC over 1 ms: long enough for accuracy, short for boot time.
    write(TIMER_INIT, u32::MAX);
    let start = rdtsc();
    while rdtsc() - start < tsc_hz / 1000 {
        core::hint::spin_loop();
    }
    let per_ms = u32::MAX - read(TIMER_CURRENT);
    assert!(per_ms > 0, "APIC timer is not counting");
    TICK_COUNT.store((per_ms as u64 * 1000 / HZ) as u32, Relaxed);
    start_timer();
}

/// Every other CPU, after the boot CPU's `init`.
pub fn init_other() {
    enable();
    start_timer();
}

fn enable() {
    write(SVR, 0x100 | SPURIOUS_VECTOR as u32); // software-enable the APIC
    write(TIMER_DIVIDE, 0b0011); // bus clock / 16
}

fn start_timer() {
    write(LVT_TIMER, TIMER_VECTOR as u32 | 1 << 17); // periodic, unmasked
    write(TIMER_INIT, TICK_COUNT.load(Relaxed));
}

pub fn tick() {
    if cpu::index() == 0 {
        TICKS.fetch_add(1, Relaxed);
    }
    eoi();
}

pub fn eoi() {
    write(EOI, 0);
}

/// Interrupts the CPU whose local APIC id is `dest` with `vector`. Interrupts must be off,
/// so nothing on this CPU sends in between the two xAPIC register writes.
pub fn send(dest: u32, vector: u8) {
    const ASSERT: u32 = 1 << 14;
    const PENDING: u32 = 1 << 12;
    if X2APIC.load(Relaxed) {
        let icr = (dest as u64) << 32 | (vector as u32 | ASSERT) as u64;
        unsafe { Msr::new(0x830).write(icr) };
    } else {
        while read(ICR_LOW) & PENDING != 0 {
            core::hint::spin_loop(); // older xAPICs drop an IPI sent before the last one left
        }
        write(ICR_HIGH, dest << 24);
        write(ICR_LOW, vector as u32 | ASSERT);
    }
}

/// Interrupts every CPU but this one with `vector`.
pub fn send_all_others(vector: u8) {
    const ASSERT: u32 = 1 << 14;
    const ALL_BUT_SELF: u32 = 0b11 << 18;
    if !X2APIC.load(Relaxed) {
        write(ICR_HIGH, 0);
    }
    write(ICR_LOW, vector as u32 | ASSERT | ALL_BUT_SELF);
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
