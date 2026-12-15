//! PCI configuration space: memory-mapped (ECAM) where the ACPI MCFG table describes it,
//! else the legacy 0xCF8/0xCFC I/O ports. Device interrupts arrive as MSI messages.

use alloc::collections::BTreeMap;

use super::{acpi, apic, cpu, map_phys};
use crate::sync::IrqMutex;

/// Where function `bus:dev.func`'s 4 KiB configuration space is mapped, if memory-mapped.
pub fn config_base(bus: u8, dev: u8, func: u8) -> Option<usize> {
    static BUSES: IrqMutex<BTreeMap<u8, usize>> = IrqMutex::new(BTreeMap::new());
    let (base, start, end) = acpi::mcfg()?;
    if !(start..=end).contains(&bus) {
        return None;
    }
    let mut buses = BUSES.lock();
    let virt = *buses
        .entry(bus)
        .or_insert_with(|| map_phys(base + (((bus - start) as u64) << 20), 1 << 20, false));
    Some(virt + ((dev as usize) << 15 | (func as usize) << 12))
}

static PORTS: IrqMutex<()> = IrqMutex::new(());

fn port_address(bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    1 << 31 | (bus as u32) << 16 | (dev as u32) << 11 | (func as u32) << 8 | (off as u32 & 0xFC)
}

pub fn port_read(bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    let _g = PORTS.lock();
    unsafe {
        super::outl(0xCF8, port_address(bus, dev, func, off));
        super::inl(0xCFC)
    }
}

pub fn port_write(bus: u8, dev: u8, func: u8, off: u16, val: u32) {
    let _g = PORTS.lock();
    unsafe {
        super::outl(0xCF8, port_address(bus, dev, func, off));
        super::outl(0xCFC, val);
    }
}

/// MSI address and data that raise `apic::DEVICE_VECTOR` on the boot CPU.
pub fn msi_message() -> (u64, u32) {
    (
        0xFEE0_0000 | (cpu::lapic_id(0) as u64) << 12,
        apic::DEVICE_VECTOR as u32,
    )
}

/// Routes legacy interrupt line `line` (the firmware's PCI Interrupt Line, an ISA IRQ
/// number) through the I/O APIC to `apic::INTX_VECTOR` on the boot CPU.
// shortcut: trusts the firmware's Interrupt Line instead of the ACPI _PRT (needs AML); add
// an AML interpreter when a machine leaves it unset.
pub fn route_intx(line: u8) -> bool {
    const POLARITY_LOW: u32 = 1 << 13;
    const LEVEL: u32 = 1 << 15;
    if line == 0 || line >= 16 {
        return false; // 0xFF: firmware didn't assign one
    }
    // PCI interrupts are level-triggered and active low unless the MADT says otherwise.
    let (gsi, flags) = acpi::irq_override(line).unwrap_or((line as u32, 0b1111));
    let Some((phys, base)) = acpi::ioapic_for(gsi) else {
        return false;
    };
    let regs = map_phys(phys, 0x20, false);
    let reg = |i: u32| unsafe {
        (regs as *mut u32).write_volatile(i);
        ((regs + 0x10) as *const u32).read_volatile()
    };
    let set = |i: u32, v: u32| unsafe {
        (regs as *mut u32).write_volatile(i);
        ((regs + 0x10) as *mut u32).write_volatile(v);
    };
    let pin = gsi - base;
    if pin > reg(1) >> 16 & 0xFF {
        return false;
    }
    let mut low = apic::INTX_VECTOR as u32; // fixed delivery, physical destination
    if flags & 3 != 1 {
        low |= POLARITY_LOW; // 0b11, or bus default (low for PCI)
    }
    if flags >> 2 & 3 != 1 {
        low |= LEVEL;
    }
    set(0x11 + 2 * pin, cpu::lapic_id(0) << 24);
    set(0x10 + 2 * pin, low);
    true
}

/// Maps a device's registers (uncached).
pub fn map_device(phys: u64, len: usize) -> usize {
    map_phys(phys, len, false)
}
