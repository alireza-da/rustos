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

/// Maps a device's registers (uncached).
pub fn map_device(phys: u64, len: usize) -> usize {
    map_phys(phys, len, false)
}
