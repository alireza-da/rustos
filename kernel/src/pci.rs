//! PCI devices: enumeration, BARs, bus mastering and message-signalled interrupts.

use alloc::vec::Vec;

use spin::LazyLock;

use crate::arch::pci as hw;

#[derive(Clone, Copy)]
pub struct Function {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    /// Memory-mapped configuration space, or 0 for port access.
    config: usize,
}

impl Function {
    fn new(bus: u8, dev: u8, func: u8) -> Function {
        let config = hw::config_base(bus, dev, func).unwrap_or(0);
        Function {
            bus,
            dev,
            func,
            config,
        }
    }

    pub fn read(&self, off: u16) -> u32 {
        match self.config {
            0 => hw::port_read(self.bus, self.dev, self.func, off),
            c => unsafe { ((c + (off & !3) as usize) as *const u32).read_volatile() },
        }
    }

    pub fn write(&self, off: u16, val: u32) {
        match self.config {
            0 => hw::port_write(self.bus, self.dev, self.func, off, val),
            c => unsafe { ((c + (off & !3) as usize) as *mut u32).write_volatile(val) },
        }
    }

    pub fn vendor(&self) -> u16 {
        self.read(0) as u16
    }

    pub fn device(&self) -> u16 {
        (self.read(0) >> 16) as u16
    }

    /// Class, subclass and programming interface.
    pub fn class(&self) -> (u8, u8, u8) {
        let c = self.read(8);
        ((c >> 24) as u8, (c >> 16) as u8, (c >> 8) as u8)
    }

    /// BAR `i`'s physical address and size; `None` if unused or an I/O port range.
    pub fn bar(&self, i: usize) -> Option<(u64, u64)> {
        let off = 0x10 + 4 * i as u16;
        let lo = self.read(off);
        if lo & 1 != 0 {
            return None;
        }
        let wide = lo >> 1 & 3 == 2;
        let cmd = self.read(4);
        self.write(4, cmd & !3); // stop decoding while the BAR holds the sizing pattern
        self.write(off, u32::MAX);
        let mut mask = (self.read(off) & !0xF) as u64;
        self.write(off, lo);
        let mut addr = (lo & !0xF) as u64;
        if wide {
            let hi = self.read(off + 4);
            self.write(off + 4, u32::MAX);
            mask |= (self.read(off + 4) as u64) << 32;
            self.write(off + 4, hi);
            addr |= (hi as u64) << 32;
        } else {
            mask |= 0xFFFF_FFFF_0000_0000;
        }
        self.write(4, cmd);
        let size = (!mask).wrapping_add(1);
        (addr != 0 && size != 0).then_some((addr, size))
    }

    /// Maps BAR `i` and returns its virtual address.
    pub fn map_bar(&self, i: usize) -> Option<usize> {
        let (addr, size) = self.bar(i)?;
        Some(hw::map_device(addr, size as usize))
    }

    /// Turns on memory decoding and DMA; legacy INTx stays off (interrupts come as MSI).
    pub fn enable(&self) {
        const MEMORY: u32 = 1 << 1;
        const BUS_MASTER: u32 = 1 << 2;
        const INTX_OFF: u32 = 1 << 10;
        let cmd = self.read(4) & 0xFFFF;
        self.write(4, cmd | MEMORY | BUS_MASTER | INTX_OFF);
    }

    /// Delivers the device's legacy INTx interrupt to `INTX_VECTOR`, for devices without
    /// MSI. Returns whether it could. It is level-triggered: the driver must silence the
    /// device from `drivers::on_interrupt`.
    pub fn enable_intx(&self) -> bool {
        const INTX_OFF: u32 = 1 << 10;
        let (line, pin) = (self.read(0x3C) as u8, (self.read(0x3C) >> 8) as u8);
        if pin == 0 || !hw::route_intx(line) {
            return false;
        }
        self.write(4, self.read(4) & 0xFFFF & !INTX_OFF);
        true
    }

    /// Capabilities as (id, offset).
    pub fn caps(&self) -> impl Iterator<Item = (u8, u16)> + '_ {
        const HAS_CAPS: u32 = 1 << 20;
        let mut at = if self.read(4) & HAS_CAPS != 0 {
            self.read(0x34) as u8 & 0xFC
        } else {
            0
        };
        let mut left = 48; // a malformed list must not loop forever
        core::iter::from_fn(move || {
            if at == 0 || left == 0 {
                return None;
            }
            left -= 1;
            let off = at as u16;
            let head = self.read(off);
            at = (head >> 8) as u8 & 0xFC;
            Some((head as u8, off))
        })
    }

    /// Routes the device's interrupts to `DEVICE_VECTOR` as MSI-X, else MSI. Returns
    /// whether it could.
    pub fn enable_msi(&self) -> bool {
        self.msi(true)
    }

    /// Like `enable_msi`, but plain MSI only (for devices whose MSI-X needs more set up).
    pub fn enable_msi_only(&self) -> bool {
        self.msi(false)
    }

    fn msi(&self, msix: bool) -> bool {
        const MSIX: u8 = 0x11;
        const MSI: u8 = 0x05;
        let (addr, data) = hw::msi_message();
        if let Some((_, off)) = self.caps().find(|c| msix && c.0 == MSIX) {
            let control = self.read(off) >> 16;
            let entries = (control & 0x7FF) as usize + 1;
            let table = self.read(off + 4);
            let Some(base) = self.map_bar((table & 7) as usize) else {
                return false;
            };
            let table = base + (table & !7) as usize;
            for i in 0..entries {
                let e = (table + 16 * i) as *mut u32;
                unsafe {
                    e.write_volatile(addr as u32);
                    e.add(1).write_volatile((addr >> 32) as u32);
                    e.add(2).write_volatile(data);
                    e.add(3).write_volatile(0); // unmasked
                }
            }
            let head = self.read(off);
            self.write(off, (head & !(1 << 30)) | 1 << 31); // enable, no function mask
            return true;
        }
        if let Some((_, off)) = self.caps().find(|c| c.0 == MSI) {
            let head = self.read(off);
            let wide = head >> 16 & 1 << 7 != 0;
            self.write(off + 4, addr as u32);
            if wide {
                self.write(off + 8, (addr >> 32) as u32);
                self.write(off + 12, data);
            } else {
                self.write(off + 8, data);
            }
            self.write(off, (head & !(7 << 20)) | 1 << 16); // one vector, enabled
            return true;
        }
        false
    }
}

/// Every function, found by walking bus 0 and the buses behind its bridges.
// shortcut: only host bridge 0's hierarchy; scan the other host bridges for multi-root
// machines.
static FUNCTIONS: LazyLock<Vec<Function>> = LazyLock::new(|| {
    let mut found = Vec::new();
    scan(0, &mut found);
    found
});

fn scan(bus: u8, found: &mut Vec<Function>) {
    for dev in 0..32 {
        for func in 0..8 {
            let f = Function::new(bus, dev, func);
            if f.vendor() == 0xFFFF {
                if func == 0 {
                    break;
                }
                continue;
            }
            // INTx off until a driver wants it: a device nobody drives could otherwise
            // hold a shared level-triggered line asserted forever.
            f.write(4, f.read(4) & 0xFFFF | 1 << 10);
            found.push(f);
            let header = f.read(0xC) >> 16 & 0xFF;
            if header & 0x7F == 1 {
                let secondary = (f.read(0x18) >> 8) as u8;
                if secondary > bus {
                    scan(secondary, found);
                }
            }
            if func == 0 && header & 0x80 == 0 {
                break; // single-function device
            }
        }
    }
}

pub fn functions() -> &'static [Function] {
    &FUNCTIONS
}
