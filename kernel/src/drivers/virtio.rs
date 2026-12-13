//! Modern (1.0+) virtio over PCI: finding the configuration structures, feature
//! negotiation, and split virtqueues of up to 64 entries in one page each.

use core::sync::atomic::{Ordering::SeqCst, fence};

use crate::mm;
use crate::pci::Function;

// Layout of a queue's page: descriptors, then the driver (avail) and device (used) rings.
const AVAIL: usize = 1024;
const USED: usize = 2048;
/// Largest queue: its descriptors fill the first 1 KiB of the page.
pub const MAX_QUEUE: u16 = 64;

pub const NEXT: u16 = 1;
pub const DEVICE_WRITES: u16 = 2;

// Common configuration registers.
const DEVICE_FEATURE_SELECT: usize = 0;
const DEVICE_FEATURE: usize = 4;
const DRIVER_FEATURE_SELECT: usize = 8;
const DRIVER_FEATURE: usize = 12;
const DEVICE_STATUS: usize = 20;
const QUEUE_SELECT: usize = 22;
const QUEUE_SIZE: usize = 24;
const QUEUE_MSIX_VECTOR: usize = 26;
const QUEUE_ENABLE: usize = 28;
const QUEUE_NOTIFY_OFF: usize = 30;
const QUEUE_DESC: usize = 32;
const QUEUE_DRIVER: usize = 40;
const QUEUE_DEVICE: usize = 48;

pub fn rd<T>(base: usize, off: usize) -> T {
    unsafe { ((base + off) as *const T).read_volatile() }
}

pub fn wr<T>(base: usize, off: usize, v: T) {
    unsafe { ((base + off) as *mut T).write_volatile(v) }
}

pub struct Transport {
    common: usize,
    notify: usize,
    mult: usize,
    /// Device-specific configuration.
    pub device: usize,
    msi: bool,
}

pub struct Queue {
    pub frame: u64,
    pub size: u16,
    /// Used-ring entries consumed so far.
    pub seen: u16,
    notify: usize,
}

/// Resets the device and agrees on features: VIRTIO_F_VERSION_1 and those of `wanted`
/// (low 32 bits) the device offers, which are returned.
pub fn open(f: &Function, wanted: u32) -> Option<(Transport, u32)> {
    let (mut common, mut notify, mut device, mut mult) = (0, 0, 0, 0);
    let mut bars = [None; 6];
    for (id, off) in f.caps() {
        if id != 0x09 {
            continue;
        }
        let kind = (f.read(off) >> 24) as u8;
        let bar = (f.read(off + 4) & 0xFF) as usize;
        let at = f.read(off + 8) as usize;
        if bar >= 6 {
            continue;
        }
        if bars[bar].is_none() {
            bars[bar] = f.map_bar(bar);
        }
        let Some(base) = bars[bar] else { continue };
        match kind {
            1 => common = base + at,
            2 => {
                notify = base + at;
                mult = f.read(off + 16) as usize;
            }
            4 => device = base + at,
            _ => {}
        }
    }
    if common == 0 || notify == 0 || device == 0 {
        return None; // legacy-only device
    }
    f.enable();
    let msi = f.enable_msi();

    wr::<u8>(common, DEVICE_STATUS, 0); // reset
    while rd::<u8>(common, DEVICE_STATUS) != 0 {
        core::hint::spin_loop();
    }
    wr::<u8>(common, DEVICE_STATUS, 1 | 2); // ACKNOWLEDGE | DRIVER
    wr::<u32>(common, DEVICE_FEATURE_SELECT, 0);
    let low = rd::<u32>(common, DEVICE_FEATURE) & wanted;
    wr::<u32>(common, DEVICE_FEATURE_SELECT, 1);
    if rd::<u32>(common, DEVICE_FEATURE) & 1 == 0 {
        return None; // no VIRTIO_F_VERSION_1
    }
    wr::<u32>(common, DRIVER_FEATURE_SELECT, 0);
    wr::<u32>(common, DRIVER_FEATURE, low);
    wr::<u32>(common, DRIVER_FEATURE_SELECT, 1);
    wr::<u32>(common, DRIVER_FEATURE, 1);
    wr::<u8>(common, DEVICE_STATUS, 1 | 2 | 8); // FEATURES_OK
    if rd::<u8>(common, DEVICE_STATUS) & 8 == 0 {
        return None;
    }
    let t = Transport {
        common,
        notify,
        mult,
        device,
        msi,
    };
    Some((t, low))
}

impl Transport {
    /// Sets up queue `index` with at most `max` entries.
    pub fn queue(&self, index: u16, max: u16) -> Option<Queue> {
        let common = self.common;
        wr::<u16>(common, QUEUE_SELECT, index);
        let size = rd::<u16>(common, QUEUE_SIZE).min(max).min(MAX_QUEUE);
        if size < 3 {
            return None;
        }
        let frame = mm::alloc_frame()?;
        unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, 4096) };
        wr::<u16>(common, QUEUE_SIZE, size);
        wr::<u64>(common, QUEUE_DESC, frame);
        wr::<u64>(common, QUEUE_DRIVER, frame + AVAIL as u64);
        wr::<u64>(common, QUEUE_DEVICE, frame + USED as u64);
        if self.msi {
            wr::<u16>(common, QUEUE_MSIX_VECTOR, 0);
        }
        let notify = self.notify + rd::<u16>(common, QUEUE_NOTIFY_OFF) as usize * self.mult;
        wr::<u16>(common, QUEUE_ENABLE, 1);
        Some(Queue {
            frame,
            size,
            seen: 0,
            notify,
        })
    }

    /// The driver is ready: the device may start.
    pub fn start(&self) {
        wr::<u8>(self.common, DEVICE_STATUS, 1 | 2 | 8 | 4); // DRIVER_OK
    }
}

impl Queue {
    pub fn page(&self) -> usize {
        mm::phys_to_virt(self.frame) as usize
    }

    pub fn desc(&self, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let d = self.page() + 16 * i as usize;
        wr(d, 0, addr);
        wr(d, 8, len);
        wr(d, 12, flags);
        wr(d, 14, next);
    }

    /// Offers the chain starting at descriptor `head` to the device and notifies it.
    pub fn submit(&self, head: u16) {
        let page = self.page();
        let idx: u16 = rd(page, AVAIL + 2);
        wr::<u16>(page, AVAIL + 4 + 2 * (idx % self.size) as usize, head);
        fence(SeqCst);
        wr::<u16>(page, AVAIL + 2, idx.wrapping_add(1));
        fence(SeqCst);
        wr::<u16>(self.notify, 0, 0);
    }

    /// Whether the device has used more entries than consumed so far.
    pub fn has_used(&self) -> bool {
        rd::<u16>(self.page(), USED + 2) != self.seen
    }

    /// The next used entry: (head descriptor, bytes written).
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        if !self.has_used() {
            return None;
        }
        fence(SeqCst);
        let e = self.page() + USED + 4 + 8 * (self.seen % self.size) as usize;
        self.seen = self.seen.wrapping_add(1);
        Some((rd::<u32>(e, 0) as u16, rd::<u32>(e, 4)))
    }
}
