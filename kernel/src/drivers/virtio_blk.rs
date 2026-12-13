//! virtio-blk over modern (1.0+) virtio PCI: one split virtqueue.

use alloc::sync::Arc;
use core::sync::atomic::{Ordering::SeqCst, fence};

use super::wait;
use crate::block::{self, BlockDevice};
use crate::mm;
use crate::pci::Function;
use crate::sync::Lock;
use crate::syscall::errno::{EIO, EROFS};

/// Descriptors in the queue; three per request, one request in flight.
const QUEUE: u16 = 64;
// Layout of the queue's page: descriptors, then the driver (avail) and device (used) rings,
// then the request header and status byte.
const AVAIL: usize = 1024;
const USED: usize = 2048;
const HEADER: usize = 3072;
const STATUS: usize = 3088;

const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;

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

const F_RO: u32 = 1 << 5;
const F_FLUSH: u32 = 1 << 9;

struct Queue {
    frame: u64,
    size: u16,
    /// Used-ring entries consumed so far.
    seen: u16,
}

struct VirtioBlk {
    queue: Lock<Queue>,
    notify: usize,
    sectors: u64,
    flush: bool,
    read_only: bool,
}

fn rd<T>(base: usize, off: usize) -> T {
    unsafe { ((base + off) as *const T).read_volatile() }
}

fn wr<T>(base: usize, off: usize, v: T) {
    unsafe { ((base + off) as *mut T).write_volatile(v) }
}

pub fn probe(f: &Function) {
    if f.vendor() != 0x1AF4 || !matches!(f.device(), 0x1001 | 0x1042) {
        return;
    }
    match init(f) {
        Some(dev) => block::add("vd", 254, Arc::new(dev)),
        None => println!(
            "virtio-blk: {:02x}:{:02x}.{}: not usable",
            f.bus, f.dev, f.func
        ),
    }
}

fn init(f: &Function) -> Option<VirtioBlk> {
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
    let low = rd::<u32>(common, DEVICE_FEATURE);
    wr::<u32>(common, DEVICE_FEATURE_SELECT, 1);
    if rd::<u32>(common, DEVICE_FEATURE) & 1 == 0 {
        return None; // no VIRTIO_F_VERSION_1
    }
    wr::<u32>(common, DRIVER_FEATURE_SELECT, 0);
    wr::<u32>(common, DRIVER_FEATURE, low & (F_RO | F_FLUSH));
    wr::<u32>(common, DRIVER_FEATURE_SELECT, 1);
    wr::<u32>(common, DRIVER_FEATURE, 1);
    wr::<u8>(common, DEVICE_STATUS, 1 | 2 | 8); // FEATURES_OK
    if rd::<u8>(common, DEVICE_STATUS) & 8 == 0 {
        return None;
    }

    wr::<u16>(common, QUEUE_SELECT, 0);
    let size = rd::<u16>(common, QUEUE_SIZE).min(QUEUE);
    if size < 3 {
        return None;
    }
    let frame = mm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, 4096) };
    wr::<u16>(common, QUEUE_SIZE, size);
    wr::<u64>(common, QUEUE_DESC, frame);
    wr::<u64>(common, QUEUE_DRIVER, frame + AVAIL as u64);
    wr::<u64>(common, QUEUE_DEVICE, frame + USED as u64);
    if msi {
        wr::<u16>(common, QUEUE_MSIX_VECTOR, 0);
    }
    let notify = notify + rd::<u16>(common, QUEUE_NOTIFY_OFF) as usize * mult;
    wr::<u16>(common, QUEUE_ENABLE, 1);
    wr::<u8>(common, DEVICE_STATUS, 1 | 2 | 8 | 4); // DRIVER_OK

    Some(VirtioBlk {
        queue: Lock::new(Queue {
            frame,
            size,
            seen: 0,
        }),
        notify,
        sectors: rd::<u64>(device, 0),
        flush: low & F_FLUSH != 0,
        read_only: low & F_RO != 0,
    })
}

impl VirtioBlk {
    /// Runs one request: `kind` (0 read, 1 write, 4 flush) with data at `phys`.
    fn request(&self, kind: u32, sector: u64, phys: u64, len: usize) -> Result<(), usize> {
        let mut q = self.queue.lock();
        let page = mm::phys_to_virt(q.frame) as usize;
        wr::<u32>(page, HEADER, kind);
        wr::<u32>(page, HEADER + 4, 0);
        wr::<u64>(page, HEADER + 8, sector);
        wr::<u8>(page, STATUS, 0xFF);
        let desc = |i: usize, addr: u64, len: u32, flags: u16, next: u16| {
            let d = page + 16 * i;
            wr(d, 0, addr);
            wr(d, 8, len);
            wr(d, 12, flags);
            wr(d, 14, next);
        };
        if len > 0 {
            desc(0, q.frame + HEADER as u64, 16, NEXT, 1);
            let flags = NEXT | if kind == 0 { DEVICE_WRITES } else { 0 };
            desc(1, phys, len as u32, flags, 2);
        } else {
            desc(0, q.frame + HEADER as u64, 16, NEXT, 2);
        }
        desc(2, q.frame + STATUS as u64, 1, DEVICE_WRITES, 0);
        let idx: u16 = rd(page, AVAIL + 2);
        wr::<u16>(page, AVAIL + 4 + 2 * (idx % q.size) as usize, 0);
        fence(SeqCst);
        wr::<u16>(page, AVAIL + 2, idx.wrapping_add(1));
        fence(SeqCst);
        wr::<u16>(self.notify, 0, 0);
        let seen = q.seen;
        q.seen = seen.wrapping_add(1); // shortcut: after a timeout the queue is out of step for good
        wait(|| rd::<u16>(page, USED + 2) != seen)?;
        fence(SeqCst);
        match rd::<u8>(page, STATUS) {
            0 => Ok(()),
            _ => Err(EIO),
        }
    }
}

impl BlockDevice for VirtioBlk {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn io(&self, write: bool, sector: u64, phys: u64, len: usize) -> Result<(), usize> {
        if write && self.read_only {
            return Err(EROFS);
        }
        self.request(write as u32, sector, phys, len)
    }

    fn flush(&self) -> Result<(), usize> {
        if self.flush {
            self.request(4, 0, 0, 0)?;
        }
        Ok(())
    }
}
