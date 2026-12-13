//! virtio-blk over modern (1.0+) virtio PCI: one split virtqueue.

use alloc::sync::Arc;

use super::virtio::{self, DEVICE_WRITES, NEXT, Queue, rd, wr};
use super::wait;
use crate::block::{self, BlockDevice};
use crate::pci::Function;
use crate::sync::Lock;
use crate::syscall::errno::{EIO, EROFS};

/// Descriptors in the queue: three per request, one request in flight.
const QUEUE: u16 = 64;
// The request header and status byte live after the rings in the queue's page.
const HEADER: usize = 3072;
const STATUS: usize = 3088;

const F_RO: u32 = 1 << 5;
const F_FLUSH: u32 = 1 << 9;

struct VirtioBlk {
    queue: Lock<Queue>,
    sectors: u64,
    flush: bool,
    read_only: bool,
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
    let (t, features) = virtio::open(f, F_RO | F_FLUSH)?;
    let queue = t.queue(0, QUEUE)?;
    t.start();
    Some(VirtioBlk {
        queue: Lock::new(queue),
        sectors: rd::<u64>(t.device, 0),
        flush: features & F_FLUSH != 0,
        read_only: features & F_RO != 0,
    })
}

impl VirtioBlk {
    /// Runs one request: `kind` (0 read, 1 write, 4 flush) with data at `phys`.
    fn request(&self, kind: u32, sector: u64, phys: u64, len: usize) -> Result<(), usize> {
        let mut q = self.queue.lock();
        let page = q.page();
        wr::<u32>(page, HEADER, kind);
        wr::<u32>(page, HEADER + 4, 0);
        wr::<u64>(page, HEADER + 8, sector);
        wr::<u8>(page, STATUS, 0xFF);
        if len > 0 {
            q.desc(0, q.frame + HEADER as u64, 16, NEXT, 1);
            let flags = NEXT | if kind == 0 { DEVICE_WRITES } else { 0 };
            q.desc(1, phys, len as u32, flags, 2);
        } else {
            q.desc(0, q.frame + HEADER as u64, 16, NEXT, 2);
        }
        q.desc(2, q.frame + STATUS as u64, 1, DEVICE_WRITES, 0);
        q.submit(0);
        // shortcut: after a timeout the queue is out of step for good
        wait(|| q.has_used())?;
        q.pop_used();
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
