//! NVMe controllers: namespace 1 as a block device, through one I/O queue pair with one
//! command in flight.

use alloc::sync::Arc;

use super::wait;
use crate::block::{self, BlockDevice};
use crate::mm;
use crate::pci::Function;
use crate::sync::Lock;
use crate::syscall::errno::EIO;

const CAP: usize = 0x00;
const CC: usize = 0x14;
const CSTS: usize = 0x1C;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;

/// Entries per queue: 64-byte submissions fill a page.
const DEPTH: u16 = 64;

// Admin commands.
const CREATE_SQ: u8 = 0x01;
const CREATE_CQ: u8 = 0x05;
const IDENTIFY: u8 = 0x06;
// I/O commands.
const FLUSH: u8 = 0x00;
const WRITE: u8 = 0x01;
const READ: u8 = 0x02;

struct Queue {
    sq: u64,
    cq: u64,
    tail: u16,
    head: u16,
    phase: bool,
    sq_doorbell: usize,
    cq_doorbell: usize,
}

struct Nvme {
    io: Lock<Queue>,
    sectors: u64,
}

fn rd32(base: usize, off: usize) -> u32 {
    unsafe { ((base + off) as *const u32).read_volatile() }
}

fn wr32(base: usize, off: usize, v: u32) {
    unsafe { ((base + off) as *mut u32).write_volatile(v) }
}

fn wr64(base: usize, off: usize, v: u64) {
    wr32(base, off, v as u32);
    wr32(base, off + 4, (v >> 32) as u32);
}

impl Queue {
    fn new(regs: usize, id: usize, stride: usize) -> Option<Queue> {
        let page = || {
            let f = mm::alloc_frame()?;
            unsafe { core::ptr::write_bytes(mm::phys_to_virt(f) as *mut u8, 0, 4096) };
            Some(f)
        };
        Some(Queue {
            sq: page()?,
            cq: page()?,
            tail: 0,
            head: 0,
            phase: true,
            sq_doorbell: regs + 0x1000 + (2 * id) * stride,
            cq_doorbell: regs + 0x1000 + (2 * id + 1) * stride,
        })
    }

    /// Submits a command (dwords 10..16 in `args`) and waits for it; returns dword 0 of
    /// the completion.
    fn run(&mut self, opcode: u8, nsid: u32, prp: u64, args: [u32; 6]) -> Result<u32, usize> {
        let sqe = (mm::phys_to_virt(self.sq) as usize + 64 * self.tail as usize) as *mut u32;
        let cid = self.tail as u32;
        unsafe {
            core::ptr::write_bytes(sqe, 0, 16);
            sqe.write_volatile(opcode as u32 | cid << 16);
            sqe.add(1).write_volatile(nsid);
            sqe.add(6).write_volatile(prp as u32);
            sqe.add(7).write_volatile((prp >> 32) as u32);
            for (i, a) in args.iter().enumerate() {
                sqe.add(10 + i).write_volatile(*a);
            }
        }
        self.tail = (self.tail + 1) % DEPTH;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        unsafe { (self.sq_doorbell as *mut u32).write_volatile(self.tail as u32) };
        let cqe = (mm::phys_to_virt(self.cq) as usize + 16 * self.head as usize) as *const u32;
        let phase = self.phase;
        let status = || unsafe { cqe.add(3).read_volatile() };
        // shortcut: after a timeout the queue is out of step for good.
        wait(|| (status() >> 16 & 1 != 0) == phase)?;
        let (result, status) = (unsafe { cqe.read_volatile() }, status());
        self.head = (self.head + 1) % DEPTH;
        if self.head == 0 {
            self.phase = !self.phase;
        }
        unsafe { (self.cq_doorbell as *mut u32).write_volatile(self.head as u32) };
        if status >> 17 & 0x7FFF != 0 {
            return Err(EIO);
        }
        Ok(result)
    }
}

pub fn probe(f: &Function) {
    if f.class() != (1, 8, 2) {
        return;
    }
    match init(f) {
        Some(dev) => block::add("nvme", 259, Arc::new(dev)),
        None => println!("nvme: {:02x}:{:02x}.{}: not usable", f.bus, f.dev, f.func),
    }
}

fn init(f: &Function) -> Option<Nvme> {
    let regs = f.map_bar(0)?;
    f.enable();
    let msi = f.enable_msi();
    let cap = rd32(regs, CAP) as u64 | (rd32(regs, CAP + 4) as u64) << 32;
    let stride = 4 << (cap >> 32 & 0xF);
    if (cap & 0xFFFF) + 1 < DEPTH as u64 {
        return None; // queues this small aren't worth supporting
    }
    // Reset, give it the admin queues, and start it.
    wr32(regs, CC, rd32(regs, CC) & !1);
    wait(|| rd32(regs, CSTS) & 1 == 0).ok()?;
    let mut admin = Queue::new(regs, 0, stride)?;
    wr32(regs, AQA, (DEPTH as u32 - 1) << 16 | (DEPTH as u32 - 1));
    wr64(regs, ASQ, admin.sq);
    wr64(regs, ACQ, admin.cq);
    wr32(regs, CC, 1 | 6 << 16 | 4 << 20); // enabled, 64-byte SQ and 16-byte CQ entries
    wait(|| rd32(regs, CSTS) & 3 != 0).ok()?;
    if rd32(regs, CSTS) & 2 != 0 {
        return None; // controller fatal status
    }

    // Namespace 1: size and block size.
    // shortcut: namespace 1 only, and only with 512-byte blocks.
    let id = mm::alloc_frame()?;
    let ok = admin.run(IDENTIFY, 1, id, [0, 0, 0, 0, 0, 0]).is_ok();
    let ns = unsafe { core::slice::from_raw_parts(mm::phys_to_virt(id) as *const u8, 4096) };
    let blocks = u64::from_le_bytes(ns[..8].try_into().unwrap());
    let format = (ns[26] & 0xF) as usize;
    let shift = ns[128 + 4 * format + 2];
    unsafe { mm::free_frame(id) };
    if !ok || blocks == 0 || shift != 9 {
        println!("nvme: namespace 1 missing or not 512-byte blocks");
        return None;
    }

    // One I/O queue pair, interrupting through MSI-X vector 0.
    let io = Queue::new(regs, 1, stride)?;
    let size = (DEPTH as u32 - 1) << 16;
    admin
        .run(
            CREATE_CQ,
            0,
            io.cq,
            [size | 1, 1 | (msi as u32) << 1, 0, 0, 0, 0],
        )
        .ok()?;
    admin
        .run(CREATE_SQ, 0, io.sq, [size | 1, 1 | 1 << 16, 0, 0, 0, 0])
        .ok()?;
    Some(Nvme {
        io: Lock::new(io),
        sectors: blocks,
    })
}

impl BlockDevice for Nvme {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn io(&self, write: bool, sector: u64, phys: u64, len: usize) -> Result<(), usize> {
        let opcode = if write { WRITE } else { READ };
        let count = (len / block::SECTOR) as u32 - 1;
        let args = [sector as u32, (sector >> 32) as u32, count, 0, 0, 0];
        self.io.lock().run(opcode, 1, phys, args).map(drop)
    }

    fn flush(&self) -> Result<(), usize> {
        self.io.lock().run(FLUSH, 1, 0, [0; 6]).map(drop)
    }
}
