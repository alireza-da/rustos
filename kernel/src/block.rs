//! Block devices: disks and their partitions (MBR, GPT), byte-level access to them, and a
//! cache of filesystem metadata blocks.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::mm;
use crate::sync::{IrqMutex, Lock};
use crate::syscall::errno::{EIO, ENOMEM};

pub const SECTOR: usize = 512;
const PAGE: usize = mm::PAGE_SIZE as usize;

/// A disk controller's view of one disk, in 512-byte sectors.
pub trait BlockDevice: Send + Sync {
    fn sectors(&self) -> u64;
    /// Reads (or writes) `len` bytes, a multiple of 512 no larger than a page, at sector
    /// `sector` into (from) physical memory at `phys`, which doesn't cross a page.
    fn io(&self, write: bool, sector: u64, phys: u64, len: usize) -> Result<(), usize>;
    /// Makes completed writes durable (flushes the drive's write cache).
    fn flush(&self) -> Result<(), usize>;
}

/// A whole disk or one partition of it.
pub struct Disk {
    pub name: String,
    pub rdev: (u32, u32),
    dev: Arc<dyn BlockDevice>,
    start: u64,
    sectors: u64,
}

/// A page-sized DMA buffer.
struct Bounce(u64);

impl Bounce {
    fn new() -> Result<Bounce, usize> {
        mm::alloc_frame().map(Bounce).ok_or(ENOMEM)
    }

    fn bytes(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(mm::phys_to_virt(self.0) as *mut u8, PAGE) }
    }
}

impl Drop for Bounce {
    fn drop(&mut self) {
        unsafe { mm::free_frame(self.0) };
    }
}

impl Disk {
    pub fn size(&self) -> u64 {
        self.sectors * SECTOR as u64
    }

    fn check(&self, offset: u64, len: usize) -> Result<(), usize> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.size() => Ok(()),
            _ => Err(EIO),
        }
    }

    /// Reads `buf.len()` bytes at byte `offset`.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), usize> {
        self.check(offset, buf.len())?;
        let mut b = Bounce::new()?;
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let skip = (at % SECTOR as u64) as usize;
            let n = (PAGE - skip).min(buf.len() - done);
            let len = (skip + n).next_multiple_of(SECTOR);
            self.dev
                .io(false, self.start + at / SECTOR as u64, b.0, len)?;
            buf[done..done + n].copy_from_slice(&b.bytes()[skip..skip + n]);
            done += n;
        }
        Ok(())
    }

    /// Writes `data` at byte `offset`; partial sectors are read first.
    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), usize> {
        self.check(offset, data.len())?;
        let mut b = Bounce::new()?;
        let mut done = 0;
        while done < data.len() {
            let at = offset + done as u64;
            let sector = self.start + at / SECTOR as u64;
            let skip = (at % SECTOR as u64) as usize;
            let n = (PAGE - skip).min(data.len() - done);
            let len = (skip + n).next_multiple_of(SECTOR);
            if skip != 0 || !n.is_multiple_of(SECTOR) {
                self.dev.io(false, sector, b.0, len)?;
            }
            b.bytes()[skip..skip + n].copy_from_slice(&data[done..done + n]);
            self.dev.io(true, sector, b.0, len)?;
            done += n;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), usize> {
        self.dev.flush()
    }
}

static DISKS: IrqMutex<Vec<Arc<Disk>>> = IrqMutex::new(Vec::new());

/// Registers a disk found by a driver, named like Linux names it ("vd" gives vda, vdb...;
/// "nvme" gives nvme0n1...), and its partitions (vda1, nvme0n1p1).
// shortcut: minors are disk * 16 + partition, so partitions past 15 are left out.
pub fn add(prefix: &str, major: u32, dev: Arc<dyn BlockDevice>) {
    let index = DISKS
        .lock()
        .iter()
        .filter(|d| d.rdev.0 == major && d.rdev.1 % 16 == 0)
        .count();
    let (name, sep) = match prefix {
        "nvme" => (format!("nvme{index}n1"), "p"),
        _ => (format!("{prefix}{}", (b'a' + index as u8) as char), ""),
    };
    let disk = Arc::new(Disk {
        name: name.clone(),
        rdev: (major, index as u32 * 16),
        sectors: dev.sectors(),
        dev: dev.clone(),
        start: 0,
    });
    let parts = partitions(&disk).unwrap_or_default();
    println!(
        "block: {name}: {} MiB, {} partitions",
        disk.size() >> 20,
        parts.len()
    );
    let mut disks = DISKS.lock();
    disks.push(disk);
    for (i, (start, sectors)) in parts.into_iter().take(15).enumerate() {
        disks.push(Arc::new(Disk {
            name: format!("{name}{sep}{}", i + 1),
            rdev: (major, index as u32 * 16 + i as u32 + 1),
            dev: dev.clone(),
            start,
            sectors,
        }));
    }
}

pub fn all() -> Vec<Arc<Disk>> {
    DISKS.lock().clone()
}

/// The disk named `name` ("vda1" or "/dev/vda1").
pub fn find(name: &str) -> Option<Arc<Disk>> {
    let name = name.strip_prefix("/dev/").unwrap_or(name);
    DISKS.lock().iter().find(|d| d.name == name).cloned()
}

/// Partitions as (first sector, sector count), from the GPT or else the MBR.
// shortcut: no MBR extended (logical) partitions.
fn partitions(disk: &Disk) -> Result<Vec<(u64, u64)>, usize> {
    let mut mbr = [0u8; SECTOR];
    disk.read(0, &mut mbr)?;
    if mbr[510..] != [0x55, 0xAA] {
        return Ok(Vec::new());
    }
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let entries = || (0..4).map(|i| &mbr[446 + 16 * i..462 + 16 * i]);
    if entries().any(|e| e[4] == 0xEE) {
        let mut h = [0u8; SECTOR];
        disk.read(SECTOR as u64, &mut h)?;
        if &h[..8] != b"EFI PART" {
            return Ok(Vec::new());
        }
        let (lba, count, size) = (u64_at(&h, 72), u32_at(&h, 80), u32_at(&h, 84) as usize);
        if !(128..=4096).contains(&size) || count > 1024 {
            return Err(EIO);
        }
        let mut table = vec![0u8; count as usize * size];
        disk.read(lba * SECTOR as u64, &mut table)?;
        return Ok(table
            .chunks_exact(size)
            .filter(|e| e[..16].iter().any(|&b| b != 0))
            .map(|e| (u64_at(e, 32), u64_at(e, 40) + 1 - u64_at(e, 32)))
            .filter(|&(start, n)| n > 0 && start + n <= disk.sectors)
            .collect());
    }
    Ok(entries()
        .filter(|e| e[4] != 0 && !matches!(e[4], 0x05 | 0x0F | 0x85))
        .map(|e| (u32_at(e, 8) as u64, u32_at(e, 12) as u64))
        .filter(|&(start, n)| n > 0 && start + n <= disk.sectors)
        .collect())
}

/// Filesystem metadata blocks (superblocks, bitmaps, inode tables, directories), kept in
/// RAM and written back on `sync`. File data bypasses it, through the page cache.
pub struct Buffers {
    pub disk: Arc<Disk>,
    pub block_size: usize,
    map: Lock<BTreeMap<u64, Buf>>,
}

struct Buf {
    data: Vec<u8>,
    dirty: bool,
}

/// Clean buffers kept per filesystem before older ones are dropped.
const MAX_BUFFERS: usize = 1024;

impl Buffers {
    pub fn new(disk: Arc<Disk>, block_size: usize) -> Buffers {
        Buffers {
            disk,
            block_size,
            map: Lock::new(BTreeMap::new()),
        }
    }

    fn load<'a>(&self, map: &'a mut BTreeMap<u64, Buf>, block: u64) -> Result<&'a mut Buf, usize> {
        if !map.contains_key(&block) {
            if map.len() >= MAX_BUFFERS {
                // shortcut: drops clean buffers in block order, not least recently used.
                let clean: Vec<u64> = map
                    .iter()
                    .filter(|b| !b.1.dirty)
                    .map(|b| *b.0)
                    .take(MAX_BUFFERS / 4)
                    .collect();
                for b in clean {
                    map.remove(&b);
                }
            }
            let mut data = vec![0; self.block_size];
            self.disk.read(block * self.block_size as u64, &mut data)?;
            map.insert(block, Buf { data, dirty: false });
        }
        Ok(map.get_mut(&block).unwrap())
    }

    /// Runs `f` on block `block`'s contents.
    pub fn read<R>(&self, block: u64, f: impl FnOnce(&[u8]) -> R) -> Result<R, usize> {
        let mut map = self.map.lock();
        Ok(f(&self.load(&mut map, block)?.data))
    }

    /// Runs `f` on block `block`'s contents to change them.
    pub fn modify<R>(&self, block: u64, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, usize> {
        let mut map = self.map.lock();
        let buf = self.load(&mut map, block)?;
        buf.dirty = true;
        Ok(f(&mut buf.data))
    }

    /// A newly allocated block: zeroed without reading it.
    pub fn zero(&self, block: u64) {
        let data = vec![0; self.block_size];
        self.map.lock().insert(block, Buf { data, dirty: true });
    }

    /// A freed block: its buffer is dropped, so it can't overwrite the block's next use.
    pub fn forget(&self, block: u64) {
        self.map.lock().remove(&block);
    }

    /// Writes every changed block back.
    pub fn sync(&self) -> Result<(), usize> {
        let mut map = self.map.lock();
        for (&block, buf) in map.iter_mut().filter(|b| b.1.dirty) {
            self.disk.write(block * self.block_size as u64, &buf.data)?;
            buf.dirty = false;
        }
        Ok(())
    }
}
