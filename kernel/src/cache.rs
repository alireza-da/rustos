//! Page cache: the pages of files on storage filesystems, kept in RAM between reads and
//! written back on sync. Programs map these frames directly (mmap, exec), so a page of a
//! file exists once however many processes use it.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::fs::{Inode, Kind, Super};
use crate::mm;
use crate::sync::{IrqMutex, Lock};
use crate::syscall::errno::ENOMEM;

pub const PAGE: usize = mm::PAGE_SIZE as usize;

#[derive(Clone, Copy)]
struct Page {
    frame: u64,
    dirty: bool,
    /// Mapped writable by a MAP_SHARED mapping: written back while anyone maps it, as the
    /// page tables, not this cache, see those writes.
    shared_write: bool,
}

/// The cached pages of one file, by page index.
pub struct Pages {
    map: Lock<BTreeMap<u64, Page>>,
}

/// Files with cached pages, for reclaiming memory.
static CACHED: IrqMutex<Vec<Weak<Inode>>> = IrqMutex::new(Vec::new());

/// Pages in all caches. Past half of RAM, clean pages nobody maps are dropped.
static COUNT: AtomicU64 = AtomicU64::new(0);

impl Default for Pages {
    fn default() -> Self {
        Pages {
            map: Lock::new(BTreeMap::new()),
        }
    }
}

impl Pages {
    /// The frame holding page `index` of inode `ino`, read in on first use.
    pub fn frame(&self, node: &Arc<Inode>, sb: &Super, index: u64) -> Result<u64, usize> {
        let mut map = self.map.lock();
        if let Some(p) = map.get(&index) {
            return Ok(p.frame);
        }
        let frame = alloc()?;
        let buf =
            unsafe { core::slice::from_raw_parts_mut(mm::phys_to_virt(frame) as *mut u8, PAGE) };
        if let Err(e) = sb.driver.read_page(node.ino, index, buf) {
            unsafe { mm::free_frame(frame) };
            return Err(e);
        }
        if map.is_empty() {
            CACHED.lock().push(Arc::downgrade(node));
        }
        COUNT.fetch_add(1, Relaxed);
        map.insert(
            index,
            Page {
                frame,
                dirty: false,
                shared_write: false,
            },
        );
        Ok(frame)
    }

    /// Reads from `offset` of a file of `size` bytes.
    pub fn read(
        &self,
        node: &Arc<Inode>,
        sb: &Super,
        size: u64,
        buf: &mut [u8],
        offset: u64,
    ) -> Result<usize, usize> {
        let end = size.min(offset.saturating_add(buf.len() as u64));
        let mut at = offset;
        while at < end {
            let frame = self.frame(node, sb, at / PAGE as u64)?;
            let skip = (at % PAGE as u64) as usize;
            let n = (PAGE - skip).min((end - at) as usize);
            let src = (mm::phys_to_virt(frame) as usize + skip) as *const u8;
            let done = (at - offset) as usize;
            unsafe { core::ptr::copy_nonoverlapping(src, buf[done..].as_mut_ptr(), n) };
            at += n as u64;
        }
        Ok(end.saturating_sub(offset) as usize)
    }

    /// Writes `data` at `offset`; the pages are written back later.
    pub fn write(
        &self,
        node: &Arc<Inode>,
        sb: &Super,
        data: &[u8],
        offset: u64,
    ) -> Result<(), usize> {
        let mut done = 0;
        while done < data.len() {
            let at = offset + done as u64;
            let index = at / PAGE as u64;
            let frame = self.frame(node, sb, index)?;
            let skip = (at % PAGE as u64) as usize;
            let n = (PAGE - skip).min(data.len() - done);
            let dst = (mm::phys_to_virt(frame) as usize + skip) as *mut u8;
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), dst, n) };
            if let Some(p) = self.map.lock().get_mut(&index) {
                p.dirty = true;
            }
            done += n;
        }
        Ok(())
    }

    /// A MAP_SHARED mapping may write page `index` from now on.
    pub fn shared_write(&self, index: u64) {
        if let Some(p) = self.map.lock().get_mut(&index) {
            p.shared_write = true;
        }
    }

    /// Writes back the changed pages below `size`.
    pub fn flush(&self, ino: u64, sb: &Super, size: u64) -> Result<(), usize> {
        let mut map = self.map.lock();
        for (&index, p) in map.iter_mut() {
            let mapped = !mm::exclusive(p.frame);
            if !(p.dirty || p.shared_write && mapped) || index * PAGE as u64 >= size {
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(mm::phys_to_virt(p.frame) as *const u8, PAGE)
            };
            sb.driver.write_page(ino, index, buf)?;
            p.dirty = false;
            p.shared_write &= mapped;
        }
        Ok(())
    }

    /// Drops the pages past `size` and zeroes the part of the last one beyond it.
    pub fn truncate(&self, size: u64) {
        let mut map = self.map.lock();
        let keep = size.div_ceil(PAGE as u64);
        for (_, p) in map.split_off(&keep) {
            drop_page(p.frame);
        }
        if let Some(p) = map.get(&(size / PAGE as u64))
            && !size.is_multiple_of(PAGE as u64)
        {
            let tail = (size % PAGE as u64) as usize;
            let at = (mm::phys_to_virt(p.frame) as usize + tail) as *mut u8;
            unsafe { core::ptr::write_bytes(at, 0, PAGE - tail) };
        }
    }

    /// Drops every page (the file is gone or its filesystem unmounted).
    pub fn clear(&self) {
        for (_, p) in core::mem::take(&mut *self.map.lock()) {
            drop_page(p.frame);
        }
    }

    /// Drops clean pages nobody maps; returns how many.
    fn shrink(&self) -> usize {
        let Some(mut map) = self.map.try_lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, p| {
            let keep = p.dirty || p.shared_write || !mm::exclusive(p.frame);
            if !keep {
                drop_page(p.frame);
            }
            keep
        });
        before - map.len()
    }
}

/// A frame for the cache, first making room if the cache holds too much of RAM.
fn alloc() -> Result<u64, usize> {
    if COUNT.load(Relaxed) > mm::usable_bytes() / mm::PAGE_SIZE / 2 {
        reclaim();
    }
    if let Some(frame) = mm::alloc_frame() {
        return Ok(frame);
    }
    reclaim();
    mm::alloc_frame().ok_or(ENOMEM)
}

fn drop_page(frame: u64) {
    COUNT.fetch_sub(1, Relaxed);
    mm::release(frame);
}

/// Frees clean cached pages that no process maps.
// shortcut: no LRU; whole files are dropped in the order they were first cached.
pub fn reclaim() -> usize {
    let nodes: Vec<Arc<Inode>> = {
        let mut cached = CACHED.lock();
        cached.retain(|w| w.strong_count() > 0);
        cached.iter().filter_map(Weak::upgrade).collect()
    };
    let mut freed = 0;
    for node in nodes {
        if let Kind::Disk(d) = &node.kind {
            freed += d.pages.shrink();
        }
    }
    freed
}
