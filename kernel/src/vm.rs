//! Address spaces: the areas a process has mapped (Linux's VMAs). Pages are filled in on
//! first touch by the page fault handler, and shared copy-on-write with forked children.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::arch::{self, Prot};
use crate::fs::{Bytes, Inode, Kind};
use crate::process::{MMAP_BASE, MMAP_END, PAGE, RW, page_up};
use crate::sync::ProcessMutex as Mutex;
use crate::{mm, sched};

/// A mapped range of user addresses with one protection.
#[derive(Clone)]
pub struct Area {
    pub end: usize,
    pub prot: Prot,
    /// MAP_SHARED: forked children share the pages instead of copying them on write.
    pub shared: bool,
    /// What the pages start out holding; zeros (anonymous memory) without it.
    pub file: Option<FileData>,
}

/// File contents backing an area: `data` from `offset` on at the area's start, up to user
/// address `end` (where an ELF segment's file part stops), and zeros after that.
#[derive(Clone)]
pub struct FileData {
    pub data: Source,
    pub offset: usize,
    pub end: usize,
}

/// A mapped file: a snapshot of an in-memory file, or a storage file, whose page cache
/// frames are mapped directly.
#[derive(Clone)]
pub enum Source {
    Bytes(Bytes),
    Inode(Arc<Inode>),
}

impl Source {
    /// The contents of regular file `node`.
    pub fn of(node: &Arc<Inode>) -> Option<Source> {
        match &node.kind {
            Kind::Disk(_) if node.is_regular() => Some(Source::Inode(node.clone())),
            _ => node.contents().map(Source::Bytes),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Source::Bytes(b) => b.len(),
            Source::Inode(n) => n.size(),
        }
    }

    /// Reads at `offset`; returns how much there was.
    pub fn read(&self, buf: &mut [u8], offset: usize) -> Result<usize, usize> {
        match self {
            Source::Bytes(b) => {
                let src = b.get(offset..).unwrap_or(&[]);
                let n = src.len().min(buf.len());
                buf[..n].copy_from_slice(&src[..n]);
                Ok(n)
            }
            Source::Inode(n) => n.read_at(buf, offset),
        }
    }
}

/// An address space, shared by the threads of a process; freed with the last reference.
pub struct Mm {
    /// Page table root.
    pub root: u64,
    /// Held while the areas or page tables change. Never held while touching user memory
    /// (a page fault takes it) or while taking a process lock.
    pub vm: Mutex<Vm>,
}

pub struct Vm {
    root: u64,
    /// Keyed by start address; they never overlap.
    pub areas: BTreeMap<usize, Area>,
    pub brk_start: usize,
    pub brk: usize,
    /// Where mmap starts looking for free space.
    pub mmap_next: usize,
}

pub enum Fault {
    /// Not mapped, or the access isn't allowed: SIGSEGV.
    Bad,
    NoMemory,
}

impl Drop for Mm {
    fn drop(&mut self) {
        arch::free_address_space(self.root);
    }
}

impl Mm {
    pub fn new() -> Option<Arc<Mm>> {
        let root = arch::new_address_space()?;
        Some(Mm::with(root, BTreeMap::new(), 0, 0, MMAP_BASE))
    }

    fn with(
        root: u64,
        areas: BTreeMap<usize, Area>,
        brk_start: usize,
        brk: usize,
        mmap_next: usize,
    ) -> Arc<Mm> {
        let vm = Vm {
            root,
            areas,
            brk_start,
            brk,
            mmap_next,
        };
        Arc::new(Mm {
            root,
            vm: Mutex::new(vm),
        })
    }

    /// The child's copy at fork: the same areas, with pages shared copy-on-write, or truly
    /// shared in MAP_SHARED areas.
    pub fn fork(&self) -> Option<Arc<Mm>> {
        let vm = self.vm.lock();
        let root = arch::fork_address_space(self.root, &mut |virt, frame| {
            let shared = vm.find(virt).is_some_and(|(_, a)| a.shared);
            mm::share(frame).then_some(shared)
        });
        arch::flush_tlb(self.root); // our writable pages turned read-only, even on failure
        let areas = vm.areas.clone();
        Some(Mm::with(root?, areas, vm.brk_start, vm.brk, vm.mmap_next))
    }

    pub fn fault(&self, addr: usize, write: bool, exec: bool) -> Result<(), Fault> {
        self.vm.lock().fault(addr, write, exec)
    }

    /// Writes `data` at user address `addr` as the program would, faulting pages in; for
    /// memory of a process that isn't running yet (exec's stack, a fork child's tid).
    pub fn poke(&self, addr: usize, data: &[u8]) -> Result<(), Fault> {
        let vm = self.vm.lock();
        let mut done = 0;
        while done < data.len() {
            let at = addr + done;
            vm.fault(at, true, false)?;
            let (frame, _) = arch::pte(self.root, at).ok_or(Fault::Bad)?;
            let n = (PAGE - at % PAGE).min(data.len() - done);
            let dst = (mm::phys_to_virt(frame) as usize + at % PAGE) as *mut u8;
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), dst, n) };
            done += n;
        }
        Ok(())
    }
}

/// Page fault at user address `addr` in the current address space (a `write`, or an
/// instruction fetch if `exec`).
pub fn handle_fault(addr: usize, write: bool, exec: bool) -> Result<(), Fault> {
    sched::current_mm()
        .ok_or(Fault::Bad)?
        .fault(addr, write, exec)
}

/// x86 can't map a page writable or executable but unreadable.
fn readable(p: Prot) -> bool {
    p.read || p.write || p.exec
}

impl Vm {
    /// The area holding `addr`, with its start.
    pub fn find(&self, addr: usize) -> Option<(usize, &Area)> {
        let (&start, area) = self.areas.range(..=addr).next_back()?;
        (addr < area.end).then_some((start, area))
    }

    /// Fills in the page on first touch, or copies a shared one on the first write.
    fn fault(&self, addr: usize, write: bool, exec: bool) -> Result<(), Fault> {
        let (start, area) = self.find(addr).ok_or(Fault::Bad)?;
        let p = area.prot;
        if !readable(p) || (write && !p.write) || (exec && !p.exec) {
            return Err(Fault::Bad);
        }
        let (root, page) = (self.root, addr & !(PAGE - 1));
        match arch::pte(root, page) {
            // Reads see zeros, with no memory spent until the first write.
            None if !write && !area.shared && area.file.is_none() => {
                let read_only = Prot { write: false, ..p };
                arch::map_user(root, page, mm::zero_frame(), read_only).map_err(|_| Fault::NoMemory)
            }
            None => self.fill_in(area, start, page),
            Some((frame, false)) if write => {
                if area.shared || mm::exclusive(frame) {
                    arch::protect_user(root, page, p); // no one else has it: write in place
                    return Ok(());
                }
                let copy = mm::alloc_frame().ok_or(Fault::NoMemory)?;
                let (src, dst) = (mm::phys_to_virt(frame), mm::phys_to_virt(copy));
                unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, PAGE) };
                // Can't fail for lack of page tables: the page was mapped.
                let _ = arch::set_page(root, page, copy, p);
                mm::release(frame);
                arch::flush_tlb(root); // other threads may still see the old page
                Ok(())
            }
            Some(_) => Ok(()), // another thread got here first
        }
    }

    /// Maps not-present `page` of `area` (which starts at `start`) to a new frame holding its
    /// initial contents: file data, then zeros.
    fn fill_in(&self, area: &Area, start: usize, page: usize) -> Result<(), Fault> {
        let at = area
            .file
            .as_ref()
            .map(|f| f.offset.saturating_add(page - start));
        // A whole page of a storage file: map its page cache frame (copy-on-write if private).
        if let (Some(f), Some(at)) = (&area.file, at)
            && let Source::Inode(node) = &f.data
            && at % PAGE == 0
            && page + PAGE <= f.end
        {
            let index = (at / PAGE) as u64;
            let frame = node.page_frame(index).map_err(|_| Fault::Bad)?;
            if mm::share(frame) {
                let prot = match area.shared {
                    true => area.prot,
                    false => Prot {
                        write: false,
                        ..area.prot
                    },
                };
                if area.shared && area.prot.write {
                    node.shared_write(index);
                }
                return arch::map_user(self.root, page, frame, prot).map_err(|_| {
                    mm::release(frame);
                    Fault::NoMemory
                });
            }
        }
        let frame = mm::alloc_frame().ok_or(Fault::NoMemory)?;
        let dst = mm::phys_to_virt(frame) as *mut u8;
        unsafe { core::ptr::write_bytes(dst, 0, PAGE) };
        if let (Some(f), Some(at)) = (&area.file, at) {
            let n = f.end.saturating_sub(page).min(PAGE);
            let buf = unsafe { core::slice::from_raw_parts_mut(dst, n) };
            if f.data.read(buf, at).is_err() {
                unsafe { mm::free_frame(frame) };
                return Err(Fault::Bad);
            }
        }
        arch::map_user(self.root, page, frame, area.prot).map_err(|_| {
            unsafe { mm::free_frame(frame) };
            Fault::NoMemory
        })
    }

    /// Fills in every page of `[start, end)` now.
    pub fn populate(&self, start: usize, end: usize) -> Result<(), Fault> {
        (start..end)
            .step_by(PAGE)
            .try_for_each(|page| self.fault(page, false, false))
    }

    /// Whether `[start, end)` is all mapped, and writable if `write`.
    pub fn accessible(&self, start: usize, end: usize, write: bool) -> bool {
        self.covered(start, end, |a| {
            if write {
                a.prot.write
            } else {
                readable(a.prot)
            }
        })
    }

    fn covered(&self, start: usize, end: usize, ok: impl Fn(&Area) -> bool) -> bool {
        let mut at = start;
        while at < end {
            match self.find(at) {
                Some((_, a)) if ok(a) => at = a.end,
                _ => return false,
            }
        }
        true
    }

    /// Whether no area overlaps `[start, end)`.
    pub fn is_free(&self, start: usize, end: usize) -> bool {
        let last = self.areas.range(..end).next_back();
        last.is_none_or(|(_, a)| a.end <= start)
    }

    /// The first free `len` bytes from `from` up, below the stack.
    pub fn gap(&self, from: usize, len: usize) -> Option<usize> {
        let mut at = from;
        loop {
            let end = at.checked_add(len).filter(|&e| e <= MMAP_END)?;
            match self.areas.range(..end).next_back() {
                Some((_, a)) if a.end > at => at = a.end,
                _ => return Some(at),
            }
        }
    }

    /// Maps `area` at `start`, replacing whatever was mapped there.
    pub fn insert(&mut self, start: usize, area: Area) {
        let end = area.end;
        self.unmap(start, end);
        self.areas.insert(start, area);
        self.merge(start, end);
    }

    /// Unmaps `[start, end)`; holes are fine.
    pub fn unmap(&mut self, start: usize, end: usize) {
        self.split(start);
        self.split(end);
        let inside: Vec<usize> = self.areas.range(start..end).map(|(&s, _)| s).collect();
        for s in inside {
            self.areas.remove(&s);
        }
        self.clear(start, end);
    }

    /// Drops the pages in `[start, end)`; touched again, they are filled in afresh.
    fn clear(&self, start: usize, end: usize) {
        let frames = arch::unmap_range(self.root, start, end);
        if !frames.is_empty() {
            arch::flush_tlb(self.root); // another thread's CPU may still reach the frames
        }
        for frame in frames {
            mm::release(frame);
        }
    }

    /// mprotect. False, changing nothing, unless all of `[start, end)` is mapped.
    pub fn protect(&mut self, start: usize, end: usize, prot: Prot) -> bool {
        if !self.covered(start, end, |_| true) {
            return false;
        }
        self.split(start);
        self.split(end);
        let read_only = Prot {
            write: false,
            ..prot
        };
        for (&s, a) in self.areas.range_mut(start..end) {
            a.prot = prot;
            let shared = a.shared;
            // Pages another address space still maps stay read-only, for copy-on-write.
            arch::protect_range(self.root, s, a.end, &|frame| {
                if shared || mm::exclusive(frame) {
                    prot
                } else {
                    read_only
                }
            });
        }
        arch::flush_tlb(self.root);
        self.merge(start, end);
        true
    }

    /// madvise(MADV_DONTNEED): private pages in `[start, end)` start over as zeros (or file
    /// data). Shared ones are kept: their contents live on in the other mappings.
    pub fn discard(&self, start: usize, end: usize) {
        for (&s, a) in self.areas.range(..end) {
            if a.end > start && !a.shared {
                self.clear(s.max(start), a.end.min(end));
            }
        }
    }

    /// brk: moves the end of the heap; returns the new end, or the old one if it can't move.
    pub fn brk(&mut self, addr: usize) -> usize {
        if addr < self.brk_start || addr > MMAP_BASE {
            return self.brk;
        }
        let (old, new) = (page_up(self.brk), page_up(addr));
        if new > old {
            if !self.is_free(old, new) {
                return self.brk;
            }
            let heap = Area {
                end: new,
                prot: RW,
                shared: false,
                file: None,
            };
            self.insert(old, heap);
        } else if new < old {
            self.unmap(new, old);
        }
        self.brk = addr;
        addr
    }

    /// Splits the area holding `at` in two there, unless it starts there.
    fn split(&mut self, at: usize) {
        let Some((start, mut right)) = self.find(at).map(|(s, a)| (s, a.clone())) else {
            return;
        };
        if start == at {
            return;
        }
        if let Some(f) = &mut right.file {
            f.offset = f.offset.saturating_add(at - start);
        }
        self.areas.get_mut(&start).unwrap().end = at;
        self.areas.insert(at, right);
    }

    /// Joins alike neighbouring anonymous areas around `[from, to]`; mprotect and brk would
    /// otherwise leave a trail of small ones.
    fn merge(&mut self, from: usize, to: usize) {
        let lo = self
            .areas
            .range(..from)
            .next_back()
            .map_or(from, |(&s, _)| s);
        let starts: Vec<usize> = self.areas.range(lo..=to).map(|(&s, _)| s).collect();
        let mut left: Option<usize> = None;
        for s in starts {
            if let Some(l) = left {
                let (a, b) = (&self.areas[&l], &self.areas[&s]);
                let alike = a.file.is_none()
                    && b.file.is_none()
                    && (a.prot, a.shared) == (b.prot, b.shared);
                if a.end == s && alike {
                    let end = b.end;
                    self.areas.remove(&s);
                    self.areas.get_mut(&l).unwrap().end = end;
                    continue;
                }
            }
            left = Some(s);
        }
    }
}
