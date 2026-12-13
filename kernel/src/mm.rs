//! Physical memory: a frame allocator over Limine's memory map, and the HHDM view of RAM.

use alloc::boxed::Box;
use core::sync::atomic::AtomicU16;
use core::sync::atomic::Ordering::SeqCst;

use spin::LazyLock;

use crate::sync::IrqMutex;
use limine::memmap::{Entry, MEMMAP_USABLE};
use limine::request::{HhdmRequest, MemmapRequest};

pub const PAGE_SIZE: u64 = 4096;

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM: HhdmRequest = HhdmRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP: MemmapRequest = MemmapRequest::new();

/// Where physical address `phys` is visible in the higher-half direct map.
pub fn phys_to_virt(phys: u64) -> u64 {
    HHDM.response().expect("bootloader gave no HHDM").offset + phys
}

fn regions() -> &'static [&'static Entry] {
    MEMMAP
        .response()
        .expect("bootloader gave no memory map")
        .entries()
}

pub fn usable_bytes() -> u64 {
    regions()
        .iter()
        .filter(|r| r.type_ == MEMMAP_USABLE)
        .map(|r| r.length)
        .sum()
}

/// Freed frames form a LIFO list linked through the frames themselves, so tracking costs no memory.
/// Untouched RAM is handed out by bumping through the memory map: boot cost is O(regions), not O(RAM).
// shortcut: 4 KiB frames only; add a buddy allocator when DMA or huge pages need contiguous frames.
struct Frames {
    free: Option<u64>,
    region: usize,
    next: u64,
    /// Frames handed out and not yet freed.
    used: u64,
}

static FRAMES: IrqMutex<Frames> = IrqMutex::new(Frames {
    free: None,
    region: 0,
    next: 0,
    used: 0,
});
const LIST_END: u64 = u64::MAX;

pub fn alloc_frame() -> Option<u64> {
    let mut f = FRAMES.lock();
    if let Some(frame) = f.free {
        let next = unsafe { *(phys_to_virt(frame) as *const u64) };
        f.free = (next != LIST_END).then_some(next);
        f.used += 1;
        return Some(frame);
    }
    let regions = regions();
    while let Some(r) = regions.get(f.region) {
        let start = f.next.max(r.base);
        if r.type_ == MEMMAP_USABLE && start + PAGE_SIZE <= r.base + r.length {
            f.next = start + PAGE_SIZE;
            f.used += 1;
            return Some(start);
        }
        f.region += 1;
    }
    None
}

/// # Safety
/// `frame` must come from [`alloc_frame`] and must not be used after this call.
pub unsafe fn free_frame(frame: u64) {
    let mut f = FRAMES.lock();
    unsafe { *(phys_to_virt(frame) as *mut u64) = f.free.unwrap_or(LIST_END) };
    f.free = Some(frame);
    f.used -= 1;
}

/// Bytes of RAM currently allocated (kernel heap, page tables, user memory).
pub fn used_bytes() -> u64 {
    FRAMES.lock().used * PAGE_SIZE
}

/// How many more address spaces than one map each frame (copy-on-write after fork, shared
/// memory), indexed by frame number: 0 for a frame with a single owner.
static SHARES: LazyLock<Box<[AtomicU16]>> = LazyLock::new(|| {
    let end = regions()
        .iter()
        .filter(|r| r.type_ == MEMMAP_USABLE)
        .map(|r| r.base + r.length)
        .max()
        .unwrap_or(0);
    (0..end / PAGE_SIZE).map(|_| AtomicU16::new(0)).collect()
});

/// A page of zeros, mapped read-only wherever anonymous memory is read before it is written.
static ZERO: LazyLock<u64> = LazyLock::new(|| {
    let frame = alloc_frame().expect("out of memory");
    unsafe { core::ptr::write_bytes(phys_to_virt(frame) as *mut u8, 0, PAGE_SIZE as usize) };
    frame
});

pub fn zero_frame() -> u64 {
    *ZERO
}

fn shares(frame: u64) -> &'static AtomicU16 {
    &SHARES[(frame / PAGE_SIZE) as usize]
}

/// One more address space maps user page `frame`; false if too many already do.
pub fn share(frame: u64) -> bool {
    frame == zero_frame()
        || shares(frame)
            .try_update(SeqCst, SeqCst, |n| n.checked_add(1))
            .is_ok()
}

/// One address space stops mapping user page `frame`; the last one frees it.
pub fn release(frame: u64) {
    if frame != zero_frame()
        && shares(frame)
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_err()
    {
        unsafe { free_frame(frame) };
    }
}

/// Whether user page `frame` belongs to one address space only, so it may be written in place.
pub fn exclusive(frame: u64) -> bool {
    frame != zero_frame() && shares(frame).load(SeqCst) == 0
}
