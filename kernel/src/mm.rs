//! Physical memory: a frame allocator over Limine's memory map, and the HHDM view of RAM.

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
