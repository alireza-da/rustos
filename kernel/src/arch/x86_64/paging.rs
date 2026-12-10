use spin::LazyLock;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::mapper::TranslateResult;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags as F, PhysFrame,
    Size4KiB, Translate,
};
use x86_64::{PhysAddr, VirtAddr};

use crate::mm;
use crate::sync::IrqMutex;

/// Limine's top-level table: the kernel's own, and the template for every address space.
static KERNEL_ROOT: LazyLock<u64> = LazyLock::new(|| Cr3::read().0.start_address().as_u64());

/// Kernel mappings, edited in place through the HHDM.
static MAPPER: LazyLock<IrqMutex<OffsetPageTable<'static>>> =
    LazyLock::new(|| IrqMutex::new(table(*KERNEL_ROOT)));

fn table(root: u64) -> OffsetPageTable<'static> {
    let pml4 = mm::phys_to_virt(root) as *mut PageTable;
    unsafe { OffsetPageTable::new(&mut *pml4, VirtAddr::new(mm::phys_to_virt(0))) }
}

struct Frames;

unsafe impl FrameAllocator<Size4KiB> for Frames {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        mm::alloc_frame().map(|f| PhysFrame::containing_address(PhysAddr::new(f)))
    }
}

/// Address spaces copy the kernel's top-level entries once, so every kernel region must have
/// its top-level entry before the first process exists; later kernel mappings then land in
/// tables all address spaces share.
pub fn init() {
    let mut mapper = MAPPER.lock();
    let pml4 = mapper.level_4_table_mut();
    for region in [super::HEAP_BASE, super::MMIO_BASE] {
        let entry = &mut pml4[VirtAddr::new(region as u64).p4_index()];
        if entry.is_unused() {
            let frame = mm::alloc_frame().expect("out of memory");
            unsafe {
                core::ptr::write_bytes(
                    mm::phys_to_virt(frame) as *mut u8,
                    0,
                    mm::PAGE_SIZE as usize,
                )
            };
            entry.set_addr(PhysAddr::new(frame), F::PRESENT | F::WRITABLE);
        }
    }
}

pub fn map(virt: usize, phys: u64, flags: F) -> Result<(), &'static str> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let flush = unsafe {
        MAPPER
            .lock()
            .map_to(page, frame, flags | F::PRESENT, &mut Frames)
    }
    .map_err(|_| "page mapping failed")?;
    flush.flush();
    Ok(())
}

/// New address space: empty user half, kernel half shared with every other one.
pub fn new_address_space() -> Option<u64> {
    let kernel = MAPPER.lock(); // the kernel half must not change while it is copied
    let frame = mm::alloc_frame()?;
    let new = unsafe { &mut *(mm::phys_to_virt(frame) as *mut PageTable) };
    new.zero();
    for i in 256..512 {
        new[i] = kernel.level_4_table()[i].clone();
    }
    Some(frame)
}

pub fn map_user(
    root: u64,
    virt: usize,
    phys: u64,
    writable: bool,
    exec: bool,
) -> Result<(), &'static str> {
    let mut flags = F::PRESENT | F::USER_ACCESSIBLE;
    if writable {
        flags |= F::WRITABLE;
    }
    if !exec {
        flags |= F::NO_EXECUTE;
    }
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let parents = F::PRESENT | F::WRITABLE | F::USER_ACCESSIBLE; // leaf flags decide access
    let flush =
        unsafe { table(root).map_to_with_table_flags(page, frame, flags, parents, &mut Frames) }
            .map_err(|_| "page mapping failed")?;
    flush.flush();
    Ok(())
}

/// Physical page and writability of user page `virt` (must be below `USER_END`).
pub fn user_page(root: u64, virt: usize) -> Option<(u64, bool)> {
    match table(root).translate(VirtAddr::new(virt as u64)) {
        TranslateResult::Mapped { frame, flags, .. } if flags.contains(F::USER_ACCESSIBLE) => {
            Some((frame.start_address().as_u64(), flags.contains(F::WRITABLE)))
        }
        _ => None,
    }
}

pub fn current_root() -> u64 {
    Cr3::read().0.start_address().as_u64()
}

pub fn switch_root(root: u64) {
    if current_root() != root {
        let frame = PhysFrame::containing_address(PhysAddr::new(root));
        unsafe { Cr3::write(frame, Cr3Flags::empty()) };
    }
}
