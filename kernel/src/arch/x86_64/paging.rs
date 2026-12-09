use spin::LazyLock;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

use crate::mm;
use crate::sync::IrqMutex;

/// Limine's page tables, edited in place through the HHDM.
static MAPPER: LazyLock<IrqMutex<OffsetPageTable<'static>>> = LazyLock::new(|| {
    let pml4 = mm::phys_to_virt(Cr3::read().0.start_address().as_u64()) as *mut PageTable;
    IrqMutex::new(unsafe { OffsetPageTable::new(&mut *pml4, VirtAddr::new(mm::phys_to_virt(0))) })
});

struct Frames;

unsafe impl FrameAllocator<Size4KiB> for Frames {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        mm::alloc_frame().map(|f| PhysFrame::containing_address(PhysAddr::new(f)))
    }
}

pub fn map(virt: usize, phys: u64, flags: PageTableFlags) -> Result<(), &'static str> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let flush = unsafe {
        MAPPER
            .lock()
            .map_to(page, frame, flags | PageTableFlags::PRESENT, &mut Frames)
    }
    .map_err(|_| "page mapping failed")?;
    flush.flush();
    Ok(())
}
