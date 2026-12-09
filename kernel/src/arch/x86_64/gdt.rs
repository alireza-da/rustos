use spin::LazyLock;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

pub const DOUBLE_FAULT_IST: u16 = 0;
const DF_STACK_SIZE: usize = 16 * 1024;
static mut DF_STACK: [u8; DF_STACK_SIZE] = [0; DF_STACK_SIZE];

static TSS: LazyLock<TaskStateSegment> = LazyLock::new(|| {
    let mut tss = TaskStateSegment::new();
    // Own stack for double faults, so a kernel stack overflow gets reported instead of triple-faulting.
    tss.interrupt_stack_table[DOUBLE_FAULT_IST as usize] =
        VirtAddr::from_ptr(&raw const DF_STACK) + DF_STACK_SIZE as u64;
    tss
});

static GDT: LazyLock<(GlobalDescriptorTable, [SegmentSelector; 3])> = LazyLock::new(|| {
    let mut gdt = GlobalDescriptorTable::new();
    let code = gdt.append(Descriptor::kernel_code_segment());
    let data = gdt.append(Descriptor::kernel_data_segment());
    let tss = gdt.append(Descriptor::tss_segment(&TSS));
    (gdt, [code, data, tss])
});

/// Replaces Limine's GDT with ours, which adds the TSS.
pub fn init() {
    let (gdt, [code, data, tss]) = &*GDT;
    gdt.load();
    unsafe {
        CS::set_reg(*code);
        SS::set_reg(*data);
        DS::set_reg(*data);
        ES::set_reg(*data);
        load_tss(*tss);
    }
}
