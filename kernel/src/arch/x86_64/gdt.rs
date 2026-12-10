use spin::LazyLock;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

pub const DOUBLE_FAULT_IST: u16 = 0;
const DF_STACK_SIZE: usize = 16 * 1024;
static mut DF_STACK: [u8; DF_STACK_SIZE] = [0; DF_STACK_SIZE];

/// Mutable because the ring-0 stack pointer changes on every context switch.
static mut TSS: TaskStateSegment = TaskStateSegment::new();

/// Order matters: SYSRET requires user data right before user code (see `syscall::init`).
pub struct Selectors {
    pub kernel_code: SegmentSelector,
    pub kernel_data: SegmentSelector,
    pub user_data: SegmentSelector,
    pub user_code: SegmentSelector,
    tss: SegmentSelector,
}
pub const USER_DATA: u16 = 0x18 | 3;
pub const USER_CODE: u16 = 0x20 | 3;

pub static GDT: LazyLock<(GlobalDescriptorTable, Selectors)> = LazyLock::new(|| {
    let mut gdt = GlobalDescriptorTable::new();
    let s = Selectors {
        kernel_code: gdt.append(Descriptor::kernel_code_segment()),
        kernel_data: gdt.append(Descriptor::kernel_data_segment()),
        user_data: gdt.append(Descriptor::user_data_segment()),
        user_code: gdt.append(Descriptor::user_code_segment()),
        tss: gdt.append(unsafe { Descriptor::tss_segment_unchecked(&raw const TSS) }),
    };
    assert_eq!((s.user_data.0, s.user_code.0), (USER_DATA, USER_CODE));
    (gdt, s)
});

/// Replaces Limine's GDT with ours, which adds user segments and the TSS.
pub fn init() {
    // Own stack for double faults, so a kernel stack overflow gets reported instead of triple-faulting.
    let df_top = VirtAddr::from_ptr(&raw const DF_STACK) + DF_STACK_SIZE as u64;
    unsafe { TSS.interrupt_stack_table[DOUBLE_FAULT_IST as usize] = df_top };
    let (gdt, s) = &*GDT;
    gdt.load();
    unsafe {
        CS::set_reg(s.kernel_code);
        SS::set_reg(s.kernel_data);
        DS::set_reg(s.kernel_data);
        ES::set_reg(s.kernel_data);
        load_tss(s.tss);
    }
}

/// Stack the CPU switches to when an interrupt arrives in user mode.
pub fn set_kernel_stack(top: usize) {
    unsafe { TSS.privilege_stack_table[0] = VirtAddr::new(top as u64) };
}
