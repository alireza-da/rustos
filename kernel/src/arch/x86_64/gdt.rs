//! Per-CPU descriptor tables. Every CPU has its own GDT and TSS (the TSS holds that CPU's
//! kernel entry stack and double-fault stack); the selectors are the same on all of them.

use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;
use x86_64::{PrivilegeLevel, VirtAddr};

pub const DOUBLE_FAULT_IST: u16 = 0;
const DF_STACK_SIZE: usize = 16 * 1024;

/// Order matters: SYSRET requires user data right before user code (see `syscall::init`).
pub const KERNEL_CODE: SegmentSelector = SegmentSelector::new(1, PrivilegeLevel::Ring0);
pub const KERNEL_DATA: SegmentSelector = SegmentSelector::new(2, PrivilegeLevel::Ring0);
pub const USER_DATA: u16 = 0x18 | 3;
pub const USER_CODE: u16 = 0x20 | 3;
const TSS: SegmentSelector = SegmentSelector::new(5, PrivilegeLevel::Ring0);

pub struct Tables {
    gdt: GlobalDescriptorTable,
    pub tss: TaskStateSegment,
    df_stack: [u8; DF_STACK_SIZE],
}

impl Tables {
    pub const fn new() -> Self {
        Tables {
            gdt: GlobalDescriptorTable::new(),
            tss: TaskStateSegment::new(),
            df_stack: [0; DF_STACK_SIZE],
        }
    }
}

/// Builds and loads this CPU's GDT and TSS (replacing Limine's GDT).
pub fn load(t: &'static mut Tables) {
    t.tss = TaskStateSegment::new();
    // Own stack for double faults, so a kernel stack overflow gets reported instead of triple-faulting.
    let df_top = VirtAddr::from_ptr(t.df_stack.as_ptr()) + DF_STACK_SIZE as u64;
    t.tss.interrupt_stack_table[DOUBLE_FAULT_IST as usize] = df_top;
    t.gdt = GlobalDescriptorTable::new();
    let s = [
        t.gdt.append(Descriptor::kernel_code_segment()),
        t.gdt.append(Descriptor::kernel_data_segment()),
        t.gdt.append(Descriptor::user_data_segment()),
        t.gdt.append(Descriptor::user_code_segment()),
        t.gdt
            .append(unsafe { Descriptor::tss_segment_unchecked(&raw const t.tss) }),
    ];
    assert_eq!(
        s.map(|s| s.0),
        [KERNEL_CODE.0, KERNEL_DATA.0, USER_DATA, USER_CODE, TSS.0]
    );
    unsafe {
        t.gdt.load_unsafe();
        CS::set_reg(KERNEL_CODE);
        SS::set_reg(KERNEL_DATA);
        DS::set_reg(KERNEL_DATA);
        ES::set_reg(KERNEL_DATA);
        load_tss(TSS);
    }
}
