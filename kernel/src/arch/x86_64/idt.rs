use spin::LazyLock;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};

use super::{apic, gdt};

static IDT: LazyLock<InterruptDescriptorTable> = LazyLock::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    idt.breakpoint.set_handler_fn(breakpoint);
    idt.invalid_opcode.set_handler_fn(invalid_opcode);
    idt.general_protection_fault
        .set_handler_fn(general_protection);
    idt.page_fault.set_handler_fn(page_fault);
    unsafe {
        idt.double_fault
            .set_handler_fn(double_fault)
            .set_stack_index(gdt::DOUBLE_FAULT_IST);
    }
    // The legacy PIC is remapped here and fully masked, so only spurious IRQs can arrive.
    for vector in apic::PIC_BASE..apic::PIC_BASE + 16 {
        idt[vector].set_handler_fn(ignore);
    }
    idt[apic::TIMER_VECTOR].set_handler_fn(timer);
    idt[apic::SPURIOUS_VECTOR].set_handler_fn(ignore);
    idt
});

pub fn init() {
    IDT.load();
}

extern "x86-interrupt" fn breakpoint(frame: InterruptStackFrame) {
    println!("int3 at {:#x}", frame.instruction_pointer.as_u64());
}

extern "x86-interrupt" fn invalid_opcode(frame: InterruptStackFrame) {
    panic!("invalid opcode\n{frame:#?}");
}

extern "x86-interrupt" fn general_protection(frame: InterruptStackFrame, code: u64) {
    panic!("general protection fault (error {code:#x})\n{frame:#?}");
}

extern "x86-interrupt" fn page_fault(frame: InterruptStackFrame, code: PageFaultErrorCode) {
    panic!(
        "page fault at {:#x} ({code:?})\n{frame:#?}",
        Cr2::read_raw()
    );
}

extern "x86-interrupt" fn double_fault(frame: InterruptStackFrame, _code: u64) -> ! {
    panic!("double fault\n{frame:#?}");
}

extern "x86-interrupt" fn timer(_frame: InterruptStackFrame) {
    apic::tick(); // EOI first: the scheduler may switch away before this handler returns
    crate::sched::tick();
}

extern "x86-interrupt" fn ignore(_frame: InterruptStackFrame) {}
