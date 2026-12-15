use spin::LazyLock;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::{PrivilegeLevel, VirtAddr};

use super::{apic, gdt};
use crate::signal::{SIGFPE, SIGILL, SIGKILL, SIGSEGV};
use x86_64::registers::rflags::RFlags;

static IDT: LazyLock<InterruptDescriptorTable> = LazyLock::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    idt.divide_error.set_handler_fn(divide_error);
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
    idt[apic::DEVICE_VECTOR].set_handler_fn(device);
    idt[apic::INTX_VECTOR].set_handler_fn(device);
    idt[apic::HALT_VECTOR].set_handler_fn(halt);
    idt[apic::FLUSH_VECTOR].set_handler_fn(flush_tlb);
    idt[apic::SPURIOUS_VECTOR].set_handler_fn(ignore);
    idt
});

pub fn init() {
    IDT.load();
}

extern "x86-interrupt" fn breakpoint(frame: InterruptStackFrame) {
    let user = enter(&frame);
    println!("int3 at {:#x}", frame.instruction_pointer.as_u64());
    leave(user);
}

fn from_user(frame: &InterruptStackFrame) -> bool {
    frame.code_segment.rpl() == PrivilegeLevel::Ring3
}

/// Every handler starts with this: from user mode, GS still holds the program's value, so
/// swap in this CPU's (see `cpu`). Returns whether it did, for `leave`.
fn enter(frame: &InterruptStackFrame) -> bool {
    let user = from_user(frame);
    if user {
        unsafe { core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags)) };
    }
    user
}

/// Every handler that returns ends with this, undoing `enter`.
fn leave(user: bool) {
    if user {
        unsafe { core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags)) };
    }
}

/// A fault in user mode kills that process with `sig`, never the kernel.
fn kill_if_user(frame: &InterruptStackFrame, sig: usize, what: core::fmt::Arguments) {
    if from_user(frame) {
        let rip = frame.instruction_pointer.as_u64();
        crate::signal::fatal(sig, format_args!("{what} at rip {rip:#x}"));
    }
}

extern "x86-interrupt" fn divide_error(frame: InterruptStackFrame) {
    enter(&frame);
    kill_if_user(&frame, SIGFPE, format_args!("divide error"));
    panic!("divide error\n{frame:#?}");
}

extern "x86-interrupt" fn invalid_opcode(frame: InterruptStackFrame) {
    enter(&frame);
    kill_if_user(&frame, SIGILL, format_args!("invalid opcode"));
    panic!("invalid opcode\n{frame:#?}");
}

extern "x86-interrupt" fn general_protection(frame: InterruptStackFrame, code: u64) {
    enter(&frame);
    kill_if_user(&frame, SIGSEGV, format_args!("general protection fault"));
    panic!("general protection fault (error {code:#x})\n{frame:#?}");
}

extern "x86-interrupt" fn page_fault(mut frame: InterruptStackFrame, code: PageFaultErrorCode) {
    let user = enter(&frame);
    let addr = Cr2::read_raw();
    // Demand paging and copy-on-write, unless the fault came from code running with
    // interrupts off: that can't wait for the address space lock.
    let irqs_were_on = frame.cpu_flags.contains(RFlags::INTERRUPT_FLAG);
    if addr < super::USER_END as u64 && irqs_were_on {
        x86_64::instructions::interrupts::enable();
        let write = code.contains(PageFaultErrorCode::CAUSED_BY_WRITE);
        let exec = code.contains(PageFaultErrorCode::INSTRUCTION_FETCH);
        let served = crate::vm::handle_fault(addr as usize, write, exec);
        if user && matches!(served, Err(crate::vm::Fault::NoMemory)) {
            crate::signal::fatal(SIGKILL, format_args!("out of memory, address {addr:#x}"));
        }
        x86_64::instructions::interrupts::disable(); // `leave` must not be interrupted
        if served.is_ok() {
            leave(user);
            return;
        }
    }
    if !user
        && addr < super::USER_END as u64
        && let Some(fixup) = super::user_copy_fixup(frame.instruction_pointer.as_u64())
    {
        unsafe {
            frame
                .as_mut()
                .update(|f| f.instruction_pointer = VirtAddr::new(fixup))
        };
        return;
    }
    kill_if_user(
        &frame,
        SIGSEGV,
        format_args!("segmentation fault, address {addr:#x}"),
    );
    panic!("page fault at {addr:#x} ({code:?})\n{frame:#?}");
}

extern "x86-interrupt" fn double_fault(frame: InterruptStackFrame, _code: u64) -> ! {
    panic!("double fault\n{frame:#?}");
}

extern "x86-interrupt" fn timer(frame: InterruptStackFrame) {
    let user = enter(&frame);
    apic::tick(); // EOI first: the scheduler may switch away before this handler returns
    if super::cpu::index() == 0 {
        crate::tty::poll_input();
    }
    crate::sched::tick();
    if user {
        crate::signal::on_user_tick();
    }
    leave(user);
}

extern "x86-interrupt" fn halt(_frame: InterruptStackFrame) {
    super::halt()
}

extern "x86-interrupt" fn flush_tlb(frame: InterruptStackFrame) {
    let user = enter(&frame);
    super::paging::answer_flush();
    apic::eoi();
    leave(user);
}

extern "x86-interrupt" fn device(frame: InterruptStackFrame) {
    let user = enter(&frame);
    crate::drivers::interrupt(); // first: it silences level-triggered devices before EOI
    apic::eoi();
    leave(user);
}

extern "x86-interrupt" fn ignore(_frame: InterruptStackFrame) {}
