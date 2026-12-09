mod apic;
mod gdt;
mod idt;
mod paging;

use core::arch::{asm, naked_asm};
use core::sync::atomic::Ordering;

use limine::request::TscFrequencyRequest;
use x86_64::instructions::interrupts;
use x86_64::registers::model_specific::{Efer, EferFlags};
use x86_64::structures::paging::PageTableFlags as Flags;

/// Kernel virtual layout. Limine places the HHDM (0xffff_8000_0000_0000 with 4-level paging)
/// and the kernel image (top 2 GiB); these ranges sit above any HHDM under 64 TiB of RAM.
pub const HEAP_BASE: usize = 0xffff_c000_0000_0000;
const MMIO_BASE: usize = 0xffff_d000_0000_0000;

#[used]
#[unsafe(link_section = ".limine_requests")]
static TSC_FREQ: TscFrequencyRequest = TscFrequencyRequest::new();

const COM1: u16 = 0x3F8;

unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags))
    }
}

unsafe fn inb(port: u16) -> u8 {
    let val;
    unsafe {
        asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags))
    }
    val
}

/// Serial console, CPU tables and exception handlers: enough to report any early fault.
pub fn early_init() {
    // COM1 at 115200 8N1, FIFO on, UART interrupts off.
    unsafe {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80); // DLAB on: next two writes set the divisor
        outb(COM1, 0x01); // divisor 1 = 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1, DLAB off
        outb(COM1 + 2, 0xC7); // enable + clear FIFOs
        outb(COM1 + 4, 0x03); // DTR + RTS
    }
    gdt::init();
    idt::init();
    // Needed for NO_EXECUTE mappings; every x86_64 CPU supports it.
    unsafe { Efer::update(|f| f.insert(EferFlags::NO_EXECUTE_ENABLE)) };
}

/// Needs the frame allocator: maps the local APIC, starts the timer, enables interrupts.
pub fn init() {
    apic::init(tsc_hz());
    interrupts::enable();
}

/// Disables interrupts; returns whether they were enabled.
pub fn irq_save() -> bool {
    let on = interrupts::are_enabled();
    interrupts::disable();
    on
}

pub fn irq_restore(on: bool) {
    if on {
        interrupts::enable();
    }
}

/// Saves callee-saved registers on the current stack, stores its rsp in `*old`,
/// then switches to the stack at `new` and returns into whatever it saved.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context(old: *mut usize, new: usize) {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, rsi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    )
}

/// Lays out a new thread's stack so `switch_context` returns into `thread_trampoline`
/// with `arg` in r12. Returns the initial stack pointer.
pub fn init_thread_stack(top: usize, arg: usize) -> usize {
    let top = top & !0xF;
    // Popped by switch_context: r15, r14, r13, r12, rbx, rbp, then the return address.
    // Leaves rsp 16-byte aligned at the trampoline, as the SysV ABI expects before a call.
    let frame = (top - 7 * 8) as *mut [usize; 7];
    let trampoline = thread_trampoline as *const () as usize;
    unsafe { frame.write([0, 0, 0, arg, 0, 0, trampoline]) };
    frame as usize
}

#[unsafe(naked)]
unsafe extern "C" fn thread_trampoline() -> ! {
    naked_asm!("mov rdi, r12", "call {start}", "ud2", start = sym crate::sched::thread_start)
}

pub fn putc(byte: u8) {
    unsafe {
        // No UART present reads 0xFF, so this never spins forever on boards without COM1.
        while inb(COM1 + 5) & 0x20 == 0 {}
        outb(COM1, byte);
    }
}

pub fn halt() -> ! {
    loop {
        unsafe { asm!("cli; hlt", options(nomem, nostack)) }
    }
}

pub fn wait_for_interrupt() {
    x86_64::instructions::hlt();
}

/// Maps one 4 KiB kernel data page (writable, non-executable).
pub fn map_page(virt: usize, phys: u64) -> Result<(), &'static str> {
    paging::map(virt, phys, Flags::WRITABLE | Flags::NO_EXECUTE)
}

/// Timer ticks since `init()`, at `apic::HZ`.
#[cfg_attr(not(debug_assertions), allow(dead_code))] // only the selftest reads it until sleep lands
pub fn ticks() -> u64 {
    apic::TICKS.load(Ordering::Relaxed)
}

fn tsc_hz() -> u64 {
    TSC_FREQ
        .response()
        .expect("bootloader gave no TSC frequency")
        .frequency
}

fn rdtsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Microseconds since CPU reset.
pub fn now_us() -> u64 {
    (rdtsc() as u128 * 1_000_000 / tsc_hz() as u128) as u64
}
