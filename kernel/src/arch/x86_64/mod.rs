mod apic;
mod gdt;
mod idt;
mod paging;
mod signal;
mod syscall;

pub use paging::{
    Prot, current_root, fork_address_space, free_address_space, map_user, mapped_page,
    new_address_space, protect_user, unmap_user, user_page,
};
pub use signal::{enter_signal_handler, return_from_signal_handler};
pub use syscall::{UserRegs, enter_user, nr};

use core::arch::{asm, naked_asm};
use core::sync::atomic::Ordering;

use limine::request::TscFrequencyRequest;
use x86_64::VirtAddr;
use x86_64::instructions::interrupts;
use x86_64::instructions::random::RdRand;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
use x86_64::registers::model_specific::{Efer, EferFlags, FsBase};
use x86_64::structures::paging::PageTableFlags as Flags;

/// Kernel virtual layout. Limine places the HHDM (0xffff_8000_0000_0000 with 4-level paging)
/// and the kernel image (top 2 GiB); these ranges sit above any HHDM under 64 TiB of RAM.
pub const HEAP_BASE: usize = 0xffff_c000_0000_0000;
const MMIO_BASE: usize = 0xffff_d000_0000_0000;
/// User space is the lower canonical half.
pub const USER_END: usize = 0x0000_8000_0000_0000;
pub const ELF_MACHINE: u16 = 62; // EM_X86_64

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
    // SSE for user programs (the kernel itself is soft-float and never touches it).
    unsafe {
        Cr0::update(|f| {
            f.remove(Cr0Flags::EMULATE_COPROCESSOR);
            f.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        Cr4::update(|f| f.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE));
    }
    syscall::init();
}

/// Needs the frame allocator: maps the local APIC, starts the timer, enables interrupts.
pub fn init() {
    paging::init();
    apic::init(tsc_hz());
    interrupts::enable();
}

/// Installs a thread's CPU context on switch-in: its kernel entry stack, and for user
/// threads its address space and TLS base. Kernel threads (root 0) run in any address space.
pub fn activate(kstack_top: usize, root: u64, tls: u64) {
    if kstack_top != 0 {
        gdt::set_kernel_stack(kstack_top);
        unsafe { syscall::KERNEL_RSP = kstack_top };
    }
    if root != 0 {
        paging::switch_root(root);
        FsBase::write(VirtAddr::new(tls));
    }
}

// shortcut: without RDRAND (e.g. QEMU's default CPU) this falls back to the TSC, which is guessable.
pub fn random_u64() -> u64 {
    RdRand::new()
        .and_then(|r| r.get_u64())
        .unwrap_or_else(|| rdtsc().wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29))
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

/// Lays out a new thread's stack so its first switch-in returns straight to user mode
/// with `regs` (a forked child). Returns the initial stack pointer.
pub fn init_user_thread_stack(top: usize, regs: &UserRegs) -> usize {
    let at = (top & !0xF) - size_of::<UserRegs>();
    unsafe { (at as *mut UserRegs).write(regs.clone()) };
    // switch_context pops six registers, then returns into `restore` with rsp at `regs`.
    let frame = (at - 7 * 8) as *mut [usize; 7];
    unsafe { frame.write([0, 0, 0, 0, 0, 0, syscall::restore as *const () as usize]) };
    frame as usize
}

/// User FPU/SSE registers (FXSAVE layout). The kernel is soft-float and never touches them,
/// so they only change hands on thread switches.
// shortcut: FXSAVE covers SSE only; switch to XSAVE when user programs need AVX.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpuState([u8; 512]);

impl Default for FpuState {
    /// Power-on state as Linux gives a new program: x87 control 0x37F, MXCSR 0x1F80.
    fn default() -> Self {
        let mut s = [0; 512];
        s[0..2].copy_from_slice(&0x037Fu16.to_le_bytes());
        s[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
        FpuState(s)
    }
}

pub fn save_fpu(state: &mut FpuState) {
    unsafe { asm!("fxsave64 [{}]", in(reg) state.0.as_mut_ptr(), options(nostack)) }
}

pub fn restore_fpu(state: &FpuState) {
    unsafe { asm!("fxrstor64 [{}]", in(reg) state.0.as_ptr(), options(nostack, readonly)) }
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

/// A byte typed on the serial console, if any.
pub fn getc() -> Option<u8> {
    let status = unsafe { inb(COM1 + 5) };
    // Bit 0: data ready. All ones means there is no UART at all.
    (status != 0xFF && status & 1 != 0).then(|| unsafe { inb(COM1) })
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
