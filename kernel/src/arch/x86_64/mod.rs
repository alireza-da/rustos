mod acpi;
mod apic;
mod cpu;
mod gdt;
mod idt;
mod paging;
pub mod pci;
mod signal;
mod syscall;

pub use cpu::{count as cpu_count, index as cpu_index, start_others as start_cpus};
pub use paging::{
    Prot, current_root, flush_tlb, fork_address_space, free_address_space, map_user,
    new_address_space, protect_range, protect_user, pte, resident_pages, set_page, unmap_range,
};
pub use signal::{enter_signal_handler, return_from_signal_handler};
pub use syscall::{UserRegs, enter_user, nr};

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicUsize, Ordering};

use limine::request::TscFrequencyRequest;
use x86_64::VirtAddr;
use x86_64::instructions::interrupts;
use x86_64::instructions::random::RdRand;
use x86_64::registers::model_specific::FsBase;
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

unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags))
    }
}

unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags))
    }
}

unsafe fn inl(port: u16) -> u32 {
    let val;
    unsafe {
        asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags))
    }
    val
}

unsafe fn inb(port: u16) -> u8 {
    let val;
    unsafe {
        asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags))
    }
    val
}

/// Serial console, this CPU's tables and exception handlers: enough to report any early fault.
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
    cpu::init_boot_cpu();
}

/// Needs the frame allocator: maps the local APIC, starts the timer, enables interrupts.
pub fn init() {
    paging::init();
    apic::init(tsc_hz());
    interrupts::enable();
}

/// Installs a thread's CPU context on switch-in: its kernel entry stack, and for user
/// threads its address space and TLS base. Kernel threads (root 0) run in the kernel's
/// address space, so no CPU keeps a user address space loaded that may be freed meanwhile.
pub fn activate(kstack_top: usize, root: u64, tls: u64) {
    if kstack_top != 0 {
        let cpu = cpu::this();
        cpu.tables.tss.privilege_stack_table[0] = VirtAddr::new(kstack_top as u64);
        cpu.kernel_rsp = kstack_top;
    }
    paging::switch_root(if root == 0 {
        paging::kernel_root()
    } else {
        root
    });
    if root != 0 {
        FsBase::write(VirtAddr::new(tls));
    }
}

/// Stops the other CPUs (on panic), so only this one keeps printing.
pub fn halt_others() {
    if cpu::count() > 1 {
        apic::send_all_others(apic::HALT_VECTOR);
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

pub fn irqs_enabled() -> bool {
    interrupts::are_enabled()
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
    // switch_context pops six registers, then returns into `user_start` with rsp at `regs`.
    let frame = (at - 7 * 8) as *mut [usize; 7];
    unsafe { frame.write([0, 0, 0, 0, 0, 0, user_start as *const () as usize]) };
    frame as usize
}

/// First switch-in of a forked user thread: finish the switch, then return to user mode.
#[unsafe(naked)]
unsafe extern "C" fn user_start() -> ! {
    naked_asm!(
        "call {finish}",
        "jmp {restore}",
        finish = sym crate::sched::finish_switch,
        restore = sym syscall::restore,
    )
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

/// Copies `len` bytes from `src` to `dst`, one of them in user memory. A page fault there
/// (another thread unmapped it) ends the copy early instead of crashing the kernel: the page
/// fault handler resumes at the fixup label. Returns how many bytes were not copied.
#[unsafe(naked)]
pub unsafe extern "C" fn copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize {
    naked_asm!(
        "mov rcx, rdx",
        ".globl rustos_copy_user_fault",
        "rustos_copy_user_fault:",
        "rep movsb",
        ".globl rustos_copy_user_fixup",
        "rustos_copy_user_fixup:",
        "mov rax, rcx",
        "ret",
    )
}

unsafe extern "C" {
    static rustos_copy_user_fault: u8;
    static rustos_copy_user_fixup: u8;
}

/// Where a kernel page fault at `rip` resumes, if it is `copy_user` touching user memory.
fn user_copy_fixup(rip: u64) -> Option<u64> {
    let fault = &raw const rustos_copy_user_fault as u64;
    (rip == fault).then_some(&raw const rustos_copy_user_fixup as u64)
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

/// /proc/cpuinfo in Linux's x86 format: one block per CPU (all alike).
pub fn cpuinfo() -> alloc::string::String {
    use core::arch::x86_64::__cpuid;
    let regs = |leaf| __cpuid(leaf);
    let word = |r: u32| r.to_le_bytes();
    let v = regs(0);
    let vendor: alloc::vec::Vec<u8> = [v.ebx, v.edx, v.ecx].into_iter().flat_map(word).collect();
    let mut brand = alloc::vec::Vec::new();
    if regs(0x8000_0000).eax >= 0x8000_0004 {
        for leaf in 0x8000_0002..=0x8000_0004 {
            let r = regs(leaf);
            brand.extend([r.eax, r.ebx, r.ecx, r.edx].into_iter().flat_map(word));
        }
    }
    let brand = alloc::string::String::from_utf8_lossy(&brand);
    let f = regs(1);
    let family = (f.eax >> 8 & 0xf)
        + if f.eax >> 8 & 0xf == 0xf {
            f.eax >> 20 & 0xff
        } else {
            0
        };
    let model = (f.eax >> 4 & 0xf) | (f.eax >> 12 & 0xf0);
    let ext = regs(0x8000_0001);
    let bits = [
        (f.edx, 0, "fpu"),
        (f.edx, 4, "tsc"),
        (f.edx, 5, "msr"),
        (f.edx, 6, "pae"),
        (f.edx, 8, "cx8"),
        (f.edx, 9, "apic"),
        (f.edx, 15, "cmov"),
        (f.edx, 19, "clflush"),
        (f.edx, 23, "mmx"),
        (f.edx, 24, "fxsr"),
        (f.edx, 25, "sse"),
        (f.edx, 26, "sse2"),
        (ext.edx, 11, "syscall"),
        (ext.edx, 20, "nx"),
        (ext.edx, 29, "lm"),
        (f.ecx, 0, "pni"),
        (f.ecx, 9, "ssse3"),
        (f.ecx, 13, "cx16"),
        (f.ecx, 19, "sse4_1"),
        (f.ecx, 20, "sse4_2"),
        (f.ecx, 21, "x2apic"),
        (f.ecx, 23, "popcnt"),
        (f.ecx, 26, "xsave"),
        (f.ecx, 28, "avx"),
        (f.ecx, 30, "rdrand"),
        (f.ecx, 31, "hypervisor"),
    ];
    let flags: alloc::vec::Vec<&str> = bits
        .iter()
        .filter(|(r, b, _)| r >> b & 1 != 0)
        .map(|&(_, _, n)| n)
        .collect();
    let mhz = tsc_hz() as f64 / 1e6;
    let n = cpu::count();
    let mut out = alloc::string::String::new();
    for i in 0..n {
        out += &alloc::format!(
            "processor\t: {i}\nvendor_id\t: {}\ncpu family\t: {family}\nmodel\t\t: {model}\n\
             model name\t: {}\nstepping\t: {}\ncpu MHz\t\t: {mhz:.3}\nphysical id\t: 0\n\
             siblings\t: {n}\ncore id\t\t: {i}\ncpu cores\t: {n}\napicid\t\t: {i}\n\
             fpu\t\t: yes\nflags\t\t: {}\nbogomips\t: {:.2}\naddress sizes\t: 48 bits virtual\n\n",
            alloc::string::String::from_utf8_lossy(&vendor),
            brand.trim_matches(['\0', ' ']),
            f.eax & 0xf,
            flags.join(" "),
            mhz * 2.0,
        );
    }
    out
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

/// Maps `len` bytes of physical memory at `phys` into kernel space and returns the address
/// `phys` lands at: firmware tables if `cached`, else device registers (uncached).
// shortcut: mappings are never removed; add unmapping when drivers can be unloaded.
fn map_phys(phys: u64, len: usize, cached: bool) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(MMIO_BASE);
    let first = phys & !0xFFF;
    let pages = (phys + len as u64 - first).div_ceil(4096) as usize;
    let virt = NEXT.fetch_add(pages * 4096, Ordering::Relaxed);
    let mut flags = Flags::WRITABLE | Flags::NO_EXECUTE;
    if !cached {
        flags |= Flags::NO_CACHE | Flags::WRITE_THROUGH;
    }
    for i in 0..pages {
        let at = i * 4096;
        paging::map(virt + at, first + at as u64, flags).expect("cannot map physical memory");
    }
    virt + (phys - first) as usize
}

/// Powers the machine off (ACPI S5), or halts if that fails.
pub fn poweroff() -> ! {
    acpi::poweroff();
    println!("reboot: power off failed, halting");
    halt()
}

/// Resets the machine: the ACPI reset register, then the PCI reset port (0xCF9), then the
/// keyboard controller, then a triple fault.
pub fn reboot() -> ! {
    acpi::reset();
    unsafe {
        outb(0xCF9, 0x06); // full reset
        while inb(0x64) & 2 != 0 {} // keyboard controller input buffer busy
        outb(0x64, 0xFE); // pulse the reset line
    }
    // An empty IDT turns the next interrupt into a triple fault, which resets the CPU.
    let empty = x86_64::structures::DescriptorTablePointer {
        limit: 0,
        base: VirtAddr::new(0),
    };
    unsafe {
        x86_64::instructions::tables::lidt(&empty);
        asm!("int3", options(nomem, nostack));
    }
    halt()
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
