mod gic;
mod paging;
pub mod pci;
mod signal;
mod vectors;

#[used]
#[unsafe(link_section = ".limine_requests")]
static MP: MpRequest = MpRequest::new(0);

/// Affinity bits used to match a CPU's MPIDR against Limine's MP table (QEMU virt,
/// one cluster). Upgrade to compare full MPIDR if CPUs span clusters.
const MPIDR_MASK: u64 = 0x00ff_ffff;
const MAX_CPUS: usize = 256;
/// Registered MPIDRs by CPU index, for this CPU's number.
static MPIDRS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];
/// CPUs online so far.
static ONLINE: AtomicUsize = AtomicUsize::new(1);
static AP_MAIN: spin::Once<fn() -> !> = spin::Once::new();
static STOPPING: AtomicBool = AtomicBool::new(false);

pub use paging::{
    Prot, current_root, flush_tlb, fork_address_space, free_address_space, map_user,
    new_address_space, protect_range, protect_user, pte, resident_pages, set_page, unmap_range,
};
pub use signal::{enter_signal_handler, return_from_signal_handler};

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use limine::mp::MpInfo;
use limine::request::MpRequest;

pub const HEAP_BASE: usize = 0xffff_c000_0000_0000;
const MMIO_BASE: usize = 0xffff_d000_0000_0000;
pub const USER_END: usize = 0x0000_8000_0000_0000;
pub const ELF_MACHINE: u16 = 183; // EM_AARCH64

const UART_PHYS: u64 = 0x0900_0000;
const UART_VIRT: usize = MMIO_BASE + UART_PHYS as usize;
static UART_BASE: AtomicUsize = AtomicUsize::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
fn uart() -> usize {
    let b = UART_BASE.load(Ordering::Relaxed);
    if b != 0 {
        return b;
    }
    UART_PHYS as usize
}

pub fn early_init() {
    // Limine enters with the boot stack in SP_EL0, but exceptions and interrupts run on
    // SP_EL1. Copy the current stack pointer into SP_EL1 now and stay on it at EL1.
    unsafe {
        asm!(
            "mov x9, sp",
            "msr spsel, #1",
            "mov sp, x9",
            out("x9") _,
            options(nostack)
        );
    }
    // The compiler may use SIMD/FP registers for bulk copies and zeroing; allow EL1/EL0
    // access to the FP/SIMD unit.
    unsafe {
        asm!(
            "mrs {0}, cpacr_el1",
            "orr {0}, {0}, #(3 << 20)",
            "msr cpacr_el1, {0}",
            "isb",
            out(reg) _,
            options(nostack)
        );
    }
    // Map the UART first so we can debug paging issues.
    if paging::map_mmio(UART_VIRT, UART_PHYS).is_ok() {
        UART_BASE.store(UART_VIRT, Ordering::Relaxed);
    }
    paging::init();
    vectors::init();
}
pub fn init() {
    gic::init();
    // Unmask IRQs (clear DAIF.I bit 1) so the timer can deliver.
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
}
pub fn start_cpus(entry: fn() -> !) {
    let Some(mp) = MP.response() else { return };
    AP_MAIN.call_once(|| entry);
    let bsp = mp.bsp_mpidr & MPIDR_MASK;
    MPIDRS[0].store(bsp, Ordering::Relaxed);
    let mut want = 1usize;
    for info in mp.cpus() {
        if info.mpidr & MPIDR_MASK == bsp {
            continue;
        }
        if want >= MAX_CPUS {
            break;
        }
        MPIDRS[want].store(info.mpidr & MPIDR_MASK, Ordering::Relaxed);
        info.bootstrap(ap_entry, want as u64);
        want += 1;
    }
    let start = now_us();
    while ONLINE.load(Ordering::Acquire) < want && now_us() - start < 1_000_000 {
        core::hint::spin_loop();
    }
    let online = ONLINE.load(Ordering::Acquire);
    if online < want {
        println!("smp: only {online} of {want} CPUs started");
    }
}

/// Entry of a CPU started by Limine's MP protocol. Limine enters in EL1t (SP_EL0); move
/// onto SP_EL1 and enable FP/SIMD before any Rust code can run.
#[unsafe(naked)]
unsafe extern "C" fn ap_entry(_info: &MpInfo) -> ! {
    core::arch::naked_asm!(
        "mov x9, sp",
        "msr spsel, #1",
        "mov sp, x9",
        "mrs x9, cpacr_el1",
        "orr x9, x9, #(3 << 20)",
        "msr cpacr_el1, x9",
        "isb",
        "b {rust}",
        rust = sym ap_entry_rust,
    )
}

extern "C" fn ap_entry_rust(info: &MpInfo) -> ! {
    let _ = info.extra_argument();
    paging::init_cpu();
    vectors::init();
    gic::init_cpu();
    ONLINE.fetch_add(1, Ordering::Release);
    AP_MAIN.get().expect("AP started before its entry was set")()
}

pub fn cpu_count() -> usize {
    ONLINE.load(Ordering::Acquire)
}
pub fn cpu_index() -> usize {
    let mpidr: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack, preserves_flags)) };
    let mpidr = mpidr & MPIDR_MASK;
    for (i, slot) in MPIDRS.iter().enumerate() {
        if slot.load(Ordering::Relaxed) == mpidr {
            return i;
        }
    }
    0
}
pub(super) fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}
pub fn putc(byte: u8) {
    unsafe { write_volatile(uart() as *mut u32, byte as u32) };
}
pub fn getc() -> Option<u8> {
    let fr = unsafe { read_volatile((uart() + 0x18) as *const u32) };
    if fr & (1 << 4) != 0 {
        return None;
    }
    Some(unsafe { read_volatile(uart() as *const u32) } as u8)
}
pub fn halt() -> ! {
    loop {
        unsafe { asm!("msr daifset, #2; wfi", options(nomem, nostack)) }
    }
}
pub fn wait_for_interrupt() {
    unsafe { asm!("wfi", options(nomem, nostack)) }
}
pub fn irq_save() -> bool {
    let daif: u64;
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags)) };
    let on = daif & (1 << 7) == 0;
    unsafe { asm!("msr daifset, #2", options(nomem, nostack, preserves_flags)) };
    on
}
pub fn irqs_enabled() -> bool {
    let daif: u64;
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags)) };
    daif & (1 << 7) == 0
}
pub fn irq_restore(on: bool) {
    if on {
        unsafe { asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags)) };
    }
}
pub fn halt_others() {
    if cpu_count() > 1 {
        STOPPING.store(true, Ordering::Release);
        gic::send_sgi_others(0);
    }
}
pub fn random_u64() -> u64 {
    now_us().wrapping_mul(6364136223846793005).wrapping_add(1)
}
/// Switches from the current thread to `new`, saving the current stack pointer to `*old`.
/// Callee-saved registers (x19–x30) and SP are restored from `new`'s stack layout, then we
/// branch to the new thread's link register. May "return" when switching back to a thread
/// that was previously switched out (its return address was saved on its stack).
/// On entry: x0 = `old` (*mut usize), x1 = `new` (usize) per AAPCS64.
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context(old: *mut usize, new: usize) {
    core::arch::naked_asm!(
        "sub sp, sp, #96",
        "stp x19, x20, [sp, #0]",
        "stp x21, x22, [sp, #16]",
        "stp x23, x24, [sp, #32]",
        "stp x25, x26, [sp, #48]",
        "stp x27, x28, [sp, #64]",
        "stp x29, x30, [sp, #80]",
        "mov x9, sp",
        "str x9, [x0]",
        "mov sp, x1",
        "ldp x19, x20, [sp, #0]",
        "ldp x21, x22, [sp, #16]",
        "ldp x23, x24, [sp, #32]",
        "ldp x25, x26, [sp, #48]",
        "ldp x27, x28, [sp, #64]",
        "ldp x29, x30, [sp, #80]",
        "add sp, sp, #96",
        "ret",
    )
}

/// Lays out a new kernel thread's stack so `switch_context` returns into `thread_trampoline`
/// with `arg` in x19 (the trampoline moves it to x0, the first argument register).
/// Returns the initial stack pointer (16-byte aligned).
pub fn init_thread_stack(top: usize, arg: usize) -> usize {
    let top = top & !0xF;
    const N: usize = 12;
    let frame = (top - N * 8) as *mut [u64; N];
    let trampoline = thread_trampoline as *const () as usize as u64;
    unsafe {
        let mut f = [0u64; N];
        f[0] = arg as u64;
        f[10] = top as u64;
        f[11] = trampoline;
        frame.write(f);
    }
    frame as usize
}

/// First switch-in of a new kernel thread: move the saved argument into x0 and enter
/// `sched::thread_start`. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn thread_trampoline() -> ! {
    core::arch::naked_asm!(
        "mov x0, x19",
        "b {start}",
        start = sym crate::sched::thread_start,
    )
}

/// Lays out a new user thread's stack so its first switch-in enters user mode with `regs`.
/// Stores `regs` on the stack, then x19..x30 (x19 = &UserRegs, x30 = user_entry_trampoline).
/// Returns the initial stack pointer (16-byte aligned).
pub fn init_user_thread_stack(top: usize, regs: &UserRegs) -> usize {
    let top = top & !0xF;
    let uregs_size = core::mem::size_of::<UserRegs>();
    let uregs_at = top - uregs_size;
    unsafe { (uregs_at as *mut UserRegs).write(regs.clone()) };
    const N: usize = 12; // x19..x30: six ldp pairs
    let frame = (uregs_at - N * 8) as *mut [u64; N];
    let trampoline = user_entry_trampoline as *const () as usize as u64;
    unsafe {
        let mut f = [0u64; N];
        f[0] = uregs_at as u64; // x19 = pointer to UserRegs
        f[10] = top as u64; // x29 = frame pointer
        f[11] = trampoline; // x30 = return address -> user_entry_trampoline
        frame.write(f);
    }
    frame as usize
}

/// First switch-in of a new user thread: complete the scheduler switch, then enter
/// user mode with the saved UserRegs. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn user_entry_trampoline() -> ! {
    core::arch::naked_asm!(
        // x19 = &UserRegs (restored by switch_context)
        "mov x0, x19",
        "bl {finish}",
        "mov x0, x19", // finish_switch clobbers x0
        "b {enter}",
        finish = sym crate::sched::finish_switch,
        enter = sym enter_user_from_regs,
    )
}

/// Enters user mode (EL0) from `UserRegs` pointed to by x0.
/// Loads all GPRs, ELR_EL1, SPSR_EL1, SP_EL0 and resets SP_EL1 to the thread's kernel stack
/// top from TPIDR_EL1, then `eret`. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn enter_user_from_regs() -> ! {
    core::arch::naked_asm!(
        // x0 = &UserRegs
        "mov x1, x0", // save &UserRegs in x1
        // ELR_EL1 = UserRegs.elr (offset 256)
        "ldr x2, [x1, #256]",
        "msr elr_el1, x2",
        // SPSR_EL1 = UserRegs.spsr (offset 264)
        "ldr x2, [x1, #264]",
        "msr spsr_el1, x2",
        // SP_EL0 = UserRegs.sp (offset 248)
        "ldr x2, [x1, #248]",
        "msr sp_el0, x2",
        // Entry stack for exceptions from EL0: this thread's kernel stack top.
        "mrs x2, tpidr_el1",
        "cbz x2, 9f",
        "mov sp, x2",
        "9:",
        // x2-x30 = UserRegs.x[2..31] (offsets 16-240)
        "ldr x2, [x1, #16]",
        "ldr x3, [x1, #24]",
        "ldr x4, [x1, #32]",
        "ldr x5, [x1, #40]",
        "ldr x6, [x1, #48]",
        "ldr x7, [x1, #56]",
        "ldr x8, [x1, #64]",
        "ldr x9, [x1, #72]",
        "ldr x10, [x1, #80]",
        "ldr x11, [x1, #88]",
        "ldr x12, [x1, #96]",
        "ldr x13, [x1, #104]",
        "ldr x14, [x1, #112]",
        "ldr x15, [x1, #120]",
        "ldr x16, [x1, #128]",
        "ldr x17, [x1, #136]",
        "ldr x18, [x1, #144]",
        "ldr x19, [x1, #152]",
        "ldr x20, [x1, #160]",
        "ldr x21, [x1, #168]",
        "ldr x22, [x1, #176]",
        "ldr x23, [x1, #184]",
        "ldr x24, [x1, #192]",
        "ldr x25, [x1, #200]",
        "ldr x26, [x1, #208]",
        "ldr x27, [x1, #216]",
        "ldr x28, [x1, #224]",
        "ldr x29, [x1, #232]",
        "ldr x30, [x1, #240]",
        // x0 = UserRegs.x[0] (offset 0), x1 = UserRegs.x[1] (offset 8)
        "ldr x0, [x1]",
        "ldr x1, [x1, #8]",
        "eret",
    )
}

/// Drops to EL0 at `entry` with stack pointer `sp`. All general-purpose registers are
/// zeroed so no kernel data leaks; x0 = 0. Never returns.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user(entry: usize, sp: usize) -> ! {
    core::arch::naked_asm!(
        // x0 = entry, x1 = sp (AAPCS64)
        "msr elr_el1, x0", // entry point
        "msr sp_el0, x1",  // user stack pointer
        "mov x2, #0",
        "msr spsr_el1, x2", // EL0, AArch64, SP0, all DAIF masked
        // Reset the EL1 entry stack to this thread's kernel stack top.
        "mrs x2, tpidr_el1",
        "cbz x2, 9f",
        "mov sp, x2",
        "9:",
        // Zero every GPR so no kernel data leaks to the new program.
        "mov x0, xzr",
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "mov x5, xzr",
        "mov x6, xzr",
        "mov x7, xzr",
        "mov x8, xzr",
        "mov x9, xzr",
        "mov x10, xzr",
        "mov x11, xzr",
        "mov x12, xzr",
        "mov x13, xzr",
        "mov x14, xzr",
        "mov x15, xzr",
        "mov x16, xzr",
        "mov x17, xzr",
        "mov x18, xzr",
        "mov x19, xzr",
        "mov x20, xzr",
        "mov x21, xzr",
        "mov x22, xzr",
        "mov x23, xzr",
        "mov x24, xzr",
        "mov x25, xzr",
        "mov x26, xzr",
        "mov x27, xzr",
        "mov x28, xzr",
        "mov x29, xzr",
        "mov x30, xzr",
        "eret",
    )
}

/// Switches this CPU to address space `root` (TTBR0_EL1; 0 = no user space) and records
/// the thread's kernel entry stack and TLS base.
pub fn activate(kstack_top: usize, root: u64, tls: u64) {
    if kstack_top != 0 {
        unsafe { asm!("msr tpidr_el1, {k}", k = in(reg) kstack_top, options(nomem)) };
    }
    paging::switch_root(root);
    if root != 0 {
        unsafe { asm!("msr tpidr_el0, {tls}", tls = in(reg) tls, options(nomem)) };
    }
}

#[repr(C)]
#[derive(Clone, Default)]
pub struct UserRegs {
    pub x: [u64; 31],
    pub sp: u64,
    pub elr: u64,
    pub spsr: u64,
}
impl UserRegs {
    pub const fn zero() -> Self {
        Self {
            x: [0; 31],
            sp: 0,
            elr: 0,
            spsr: 0,
        }
    }
    pub fn ret(&self) -> usize {
        self.x[0] as usize
    }
    pub fn set_return(&mut self, v: usize) {
        self.x[0] = v as u64;
    }
    pub fn set_stack(&mut self, sp: usize) {
        self.sp = sp as u64;
    }
    pub fn restart(&mut self, _nr: usize) {
        self.elr = self.elr.wrapping_sub(4);
    }
}

#[cfg(debug_assertions)]
pub fn selftest_signal() -> bool {
    signal::selftest()
}
pub fn cpuinfo() -> alloc::string::String {
    alloc::string::String::from("processor\t: 0\n")
}
pub fn map_page(virt: usize, phys: u64) -> Result<(), &'static str> {
    paging::map_page(virt, phys)
}
pub fn map_phys(_phys: u64, _len: usize, _cached: bool) -> usize {
    0
}
pub fn poweroff() -> ! {
    let id: u64 = 0x8400_0008;
    unsafe { asm!("mov x0, {id}", "hvc #0", id = in(reg) id, options(noreturn)) }
}
pub fn reboot() -> ! {
    let id: u64 = 0x8400_0009;
    unsafe { asm!("mov x0, {id}", "hvc #0", id = in(reg) id, options(noreturn)) }
}
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}
/// Called from the timer IRQ handler once per 10 ms tick.
pub(super) fn bump_ticks() {
    TICKS.fetch_add(1, Ordering::Relaxed);
}
pub fn now_us() -> u64 {
    let v: u64;
    let f: u64;
    unsafe {
        asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack, preserves_flags));
    }
    if f == 0 {
        0
    } else {
        ((v as u128 * 1_000_000) / f as u128) as u64
    }
}
/// `struct user_fpsimd_state`: 32 128-bit vregs, then fpsr and fpcr.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpuState(pub [u8; 528]);
impl Default for FpuState {
    fn default() -> Self {
        Self([0; 528])
    }
}
pub fn save_fpu(state: &mut FpuState) {
    let p = state.0.as_mut_ptr();
    unsafe {
        asm!(
            "stp q0, q1, [{p}, #0]", "stp q2, q3, [{p}, #32]",
            "stp q4, q5, [{p}, #64]", "stp q6, q7, [{p}, #96]",
            "stp q8, q9, [{p}, #128]", "stp q10, q11, [{p}, #160]",
            "stp q12, q13, [{p}, #192]", "stp q14, q15, [{p}, #224]",
            "stp q16, q17, [{p}, #256]", "stp q18, q19, [{p}, #288]",
            "stp q20, q21, [{p}, #320]", "stp q22, q23, [{p}, #352]",
            "stp q24, q25, [{p}, #384]", "stp q26, q27, [{p}, #416]",
            "stp q28, q29, [{p}, #448]", "stp q30, q31, [{p}, #480]",
            "mrs x9, fpsr", "mrs x10, fpcr",
            "str x9, [{p}, #512]", "str x10, [{p}, #520]",
            p = in(reg) p, out("x9") _, out("x10") _,
            options(nostack)
        );
    }
}
pub fn restore_fpu(state: &FpuState) {
    let p = state.0.as_ptr();
    unsafe {
        asm!(
            "ldp q0, q1, [{p}, #0]", "ldp q2, q3, [{p}, #32]",
            "ldp q4, q5, [{p}, #64]", "ldp q6, q7, [{p}, #96]",
            "ldp q8, q9, [{p}, #128]", "ldp q10, q11, [{p}, #160]",
            "ldp q12, q13, [{p}, #192]", "ldp q14, q15, [{p}, #224]",
            "ldp q16, q17, [{p}, #256]", "ldp q18, q19, [{p}, #288]",
            "ldp q20, q21, [{p}, #320]", "ldp q22, q23, [{p}, #352]",
            "ldp q24, q25, [{p}, #384]", "ldp q26, q27, [{p}, #416]",
            "ldp q28, q29, [{p}, #448]", "ldp q30, q31, [{p}, #480]",
            "ldr x9, [{p}, #512]", "ldr x10, [{p}, #520]",
            "msr fpsr, x9", "msr fpcr, x10",
            p = in(reg) p, out("x9") _, out("x10") _,
            options(nostack)
        );
    }
}
/// Copies `len` bytes from `src` to `dst`, one of them in user memory. A fault there ends
/// the copy early: the abort handler resumes at the fixup label and returns how many bytes
/// were not copied.
#[unsafe(naked)]
pub unsafe extern "C" fn copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize {
    core::arch::naked_asm!(
        // x0 = dst, x1 = src, x2 = len, x3 = remaining, x4 = scratch
        "mov x3, x2",
        ".globl rustos_copy_user_fault",
        "rustos_copy_user_fault:",
        "1:",
        "cmp x3, #8",
        "b.lo 4f",
        "ldr x4, [x1]",
        "str x4, [x0]",
        "add x1, x1, #8",
        "add x0, x0, #8",
        "sub x3, x3, #8",
        "b 1b",
        "4:",
        "cbz x3, 3f",
        "ldrb w4, [x1]",
        "strb w4, [x0]",
        "add x1, x1, #1",
        "add x0, x0, #1",
        "sub x3, x3, #1",
        "b 4b",
        "3:",
        "mov x0, #0",
        "ret",
        ".globl rustos_copy_user_fixup",
        "rustos_copy_user_fixup:",
        "mov x0, x3",
        "ret",
    )
}

unsafe extern "C" {
    static rustos_copy_user_fault: u8;
    static rustos_copy_user_fixup: u8;
}

/// Where a kernel abort at `elr` resumes, if it happened inside `copy_user`.
fn user_copy_fixup(elr: u64) -> Option<u64> {
    let start = &raw const rustos_copy_user_fault as u64;
    let end = &raw const rustos_copy_user_fixup as u64;
    (elr >= start && elr < end).then_some(end)
}

/// Linux asm-generic/unistd.h syscall numbers, plus high pseudo-values for x86-only
/// syscalls this kernel dispatches but aarch64 does not implement.
pub mod nr {
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const CLOSE: usize = 57;
    pub const FSTAT: usize = 80;
    pub const EPOLL_CTL: usize = 21;
    pub const PSELECT6: usize = 72;
    pub const PPOLL: usize = 73;
    pub const EPOLL_PWAIT: usize = 22;
    pub const TIMERFD_CREATE: usize = 85;
    pub const EVENTFD2: usize = 19;
    pub const TIMERFD_SETTIME: usize = 86;
    pub const TIMERFD_GETTIME: usize = 87;
    pub const SIGNALFD4: usize = 74;
    pub const EPOLL_CREATE1: usize = 20;
    pub const EPOLL_PWAIT2: usize = 441;
    pub const LSEEK: usize = 62;
    pub const MMAP: usize = 222;
    pub const MPROTECT: usize = 226;
    pub const MUNMAP: usize = 215;
    pub const BRK: usize = 214;
    pub const RT_SIGACTION: usize = 134;
    pub const RT_SIGPROCMASK: usize = 135;
    pub const RT_SIGRETURN: usize = 139;
    pub const IOCTL: usize = 29;
    pub const PREAD64: usize = 67;
    pub const PWRITE64: usize = 68;
    pub const READV: usize = 65;
    pub const WRITEV: usize = 66;
    pub const DUP: usize = 23;
    pub const SCHED_YIELD: usize = 124;
    pub const MADVISE: usize = 233;
    pub const GETITIMER: usize = 102;
    pub const SETITIMER: usize = 103;
    pub const NANOSLEEP: usize = 101;
    pub const SENDFILE: usize = 71;
    pub const SOCKET: usize = 198;
    pub const CONNECT: usize = 203;
    pub const ACCEPT: usize = 202;
    pub const SENDTO: usize = 206;
    pub const RECVFROM: usize = 207;
    pub const SENDMSG: usize = 211;
    pub const RECVMSG: usize = 212;
    pub const SHUTDOWN: usize = 210;
    pub const BIND: usize = 200;
    pub const LISTEN: usize = 201;
    pub const GETSOCKNAME: usize = 204;
    pub const GETPEERNAME: usize = 205;
    pub const SOCKETPAIR: usize = 199;
    pub const SETSOCKOPT: usize = 208;
    pub const GETSOCKOPT: usize = 209;
    pub const ACCEPT4: usize = 242;
    pub const CLONE: usize = 220;
    pub const EXECVE: usize = 221;
    pub const EXIT: usize = 93;
    pub const WAIT4: usize = 260;
    pub const KILL: usize = 129;
    pub const UNAME: usize = 160;
    pub const FCNTL: usize = 25;
    pub const FSYNC: usize = 82;
    pub const FDATASYNC: usize = 83;
    pub const TRUNCATE: usize = 45;
    pub const FTRUNCATE: usize = 46;
    pub const GETCWD: usize = 17;
    pub const CHDIR: usize = 49;
    pub const FCHDIR: usize = 50;
    pub const UMASK: usize = 166;
    pub const GETRLIMIT: usize = 163;
    pub const SYSINFO: usize = 179;
    pub const GETUID: usize = 174;
    pub const GETGID: usize = 176;
    pub const GETEUID: usize = 175;
    pub const GETEGID: usize = 177;
    pub const SETPGID: usize = 154;
    pub const GETPPID: usize = 173;
    pub const SETSID: usize = 157;
    pub const GETPGID: usize = 155;
    pub const GETSID: usize = 156;
    pub const RT_SIGPENDING: usize = 136;
    pub const RT_SIGSUSPEND: usize = 133;
    pub const SIGALTSTACK: usize = 132;
    pub const STATFS: usize = 43;
    pub const FSTATFS: usize = 44;
    pub const PRCTL: usize = 167;
    pub const SYNC: usize = 81;
    pub const MOUNT: usize = 40;
    pub const UMOUNT2: usize = 39;
    pub const REBOOT: usize = 142;
    pub const GETTID: usize = 178;
    pub const TKILL: usize = 130;
    pub const FUTEX: usize = 98;
    pub const SCHED_SETAFFINITY: usize = 122;
    pub const SCHED_GETAFFINITY: usize = 123;
    pub const GETDENTS64: usize = 61;
    pub const SET_TID_ADDRESS: usize = 96;
    pub const FADVISE64: usize = 223;
    pub const CLOCK_GETTIME: usize = 113;
    pub const CLOCK_NANOSLEEP: usize = 115;
    pub const EXIT_GROUP: usize = 94;
    pub const TGKILL: usize = 131;
    pub const OPENAT: usize = 56;
    pub const MKDIRAT: usize = 34;
    pub const FCHOWNAT: usize = 54;
    pub const NEWFSTATAT: usize = 79;
    pub const UNLINKAT: usize = 35;
    pub const RENAMEAT: usize = 38;
    pub const LINKAT: usize = 37;
    pub const SYMLINKAT: usize = 36;
    pub const READLINKAT: usize = 78;
    pub const FCHMODAT: usize = 53;
    pub const FACCESSAT: usize = 48;
    pub const SET_ROBUST_LIST: usize = 99;
    pub const UTIMENSAT: usize = 88;
    pub const DUP3: usize = 24;
    pub const PIPE2: usize = 59;
    pub const PRLIMIT64: usize = 261;
    pub const SYNCFS: usize = 267;
    pub const GETCPU: usize = 168;
    pub const RENAMEAT2: usize = 276;
    pub const GETRANDOM: usize = 278;
    pub const STATX: usize = 291;
    pub const RSEQ: usize = 293;
    pub const CLONE3: usize = 435;
    pub const FACCESSAT2: usize = 439;
    pub const GETPID: usize = 172;

    // Not present in the aarch64 ABI; never match a real syscall.
    pub const OPEN: usize = 1000;
    pub const STAT: usize = 1001;
    pub const LSTAT: usize = 1002;
    pub const POLL: usize = 1003;
    pub const SELECT: usize = 1004;
    pub const EPOLL_CREATE: usize = 1005;
    pub const EPOLL_WAIT: usize = 1006;
    pub const SIGNALFD: usize = 1007;
    pub const EVENTFD: usize = 1008;
    pub const ACCESS: usize = 1009;
    pub const PIPE: usize = 1010;
    pub const DUP2: usize = 1011;
    pub const PAUSE: usize = 1012;
    pub const ALARM: usize = 1013;
    pub const FORK: usize = 1014;
    pub const VFORK: usize = 1015;
    pub const RENAME: usize = 1016;
    pub const MKDIR: usize = 1017;
    pub const RMDIR: usize = 1018;
    pub const CREAT: usize = 1019;
    pub const LINK: usize = 1020;
    pub const UNLINK: usize = 1021;
    pub const SYMLINK: usize = 1022;
    pub const READLINK: usize = 1023;
    pub const CHMOD: usize = 1024;
    pub const FCHMOD: usize = 1025;
    pub const CHOWN: usize = 1026;
    pub const FCHOWN: usize = 1027;
    pub const LCHOWN: usize = 1028;
    pub const GETPGRP: usize = 1029;
    pub const ARCH_PRCTL: usize = 1030;
    pub const TIME: usize = 1031;
}
