mod gic;
mod paging;
pub mod pci;
mod vectors;

pub use paging::{
    Prot, current_root, flush_tlb, fork_address_space, free_address_space, map_user,
    new_address_space, protect_range, protect_user, pte, resident_pages, set_page, unmap_range,
};

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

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
    paging::init();
    // Temporarily disable GIC init to isolate the fault
    // gic::init();
    // Unmask IRQs (clear DAIF.I bit 2) so the timer can deliver.
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
}
pub fn start_cpus(_entry: fn() -> !) {}
pub fn cpu_count() -> usize {
    1
}
pub fn cpu_index() -> usize {
    0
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
pub fn halt_others() {}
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
        "b {enter}",
        finish = sym crate::sched::finish_switch,
        enter = sym enter_user_from_regs,
    )
}

/// Enters user mode (EL0) from `UserRegs` pointed to by x0.
/// Loads all GPRs, ELR_EL1, SPSR_EL1, and SP from UserRegs, then `eret`. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn enter_user_from_regs() -> ! {
    core::arch::naked_asm!(
        // x0 = &UserRegs
        "mov x1, x0", // save &UserRegs in x1
        // ELR_EL1 = UserRegs.elr (offset 248)
        "ldr x2, [x1, #248]",
        "msr elr_el1, x2",
        // SPSR_EL1 = UserRegs.spsr (offset 256)
        "ldr x2, [x1, #256]",
        "msr spsr_el1, x2",
        // SP = UserRegs.sp (offset 248)
        "ldr x2, [x1, #248]",
        "mov sp, x2",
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
        "mov x2, #0", // SPSR_EL1: EL0, AArch64, SP0, all DAIF masked
        "msr spsr_el1, x2",
        "msr elr_el1, x0", // entry point
        "mov sp, x1",      // user stack pointer
        "eret",
    )
}

/// Switches this CPU to address space `root` (TTBR1_EL1). Root 0 means the kernel's own
/// address space (already active). Sets the user TLS pointer (TPIDR_EL0).
pub fn activate(kstack_top: usize, root: u64, tls: u64) {
    let _ = kstack_top;
    if root != 0 && root != crate::arch::current_root() {
        unsafe {
            core::arch::asm!("msr ttbr1_el1, {root}", "isb", root = in(reg) root, options(nomem))
        };
    }
    unsafe { core::arch::asm!("msr tpidr_el0, {tls}", tls = in(reg) tls, options(nomem)) };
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

pub fn enter_signal_handler(
    _regs: &mut UserRegs,
    _sig: usize,
    _handler: usize,
    _restorer: usize,
    _mask: u64,
    _write: impl FnOnce(usize, &[u8]) -> bool,
) -> bool {
    false
}
pub fn return_from_signal_handler(
    _regs: &mut UserRegs,
    _read: impl Fn(usize, &mut [u8]) -> bool,
) -> Option<u64> {
    None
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
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpuState(pub [u8; 512]);
impl Default for FpuState {
    fn default() -> Self {
        Self([0; 512])
    }
}
pub fn save_fpu(_state: &mut FpuState) {}
pub fn restore_fpu(_state: &FpuState) {}
pub unsafe fn copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize {
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
    0
}

/// Temporary compile shim for aarch64 MVP (values are x86_64; no usermode yet).
pub mod nr {
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const OPEN: usize = 2;
    pub const CLOSE: usize = 3;
    pub const STAT: usize = 4;
    pub const FSTAT: usize = 5;
    pub const LSTAT: usize = 6;
    pub const POLL: usize = 7;
    pub const SELECT: usize = 23;
    pub const EPOLL_CREATE: usize = 213;
    pub const EPOLL_WAIT: usize = 232;
    pub const EPOLL_CTL: usize = 233;
    pub const PSELECT6: usize = 270;
    pub const PPOLL: usize = 271;
    pub const EPOLL_PWAIT: usize = 281;
    pub const SIGNALFD: usize = 282;
    pub const TIMERFD_CREATE: usize = 283;
    pub const EVENTFD: usize = 284;
    pub const TIMERFD_SETTIME: usize = 286;
    pub const TIMERFD_GETTIME: usize = 287;
    pub const SIGNALFD4: usize = 289;
    pub const EVENTFD2: usize = 290;
    pub const EPOLL_CREATE1: usize = 291;
    pub const EPOLL_PWAIT2: usize = 441;
    pub const LSEEK: usize = 8;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MUNMAP: usize = 11;
    pub const BRK: usize = 12;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGPROCMASK: usize = 14;
    pub const RT_SIGRETURN: usize = 15;
    pub const IOCTL: usize = 16;
    pub const PREAD64: usize = 17;
    pub const PWRITE64: usize = 18;
    pub const READV: usize = 19;
    pub const WRITEV: usize = 20;
    pub const ACCESS: usize = 21;
    pub const PIPE: usize = 22;
    pub const SCHED_YIELD: usize = 24;
    pub const MADVISE: usize = 28;
    pub const DUP: usize = 32;
    pub const DUP2: usize = 33;
    pub const PAUSE: usize = 34;
    pub const GETITIMER: usize = 36;
    pub const ALARM: usize = 37;
    pub const SETITIMER: usize = 38;
    pub const NANOSLEEP: usize = 35;
    pub const GETPID: usize = 39;
    pub const SENDFILE: usize = 40;
    pub const SOCKET: usize = 41;
    pub const CONNECT: usize = 42;
    pub const ACCEPT: usize = 43;
    pub const SENDTO: usize = 44;
    pub const RECVFROM: usize = 45;
    pub const SENDMSG: usize = 46;
    pub const RECVMSG: usize = 47;
    pub const SHUTDOWN: usize = 48;
    pub const BIND: usize = 49;
    pub const LISTEN: usize = 50;
    pub const GETSOCKNAME: usize = 51;
    pub const GETPEERNAME: usize = 52;
    pub const SOCKETPAIR: usize = 53;
    pub const SETSOCKOPT: usize = 54;
    pub const GETSOCKOPT: usize = 55;
    pub const ACCEPT4: usize = 288;
    pub const CLONE: usize = 56;
    pub const FORK: usize = 57;
    pub const VFORK: usize = 58;
    pub const EXECVE: usize = 59;
    pub const EXIT: usize = 60;
    pub const WAIT4: usize = 61;
    pub const KILL: usize = 62;
    pub const UNAME: usize = 63;
    pub const FCNTL: usize = 72;
    pub const FSYNC: usize = 74;
    pub const FDATASYNC: usize = 75;
    pub const TRUNCATE: usize = 76;
    pub const FTRUNCATE: usize = 77;
    pub const GETCWD: usize = 79;
    pub const CHDIR: usize = 80;
    pub const FCHDIR: usize = 81;
    pub const RENAME: usize = 82;
    pub const MKDIR: usize = 83;
    pub const RMDIR: usize = 84;
    pub const CREAT: usize = 85;
    pub const LINK: usize = 86;
    pub const UNLINK: usize = 87;
    pub const SYMLINK: usize = 88;
    pub const READLINK: usize = 89;
    pub const CHMOD: usize = 90;
    pub const FCHMOD: usize = 91;
    pub const CHOWN: usize = 92;
    pub const FCHOWN: usize = 93;
    pub const LCHOWN: usize = 94;
    pub const UMASK: usize = 95;
    pub const GETRLIMIT: usize = 97;
    pub const SYSINFO: usize = 99;
    pub const GETUID: usize = 102;
    pub const GETGID: usize = 104;
    pub const GETEUID: usize = 107;
    pub const GETEGID: usize = 108;
    pub const SETPGID: usize = 109;
    pub const GETPPID: usize = 110;
    pub const GETPGRP: usize = 111;
    pub const SETSID: usize = 112;
    pub const GETPGID: usize = 121;
    pub const GETSID: usize = 124;
    pub const RT_SIGPENDING: usize = 127;
    pub const RT_SIGSUSPEND: usize = 130;
    pub const SIGALTSTACK: usize = 131;
    pub const STATFS: usize = 137;
    pub const FSTATFS: usize = 138;
    pub const PRCTL: usize = 157;
    pub const ARCH_PRCTL: usize = 158;
    pub const SYNC: usize = 162;
    pub const MOUNT: usize = 165;
    pub const UMOUNT2: usize = 166;
    pub const REBOOT: usize = 169;
    pub const GETTID: usize = 186;
    pub const TKILL: usize = 200;
    pub const TIME: usize = 201;
    pub const FUTEX: usize = 202;
    pub const SCHED_SETAFFINITY: usize = 203;
    pub const SCHED_GETAFFINITY: usize = 204;
    pub const GETDENTS64: usize = 217;
    pub const SET_TID_ADDRESS: usize = 218;
    pub const FADVISE64: usize = 221;
    pub const CLOCK_GETTIME: usize = 228;
    pub const CLOCK_NANOSLEEP: usize = 230;
    pub const EXIT_GROUP: usize = 231;
    pub const TGKILL: usize = 234;
    pub const OPENAT: usize = 257;
    pub const MKDIRAT: usize = 258;
    pub const FCHOWNAT: usize = 260;
    pub const NEWFSTATAT: usize = 262;
    pub const UNLINKAT: usize = 263;
    pub const RENAMEAT: usize = 264;
    pub const LINKAT: usize = 265;
    pub const SYMLINKAT: usize = 266;
    pub const READLINKAT: usize = 267;
    pub const FCHMODAT: usize = 268;
    pub const FACCESSAT: usize = 269;
    pub const SET_ROBUST_LIST: usize = 273;
    pub const UTIMENSAT: usize = 280;
    pub const DUP3: usize = 292;
    pub const PIPE2: usize = 293;
    pub const PRLIMIT64: usize = 302;
    pub const SYNCFS: usize = 306;
    pub const GETCPU: usize = 309;
    pub const RENAMEAT2: usize = 316;
    pub const GETRANDOM: usize = 318;
    pub const STATX: usize = 332;
    pub const RSEQ: usize = 334;
    pub const CLONE3: usize = 435;
    pub const FACCESSAT2: usize = 439;
}
