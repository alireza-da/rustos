//! RISC-V 64 arch support: UART, paging stubs, context switch, timer/CLINT, trap vectors.

mod paging;
pub mod pci;
mod trap;

pub use paging::{
    Prot, current_root, flush_tlb, fork_address_space, free_address_space, map_user,
    new_address_space, protect_range, protect_user, pte, resident_pages, set_page, unmap_range,
};

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicUsize, Ordering};

pub const HEAP_BASE: usize = 0xffff_ffd0_0000_0000;
const MMIO_BASE: usize = 0xffff_ffe0_0000_0000;
pub const USER_END: usize = 0x0000_0080_0000_0000;
pub const ELF_MACHINE: u16 = 243; // EM_RISCV

/// QEMU virt 16550 UART0.
const UART_PHYS: u64 = 0x1000_0000;
const UART_VIRT: usize = MMIO_BASE + UART_PHYS as usize;
static UART_BASE: AtomicUsize = AtomicUsize::new(0);
static TICKS: AtomicUsize = AtomicUsize::new(0);

fn uart() -> usize {
    let b = UART_BASE.load(Ordering::Relaxed);
    if b != 0 {
        return b;
    }
    UART_PHYS as usize
}

const UART_THR: usize = 0x00;
const UART_RBR: usize = 0x00;
const UART_LSR: usize = 0x05;
const LSR_THRE: u8 = 0x20;
const LSR_DR: u8 = 0x01;

pub fn early_init() {
    // Map the 16550 UART as device memory at a fixed high VA.
    paging::init();
    if paging::map_mmio(UART_VIRT, UART_PHYS).is_ok() {
        UART_BASE.store(UART_VIRT, Ordering::Relaxed);
    }
    trap::init();
}

pub fn init() {
    paging::init();
    // Enable supervisor timer and external interrupts, then arm the first timer tick.
    let mask: u64 = (1 << 5) | (1 << 9); // STIE | SEIE
    unsafe {
        asm!("csrs sie, {mask}", mask = in(reg) mask, options(nomem));
    }
    timer_tick();
    irq_restore(true);
}

/// Programs the next S-mode timer interrupt through the SBI TIME extension.
fn set_timer(deadline: u64) {
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x5449_4D45u64,
            in("a6") 0u64,
            in("a0") deadline,
            lateout("a0") _,
            lateout("a1") _,
            options(nomem)
        );
    }
}

/// Handles a timer interrupt: rearm for 10 ms and call the scheduler tick.
pub(super) fn timer_tick() {
    set_timer(rdtime().saturating_add(TIMER_INTERVAL));
    TICKS.fetch_add(1, Ordering::Relaxed);
}

const TIMEBASE_HZ: u64 = 10_000_000;
const TIMER_INTERVAL: u64 = TIMEBASE_HZ / 100;

fn rdtime() -> u64 {
    let v: u64;
    unsafe { asm!("rdtime {}", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

pub fn start_cpus(_entry: fn() -> !) {}
pub fn cpu_count() -> usize {
    1
}
pub fn cpu_index() -> usize {
    0
}
pub fn putc(byte: u8) {
    while unsafe { read_volatile((uart() + UART_LSR) as *const u8) } & LSR_THRE == 0 {
        core::hint::spin_loop();
    }
    unsafe { write_volatile((uart() + UART_THR) as *mut u8, byte) };
}
pub fn getc() -> Option<u8> {
    if unsafe { read_volatile((uart() + UART_LSR) as *const u8) } & LSR_DR == 0 {
        return None;
    }
    Some(unsafe { read_volatile((uart() + UART_RBR) as *const u8) })
}
pub fn halt() -> ! {
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}
pub fn wait_for_interrupt() {
    unsafe { asm!("wfi", options(nomem, nostack)) }
}
pub fn irq_save() -> bool {
    let sstatus: usize;
    unsafe { asm!("csrr {}, sstatus", out(reg) sstatus, options(nomem, preserves_flags)) };
    let on = sstatus & (1 << 1) != 0; // SIE bit
    unsafe { asm!("csrci sstatus, 2", options(nomem, preserves_flags)) }; // clear SIE
    on
}
pub fn irqs_enabled() -> bool {
    let sstatus: usize;
    unsafe { asm!("csrr {}, sstatus", out(reg) sstatus, options(nomem, preserves_flags)) };
    sstatus & (1 << 1) != 0
}
pub fn irq_restore(on: bool) {
    if on {
        unsafe { asm!("csrsi sstatus, 2", options(nomem, preserves_flags)) };
    }
}
pub fn halt_others() {}
pub fn cpuinfo() -> alloc::string::String {
    alloc::string::String::from("processor\t: 0\nisa\t: riscv64\n")
}
pub fn random_u64() -> u64 {
    now_us().wrapping_mul(6364136223846793005).wrapping_add(1)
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
pub fn activate(_kstack_top: usize, _root: u64, _tls: u64) {}

/// Switches from the current thread to `new`, saving callee-saved registers
/// (ra, s0-s11) on the current stack and restoring them from `new`'s stack.
/// a0 = `old` (*mut usize), a1 = `new` (usize).
#[unsafe(naked)]
pub unsafe extern "C" fn switch_context(old: *mut usize, new: usize) {
    core::arch::naked_asm!(
        "addi sp, sp, -112",
        "sd ra, 0(sp)",
        "sd s0, 8(sp)",
        "sd s1, 16(sp)",
        "sd s2, 24(sp)",
        "sd s3, 32(sp)",
        "sd s4, 40(sp)",
        "sd s5, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "sd sp, 0(a0)",
        "mv sp, a1",
        "ld ra, 0(sp)",
        "ld s0, 8(sp)",
        "ld s1, 16(sp)",
        "ld s2, 24(sp)",
        "ld s3, 32(sp)",
        "ld s4, 40(sp)",
        "ld s5, 48(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "addi sp, sp, 112",
        "ret",
    )
}

/// Lays out a new kernel thread's stack so `switch_context` returns into
/// `thread_trampoline` with `arg` in s0 (the trampoline moves it to a0).
/// Returns the initial stack pointer (16-byte aligned).
pub fn init_thread_stack(top: usize, arg: usize) -> usize {
    let top = top & !0xF;
    let frame = (top - 112) as *mut [u64; 14];
    let trampoline = thread_trampoline as *const () as usize as u64;
    unsafe {
        let mut f = [0u64; 14];
        f[0] = trampoline; // ra
        f[1] = arg as u64; // s0 = arg
        frame.write(f);
    }
    frame as usize
}

/// First switch-in of a new kernel thread: move the saved argument into a0 and enter
/// `sched::thread_start`. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn thread_trampoline() -> ! {
    core::arch::naked_asm!(
        "mv a0, s0",
        "j {start}",
        start = sym crate::sched::thread_start,
    )
}

/// Lays out a new user thread's stack so its first switch-in enters user mode with `regs`.
pub fn init_user_thread_stack(top: usize, regs: &UserRegs) -> usize {
    let top = top & !0xF;
    let uregs_at = (top - core::mem::size_of::<UserRegs>()) & !0xF;
    unsafe { (uregs_at as *mut UserRegs).write(regs.clone()) };
    let frame = (uregs_at - 112) as *mut [u64; 14];
    let trampoline = user_entry_trampoline as *const () as usize as u64;
    unsafe {
        let mut f = [0u64; 14];
        f[0] = trampoline; // ra
        f[1] = uregs_at as u64; // s0 = &UserRegs
        frame.write(f);
    }
    frame as usize
}

/// First switch-in of a new user thread: complete the switch, then enter user mode.
#[unsafe(naked)]
unsafe extern "C" fn user_entry_trampoline() -> ! {
    core::arch::naked_asm!(
        "mv a0, s0",
        "call {finish}",
        "mv a0, s0",
        "j {enter}",
        finish = sym crate::sched::finish_switch,
        enter = sym enter_user_from_regs,
    )
}

/// Enters U-mode from `UserRegs` pointed to by a0. Never returns.
#[unsafe(naked)]
unsafe extern "C" fn enter_user_from_regs() -> ! {
    core::arch::naked_asm!(
        // a0 = &UserRegs. Keep the pointer in t6: loading a0-a7 clobbers it.
        "mv t6, a0",
        // sepc = regs.sepc (offset 256)
        "ld t0, 256(t6)",
        "csrw sepc, t0",
        // sstatus = regs.sstatus (offset 264)
        "ld t0, 264(t6)",
        "csrw sstatus, t0",
        // sp = regs.sp (offset 272)
        "ld t0, 272(t6)",
        "mv sp, t0",
        // a0-a7 = regs.x[0..8]
        "ld a0, 0(t6)",
        "ld a1, 8(t6)",
        "ld a2, 16(t6)",
        "ld a3, 24(t6)",
        "ld a4, 32(t6)",
        "ld a5, 40(t6)",
        "ld a6, 48(t6)",
        "ld a7, 56(t6)",
        // s0-s11 = regs.x[8..20]
        "ld s0, 64(t6)",
        "ld s1, 72(t6)",
        "ld s2, 80(t6)",
        "ld s3, 88(t6)",
        "ld s4, 96(t6)",
        "ld s5, 104(t6)",
        "ld s6, 112(t6)",
        "ld s7, 120(t6)",
        "ld s8, 128(t6)",
        "ld s9, 136(t6)",
        "ld s10, 144(t6)",
        "ld s11, 152(t6)",
        // t0-t2 = regs.x[20..23], then restore t0 last.
        "ld t1, 168(t6)",
        "ld t2, 176(t6)",
        "ld t0, 160(t6)",
        "sret",
    )
}

/// Drops to U-mode at `entry` with stack pointer `sp`. Never returns.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user(entry: usize, sp: usize) -> ! {
    core::arch::naked_asm!(
        // a0 = entry, a1 = sp
        // sstatus: U-mode (SPP=0), interrupts as previously enabled.
        "li t0, 0",
        "csrw sstatus, t0",
        "csrw sepc, a0",
        "mv sp, a1",
        "sret",
    )
}

#[repr(C)]
#[derive(Clone, Default)]
pub struct UserRegs {
    pub x: [u64; 32],
    pub sepc: u64,
    pub sstatus: u64,
    pub sp: u64,
}
impl UserRegs {
    pub const fn zero() -> Self {
        Self {
            x: [0; 32],
            sepc: 0,
            sstatus: 0,
            sp: 0,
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
        self.sepc = self.sepc.wrapping_sub(4);
    }
}

pub fn map_page(virt: usize, phys: u64) -> Result<(), &'static str> {
    paging::map_page(virt, phys)
}
pub fn map_phys(_phys: u64, _len: usize, _cached: bool) -> usize {
    0
}
pub fn poweroff() -> ! {
    // SBI system reset: shutdown.
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x5352_5354u64,
            in("a6") 0u64,
            in("a0") 0u64,
            in("a1") 0u64,
            options(noreturn)
        )
    }
}
pub fn reboot() -> ! {
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x5352_5354u64,
            in("a6") 0u64,
            in("a0") 0u64,
            in("a1") 0u64,
            options(noreturn)
        )
    }
}
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed) as u64
}
pub fn now_us() -> u64 {
    rdtime() / (TIMEBASE_HZ / 1_000_000)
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
#[unsafe(naked)]
pub unsafe extern "C" fn copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize {
    unsafe {
        core::arch::naked_asm!(
            // a0 = dst, a1 = src, a2 = len, a3 = remaining
            "mv a3, a2",
            ".globl rustos_copy_user_fault",
            "rustos_copy_user_fault:",
            "1:",
            "beqz a3, 3f",
            "lb t0, 0(a1)", // may fault: load from user
            "sb t0, 0(a0)", // may fault: store to user
            "addi a0, a0, 1",
            "addi a1, a1, 1",
            "addi a3, a3, -1",
            "j 1b",
            "3:",
            "mv a0, zero", // success: 0 bytes remaining
            "ret",
            ".globl rustos_copy_user_fixup",
            "rustos_copy_user_fixup:",
            "mv a0, a3", // fault: remaining bytes not copied
            "ret",
        )
    }
}

unsafe extern "C" {
    static rustos_copy_user_fault: u8;
    static rustos_copy_user_fixup: u8;
}

/// Where a kernel page fault at `sepc` resumes, if it happened inside `copy_user`
/// touching user memory. Returns the fixup address, or `None` for real faults.
fn user_copy_fixup(sepc: u64) -> Option<u64> {
    let start = &raw const rustos_copy_user_fault as u64;
    let end = &raw const rustos_copy_user_fixup as u64;
    (sepc >= start && sepc < end).then_some(end)
}

/// Temporary compile shim for riscv64 MVP.
pub mod nr {
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const OPEN: usize = 1024;
    pub const CLOSE: usize = 57;
    pub const STAT: usize = 4;
    pub const FSTAT: usize = 5;
    pub const LSTAT: usize = 6;
    pub const POLL: usize = 164;
    pub const SELECT: usize = 14;
    pub const EPOLL_CREATE: usize = 220;
    pub const EPOLL_WAIT: usize = 222;
    pub const EPOLL_CTL: usize = 221;
    pub const PSELECT6: usize = 144;
    pub const PPOLL: usize = 169;
    pub const EPOLL_PWAIT: usize = 427;
    pub const SIGNALFD: usize = 223;
    pub const TIMERFD_CREATE: usize = 433;
    pub const EVENTFD: usize = 409;
    pub const TIMERFD_SETTIME: usize = 434;
    pub const TIMERFD_GETTIME: usize = 435;
    pub const SIGNALFD4: usize = 223;
    pub const EVENTFD2: usize = 409;
    pub const EPOLL_CREATE1: usize = 220;
    pub const EPOLL_PWAIT2: usize = 427;
    pub const LSEEK: usize = 8;
    pub const MMAP: usize = 222;
    pub const MPROTECT: usize = 226;
    pub const MUNMAP: usize = 215;
    pub const BRK: usize = 214;
    pub const RT_SIGACTION: usize = 134;
    pub const RT_SIGPROCMASK: usize = 135;
    pub const RT_SIGRETURN: usize = 139;
    pub const IOCTL: usize = 16;
    pub const PREAD64: usize = 17;
    pub const PWRITE64: usize = 18;
    pub const READV: usize = 19;
    pub const WRITEV: usize = 20;
    pub const ACCESS: usize = 21;
    pub const PIPE: usize = 22;
    pub const SCHED_YIELD: usize = 24;
    pub const MADVISE: usize = 28;
    pub const DUP: usize = 23;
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
    pub const EXIT: usize = 93;
    pub const WAIT4: usize = 260;
    pub const KILL: usize = 62;
    pub const UNAME: usize = 63;
    pub const FCNTL: usize = 25;
    pub const FSYNC: usize = 74;
    pub const FDATASYNC: usize = 75;
    pub const TRUNCATE: usize = 76;
    pub const FTRUNCATE: usize = 77;
    pub const GETCWD: usize = 179;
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
    pub const SYSINFO: usize = 172;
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
    pub const GETTID: usize = 178;
    pub const TKILL: usize = 200;
    pub const TIME: usize = 13;
    pub const FUTEX: usize = 98;
    pub const SCHED_SETAFFINITY: usize = 203;
    pub const SCHED_GETAFFINITY: usize = 204;
    pub const GETDENTS64: usize = 217;
    pub const SET_TID_ADDRESS: usize = 218;
    pub const FADVISE64: usize = 221;
    pub const CLOCK_GETTIME: usize = 113;
    pub const CLOCK_NANOSLEEP: usize = 230;
    pub const EXIT_GROUP: usize = 94;
    pub const TGKILL: usize = 132;
    pub const OPENAT: usize = 56;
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
