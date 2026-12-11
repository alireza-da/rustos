//! Per-CPU state, reached through the GS base while in the kernel, and starting the other
//! CPUs (application processors), which Limine has already brought into long mode.
//!
//! GS follows the Linux convention: in the kernel it points at this CPU's `Cpu`; in user
//! mode it holds the program's value, swapped in and out with `swapgs` on every kernel entry
//! and exit from user mode.

use alloc::boxed::Box;
use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use limine::mp::MpInfo;
use limine::request::MpRequest;
use x86_64::VirtAddr;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
use x86_64::registers::model_specific::{Efer, EferFlags, GsBase, KernelGsBase};

use super::{apic, gdt, idt, syscall};

#[used]
#[unsafe(link_section = ".limine_requests")]
static MP: MpRequest = MpRequest::new(0);

/// This CPU's state. The first fields are read by assembly at fixed offsets from GS.
#[repr(C)]
pub struct Cpu {
    this: *mut Cpu,
    /// Kernel stack top of the running thread (gs:8): where `syscall` entry switches to.
    pub(super) kernel_rsp: usize,
    /// The user stack pointer while `syscall` entry saves it (gs:16).
    user_rsp: usize,
    /// 0 for the boot CPU, then 1, 2, ... in Limine's order (gs:24).
    index: usize,
    pub tables: gdt::Tables,
}

pub const KERNEL_RSP: usize = 8;
pub const USER_RSP: usize = 16;
const INDEX: usize = 24;

impl Cpu {
    const fn new() -> Self {
        Cpu {
            this: core::ptr::null_mut(),
            kernel_rsp: 0,
            user_rsp: 0,
            index: 0,
            tables: gdt::Tables::new(),
        }
    }
}

/// Most CPUs used; any beyond are left off.
pub const MAX: usize = 256;

static mut BOOT_CPU: Cpu = Cpu::new();
/// Local APIC id of each CPU by index, for interrupts aimed at one CPU.
static LAPIC_IDS: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];
/// CPUs running the kernel so far.
static ONLINE: AtomicUsize = AtomicUsize::new(1);
static AP_MAIN: spin::Once<fn() -> !> = spin::Once::new();

/// This CPU's number: 0 for the boot CPU.
pub fn index() -> usize {
    let i;
    unsafe {
        asm!("mov {}, gs:[{}]", out(reg) i, const INDEX, options(nostack, readonly, preserves_flags))
    };
    i
}

/// This CPU's state. Only this CPU changes it, with interrupts off.
pub fn this() -> &'static mut Cpu {
    let p: *mut Cpu;
    unsafe {
        asm!("mov {}, gs:[0]", out(reg) p, options(nostack, readonly, preserves_flags));
        &mut *p
    }
}

pub fn count() -> usize {
    ONLINE.load(Ordering::Acquire)
}

pub fn lapic_id(index: usize) -> u32 {
    LAPIC_IDS[index].load(Ordering::Relaxed)
}

/// Sets up the CPU this runs on: descriptor tables, GS, CPU features and `syscall`.
fn init_cpu(cpu: &'static mut Cpu, index: usize, lapic_id: u32) {
    cpu.this = cpu;
    cpu.index = index;
    LAPIC_IDS[index].store(lapic_id, Ordering::Relaxed);
    let at = VirtAddr::from_ptr(cpu as *const Cpu);
    gdt::load(&mut cpu.tables);
    GsBase::write(at);
    KernelGsBase::write(VirtAddr::zero()); // the user value, swapped in on the way out
    idt::init();
    // Needed for NO_EXECUTE mappings; every x86_64 CPU supports it.
    unsafe { Efer::update(|f| f.insert(EferFlags::NO_EXECUTE_ENABLE)) };
    // SSE for user programs (the kernel itself is soft-float and never touches it), and
    // read-only pages stay read-only for the kernel too.
    unsafe {
        Cr0::update(|f| {
            f.remove(Cr0Flags::EMULATE_COPROCESSOR);
            f.insert(Cr0Flags::MONITOR_COPROCESSOR | Cr0Flags::WRITE_PROTECT);
        });
        Cr4::update(|f| f.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE));
    }
    syscall::init();
}

/// The boot CPU, before anything else: its LAPIC id comes later, from Limine.
pub fn init_boot_cpu() {
    init_cpu(unsafe { (&raw mut BOOT_CPU).as_mut().unwrap() }, 0, 0);
}

/// Starts every other CPU in `main` and waits until all are running.
pub fn start_others(main: fn() -> !) {
    let Some(mp) = MP.response() else { return };
    LAPIC_IDS[0].store(mp.bsp_lapic_id, Ordering::Relaxed);
    AP_MAIN.call_once(|| main);
    let others = mp.cpus().iter().filter(|c| c.lapic_id != mp.bsp_lapic_id);
    let others = others.take(MAX - 1);
    for (i, info) in others.enumerate() {
        let cpu = Box::leak(unsafe { Box::<Cpu>::new_zeroed().assume_init() });
        cpu.index = i + 1;
        info.bootstrap(ap_entry, cpu as *mut Cpu as u64);
    }
    let want = mp.cpus().len().min(MAX);
    let start = super::now_us();
    while count() < want && super::now_us() - start < 1_000_000 {
        core::hint::spin_loop();
    }
    if count() < want {
        println!("smp: only {} of {want} CPUs started", count());
    }
}

unsafe extern "C" fn ap_entry(info: &MpInfo) -> ! {
    let cpu = unsafe { &mut *(info.extra_argument() as *mut Cpu) };
    init_cpu(cpu, cpu.index, info.lapic_id);
    apic::init_other();
    ONLINE.fetch_add(1, Ordering::Release);
    AP_MAIN.get().expect("AP started before its entry was set")()
}
