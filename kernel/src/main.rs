#![no_std]
#![no_main]
#![cfg_attr(target_arch = "x86_64", feature(abi_x86_interrupt))]

extern crate alloc;

use core::fmt::{self, Write};

use limine::request::{
    BootloaderInfoRequest, BootloaderPerformanceRequest, ExecutableCmdlineRequest, ModulesRequest,
};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

// Defined before the modules so every module can use it. Holds the lock for the whole line.
macro_rules! println {
    ($($arg:tt)*) => {{
        let _guard = $crate::SERIAL.lock();
        let _ = core::fmt::Write::write_fmt(&mut $crate::Serial, format_args!("{}\n", format_args!($($arg)*)));
    }};
}

mod arch;
mod block;
mod cache;
mod drivers;
mod elf;
mod ext2;
mod fat;
mod file;
mod fs;
mod futex;
mod heap;
mod mm;
mod net;
mod pci;
mod process;
mod procfs;
mod sched;
#[cfg(debug_assertions)]
mod selftest;
mod signal;
mod sync;
mod syscall;
mod tty;
mod vm;
mod wait;

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static REQUESTS_START: RequestsStartMarker = RequestsStartMarker::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOTLOADER_INFO: BootloaderInfoRequest = BootloaderInfoRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOT_PERF: BootloaderPerformanceRequest = BootloaderPerformanceRequest::new();

/// The initramfs (a cpio archive), loaded by Limine.
#[used]
#[unsafe(link_section = ".limine_requests")]
static MODULES: ModulesRequest = ModulesRequest::new();

/// Kernel arguments, as on Linux: root=, rootfstype=, ro, rw, init=.
#[used]
#[unsafe(link_section = ".limine_requests")]
static CMDLINE: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END: RequestsEndMarker = RequestsEndMarker::new();

/// Serializes `println!` lines. The panic handler bypasses it so a panic can't deadlock on it.
static SERIAL: sync::IrqMutex<()> = sync::IrqMutex::new(());

struct Serial;

impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        put_bytes(s.as_bytes(), true);
        Ok(())
    }
}

fn put_bytes(bytes: &[u8], crlf: bool) {
    for &b in bytes {
        if crlf && b == b'\n' {
            arch::putc(b'\r');
        }
        arch::putc(b);
    }
}

/// Raw bytes from user programs (stdout/stderr) to the console.
pub fn console_write(bytes: &[u8], crlf: bool) {
    let _guard = SERIAL.lock();
    put_bytes(bytes, crlf);
}

#[unsafe(no_mangle)]
extern "C" fn kmain() -> ! {
    let t0 = arch::now_us();
    arch::early_init();
    assert!(
        BASE_REVISION.is_supported(),
        "bootloader lacks Limine base revision {}",
        BaseRevision::MAX_SUPPORTED
    );

    if let Some(info) = BOOTLOADER_INFO.response() {
        println!("boot: {} {}", info.name(), info.version());
    }
    if let Some(p) = BOOT_PERF.response() {
        println!(
            "boot: firmware {} us, bootloader {} us",
            p.init_usec.saturating_sub(p.reset_usec),
            p.exec_usec.saturating_sub(p.init_usec),
        );
    }
    println!("mm: {} MiB usable", mm::usable_bytes() >> 20);

    sched::init_cpu();
    arch::init();
    let t1 = arch::now_us();
    arch::start_cpus(ap_main);
    arch::putc(b'S');
    arch::putc(b'M');
    arch::putc(b'P');
    arch::putc(b'\n');
    println!(
        "smp: {} CPUs, started in {} us",
        arch::cpu_count(),
        arch::now_us() - t1
    );

    // Like Linux's rest_init(): the rest of startup runs as a normal thread, because this
    // thread is now the idle thread and only gets the CPU when nothing else is ready.
    // sched::spawn is temporarily replaced with a direct call to debug context switch.
    let init_task = move || {
        arch::putc(b'S');
        arch::putc(b'P');
        arch::putc(b'A');
        arch::putc(b'W');
        arch::putc(b'\n');
        #[cfg(debug_assertions)]
        // selftest::run();
        arch::putc(b'K');
        arch::putc(b'1');
        arch::putc(b'\n');
        println!("kernel: init done in {} us", arch::now_us() - t0);
        let cmdline = CMDLINE.response().map_or("", |r| r.cmdline());
        let words = || cmdline.split_ascii_whitespace();
        let arg = |key: &str| words().find_map(|w| w.strip_prefix(key)?.strip_prefix('='));
        arch::putc(b'N');
        arch::putc(b'1');
        arch::putc(b'\n');
        // net::stack::init();
        arch::putc(b'N');
        arch::putc(b'2');
        arch::putc(b'\n');
        // drivers::probe();
        if arg("ip") == Some("dhcp") {
            net::stack::dhcp(3_000_000);
        }
        let init = arg("init");
        let paths: &[&str] = match arg("root") {
            Some(root) => {
                let read_only = words().any(|w| w == "ro");
                if let Err(e) =
                    fs::mount_root_disk(root, arg("rootfstype").unwrap_or(""), read_only)
                {
                    panic!("VFS: cannot mount root fs on {root}: errno {e}");
                }
                &["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"]
            }
            None => {
                let initramfs = MODULES
                    .response()
                    .and_then(|r| r.modules().first().copied());
                fs::unpack_initramfs(initramfs.expect("no root= and no initramfs").data());
                &["/init"]
            }
        };
        fs::mount_dev();
        let errno = match init {
            Some(init) => process::start_init(&[init], &["HOME=/", "TERM=linux"]),
            None => process::start_init(paths, &["HOME=/", "TERM=linux"]),
        };
        panic!("no working init found: errno {errno}");
    };
    init_task();
    idle()
}

/// Every other CPU, once the boot CPU has started it.
fn ap_main() -> ! {
    sched::init_cpu();
    arch::irq_restore(true);
    idle()
}

/// What each CPU's boot thread does from then on: run whatever is ready, else sleep until
/// the next interrupt. Without a timer interrupt (no GIC wired yet for aarch64), poll the
/// ARM generic timer so `sched::tick` gets called and threads can be preempted.
fn idle() -> ! {
    let mut last_tick = arch::now_us();
    loop {
        sched::yield_now();
        let now = arch::now_us();
        if now.saturating_sub(last_tick) >= 10_000 {
            sched::tick();
            last_tick = now;
        }
        arch::wait_for_interrupt();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    arch::halt_others();
    let _ = writeln!(Serial, "kernel panic: {info}");
    arch::halt()
}
