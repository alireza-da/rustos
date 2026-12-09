#![no_std]
#![no_main]
#![cfg_attr(target_arch = "x86_64", feature(abi_x86_interrupt))]

extern crate alloc;

use core::fmt::{self, Write};

use limine::request::{BootloaderInfoRequest, BootloaderPerformanceRequest};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

// Defined before the modules so every module can use it. Holds the lock for the whole line.
macro_rules! println {
    ($($arg:tt)*) => {{
        let _guard = $crate::SERIAL.lock();
        let _ = core::fmt::Write::write_fmt(&mut $crate::Serial, format_args!("{}\n", format_args!($($arg)*)));
    }};
}

mod arch;
mod heap;
mod mm;
mod sched;
#[cfg(debug_assertions)]
mod selftest;
mod sync;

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

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END: RequestsEndMarker = RequestsEndMarker::new();

/// Serializes `println!` lines. The panic handler bypasses it so a panic can't deadlock on it.
static SERIAL: sync::IrqMutex<()> = sync::IrqMutex::new(());

struct Serial;

impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                arch::putc(b'\r');
            }
            arch::putc(b);
        }
        Ok(())
    }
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

    sched::init();
    arch::init();

    // Like Linux's rest_init(): the rest of startup runs as a normal thread, because this
    // thread is now the idle thread and only gets the CPU when nothing else is ready.
    sched::spawn(move || {
        #[cfg(debug_assertions)]
        selftest::run();
        // xtask's boot test waits for a line containing "kernel: init done".
        println!("kernel: init done in {} us", arch::now_us() - t0);
    });
    loop {
        sched::yield_now();
        arch::wait_for_interrupt();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Serial, "kernel panic: {info}");
    arch::halt()
}
