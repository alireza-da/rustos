#![no_std]
#![no_main]

mod arch;

use core::fmt::{self, Write};

use limine::request::{BootloaderInfoRequest, BootloaderPerformanceRequest};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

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

// shortcut: unlocked serial writer, fine while single-core with no interrupts; add a spinlock before SMP/IRQs.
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

macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = writeln!(Serial, $($arg)*);
    }};
}

#[unsafe(no_mangle)]
extern "C" fn kmain() -> ! {
    arch::init();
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

    // xtask's boot test waits for this exact line.
    println!("kernel: init done");
    arch::halt()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("kernel panic: {info}");
    arch::halt()
}
