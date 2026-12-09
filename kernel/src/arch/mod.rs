//! Everything CPU-specific lives behind this module. Each arch exports the same API:
//! `early_init()`, `init()`, `putc(u8)`, `halt() -> !`, `wait_for_interrupt()`,
//! `map_page(virt, phys)`, `ticks()`, `now_us()`, and `HEAP_BASE`.

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use self::x86_64::*;
