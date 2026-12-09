//! Everything CPU-specific lives behind this module. Each arch exports the same API:
//! `init()`, `putc(u8)`, `halt() -> !`.

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;
