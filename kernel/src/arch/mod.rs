//! Everything CPU-specific lives behind this module. Each arch exports the same API:
//! `early_init()`, `init()`, `putc(u8)`, `halt() -> !`, `wait_for_interrupt()`,
//! `irq_save() -> bool`, `irq_restore(bool)`, `switch_context(old, new)`,
//! `init_thread_stack(top, arg)`, `map_page(virt, phys)`, `ticks()`, `now_us()`, and `HEAP_BASE`.
//! The timer interrupt must call `sched::tick()` after acknowledging the interrupt.

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use self::x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use self::aarch64::*;

#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "riscv64")]
pub use self::riscv64::*;
