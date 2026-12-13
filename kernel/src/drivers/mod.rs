//! Device drivers, found on the PCI bus.

mod ahci;
mod e1000;
mod nvme;
mod virtio;
mod virtio_blk;
mod virtio_net;

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::syscall::errno::EIO;
use crate::wait::WaitQueue;
use crate::{arch, pci};

/// Finds and starts every supported device.
pub fn probe() {
    for f in pci::functions() {
        virtio_blk::probe(f);
        ahci::probe(f);
        nvme::probe(f);
        virtio_net::probe(f);
        e1000::probe(f);
    }
}

/// Threads waiting for a device: every device interrupt wakes them.
static IRQ: WaitQueue = WaitQueue::new();

static IRQS: AtomicU64 = AtomicU64::new(0);

/// A device interrupt (MSI) arrived.
pub fn interrupt() {
    IRQS.fetch_add(1, Relaxed);
    IRQ.wake_all();
}

/// Device interrupts so far: a waiter that saw this change missed no wakeup.
pub fn interrupts() -> u64 {
    IRQS.load(Relaxed)
}

pub fn irq_queue() -> &'static WaitQueue {
    &IRQ
}

/// Sleeps until `done` (a device completion), woken by the device's interrupt, and gives
/// up with EIO after 10 seconds. Checks every millisecond too, for devices whose
/// interrupts don't arrive.
fn wait(mut done: impl FnMut() -> bool) -> Result<(), usize> {
    let end = arch::now_us() + 10_000_000;
    loop {
        let tick = (arch::now_us() + 1000).min(end);
        match crate::wait::wait(&[&IRQ], Some(tick), false, || done().then_some(())) {
            Ok(()) => return Ok(()),
            Err(_) if arch::now_us() >= end => return Err(EIO),
            Err(_) => {}
        }
    }
}
