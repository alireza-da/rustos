//! Device drivers, found on the PCI bus.

mod ahci;
mod nvme;
mod virtio_blk;

use crate::syscall::errno::EIO;
use crate::wait::WaitQueue;
use crate::{arch, pci};

/// Finds and starts every supported device.
pub fn probe() {
    for f in pci::functions() {
        virtio_blk::probe(f);
        ahci::probe(f);
        nvme::probe(f);
    }
}

/// Threads waiting for a device: every device interrupt wakes them.
static IRQ: WaitQueue = WaitQueue::new();

/// A device interrupt (MSI) arrived.
pub fn interrupt() {
    IRQ.wake_all();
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
