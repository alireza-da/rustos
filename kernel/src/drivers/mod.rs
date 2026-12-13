//! Device drivers, found on the PCI bus.

mod ahci;
mod nvme;
mod virtio_blk;

use crate::syscall::errno::EIO;
use crate::{arch, pci, sched};

/// Finds and starts every supported device.
pub fn probe() {
    for f in pci::functions() {
        virtio_blk::probe(f);
        ahci::probe(f);
        nvme::probe(f);
    }
}

/// Waits for `done` (a device completion): lets other threads run meanwhile, and gives up
/// with EIO after 10 seconds.
// shortcut: polls instead of sleeping until the device's interrupt.
fn wait(mut done: impl FnMut() -> bool) -> Result<(), usize> {
    let start = arch::now_us();
    while !done() {
        if arch::now_us() - start > 10_000_000 {
            return Err(EIO);
        }
        sched::yield_now();
    }
    Ok(())
}
