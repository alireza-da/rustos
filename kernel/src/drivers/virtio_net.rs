//! virtio-net over modern virtio PCI: a receive and a transmit queue of 2 KiB buffers.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::virtio::{self, DEVICE_WRITES, Queue, rd};
use crate::mm;
use crate::net::stack::{self, Nic};
use crate::pci::Function;

const F_MAC: u32 = 1 << 5;
/// struct virtio_net_hdr (with VIRTIO_F_VERSION_1, num_buffers included), before every
/// frame; all zero when sending: no offloads.
const HDR: usize = 12;
const BUF: usize = 2048;
const QUEUE: u16 = 64;

struct VirtioNet {
    mac: [u8; 6],
    rx: Queue,
    tx: Queue,
    /// Physical address of each queue entry's buffer, by descriptor.
    rx_bufs: Vec<u64>,
    tx_bufs: Vec<u64>,
    /// Transmit descriptors the device has handed back.
    tx_free: Vec<u16>,
}

pub fn probe(f: &Function) {
    if f.vendor() != 0x1AF4 || !matches!(f.device(), 0x1000 | 0x1041) {
        return;
    }
    match init(f) {
        Some(nic) => {
            let mac = nic.mac;
            let n = stack::add_nic(Box::new(nic));
            println!("virtio-net: eth{} {}", n - 1, fmt_mac(&mac));
        }
        None => println!(
            "virtio-net: {:02x}:{:02x}.{}: not usable",
            f.bus, f.dev, f.func
        ),
    }
}

pub fn fmt_mac(m: &[u8; 6]) -> alloc::string::String {
    alloc::format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5]
    )
}

/// `n` buffers of BUF bytes, two per page.
fn buffers(n: u16) -> Option<Vec<u64>> {
    let mut bufs = Vec::new();
    for _ in 0..n.div_ceil(2) {
        let frame = mm::alloc_frame()?;
        bufs.extend([frame, frame + BUF as u64]);
    }
    bufs.truncate(n as usize);
    Some(bufs)
}

fn init(f: &Function) -> Option<VirtioNet> {
    let (t, features) = virtio::open(f, F_MAC)?;
    if features & F_MAC == 0 {
        return None;
    }
    let rx = t.queue(0, QUEUE)?;
    let tx = t.queue(1, QUEUE)?;
    let mac = core::array::from_fn(|i| rd::<u8>(t.device, i));
    let rx_bufs = buffers(rx.size)?;
    let tx_bufs = buffers(tx.size)?;
    t.start();
    for (i, &buf) in rx_bufs.iter().enumerate() {
        rx.desc(i as u16, buf, BUF as u32, DEVICE_WRITES, 0);
        rx.submit(i as u16);
    }
    let tx_free = (0..tx.size).collect();
    Some(VirtioNet {
        mac,
        rx,
        tx,
        rx_bufs,
        tx_bufs,
        tx_free,
    })
}

impl Nic for VirtioNet {
    fn mac(&self) -> Option<[u8; 6]> {
        Some(self.mac)
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        let (id, len) = self.rx.pop_used()?;
        let buf = self.rx_bufs[id as usize];
        let len = (len as usize).clamp(HDR, BUF);
        let at = mm::phys_to_virt(buf) as *const u8;
        let frame = unsafe { core::slice::from_raw_parts(at.add(HDR), len - HDR) }.to_vec();
        self.rx.submit(id); // the buffer goes back to the device
        Some(frame)
    }

    fn send(&mut self, frame: &[u8]) {
        while let Some((id, _)) = self.tx.pop_used() {
            self.tx_free.push(id);
        }
        let Some(id) = self.tx_free.pop() else {
            return; // queue full: dropped, like a busy wire
        };
        let len = frame.len().min(BUF - HDR);
        let at = mm::phys_to_virt(self.tx_bufs[id as usize]) as *mut u8;
        unsafe {
            core::ptr::write_bytes(at, 0, HDR);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), at.add(HDR), len);
        }
        self.tx
            .desc(id, self.tx_bufs[id as usize], (HDR + len) as u32, 0, 0);
        self.tx.submit(id);
    }
}
