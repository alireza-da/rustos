//! Intel 8254x (e1000) and 82574 (e1000e) network cards, with legacy descriptors.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::virtio::{rd, wr};
use super::virtio_net::fmt_mac;
use crate::net::stack::{self, Nic};
use crate::pci::Function;
use crate::{drivers, mm};

const CTRL: usize = 0x0000;
const ICR: usize = 0x00C0;
const IMS: usize = 0x00D0;
const IMC: usize = 0x00D8;
const RCTL: usize = 0x0100;
const TCTL: usize = 0x0400;
const TIPG: usize = 0x0410;
const RDBAL: usize = 0x2800;
const RDBAH: usize = 0x2804;
const RDLEN: usize = 0x2808;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;
const TDBAL: usize = 0x3800;
const TDBAH: usize = 0x3804;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
const MTA: usize = 0x5200;
const RAL: usize = 0x5400;
const RAH: usize = 0x5404;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
/// Accept all multicast: IPv6 neighbor discovery and router advertisements need it.
const RCTL_MPE: u32 = 1 << 4;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
/// Interrupt causes: transmit done, link change, receive threshold and timer.
const INTERRUPTS: u32 = 1 | 1 << 2 | 1 << 4 | 1 << 7;
const DD: u8 = 1;
const CMD_EOP: u8 = 1;
const CMD_IFCS: u8 = 1 << 1;
const CMD_RS: u8 = 1 << 3;

/// Descriptors per ring: 256 × 16 bytes fills one page.
const RING: usize = 256;
const BUF: usize = 2048;

struct E1000 {
    regs: usize,
    mac: [u8; 6],
    /// Ring pages (physical).
    rx_ring: u64,
    tx_ring: u64,
    rx_bufs: Vec<u64>,
    tx_bufs: Vec<u64>,
    /// Next receive descriptor to look at.
    rx_next: usize,
    /// Next transmit descriptor to fill.
    tx_next: usize,
    polled: bool,
}

pub fn probe(f: &Function) {
    // 82540EM (QEMU's e1000), 82545EM, 82574L (QEMU's e1000e).
    if f.vendor() != 0x8086 || !matches!(f.device(), 0x100E | 0x100F | 0x10D3) {
        return;
    }
    match init(f) {
        Some(nic) => {
            let (mac, polled) = (nic.mac, nic.polled);
            let n = stack::add_nic(Box::new(nic));
            let how = if polled { " (polled)" } else { "" };
            println!("e1000: eth{} {}{how}", n - 1, fmt_mac(&mac));
        }
        None => println!("e1000: {:02x}:{:02x}.{}: not usable", f.bus, f.dev, f.func),
    }
}

fn page() -> Option<u64> {
    let frame = mm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, 4096) };
    Some(frame)
}

fn init(f: &Function) -> Option<E1000> {
    let regs = f.map_bar(0)?;
    f.enable();
    let reg = |off| rd::<u32>(regs, off);
    let set = |off, v: u32| wr::<u32>(regs, off, v);
    set(IMC, u32::MAX);
    // The 82574 has MSI; the 8254x only INTx, which is level-triggered: reading ICR in
    // the interrupt handler lowers it.
    let polled = !f.enable_msi_only() && {
        let intx = f.enable_intx();
        if intx {
            drivers::on_interrupt(
                |regs| {
                    let _ = rd::<u32>(regs, ICR);
                },
                regs,
            );
        }
        !intx
    };
    set(CTRL, reg(CTRL) | CTRL_RST);
    for _ in 0..1_000_000 {
        if reg(CTRL) & CTRL_RST == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    set(IMC, u32::MAX);
    let _ = reg(ICR);
    set(CTRL, reg(CTRL) | CTRL_SLU);
    let (lo, hi) = (reg(RAL), reg(RAH));
    let mac = [
        lo as u8,
        (lo >> 8) as u8,
        (lo >> 16) as u8,
        (lo >> 24) as u8,
        hi as u8,
        (hi >> 8) as u8,
    ];
    set(RAH, hi | 1 << 31); // address valid
    for i in 0..128 {
        set(MTA + 4 * i, 0);
    }

    let (rx_ring, tx_ring) = (page()?, page()?);
    let bufs = || -> Option<Vec<u64>> {
        let mut v = Vec::new();
        for _ in 0..RING / 2 {
            let frame = mm::alloc_frame()?;
            v.extend([frame, frame + BUF as u64]);
        }
        Some(v)
    };
    let (rx_bufs, tx_bufs) = (bufs()?, bufs()?);
    let rx = mm::phys_to_virt(rx_ring) as usize;
    for (i, &b) in rx_bufs.iter().enumerate() {
        wr::<u64>(rx, 16 * i, b);
    }
    let ring_len = (RING * 16) as u32;
    set(RDBAL, rx_ring as u32);
    set(RDBAH, (rx_ring >> 32) as u32);
    set(RDLEN, ring_len);
    set(RDH, 0);
    set(RDT, RING as u32 - 1);
    set(RCTL, RCTL_EN | RCTL_BAM | RCTL_MPE | RCTL_SECRC); // 2 KiB buffers
    set(TDBAL, tx_ring as u32);
    set(TDBAH, (tx_ring >> 32) as u32);
    set(TDLEN, ring_len);
    set(TDH, 0);
    set(TDT, 0);
    set(TCTL, TCTL_EN | TCTL_PSP | 0x10 << 4 | 0x40 << 12);
    set(TIPG, 0x0060_200A);
    if !polled {
        set(IMS, INTERRUPTS);
    }
    Some(E1000 {
        regs,
        mac,
        rx_ring,
        tx_ring,
        rx_bufs,
        tx_bufs,
        rx_next: 0,
        tx_next: 0,
        polled,
    })
}

impl Nic for E1000 {
    fn mac(&self) -> Option<[u8; 6]> {
        Some(self.mac)
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        let _ = rd::<u32>(self.regs, ICR); // acknowledges the interrupt
        let ring = mm::phys_to_virt(self.rx_ring) as usize;
        let d = ring + 16 * self.rx_next;
        if rd::<u8>(d, 12) & DD == 0 {
            return None;
        }
        let len = (rd::<u16>(d, 8) as usize).min(BUF);
        let at = mm::phys_to_virt(self.rx_bufs[self.rx_next]) as *const u8;
        let frame = unsafe { core::slice::from_raw_parts(at, len) }.to_vec();
        wr::<u8>(d, 12, 0);
        // The descriptor goes back to the card: the tail is the last one it may fill.
        wr::<u32>(self.regs, RDT, self.rx_next as u32);
        self.rx_next = (self.rx_next + 1) % RING;
        Some(frame)
    }

    fn send(&mut self, frame: &[u8]) {
        let ring = mm::phys_to_virt(self.tx_ring) as usize;
        let d = ring + 16 * self.tx_next;
        let used = rd::<u8>(d, 11) != 0; // a command byte left by an earlier send
        if used && rd::<u8>(d, 12) & DD == 0 {
            return; // ring full: dropped
        }
        let len = frame.len().min(BUF);
        let buf = self.tx_bufs[self.tx_next];
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), mm::phys_to_virt(buf) as *mut u8, len)
        };
        wr::<u64>(d, 0, buf);
        wr::<u16>(d, 8, len as u16);
        wr::<u8>(d, 11, CMD_EOP | CMD_IFCS | CMD_RS);
        wr::<u8>(d, 12, 0);
        self.tx_next = (self.tx_next + 1) % RING;
        wr::<u32>(self.regs, TDT, self.tx_next as u32);
    }

    fn polled(&self) -> bool {
        self.polled
    }
}
