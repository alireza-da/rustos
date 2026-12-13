//! AHCI SATA controllers: each port with a disk is a block device. One command at a time
//! per port, through command slot 0.

use alloc::sync::Arc;

use super::wait;
use crate::block::{self, BlockDevice};
use crate::mm;
use crate::pci::Function;
use crate::sync::Lock;
use crate::syscall::errno::EIO;

// HBA registers.
const CAP: usize = 0x00;
const GHC: usize = 0x04;
const PI: usize = 0x0C;
const CAP2: usize = 0x24;
const BOHC: usize = 0x28;
// Port registers, from 0x100 + 0x80 * port.
const P_CLB: usize = 0x00;
const P_FB: usize = 0x08;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SERR: usize = 0x30;
const P_CI: usize = 0x38;

const CMD_ST: u32 = 1;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const TFD_ERR: u32 = 1;
const TFD_DRQ: u32 = 1 << 3;
const TFD_BSY: u32 = 1 << 7;
const IS_TFES: u32 = 1 << 30;

const SIG_ATA: u32 = 0x0000_0101;

const IDENTIFY: u8 = 0xEC;
const READ_DMA_EXT: u8 = 0x25;
const WRITE_DMA_EXT: u8 = 0x35;
const FLUSH_CACHE_EXT: u8 = 0xEA;

// Layout of a port's page: command list, received FISes, command table for slot 0.
const RFIS: u64 = 1024;
const TABLE: u64 = 2048;

struct Port {
    regs: usize,
    /// Page holding the command list, received FIS area and command table.
    frame: u64,
    sectors: u64,
    /// The controller can reach memory above 4 GiB.
    wide: bool,
    lock: Lock<()>,
}

fn rd(base: usize, off: usize) -> u32 {
    unsafe { ((base + off) as *const u32).read_volatile() }
}

fn wr(base: usize, off: usize, v: u32) {
    unsafe { ((base + off) as *mut u32).write_volatile(v) }
}

pub fn probe(f: &Function) {
    if f.class() != (1, 6, 1) {
        return;
    }
    let Some(hba) = f.map_bar(5) else { return };
    f.enable();
    f.enable_msi();
    // Take the controller from the firmware if it says it owns it.
    if rd(hba, CAP2) & 1 != 0 {
        wr(hba, BOHC, rd(hba, BOHC) | 1 << 1);
        let _ = wait(|| rd(hba, BOHC) & 1 == 0);
    }
    wr(hba, GHC, rd(hba, GHC) | 1 << 31 | 1 << 1); // AHCI mode, interrupts on
    let wide = rd(hba, CAP) & 1 << 31 != 0;
    let implemented = rd(hba, PI);
    for i in (0..32).filter(|i| implemented & 1 << i != 0) {
        let regs = hba + 0x100 + 0x80 * i;
        // A device is present and the link is up; ATAPI (CD) drives aren't disks.
        if rd(regs, P_SSTS) & 0xF != 3 || rd(regs, P_SIG) != SIG_ATA {
            continue;
        }
        match Port::new(regs, wide) {
            Some(port) => block::add("sd", 8, Arc::new(port)),
            None => println!("ahci: port {i}: disk not responding"),
        }
    }
}

impl Port {
    fn new(regs: usize, wide: bool) -> Option<Port> {
        // Stop the command engine before moving its memory.
        wr(regs, P_CMD, rd(regs, P_CMD) & !(CMD_ST | CMD_FRE));
        wait(|| rd(regs, P_CMD) & (CMD_CR | CMD_FR) == 0).ok()?;
        let frame = mm::alloc_frame()?;
        unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, 4096) };
        wr(regs, P_CLB, frame as u32);
        wr(regs, P_CLB + 4, (frame >> 32) as u32);
        wr(regs, P_FB, (frame + RFIS) as u32);
        wr(regs, P_FB + 4, ((frame + RFIS) >> 32) as u32);
        wr(regs, P_SERR, u32::MAX);
        wr(regs, P_IS, u32::MAX);
        wr(regs, P_IE, 1); // device-to-host register FIS: a command finished
        wr(regs, P_CMD, rd(regs, P_CMD) | CMD_FRE);
        wr(regs, P_CMD, rd(regs, P_CMD) | CMD_ST);
        let mut port = Port {
            regs,
            frame,
            sectors: 0,
            wide,
            lock: Lock::new(()),
        };
        let id = mm::alloc_frame()?;
        let ok = port.command(IDENTIFY, 0, 0, id, 512, false).is_ok();
        let w = |i: usize| unsafe { (mm::phys_to_virt(id) as *const u16).add(i).read() } as u64;
        port.sectors = if w(83) & 1 << 10 != 0 {
            w(100) | w(101) << 16 | w(102) << 32 | w(103) << 48
        } else {
            w(60) | w(61) << 16
        };
        unsafe { mm::free_frame(id) };
        (ok && port.sectors > 0).then_some(port)
    }

    /// Runs ATA `command` on `count` sectors from `lba`, moving `len` bytes at `phys`.
    fn command(
        &self,
        command: u8,
        lba: u64,
        count: u16,
        phys: u64,
        len: usize,
        write: bool,
    ) -> Result<(), usize> {
        if !self.wide && phys + len as u64 > 1 << 32 {
            return Err(EIO); // shortcut: no bounce buffer below 4 GiB for 32-bit controllers
        }
        let _g = self.lock.lock();
        let regs = self.regs;
        let page = mm::phys_to_virt(self.frame) as usize;
        let table = page + TABLE as usize;
        // Command header 0: FIS length 5 dwords, write flag, one PRD entry if data.
        let prdtl = (len > 0) as u32;
        let header = page as *mut u32;
        unsafe {
            header.write_volatile(5 | (write as u32) << 6 | prdtl << 16);
            header.add(1).write_volatile(0);
            header.add(2).write_volatile((self.frame + TABLE) as u32);
            header
                .add(3)
                .write_volatile(((self.frame + TABLE) >> 32) as u32);
        }
        // Host-to-device register FIS.
        let fis = unsafe { core::slice::from_raw_parts_mut(table as *mut u8, 0x80) };
        fis.fill(0);
        fis[0] = 0x27;
        fis[1] = 0x80;
        fis[2] = command;
        fis[4..7].copy_from_slice(&lba.to_le_bytes()[..3]);
        fis[7] = 0x40; // LBA mode
        fis[8..11].copy_from_slice(&lba.to_le_bytes()[3..6]);
        fis[12..14].copy_from_slice(&count.to_le_bytes());
        if len > 0 {
            let prd = (table + 0x80) as *mut u32;
            unsafe {
                prd.write_volatile(phys as u32);
                prd.add(1).write_volatile((phys >> 32) as u32);
                prd.add(2).write_volatile(0);
                prd.add(3).write_volatile(len as u32 - 1);
            }
        }
        wait(|| rd(regs, P_TFD) & (TFD_BSY | TFD_DRQ) == 0)?;
        wr(regs, P_IS, u32::MAX);
        wr(regs, P_CI, 1);
        wait(|| rd(regs, P_CI) & 1 == 0 || rd(regs, P_IS) & IS_TFES != 0)?;
        if rd(regs, P_IS) & IS_TFES != 0 || rd(regs, P_TFD) & TFD_ERR != 0 {
            // shortcut: no port reset after an error; later commands may fail too.
            return Err(EIO);
        }
        Ok(())
    }
}

impl BlockDevice for Port {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn io(&self, write: bool, sector: u64, phys: u64, len: usize) -> Result<(), usize> {
        let command = if write { WRITE_DMA_EXT } else { READ_DMA_EXT };
        let count = (len / block::SECTOR) as u16;
        self.command(command, sector, count, phys, len, write)
    }

    fn flush(&self) -> Result<(), usize> {
        self.command(FLUSH_CACHE_EXT, 0, 0, 0, 0, false)
    }
}
