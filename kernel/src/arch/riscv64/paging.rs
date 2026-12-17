//! RISC-V Sv39 paging stub: page table walk, map, and MMIO mapping.
//!
//! Sv39: 3 levels (L2, L1, L0), 9 bits each, 4KB pages. VA = 39 bits.

use alloc::vec::Vec;
use spin::LazyLock;

use crate::mm;
use crate::sync::IrqMutex;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

const PAGE: usize = mm::PAGE_SIZE as usize;

const PAGE_TABLE: u64 = 0b001; // next-level page table
const PAGE_PAGE: u64 = 0b011; // leaf page
const VALID: u64 = 1 << 0;
const READ: u64 = 1 << 1;
const WRITE: u64 = 1 << 2;
const EXEC: u64 = 1 << 3;
const USER: u64 = 1 << 4;
const GLOBAL: u64 = 1 << 5;
const ACCESSED: u64 = 1 << 6;
const DIRTY: u64 = 1 << 7;
const RSRV: u64 = 1 << 8;
const NX: u64 = 1 << 63;

static KERNEL_ROOT: LazyLock<u64> = LazyLock::new(|| {
    let v: u64;
    unsafe {
        core::arch::asm!("csrr {}, satp", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    // Sv39 mode = 8 << 60, PPN in lower 44 bits.
    v & 0x0000_ffff_ffff_ffff
});

static MAPPER: LazyLock<IrqMutex<()>> = LazyLock::new(|| IrqMutex::new(()));

fn table_virt(pa: u64) -> *mut u64 {
    mm::phys_to_virt(pa & 0x0000_ffff_ffff_ffff) as *mut u64
}

unsafe fn zero_table(pa: u64) {
    unsafe {
        core::ptr::write_bytes(mm::phys_to_virt(pa) as *mut u8, 0, PAGE);
    }
}

/// Index into page-table level `lvl` (0 = L2 top, 1 = L1, 2 = L0 leaf).
fn idx(virt: usize, lvl: usize) -> usize {
    match lvl {
        0 => (virt >> 30) & 0x1ff,
        1 => (virt >> 21) & 0x1ff,
        _ => (virt >> 12) & 0x1ff,
    }
}

fn walk(root: u64, virt: usize, create: bool) -> Option<*mut u64> {
    let mut table = root;
    for lvl in 0..3 {
        let entry = unsafe { &mut *table_virt(table).add(idx(virt, lvl)) };
        let val = *entry;
        if val & VALID == 0 {
            if !create {
                return None;
            }
            let frame = mm::alloc_frame()?;
            unsafe { zero_table(frame) };
            *entry = (frame & 0x0000_ffff_ffff_ffff) | PAGE_TABLE | VALID;
            table = frame;
        } else if lvl < 2 && (val & PAGE_PAGE) != 0 {
            // A leaf page cannot be descended into at L2/L1.
            return None;
        } else {
            table = val & 0x0000_ffff_ffff_ffff;
        }
    }
    Some(unsafe { table_virt(table).add(idx(virt, 2)) })
}

pub fn init() {
    // Ensure HEAP_BASE and MMIO_BASE top-level (L2) entries exist.
    let root = *KERNEL_ROOT;
    for region in [super::HEAP_BASE, super::MMIO_BASE] {
        let i = idx(region, 0);
        let entry = unsafe { &mut *table_virt(root).add(i) };
        if *entry & VALID == 0 {
            let frame = mm::alloc_frame().expect("out of memory");
            unsafe { zero_table(frame) };
            *entry = (frame & 0x0000_ffff_ffff_ffff) | PAGE_TABLE | VALID;
        }
    }
}

pub fn map(virt: usize, phys: u64, flags: u64) -> Result<(), &'static str> {
    let _g = MAPPER.lock();
    let pte = walk(*KERNEL_ROOT, virt, true).ok_or("page mapping failed")?;
    unsafe {
        *pte = (phys & 0x0000_ffff_ffff_ffff) | flags | VALID | PAGE_PAGE;
    }
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
    Ok(())
}

pub fn map_page(virt: usize, phys: u64) -> Result<(), &'static str> {
    map(virt, phys, READ | WRITE | ACCESSED)
}

pub fn map_mmio(virt: usize, phys: u64) -> Result<(), &'static str> {
    map(virt, phys, READ | WRITE | ACCESSED | NX)
}

pub fn set_page(_root: u64, _virt: usize, _phys: u64, _prot: Prot) -> Result<(), &'static str> {
    Err("riscv64 paging: not yet")
}
pub fn unmap_range(_root: u64, _start: usize, _end: usize) -> Vec<u64> {
    Vec::new()
}
pub fn protect_range(_root: u64, _start: usize, _end: usize, _prot: &dyn Fn(u64) -> Prot) {}
pub fn protect_user(_root: u64, _virt: usize, _prot: Prot) -> bool {
    false
}
pub fn flush_tlb(_root: u64) {
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) }
}
pub fn new_address_space() -> Option<u64> {
    Some(*KERNEL_ROOT)
}
pub fn fork_address_space(
    _root: u64,
    _share: &mut dyn FnMut(usize, u64) -> Option<bool>,
) -> Option<u64> {
    Some(*KERNEL_ROOT)
}
pub fn free_address_space(_root: u64) {}
pub fn current_root() -> u64 {
    *KERNEL_ROOT
}
pub fn switch_root(_root: u64) {}
pub fn kernel_root() -> u64 {
    *KERNEL_ROOT
}
pub fn resident_pages(_root: u64) -> usize {
    0
}
pub fn pte(_root: u64, _virt: usize) -> Option<(u64, bool)> {
    None
}
pub fn map_user(_root: u64, _virt: usize, _phys: u64, _prot: Prot) -> Result<(), &'static str> {
    Err("riscv64 paging: not yet")
}
pub fn phys_of(_root: u64, _virt: usize) -> Option<u64> {
    None
}
