use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicU8, AtomicU64};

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
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

const VALID: u64 = 0b11; // table or page descriptor
const PAGE_BIT: u64 = 1 << 1; // L3 page
const AF: u64 = 1 << 10;
const SH_INNER: u64 = 3 << 8;
const AP_RW_EL1: u64 = 0 << 6;
const AP_RO_EL1: u64 = 2 << 6;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

/// MAIR_EL1 attribute indices for Normal WB memory and Device memory, discovered at init.
static NORMAL_IDX: AtomicU8 = AtomicU8::new(1);
static DEVICE_IDX: AtomicU8 = AtomicU8::new(0);

static KERNEL_ROOT: LazyLock<u64> = LazyLock::new(|| {
    let v: u64;
    unsafe {
        core::arch::asm!("mrs {}, ttbr1_el1", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v & ADDR_MASK
});

static MAPPER: LazyLock<IrqMutex<()>> = LazyLock::new(|| IrqMutex::new(()));

fn table_virt(pa: u64) -> *mut u64 {
    mm::phys_to_virt(pa & ADDR_MASK) as *mut u64
}

unsafe fn zero_table(pa: u64) {
    unsafe {
        core::ptr::write_bytes(mm::phys_to_virt(pa) as *mut u8, 0, PAGE);
    }
}

fn attr(idx: u8) -> u64 {
    ((idx & 7) as u64) << 2
}

fn normal_flags() -> u64 {
    attr(NORMAL_IDX.load(Relaxed)) | SH_INNER | AP_RW_EL1 | PXN | UXN
}

fn device_flags() -> u64 {
    // Device memory must be non-shareable (SH=0) and non-executable.
    attr(DEVICE_IDX.load(Relaxed)) | AP_RW_EL1 | PXN | UXN
}

/// Read MAIR_EL1 and pick attribute indices for Normal WB and Device memory.
fn decode_mair() {
    let mair: u64;
    unsafe {
        core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack, preserves_flags))
    };
    let mut normal = None;
    let mut device = None;
    for i in 0..8u8 {
        let b = ((mair >> (i as u64 * 8)) & 0xff) as u8;
        // Normal memory with write-back caching on inner and outer (0xff, 0xee, ...).
        if normal.is_none() && (b & 0xcc) == 0xcc {
            normal = Some(i);
        }
        // Device encoding: upper nibble zero (nGnRnE, nGnRE, nGRE, GRE).
        if device.is_none() && (b & 0xf0) == 0x00 {
            device = Some(i);
        }
    }
    NORMAL_IDX.store(normal.unwrap_or(1), Relaxed);
    DEVICE_IDX.store(device.unwrap_or(0), Relaxed);
}

fn walk(root: u64, virt: usize, create: bool) -> Option<*mut u64> {
    let mut table = root;
    let idx = |shift: usize| -> usize { (virt >> shift) & 0x1ff };
    for (level, shift) in [(0usize, 39usize), (1, 30), (2, 21)].iter().copied() {
        let entry = unsafe { &mut *table_virt(table).add(idx(shift)) };
        let val = *entry;
        if val & 0b11 != 0b11 {
            if !create {
                return None;
            }
            let frame = mm::alloc_frame()?;
            unsafe { zero_table(frame) };
            *entry = (frame & ADDR_MASK) | VALID;
            table = frame;
        } else {
            // A block mapping (L1/L2) cannot be descended into.
            if level > 0 && (val & 0b11) == 0b01 {
                return None;
            }
            table = val & ADDR_MASK;
        }
    }
    Some(unsafe { table_virt(table).add(idx(12)) })
}

pub fn init() {
    decode_mair();
    // Ensure HEAP_BASE and MMIO_BASE top-level entries exist.
    let root = *KERNEL_ROOT;
    let hhdm_offset = mm::phys_to_virt(0);
    // Debug output via UART (already mapped in early_init before paging::init)
    {
        let hex_chars = b"0123456789abcdef";
        let mut put_hex = |val: u64| {
            for i in (0..16).rev() {
                let nibble = ((val >> (i * 4)) & 0xf) as usize;
                super::putc(hex_chars[nibble]);
            }
        };
        let mut put_str = |s: &str| {
            for &b in s.as_bytes() {
                super::putc(b);
            }
        };
        put_str("paging: KERNEL_ROOT=");
        put_hex(root);
        super::putc(b'\n');
        put_str("paging: HHDM offset=");
        put_hex(hhdm_offset);
        super::putc(b'\n');
        for region in [super::HEAP_BASE, super::MMIO_BASE] {
            let i = (region >> 39) & 0x1ff;
            let entry = unsafe { &mut *table_virt(root).add(i) };
            let val = *entry;
            put_str("paging: region=");
            put_hex(region as u64);
            put_str(", idx=");
            put_hex(i as u64);
            put_str(", entry=");
            put_hex(val);
            super::putc(b'\n');
            if *entry & 0b11 != 0b11 {
                let frame = mm::alloc_frame().expect("out of memory");
                let virt = mm::phys_to_virt(frame);
                put_str("paging: alloc frame=");
                put_hex(frame);
                put_str(", virt=");
                put_hex(virt);
                super::putc(b'\n');
                unsafe { zero_table(frame) };
                *entry = (frame & ADDR_MASK) | VALID;
            }
        }
    }
}

pub fn map(virt: usize, phys: u64, flags: u64) -> Result<(), &'static str> {
    let _g = MAPPER.lock();
    let pte = walk(*KERNEL_ROOT, virt, true).ok_or("page mapping failed")?;
    unsafe {
        *pte = (phys & ADDR_MASK) | flags | VALID | PAGE_BIT | AF;
    }
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {va}",
            "dsb ish",
            "isb",
            va = in(reg) (virt >> 12) as u64,
            options(nostack)
        )
    };
    Ok(())
}

pub fn map_page(virt: usize, phys: u64) -> Result<(), &'static str> {
    map(virt, phys, normal_flags())
}

pub fn map_mmio(virt: usize, phys: u64) -> Result<(), &'static str> {
    map(virt, phys, device_flags())
}

pub fn set_page(_root: u64, _virt: usize, _phys: u64, _prot: Prot) -> Result<(), &'static str> {
    Err("aarch64 paging: not yet")
}
pub fn unmap_range(_root: u64, _start: usize, _end: usize) -> Vec<u64> {
    Vec::new()
}
pub fn protect_range(_root: u64, _start: usize, _end: usize, _prot: &dyn Fn(u64) -> Prot) {}
pub fn protect_user(_root: u64, _virt: usize, _prot: Prot) -> bool {
    false
}
pub fn flush_tlb(_root: u64) {
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        )
    }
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
    Err("aarch64 paging: not yet")
}
pub fn phys_of(_root: u64, _virt: usize) -> Option<u64> {
    None
}
