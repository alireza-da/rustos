use alloc::vec::Vec;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::Ordering::Relaxed;

use spin::LazyLock;

use crate::mm;
use crate::sync::IrqMutex;

const PAGE: usize = mm::PAGE_SIZE as usize;

/// User page protection, as in mmap's PROT_* bits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}
const ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

const VALID: u64 = 0b11; // table or page descriptor
const PAGE_BIT: u64 = 1 << 1; // L3 page
const AF: u64 = 1 << 10;
const SH_INNER: u64 = 3 << 8;
const N_G: u64 = 1 << 11;
const AP_RW_EL1: u64 = 0 << 6;
const AP_RW_EL0: u64 = 1 << 6;
const AP_RO_EL0: u64 = 3 << 6;
const AP_RO_BIT: u64 = 1 << 7;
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
pub fn decode_mair() {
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

fn index(virt: usize, shift: usize) -> usize {
    (virt >> shift) & 0x1ff
}

/// Walks the 4-level table `root` to the L3 entry for `virt`.
fn walk(root: u64, virt: usize, create: bool) -> Option<*mut u64> {
    let mut table = root;
    for shift in [39usize, 30, 21] {
        let entry = unsafe { &mut *table_virt(table).add(index(virt, shift)) };
        let val = *entry;
        if val & VALID != VALID {
            if !create {
                return None;
            }
            let frame = mm::alloc_frame()?;
            unsafe { zero_table(frame) };
            *entry = (frame & ADDR_MASK) | VALID;
            table = frame;
        } else {
            table = val & ADDR_MASK;
        }
    }
    Some(unsafe { table_virt(table).add(index(virt, 12)) })
}

fn leaf(root: u64, virt: usize) -> Option<*mut u64> {
    let entry = walk(root, virt, false)?;
    let val = unsafe { *entry };
    (val & VALID == VALID && val & PAGE_BIT != 0).then_some(entry)
}

/// Enables 48-bit TTBR0 translations for user space (4 KiB granule, 4 levels).
fn init_user_tcr() {
    let tcr: u64;
    unsafe {
        core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack, preserves_flags))
    };
    // T0SZ=16 (48-bit), TG0=4 KiB, SH0=inner shareable, IRGN0/ORGN0=WB WA, EPD0=0.
    let tcr = (tcr & !0xffff) | 16 | (1 << 8) | (1 << 10) | (3 << 12) | (0 << 14);
    unsafe { core::arch::asm!("msr tcr_el1, {tcr}", "isb", tcr = in(reg) tcr, options(nomem)) };
}

pub fn init() {
    decode_mair();
    // Ensure HEAP_BASE and MMIO_BASE top-level entries exist.
    let root = *KERNEL_ROOT;
    for region in [super::HEAP_BASE, super::MMIO_BASE] {
        let i = index(region, 39);
        let entry = unsafe { &mut *table_virt(root).add(i) };
        if *entry & VALID != VALID {
            let frame = mm::alloc_frame().expect("out of memory");
            unsafe { zero_table(frame) };
            *entry = (frame & ADDR_MASK) | VALID;
        }
    }
    init_user_tcr();
    // Start with no user address space loaded.
    unsafe {
        core::arch::asm!("msr ttbr0_el1, {0}", in(reg) 0u64, options(nomem));
    }
}

/// Per-CPU paging state for an AP: share the kernel root through TTBR1 and start with
/// no user address space on TTBR0.
pub fn init_cpu() {
    init_user_tcr();
    let root = *KERNEL_ROOT;
    let zero = 0u64;
    unsafe {
        core::arch::asm!(
            "msr ttbr1_el1, {root}",
            "msr ttbr0_el1, {zero}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) root,
            zero = in(reg) zero,
            options(nomem)
        );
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

/// Leaf flags for a user page, enforcing W^X and no EL1 execute of user pages.
fn user_flags(prot: Prot) -> u64 {
    let accessible = prot.read || prot.write || prot.exec;
    let ap = if !accessible {
        AP_RW_EL1
    } else if prot.write {
        AP_RW_EL0
    } else {
        AP_RO_EL0
    };
    let uxn = if prot.exec { 0 } else { UXN };
    attr(NORMAL_IDX.load(Relaxed)) | SH_INNER | N_G | AF | PXN | uxn | ap
}

fn flush_va(virt: usize) {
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
}

fn map_user_locked(root: u64, virt: usize, phys: u64, prot: Prot) -> Result<(), &'static str> {
    let _g = MAPPER.lock();
    let pte = walk(root, virt, true).ok_or("out of memory")?;
    unsafe { *pte = (phys & ADDR_MASK) | user_flags(prot) | VALID | PAGE_BIT };
    Ok(())
}

pub fn map_user(root: u64, virt: usize, phys: u64, prot: Prot) -> Result<(), &'static str> {
    if root == 0 || virt >= super::USER_END {
        return Err("bad user mapping");
    }
    map_user_locked(root, virt, phys, prot)?;
    flush_va(virt);
    Ok(())
}

/// Maps user page `virt` to `phys`, replacing what it mapped before (copy-on-write).
pub fn set_page(root: u64, virt: usize, phys: u64, prot: Prot) -> Result<(), &'static str> {
    if root == 0 || virt >= super::USER_END {
        return Err("bad user mapping");
    }
    let _g = MAPPER.lock();
    let pte = walk(root, virt, true).ok_or("out of memory")?;
    unsafe { *pte = (phys & ADDR_MASK) | user_flags(prot) | VALID | PAGE_BIT };
    drop(_g);
    flush_va(virt);
    Ok(())
}

/// Changes the protection of mapped user page `virt`; false if it isn't mapped.
pub fn protect_user(root: u64, virt: usize, prot: Prot) -> bool {
    let _g = MAPPER.lock();
    let Some(pte) = leaf(root, virt) else {
        return false;
    };
    let frame = unsafe { *pte } & ADDR_MASK;
    unsafe { *pte = frame | user_flags(prot) | VALID | PAGE_BIT };
    drop(_g);
    flush_va(virt);
    true
}

/// Frame behind user page `virt` and whether it is writable, if the page is present.
pub fn pte(root: u64, virt: usize) -> Option<(u64, bool)> {
    let pte = leaf(root, virt)?;
    let val = unsafe { *pte };
    let writable = val & AP_RW_EL0 == AP_RW_EL0 && val & AP_RO_BIT == 0;
    Some((val & ADDR_MASK, writable))
}

pub fn phys_of(root: u64, virt: usize) -> Option<u64> {
    pte(root, virt).map(|(frame, _)| frame)
}

pub fn kernel_root() -> u64 {
    *KERNEL_ROOT
}

/// TTBR0 root currently loaded on this CPU (0 when no user address space is active).
pub fn current_root() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v & ADDR_MASK
}

pub fn switch_root(root: u64) {
    let on = super::irq_save();
    if current_root() != root {
        unsafe {
            core::arch::asm!(
                "msr ttbr0_el1, {root}",
                "isb",
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                root = in(reg) root,
                options(nomem)
            )
        };
    }
    super::irq_restore(on);
}

/// Broadcast invalidation after `root`'s user mappings changed.
pub fn flush_tlb(_root: u64) {
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        )
    };
}

/// New user address space: an empty TTBR0 root. The kernel is shared through TTBR1.
pub fn new_address_space() -> Option<u64> {
    let frame = mm::alloc_frame()?;
    unsafe { zero_table(frame) };
    Some(frame)
}

/// Entries of a level table that belong to user space (L0: the lower 47-bit half).
fn user_entries(level: u8) -> core::ops::Range<usize> {
    if level == 0 { 0..256 } else { 0..512 }
}

/// Bytes covered by one entry of table `level` (0 = top, 3 = leaf pages).
fn span(level: u8) -> usize {
    1usize << (39 - 9 * level as usize)
}

/// Copy of `root` for a child process: new page tables mapping the same frames.
pub fn fork_address_space(
    root: u64,
    share: &mut dyn FnMut(usize, u64) -> Option<bool>,
) -> Option<u64> {
    let new = new_address_space()?;
    if copy_table(root, new, 0, 0, share).is_none() {
        free_address_space(new);
        return None;
    }
    Some(new)
}

fn copy_table(
    src: u64,
    dst: u64,
    level: u8,
    base: usize,
    share: &mut dyn FnMut(usize, u64) -> Option<bool>,
) -> Option<()> {
    let step = span(level);
    for i in user_entries(level) {
        let entry = unsafe { &mut *table_virt(src).add(i) };
        let val = *entry;
        if val & VALID != VALID {
            continue;
        }
        let virt = base + i * step;
        let child = val & ADDR_MASK;
        if level == 3 {
            let shared = share(virt, child)?;
            if !shared {
                // Copy-on-write: both mappings become read-only.
                let ro = val | AP_RO_BIT;
                *entry = ro;
                unsafe { *table_virt(dst).add(i) = ro };
            } else {
                unsafe { *table_virt(dst).add(i) = val };
            }
            continue;
        }
        let table = mm::alloc_frame()?;
        unsafe { zero_table(table) };
        unsafe { *table_virt(dst).add(i) = (table & ADDR_MASK) | VALID };
        copy_table(child, table, level + 1, virt, share)?;
    }
    Some(())
}

pub fn free_address_space(root: u64) {
    if root == 0 {
        return;
    }
    if current_root() == root {
        switch_root(0);
    }
    free_table(root, 0);
}

fn free_table(table: u64, level: u8) {
    for i in user_entries(level) {
        let entry = unsafe { &*table_virt(table).add(i) };
        let val = *entry;
        if val & VALID != VALID {
            continue;
        }
        let addr = val & ADDR_MASK;
        if level == 3 {
            mm::release(addr);
        } else {
            free_table(addr, level + 1);
        }
    }
    unsafe { mm::free_frame(table) };
}

/// Calls `f` on every present user page entry in `[start, end)`.
fn walk_range(
    table: u64,
    level: u8,
    base: usize,
    (start, end): (usize, usize),
    f: &mut dyn FnMut(&mut u64),
) {
    let step = span(level);
    for i in user_entries(level) {
        let lo = base + i * step;
        if lo >= end || lo + step <= start {
            continue;
        }
        let entry = unsafe { &mut *table_virt(table).add(i) };
        let val = *entry;
        if val & VALID != VALID {
            continue;
        }
        if level == 3 {
            f(entry);
        } else {
            walk_range(val & ADDR_MASK, level + 1, lo, (start, end), f);
        }
    }
}

/// Removes every user page in `[start, end)`; returns their frames.
pub fn unmap_range(root: u64, start: usize, end: usize) -> Vec<u64> {
    let mut frames = Vec::new();
    walk_range(root, 0, 0, (start, end), &mut |e| {
        frames.push(*e & ADDR_MASK);
        *e = 0;
    });
    frames
}

/// Sets the protection of every present user page in `[start, end)` to `prot(frame)`.
pub fn protect_range(root: u64, start: usize, end: usize, prot: &dyn Fn(u64) -> Prot) {
    walk_range(root, 0, 0, (start, end), &mut |e| {
        let frame = *e & ADDR_MASK;
        *e = frame | user_flags(prot(frame)) | VALID | PAGE_BIT;
    });
}

/// User pages present in `root` (the resident set).
pub fn resident_pages(root: u64) -> usize {
    let mut n = 0;
    walk_range(root, 0, 0, (0, super::USER_END), &mut |_| n += 1);
    n
}
