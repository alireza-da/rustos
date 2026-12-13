use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicU64, AtomicUsize, fence};

use spin::LazyLock;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::mapper::TranslateResult;
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags as F, PhysFrame,
    Size4KiB, Translate,
};
use x86_64::{PhysAddr, VirtAddr};

use super::{apic, cpu, irq_restore, irq_save};
use crate::mm;
use crate::sync::IrqMutex;

/// Limine's top-level table: the kernel's own, and the template for every address space.
static KERNEL_ROOT: LazyLock<u64> = LazyLock::new(|| Cr3::read().0.start_address().as_u64());

/// Kernel mappings, edited in place through the HHDM.
static MAPPER: LazyLock<IrqMutex<OffsetPageTable<'static>>> =
    LazyLock::new(|| IrqMutex::new(table(*KERNEL_ROOT)));

fn table(root: u64) -> OffsetPageTable<'static> {
    let pml4 = mm::phys_to_virt(root) as *mut PageTable;
    unsafe { OffsetPageTable::new(&mut *pml4, VirtAddr::new(mm::phys_to_virt(0))) }
}

struct Frames;

unsafe impl FrameAllocator<Size4KiB> for Frames {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        mm::alloc_frame().map(|f| PhysFrame::containing_address(PhysAddr::new(f)))
    }
}

/// Address spaces copy the kernel's top-level entries once, so every kernel region must have
/// its top-level entry before the first process exists; later kernel mappings then land in
/// tables all address spaces share.
pub fn init() {
    let mut mapper = MAPPER.lock();
    let pml4 = mapper.level_4_table_mut();
    for region in [super::HEAP_BASE, super::MMIO_BASE] {
        let entry = &mut pml4[VirtAddr::new(region as u64).p4_index()];
        if entry.is_unused() {
            let frame = mm::alloc_frame().expect("out of memory");
            unsafe {
                core::ptr::write_bytes(
                    mm::phys_to_virt(frame) as *mut u8,
                    0,
                    mm::PAGE_SIZE as usize,
                )
            };
            entry.set_addr(PhysAddr::new(frame), F::PRESENT | F::WRITABLE);
        }
    }
}

pub fn map(virt: usize, phys: u64, flags: F) -> Result<(), &'static str> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let flush = unsafe {
        MAPPER
            .lock()
            .map_to(page, frame, flags | F::PRESENT, &mut Frames)
    }
    .map_err(|_| "page mapping failed")?;
    flush.flush();
    Ok(())
}

/// New address space: empty user half, kernel half shared with every other one.
pub fn new_address_space() -> Option<u64> {
    let kernel = MAPPER.lock(); // the kernel half must not change while it is copied
    let frame = mm::alloc_frame()?;
    let new = unsafe { &mut *(mm::phys_to_virt(frame) as *mut PageTable) };
    new.zero();
    for i in 256..512 {
        new[i] = kernel.level_4_table()[i].clone();
    }
    Some(frame)
}

/// Leaf flags for a user page. x86 can't make a page writable or executable but
/// unreadable, so read access is implied unless `prot` grants nothing (PROT_NONE).
fn user_flags(prot: Prot) -> F {
    let mut flags = F::PRESENT;
    if prot.read || prot.write || prot.exec {
        flags |= F::USER_ACCESSIBLE; // PROT_NONE pages stay mapped but kernel-only
    }
    if prot.write {
        flags |= F::WRITABLE;
    }
    if !prot.exec {
        flags |= F::NO_EXECUTE;
    }
    flags
}

/// User page protection, as in mmap's PROT_* bits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

pub fn map_user(root: u64, virt: usize, phys: u64, prot: Prot) -> Result<(), &'static str> {
    let flags = user_flags(prot);
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    let parents = F::PRESENT | F::WRITABLE | F::USER_ACCESSIBLE; // leaf flags decide access
    let flush =
        unsafe { table(root).map_to_with_table_flags(page, frame, flags, parents, &mut Frames) }
            .map_err(|_| "page mapping failed")?;
    flush.flush();
    Ok(())
}

/// Maps user page `virt` to `phys`, replacing what it mapped before (copy-on-write).
pub fn set_page(root: u64, virt: usize, phys: u64, prot: Prot) -> Result<(), &'static str> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    if let Ok((_, flush)) = table(root).unmap(page) {
        flush.flush();
    }
    map_user(root, virt, phys, prot)
}

/// Changes the protection of mapped user page `virt`; false if it isn't mapped.
pub fn protect_user(root: u64, virt: usize, prot: Prot) -> bool {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    match unsafe { table(root).update_flags(page, user_flags(prot)) } {
        Ok(flush) => {
            flush.flush();
            true
        }
        Err(_) => false,
    }
}

/// Frame behind user page `virt` and whether it is writable, if the page is present.
pub fn pte(root: u64, virt: usize) -> Option<(u64, bool)> {
    match table(root).translate(VirtAddr::new(virt as u64)) {
        TranslateResult::Mapped { frame, flags, .. } => {
            Some((frame.start_address().as_u64(), flags.contains(F::WRITABLE)))
        }
        _ => None,
    }
}

pub fn kernel_root() -> u64 {
    *KERNEL_ROOT
}

pub fn current_root() -> u64 {
    Cr3::read().0.start_address().as_u64()
}

/// Root each CPU has loaded, so a page table change interrupts only the CPUs using it.
static LOADED: [AtomicU64; cpu::MAX] = [const { AtomicU64::new(0) }; cpu::MAX];
/// Serializes TLB shootdowns; `PENDING` counts CPUs yet to answer the current one.
// shortcut: one shootdown at a time system-wide; per-CPU request queues when CPUs grow.
static SHOOTDOWN: spin::Mutex<()> = spin::Mutex::new(());
static PENDING: AtomicUsize = AtomicUsize::new(0);

pub fn switch_root(root: u64) {
    let on = irq_save(); // no migration between recording the root and loading it
    if current_root() != root {
        // Recorded first (a full barrier), so a shootdown that misses this CPU happened
        // before the load, whose page walks then see the change.
        LOADED[cpu::index()].store(root, SeqCst);
        let frame = PhysFrame::containing_address(PhysAddr::new(root));
        unsafe { Cr3::write(frame, Cr3Flags::empty()) };
    }
    irq_restore(on);
}

fn flush_local() {
    let (frame, flags) = Cr3::read();
    unsafe { Cr3::write(frame, flags) };
}

/// After a mapping in `root` was removed or narrowed: makes sure no CPU keeps using the
/// old one, so its frame may be freed. Interrupts must be on: waiting CPUs still answer
/// each other's requests.
pub fn flush_tlb(root: u64) {
    if cpu::count() == 1 {
        if current_root() == root {
            flush_local();
        }
        return;
    }
    let _one = SHOOTDOWN.lock();
    let on = irq_save(); // stay on one CPU while picking the others
    assert!(on, "TLB shootdown with interrupts off");
    let me = cpu::index();
    if current_root() == root {
        flush_local(); // also: this thread may have moved here from the CPU that did the edit
    }
    fence(SeqCst); // the edit is visible before `LOADED` is read (see `switch_root`)
    for i in (0..cpu::count()).filter(|&i| i != me && LOADED[i].load(SeqCst) == root) {
        PENDING.fetch_add(1, SeqCst); // counted as sent: `LOADED` keeps changing meanwhile
        apic::send(cpu::lapic_id(i), apic::FLUSH_VECTOR);
    }
    irq_restore(on);
    while PENDING.load(SeqCst) != 0 {
        core::hint::spin_loop();
    }
}

/// Another CPU's `flush_tlb`, on this one.
pub(super) fn answer_flush() {
    flush_local();
    PENDING.fetch_sub(1, SeqCst);
}

fn table_at(phys: u64) -> &'static mut PageTable {
    unsafe { &mut *(mm::phys_to_virt(phys) as *mut PageTable) }
}

/// Entries of a level-`level` table that belong to user space (level 4: the lower half).
fn user_entries(level: u8) -> core::ops::Range<usize> {
    if level == 4 { 0..256 } else { 0..512 }
}

/// Copy of `root` for a child process: new page tables mapping the same frames.
/// `share(virt, frame)` is called for every present user page and says whether the page
/// stays writable in both (shared memory) or turns read-only in both (copy-on-write); None
/// fails the copy. The caller flushes `root`'s TLB.
pub fn fork_address_space(
    root: u64,
    share: &mut dyn FnMut(usize, u64) -> Option<bool>,
) -> Option<u64> {
    let new = new_address_space()?;
    if copy_table(root, new, 4, 0, share).is_none() {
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
    let span = 1usize << (12 + 9 * (level as usize - 1));
    for i in user_entries(level) {
        let entry = &mut table_at(src)[i];
        if !entry.flags().contains(F::PRESENT) {
            continue;
        }
        let virt = base + i * span;
        if level == 1 {
            let mut flags = entry.flags();
            if !share(virt, entry.addr().as_u64())? {
                flags.remove(F::WRITABLE);
                entry.set_flags(flags);
            }
            table_at(dst)[i].set_addr(entry.addr(), flags);
            continue;
        }
        let table = mm::alloc_frame()?;
        unsafe { core::ptr::write_bytes(mm::phys_to_virt(table) as *mut u8, 0, PAGE) };
        // Linked before recursing, so a failed copy is freed with the rest of `dst`.
        table_at(dst)[i].set_addr(PhysAddr::new(table), entry.flags());
        copy_table(entry.addr().as_u64(), table, level - 1, virt, share)?;
    }
    Some(())
}

/// Frees `root` and its user page tables, and releases every user page in it.
pub fn free_address_space(root: u64) {
    if root == 0 {
        return;
    }
    if current_root() == root {
        switch_root(*KERNEL_ROOT);
    }
    free_table(root, 4);
}

fn free_table(table: u64, level: u8) {
    for i in user_entries(level) {
        let entry = &table_at(table)[i];
        if entry.flags().contains(F::PRESENT) {
            let addr = entry.addr().as_u64();
            if level > 1 {
                free_table(addr, level - 1);
            } else {
                mm::release(addr);
            }
        }
    }
    unsafe { mm::free_frame(table) };
}

const PAGE: usize = mm::PAGE_SIZE as usize;

/// Calls `f` on the entry of every present user page in `[start, end)`, skipping empty
/// tables.
fn walk(
    table: u64,
    level: u8,
    base: usize,
    (start, end): (usize, usize),
    f: &mut dyn FnMut(&mut PageTableEntry),
) {
    let span = 1usize << (12 + 9 * (level as usize - 1));
    for i in user_entries(level) {
        let lo = base + i * span;
        let entry = &mut table_at(table)[i];
        if lo >= end || lo + span <= start || !entry.flags().contains(F::PRESENT) {
            continue;
        }
        if level > 1 {
            walk(entry.addr().as_u64(), level - 1, lo, (start, end), f);
        } else {
            f(entry);
        }
    }
}

/// Removes every user page in `[start, end)`; returns their frames, for the caller to
/// release after `flush_tlb`.
pub fn unmap_range(root: u64, start: usize, end: usize) -> alloc::vec::Vec<u64> {
    let mut frames = alloc::vec::Vec::new();
    walk(root, 4, 0, (start, end), &mut |e| {
        frames.push(e.addr().as_u64());
        e.set_unused();
    });
    frames
}

/// Sets the protection of every present user page in `[start, end)` to `prot(frame)`.
/// The caller flushes the TLB.
pub fn protect_range(root: u64, start: usize, end: usize, prot: &dyn Fn(u64) -> Prot) {
    walk(root, 4, 0, (start, end), &mut |e| {
        let frame = e.addr();
        e.set_addr(frame, user_flags(prot(frame.as_u64())));
    });
}

/// User pages present in `root` (the resident set).
pub fn resident_pages(root: u64) -> usize {
    let mut n = 0;
    walk(root, 4, 0, (0, super::USER_END), &mut |_| n += 1);
    n
}
