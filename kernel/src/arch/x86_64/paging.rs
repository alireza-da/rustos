use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicU64, AtomicUsize, fence};

use spin::LazyLock;
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::mapper::TranslateResult;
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
#[derive(Clone, Copy)]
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

/// Removes user page `virt` and returns its frame, which the caller frees.
pub fn unmap_user(root: u64, virt: usize) -> Option<u64> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt as u64));
    let (frame, flush) = table(root).unmap(page).ok()?;
    flush.flush();
    Some(frame.start_address().as_u64())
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

/// Frame behind page `virt`, whether or not user code may access it.
pub fn mapped_page(root: u64, virt: usize) -> Option<u64> {
    match table(root).translate(VirtAddr::new(virt as u64)) {
        TranslateResult::Mapped { frame, .. } => Some(frame.start_address().as_u64()),
        _ => None,
    }
}

/// Physical page and writability of user page `virt` (must be below `USER_END`).
pub fn user_page(root: u64, virt: usize) -> Option<(u64, bool)> {
    match table(root).translate(VirtAddr::new(virt as u64)) {
        TranslateResult::Mapped { frame, flags, .. } if flags.contains(F::USER_ACCESSIBLE) => {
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
        return; // the page table edit already flushed this CPU
    }
    let _one = SHOOTDOWN.lock();
    let on = irq_save(); // stay on one CPU while picking the others
    assert!(on, "TLB shootdown with interrupts off");
    let me = cpu::index();
    if current_root() == root {
        flush_local(); // this thread may have moved here from the CPU that did the edit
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

/// Duplicate of `root`: same kernel half, a private copy of every user page.
// shortcut: copies every page at fork; switch to copy-on-write once page faults can resolve it.
pub fn fork_address_space(root: u64) -> Option<u64> {
    let new = new_address_space()?;
    if copy_table(root, new, 4).is_none() {
        free_address_space(new);
        return None;
    }
    Some(new)
}

fn copy_table(src: u64, dst: u64, level: u8) -> Option<()> {
    for i in user_entries(level) {
        let entry = &table_at(src)[i];
        if !entry.flags().contains(F::PRESENT) {
            continue;
        }
        let from = entry.addr().as_u64();
        let frame = mm::alloc_frame()?;
        let (old, new) = (
            mm::phys_to_virt(from) as *const u8,
            mm::phys_to_virt(frame) as *mut u8,
        );
        if level == 1 {
            unsafe { core::ptr::copy_nonoverlapping(old, new, mm::PAGE_SIZE as usize) };
        } else {
            unsafe { core::ptr::write_bytes(new, 0, mm::PAGE_SIZE as usize) };
        }
        // Linked before recursing, so a failed copy is freed with the rest of `dst`.
        table_at(dst)[i].set_addr(PhysAddr::new(frame), entry.flags());
        if level > 1 {
            copy_table(from, frame, level - 1)?;
        }
    }
    Some(())
}

/// Frees `root`, its user page tables and every user page in it (none are shared).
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
                unsafe { mm::free_frame(addr) };
            }
        }
    }
    unsafe { mm::free_frame(table) };
}

/// The user mappings of `root` as (start, end, protection), merging neighbouring pages
/// with the same protection (/proc/pid/maps).
pub fn user_regions(root: u64) -> alloc::vec::Vec<(usize, usize, Prot)> {
    let mut out = alloc::vec::Vec::new();
    collect(root, 4, 0, &mut out);
    out
}

fn collect(table: u64, level: u8, base: usize, out: &mut alloc::vec::Vec<(usize, usize, Prot)>) {
    let span = 1usize << (12 + 9 * (level as usize - 1));
    for i in user_entries(level) {
        let entry = &table_at(table)[i];
        let flags = entry.flags();
        if !flags.contains(F::PRESENT) {
            continue;
        }
        let start = base + i * span;
        if level > 1 {
            collect(entry.addr().as_u64(), level - 1, start, out);
            continue;
        }
        let user = flags.contains(F::USER_ACCESSIBLE);
        let prot = Prot {
            read: user,
            write: user && flags.contains(F::WRITABLE),
            exec: user && !flags.contains(F::NO_EXECUTE),
        };
        match out.last_mut() {
            Some((_, end, p)) if *end == start && same(*p, prot) => *end += span,
            _ => out.push((start, start + span, prot)),
        }
    }
}

fn same(a: Prot, b: Prot) -> bool {
    (a.read, a.write, a.exec) == (b.read, b.write, b.exec)
}
