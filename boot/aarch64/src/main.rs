//! Minimal aarch64 direct boot for QEMU `virt` (no UEFI/Limine).
//!
//! QEMU loads this ELF at 0x40000000 and passes the DTB in x0. We load the
//! embedded kernel ELF at KERNEL_PHYS, build the page tables and the Limine
//! request responses the kernel expects, then jump to the kernel's high-half
//! entry.

#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::ptr::{addr_of, addr_of_mut, null, null_mut, read_unaligned, write_unaligned};

const KERNEL_VIRT_BASE: u64 = 0xffff_ffff_8000_0000;
const KERNEL_PHYS: u64 = 0x5000_0000;
const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
const RAM_END: u64 = 0x6000_0000;

const KERNEL_ELF: &[u8] = include_bytes!(env!("KERNEL_ELF"));
const INITRAMFS: &[u8] = include_bytes!(env!("INITRAMFS"));

const REQ_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];
const BASE_MAGIC: [u64; 2] = [0xf9562b2d5c95a6c8, 0x6a7b384944536bdc];
const HHDM_ID: [u64; 2] = [0x48dcf1cb8ad2b852, 0x63984e959a98244b];
const MEMMAP_ID: [u64; 2] = [0x67cf3d9d378a806f, 0xe304acdfc50c3c62];
const MODULES_ID: [u64; 2] = [0x3e7e279702be32af, 0xca1c4f3bd1280cee];
const BOOTLOADER_INFO_ID: [u64; 2] = [0xf55038d8e2a1202f, 0x279426fcf5f59740];

const MAIR: u64 = 0xff;
const TCR: u64 = 0x2_b510_3510;
const SCTLR: u64 = 0x30d0_199d;

#[repr(C, align(4096))]
struct Page([u64; 512]);

static mut TTBR0_ROOT: Page = Page([0; 512]);
static mut TTBR0_L1: Page = Page([0; 512]);
static mut TTBR1_ROOT: Page = Page([0; 512]);
static mut TTBR1_HHDM_L1: Page = Page([0; 512]);
static mut TTBR1_KERNEL_L1: Page = Page([0; 512]);
static mut TTBR1_KERNEL_L2: Page = Page([0; 512]);

#[repr(C)]
struct HhdmResp {
    revision: u64,
    offset: u64,
}

#[repr(C)]
struct Entry {
    base: u64,
    length: u64,
    type_: u64,
}

#[repr(C)]
struct MemmapResp {
    revision: u64,
    entry_count: u64,
    entries: *const *const Entry,
}

#[repr(C)]
struct ModulesResp {
    revision: u64,
    module_count: u64,
    modules: *const *const FileRepr,
}

#[repr(C)]
struct FileRepr {
    revision: u64,
    address: *mut u8,
    size: u64,
    path: *const u8,
    cmdline: *const u8,
    // The rest of limine::file::File; the kernel only reads address and size.
    _rest: [u8; 64],
}

#[repr(C)]
struct BootloaderInfoResp {
    revision: u64,
    name: *const u8,
    version: *const u8,
}

static mut HHDM_RESP: HhdmResp = HhdmResp {
    revision: 0,
    offset: HHDM_OFFSET,
};
static mut MEMMAP_ENTRY: Entry = Entry {
    base: 0,
    length: 0,
    type_: 0,
};
static mut MEMMAP_ENTRY_PTRS: [*const Entry; 1] = [null()];
static mut MEMMAP_RESP: MemmapResp = MemmapResp {
    revision: 0,
    entry_count: 1,
    entries: null(),
};
static mut MODULE_FILE: FileRepr = FileRepr {
    revision: 0,
    address: null_mut(),
    size: 0,
    path: null(),
    cmdline: null(),
    _rest: [0; 64],
};
static mut MODULE_PTRS: [*const FileRepr; 1] = [null()];
static mut MODULES_RESP: ModulesResp = ModulesResp {
    revision: 0,
    module_count: 1,
    modules: null(),
};
static mut BOOTLOADER_INFO_RESP: BootloaderInfoResp = BootloaderInfoResp {
    revision: 0,
    name: null(),
    version: null(),
};

static BOOTLOADER_NAME: &[u8] = b"rustos-direct\0";
static BOOTLOADER_VERSION: &[u8] = b"0.1\0";
static INIT_PATH: &[u8] = b"/init\0";
static EMPTY: &[u8] = b"\0";

global_asm!(
    ".section .text",
    ".global _start",
    "_start:",
    "mrs x9, cpacr_el1",
    "orr x9, x9, #(3 << 20)",
    "msr cpacr_el1, x9",
    "isb",
    "adrp x9, boot_stack_top",
    "add x9, x9, :lo12:boot_stack_top",
    "mov sp, x9",
    "bl stub_main",
    "1:",
    "wfi",
    "b 1b",
    "",
    ".section .bss",
    ".balign 16",
    "boot_stack:",
    ".skip 65536",
    ".global boot_stack_top",
    "boot_stack_top:",
    "",
    ".section .text",
    ".global boot_kernel",
    "boot_kernel:",
    "msr ttbr0_el1, x0",
    "msr ttbr1_el1, x1",
    "msr tcr_el1, x2",
    "msr mair_el1, x3",
    "dsb ish",
    "isb",
    "tlbi vmalle1",
    "dsb ish",
    "isb",
    "msr sctlr_el1, x4",
    "isb",
    "mov sp, x6",
    "mov x0, x7",
    "br x5",
);

unsafe extern "C" {
    fn boot_kernel(
        ttbr0: u64,
        ttbr1: u64,
        tcr: u64,
        mair: u64,
        sctlr: u64,
        entry: u64,
        stack: u64,
        dtb: u64,
    ) -> !;
    static boot_stack_top: u8;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        // SAFETY: wfi is valid in a bare-metal entry stub.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    }
}

fn read_u16(buffer: &[u8], offset: usize) -> u16 {
    unsafe { read_unaligned(buffer.as_ptr().add(offset) as *const u16) }
}

fn read_u32(buffer: &[u8], offset: usize) -> u32 {
    unsafe { read_unaligned(buffer.as_ptr().add(offset) as *const u32) }
}

fn read_u64(buffer: &[u8], offset: usize) -> u64 {
    unsafe { read_unaligned(buffer.as_ptr().add(offset) as *const u64) }
}

fn write_u64(buffer: &mut [u8], offset: usize, value: u64) {
    unsafe { write_unaligned(buffer.as_mut_ptr().add(offset) as *mut u64, value) }
}

fn phys<T>(ptr: *const T) -> u64 {
    ptr as u64
}

fn zero_page(page: *mut Page) {
    unsafe { core::ptr::write_bytes(page as *mut u8, 0, 4096) }
}

fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

fn table_desc(physical: u64) -> u64 {
    (physical & 0x0000_ffff_ffff_f000) | 0b11
}

fn block_desc(physical: u64, block_size: u64, executable: bool) -> u64 {
    let mut desc = (physical & !(block_size - 1)) | 0b01 | (1 << 10) | (3 << 8);
    if !executable {
        desc |= (1 << 53) | (1 << 54); // PXN | UXN
    }
    desc
}

fn load_kernel(elf: &[u8]) -> (u64, u64) {
    let entry = read_u64(elf, 24);
    let phoff = read_u64(elf, 32) as usize;
    let phentsize = read_u16(elf, 54) as usize;
    let phnum = read_u16(elf, 56) as usize;
    let mut image_size = 0u64;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if read_u32(elf, ph) != 1 {
            continue;
        }
        let offset = read_u64(elf, ph + 8) as usize;
        let vaddr = read_u64(elf, ph + 16);
        let filesz = read_u64(elf, ph + 32);
        let memsz = read_u64(elf, ph + 40);
        let dst = KERNEL_PHYS + (vaddr - KERNEL_VIRT_BASE);
        unsafe {
            core::ptr::copy_nonoverlapping(
                elf.as_ptr().add(offset),
                dst as *mut u8,
                filesz as usize,
            );
            if memsz > filesz {
                core::ptr::write_bytes((dst + filesz) as *mut u8, 0, (memsz - filesz) as usize);
            }
        }
        image_size = image_size.max(vaddr - KERNEL_VIRT_BASE + memsz);
    }
    (entry, image_size)
}

fn scan_kernel(image: &mut [u8]) {
    let len = image.len();
    let mut i = 0;
    while i + 24 <= len {
        if read_u64(image, i) == BASE_MAGIC[0] && read_u64(image, i + 8) == BASE_MAGIC[1] {
            write_u64(image, i + 16, 0);
        }
        i += 8;
    }
    let mut i = 0;
    while i + 48 <= len {
        if read_u64(image, i) == REQ_MAGIC[0] && read_u64(image, i + 8) == REQ_MAGIC[1] {
            let id = (read_u64(image, i + 16), read_u64(image, i + 24));
            let resp = if id == (HHDM_ID[0], HHDM_ID[1]) {
                Some(phys(addr_of!(HHDM_RESP)))
            } else if id == (MEMMAP_ID[0], MEMMAP_ID[1]) {
                Some(phys(addr_of!(MEMMAP_RESP)))
            } else if id == (MODULES_ID[0], MODULES_ID[1]) {
                Some(phys(addr_of!(MODULES_RESP)))
            } else if id == (BOOTLOADER_INFO_ID[0], BOOTLOADER_INFO_ID[1]) {
                Some(phys(addr_of!(BOOTLOADER_INFO_RESP)))
            } else {
                None
            };
            if let Some(resp) = resp {
                write_u64(image, i + 40, HHDM_OFFSET + resp);
            }
        }
        i += 8;
    }
}

unsafe fn set_responses(usable_start: u64, usable_end: u64) {
    unsafe {
        (*addr_of_mut!(HHDM_RESP)).offset = HHDM_OFFSET;

        (*addr_of_mut!(MEMMAP_ENTRY)).base = usable_start;
        (*addr_of_mut!(MEMMAP_ENTRY)).length = usable_end - usable_start;
        (*addr_of_mut!(MEMMAP_ENTRY)).type_ = 0;
        (*addr_of_mut!(MEMMAP_ENTRY_PTRS))[0] =
            (HHDM_OFFSET + phys(addr_of!(MEMMAP_ENTRY))) as *const Entry;
        (*addr_of_mut!(MEMMAP_RESP)).entries =
            (HHDM_OFFSET + phys(addr_of!(MEMMAP_ENTRY_PTRS))) as *const *const Entry;

        (*addr_of_mut!(MODULE_FILE)).address = (HHDM_OFFSET + INITRAMFS.as_ptr() as u64) as *mut u8;
        (*addr_of_mut!(MODULE_FILE)).size = INITRAMFS.len() as u64;
        (*addr_of_mut!(MODULE_FILE)).path = (HHDM_OFFSET + INIT_PATH.as_ptr() as u64) as *const u8;
        (*addr_of_mut!(MODULE_FILE)).cmdline = (HHDM_OFFSET + EMPTY.as_ptr() as u64) as *const u8;
        (*addr_of_mut!(MODULE_PTRS))[0] =
            (HHDM_OFFSET + phys(addr_of!(MODULE_FILE))) as *const FileRepr;
        (*addr_of_mut!(MODULES_RESP)).modules =
            (HHDM_OFFSET + phys(addr_of!(MODULE_PTRS))) as *const *const FileRepr;

        (*addr_of_mut!(BOOTLOADER_INFO_RESP)).name =
            (HHDM_OFFSET + BOOTLOADER_NAME.as_ptr() as u64) as *const u8;
        (*addr_of_mut!(BOOTLOADER_INFO_RESP)).version =
            (HHDM_OFFSET + BOOTLOADER_VERSION.as_ptr() as u64) as *const u8;
    }
}

unsafe fn build_tables(kernel_blocks: u64) -> (u64, u64) {
    unsafe {
        let p0 = addr_of_mut!(TTBR0_ROOT);
        let p0_l1 = addr_of_mut!(TTBR0_L1);
        let p1 = addr_of_mut!(TTBR1_ROOT);
        let p1_hhdm = addr_of_mut!(TTBR1_HHDM_L1);
        let p1_kernel = addr_of_mut!(TTBR1_KERNEL_L1);
        let p1_kernel_l2 = addr_of_mut!(TTBR1_KERNEL_L2);
        zero_page(p0);
        zero_page(p0_l1);
        zero_page(p1);
        zero_page(p1_hhdm);
        zero_page(p1_kernel);
        zero_page(p1_kernel_l2);

        let d0 = p0 as *mut u64;
        let d0_l1 = p0_l1 as *mut u64;
        d0.write(table_desc(phys(p0_l1)));
        d0_l1
            .add(1)
            .write(block_desc(0x4000_0000, 0x4000_0000, true));

        let d1 = p1 as *mut u64;
        d1.add(0x100).write(table_desc(phys(p1_hhdm)));
        (p1_hhdm as *mut u64)
            .add(1)
            .write(block_desc(0x4000_0000, 0x4000_0000, false));
        d1.add(0x1ff).write(table_desc(phys(p1_kernel)));
        (p1_kernel as *mut u64)
            .add(0x1fe)
            .write(table_desc(phys(p1_kernel_l2)));
        let l2 = p1_kernel_l2 as *mut u64;
        for i in 0..kernel_blocks {
            l2.add(i as usize)
                .write(block_desc(KERNEL_PHYS + i * 0x20_0000, 0x20_0000, true));
        }

        (phys(p0), phys(p1))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stub_main(dtb: u64) -> ! {
    let (entry, image_size) = load_kernel(KERNEL_ELF);
    let kernel_blocks = image_size.div_ceil(0x20_0000).max(8);
    let usable_start = align_up(KERNEL_PHYS + image_size, 0x20_0000);
    let usable_end = RAM_END;
    if usable_start >= usable_end {
        loop {
            unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
        }
    }

    unsafe {
        set_responses(usable_start, usable_end);
        let image = core::slice::from_raw_parts_mut(KERNEL_PHYS as *mut u8, image_size as usize);
        scan_kernel(image);
    }

    let (ttbr0, ttbr1) = unsafe { build_tables(kernel_blocks) };
    let stack = HHDM_OFFSET + phys(&raw const boot_stack_top);
    unsafe {
        boot_kernel(ttbr0, ttbr1, TCR, MAIR, SCTLR, entry, stack, dtb);
    }
}
