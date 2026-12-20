//! Minimal aarch64 direct boot for QEMU `virt` (no UEFI/Limine).
//!
//! QEMU loads this ELF at 0x40200000 and the generated DTB at 0x40000000. The
//! kernel ELF is loaded at 0x45000000 and the initramfs (size-prefixed) at
//! 0x41000000 by QEMU's loader device. We parse the DTB for memory and CPUs,
//! build the page tables and the Limine responses the kernel expects, start
//! the secondary CPUs with PSCI, then jump to the kernel's high-half entry.

#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::ptr::{addr_of, addr_of_mut, null, null_mut, read_unaligned, write_unaligned};
use core::sync::atomic::{AtomicU64, Ordering};

const KERNEL_VIRT_BASE: u64 = 0xffff_ffff_8000_0000;
const KERNEL_PHYS: u64 = 0x4200_0000;
const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
const RAM_BASE: u64 = 0x4000_0000;
const MAX_CPUS: usize = 8;
const AP_STACK_SIZE: usize = 64 * 1024;

const KERNEL_ELF_ADDR: u64 = 0x4500_0000;
const INITRAMFS_ADDR: u64 = 0x4100_0000;

const REQ_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];
const BASE_MAGIC: [u64; 2] = [0xf9562b2d5c95a6c8, 0x6a7b384944536bdc];
const HHDM_ID: [u64; 2] = [0x48dcf1cb8ad2b852, 0x63984e959a98244b];
const MEMMAP_ID: [u64; 2] = [0x67cf3d9d378a806f, 0xe304acdfc50c3c62];
const MODULES_ID: [u64; 2] = [0x3e7e279702be32af, 0xca1c4f3bd1280cee];
const BOOTLOADER_INFO_ID: [u64; 2] = [0xf55038d8e2a1202f, 0x279426fcf5f59740];
const MP_ID: [u64; 2] = [0x95a67b819a1b857e, 0xa0b61b723b6a73e0];

const MAIR: u64 = 0xff;
const TCR: u64 = 0x2_b510_3510;
const SCTLR: u64 = 0x30d0_199d;

const KIND_ROOT: u8 = 1;
const KIND_MEMORY: u8 = 2;
const KIND_CPUS: u8 = 3;
const KIND_CPU: u8 = 4;
const KIND_PSCI: u8 = 5;
const KIND_OTHER: u8 = 6;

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

#[repr(C)]
struct MpInfo {
    processor_id: u32,
    _resvd0: u32,
    mpidr: u64,
    _resvd1: u64,
    goto_addr: AtomicU64,
    extra_argument: AtomicU64,
}

impl MpInfo {
    const fn new() -> Self {
        Self {
            processor_id: 0,
            _resvd0: 0,
            mpidr: 0,
            _resvd1: 0,
            goto_addr: AtomicU64::new(0),
            extra_argument: AtomicU64::new(0),
        }
    }
}

#[repr(C)]
struct MpResp {
    revision: u64,
    flags: u64,
    bsp_mpidr: u64,
    cpu_count: u64,
    cpus: *const *const MpInfo,
}

#[repr(C)]
struct ApBoot {
    ttbr0: u64,
    ttbr1: u64,
    tcr: u64,
    mair: u64,
    sctlr: u64,
    stack_top: u64,
    poll: u64,
    mp_info: u64,
}

impl ApBoot {
    const fn new() -> Self {
        Self {
            ttbr0: 0,
            ttbr1: 0,
            tcr: 0,
            mair: 0,
            sctlr: 0,
            stack_top: 0,
            poll: 0,
            mp_info: 0,
        }
    }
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
static mut MP_INFOS: [MpInfo; MAX_CPUS] = [const { MpInfo::new() }; MAX_CPUS];
static mut MP_PTRS: [*const MpInfo; MAX_CPUS] = [null(); MAX_CPUS];
static mut MP_RESP: MpResp = MpResp {
    revision: 0,
    flags: 0,
    bsp_mpidr: 0,
    cpu_count: 0,
    cpus: null(),
};
static mut AP_BOOT: [ApBoot; MAX_CPUS] = [const { ApBoot::new() }; MAX_CPUS];
static mut AP_STACKS: [u8; MAX_CPUS * AP_STACK_SIZE] = [0; MAX_CPUS * AP_STACK_SIZE];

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
    "",
    ".global ap_entry_phys",
    "ap_entry_phys:",
    "mov x9, x0",
    "mrs x10, cpacr_el1",
    "orr x10, x10, #(3 << 20)",
    "msr cpacr_el1, x10",
    "isb",
    "ldr x1, [x9, #0]",
    "ldr x2, [x9, #8]",
    "ldr x3, [x9, #16]",
    "ldr x4, [x9, #24]",
    "ldr x5, [x9, #32]",
    "ldr x6, [x9, #40]",
    "ldr x7, [x9, #48]",
    "ldr x0, [x9, #56]",
    "msr ttbr0_el1, x1",
    "msr ttbr1_el1, x2",
    "msr tcr_el1, x3",
    "msr mair_el1, x4",
    "dsb ish",
    "isb",
    "tlbi vmalle1",
    "dsb ish",
    "isb",
    "msr sctlr_el1, x5",
    "isb",
    "mov sp, x6",
    "br x7",
    "",
    ".global ap_poll",
    "ap_poll:",
    "add x9, x0, #24",
    "ldar x9, [x9]",
    "cbnz x9, 1f",
    "yield",
    "b ap_poll",
    "1:",
    "br x9",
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
    fn ap_entry_phys();
    fn ap_poll();
    static boot_stack_top: u8;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        // SAFETY: wfi is valid in a bare-metal entry stub.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    }
}

struct DtbInfo {
    mem_base: u64,
    mem_size: u64,
    cpus: [u64; MAX_CPUS],
    cpu_count: usize,
    psci_smc: bool,
}

fn read_be32(ptr: *const u8, offset: usize) -> u32 {
    u32::from_be(unsafe { read_unaligned(ptr.add(offset) as *const u32) })
}

fn read_be64(ptr: *const u8, offset: usize) -> u64 {
    u64::from_be(unsafe { read_unaligned(ptr.add(offset) as *const u64) })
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

fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn bytes_eq(ptr: *const u8, name: &[u8]) -> bool {
    unsafe {
        for (i, &b) in name.iter().enumerate() {
            if *ptr.add(i) != b {
                return false;
            }
        }
        *ptr.add(name.len()) == 0
    }
}

fn bytes_starts_with(ptr: *const u8, prefix: &[u8]) -> bool {
    unsafe {
        for (i, &b) in prefix.iter().enumerate() {
            if *ptr.add(i) != b {
                return false;
            }
        }
        true
    }
}

fn read_cells(ptr: *const u8, offset: usize, cells: u32) -> u64 {
    match cells {
        0 => 0,
        1 => read_be32(ptr, offset) as u64,
        _ => read_be64(ptr, offset),
    }
}

fn parse_dtb(dtb: u64) -> DtbInfo {
    let mut info = DtbInfo {
        mem_base: RAM_BASE,
        mem_size: 512 * 1024 * 1024,
        cpus: [0; MAX_CPUS],
        cpu_count: 0,
        psci_smc: false,
    };
    if dtb == 0 {
        return info;
    }
    let base = dtb as *const u8;
    if read_be32(base, 0) != 0xd00dfeed {
        return info;
    }
    let total = read_be32(base, 4) as usize;
    let off_struct = read_be32(base, 8) as usize;
    let off_strings = read_be32(base, 12) as usize;
    if total < 40 || off_struct >= total || off_strings >= total {
        return info;
    }
    let mut p = off_struct;
    let mut depth = 0usize;
    let mut kinds = [0u8; 16];
    let mut addr_cells = 2u32;
    let mut size_cells = 2u32;
    while p + 4 <= total {
        let token = read_be32(base, p);
        p += 4;
        match token {
            1 => {
                if depth >= kinds.len() {
                    return info;
                }
                let name_ptr = unsafe { base.add(p) };
                let mut name_len = 0usize;
                while p + name_len < total && unsafe { *name_ptr.add(name_len) } != 0 {
                    name_len += 1;
                }
                if p + name_len >= total {
                    return info;
                }
                let parent = if depth == 0 { 0 } else { kinds[depth - 1] };
                let kind = if depth == 0 {
                    KIND_ROOT
                } else if parent == KIND_CPUS
                    && (bytes_eq(name_ptr, b"cpu") || bytes_starts_with(name_ptr, b"cpu@"))
                {
                    KIND_CPU
                } else if bytes_eq(name_ptr, b"cpus") {
                    KIND_CPUS
                } else if bytes_eq(name_ptr, b"memory") || bytes_starts_with(name_ptr, b"memory@") {
                    KIND_MEMORY
                } else if bytes_eq(name_ptr, b"psci") {
                    KIND_PSCI
                } else {
                    KIND_OTHER
                };
                kinds[depth] = kind;
                depth += 1;
                p += align4(name_len + 1);
            }
            2 => {
                if depth == 0 {
                    return info;
                }
                depth -= 1;
            }
            3 => {
                if depth == 0 || p + 8 > total {
                    return info;
                }
                let len = read_be32(base, p) as usize;
                let nameoff = read_be32(base, p + 4) as usize;
                p += 8;
                if p + len > total || off_strings + nameoff >= total {
                    return info;
                }
                let val = unsafe { base.add(p) };
                let name = unsafe { base.add(off_strings + nameoff) };
                let kind = kinds[depth - 1];
                if kind == KIND_ROOT {
                    if bytes_eq(name, b"#address-cells") {
                        addr_cells = read_be32(base, p);
                    } else if bytes_eq(name, b"#size-cells") {
                        size_cells = read_be32(base, p);
                    }
                } else if kind == KIND_MEMORY && bytes_eq(name, b"reg") && len >= 4 {
                    info.mem_base = read_cells(base, p, addr_cells);
                    info.mem_size = read_cells(base, p + addr_cells as usize * 4, size_cells);
                } else if kind == KIND_CPU && bytes_eq(name, b"reg") && info.cpu_count < MAX_CPUS {
                    let mpidr = if len >= 8 {
                        read_be64(base, p)
                    } else {
                        read_be32(base, p) as u64
                    };
                    info.cpus[info.cpu_count] = mpidr;
                    info.cpu_count += 1;
                } else if kind == KIND_PSCI && bytes_eq(name, b"method") && len >= 3 {
                    if bytes_starts_with(val, b"smc") {
                        info.psci_smc = true;
                    } else if bytes_starts_with(val, b"hvc") {
                        info.psci_smc = false;
                    }
                }
                p += align4(len);
            }
            4 => {}
            9 => break,
            _ => return info,
        }
    }
    info
}

fn read_mpidr() -> u64 {
    let mpidr: u64;
    unsafe {
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack, preserves_flags))
    };
    mpidr & 0x00ff_ffff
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
            } else if id == (MP_ID[0], MP_ID[1]) {
                Some(phys(addr_of!(MP_RESP)))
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

        let initramfs_size = read_unaligned(INITRAMFS_ADDR as *const u64);
        (*addr_of_mut!(MODULE_FILE)).address = (HHDM_OFFSET + INITRAMFS_ADDR + 8) as *mut u8;
        (*addr_of_mut!(MODULE_FILE)).size = initramfs_size;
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

fn zero_page(page: *mut Page) {
    unsafe { core::ptr::write_bytes(page as *mut u8, 0, 4096) }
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

unsafe fn build_tables(kernel_blocks: u64, mem_size: u64) -> (u64, u64) {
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

    unsafe {
        let d0 = p0 as *mut u64;
        let d0_l1 = p0_l1 as *mut u64;
        d0.write(table_desc(phys(p0_l1)));
        d0_l1.add(1).write(block_desc(RAM_BASE, 0x4000_0000, true));

        let d1 = p1 as *mut u64;
        d1.add(0x100).write(table_desc(phys(p1_hhdm)));
        let hhdm_l1 = p1_hhdm as *mut u64;
        let hhdm_blocks = mem_size.div_ceil(0x4000_0000).max(1);
        for i in 0..hhdm_blocks.min(512) {
            hhdm_l1.add(1 + i as usize).write(block_desc(
                RAM_BASE + i * 0x4000_0000,
                0x4000_0000,
                false,
            ));
        }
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

unsafe fn psci_cpu_on(mpidr: u64, entry: u64, context: u64, smc: bool) -> u64 {
    let mut func = 0xC400_0003u64;
    let mut m = mpidr;
    let mut e = entry;
    let mut c = context;
    if smc {
        unsafe {
            core::arch::asm!(
                "smc #0",
                inout("x0") func,
                inout("x1") m,
                inout("x2") e,
                inout("x3") c,
                options(nomem)
            );
        }
    } else {
        unsafe {
            core::arch::asm!(
                "hvc #0",
                inout("x0") func,
                inout("x1") m,
                inout("x2") e,
                inout("x3") c,
                options(nomem)
            );
        }
    }
    let _ = (m, e, c);
    func
}

unsafe fn start_aps(info: &mut DtbInfo, bsp_mpidr: u64, ttbr0: u64, ttbr1: u64) {
    let mut found_bsp = false;
    let mut count = info.cpu_count.min(MAX_CPUS);
    for &cpu in info.cpus.iter().take(count) {
        if cpu == bsp_mpidr {
            found_bsp = true;
        }
    }
    if !found_bsp && count < MAX_CPUS {
        info.cpus[count] = bsp_mpidr;
        count += 1;
    }
    if count == 0 {
        info.cpus[0] = bsp_mpidr;
        count = 1;
    }
    info.cpu_count = count;

    unsafe {
        for i in 0..count {
            let entry = (addr_of_mut!(MP_INFOS) as *mut MpInfo).add(i);
            (*entry).processor_id = i as u32;
            (*entry).mpidr = info.cpus[i];
            (*entry).goto_addr.store(0, Ordering::Relaxed);
            (*entry).extra_argument.store(0, Ordering::Relaxed);
            MP_PTRS[i] = (HHDM_OFFSET + phys(entry)) as *const MpInfo;
        }
        let mresp = &mut *addr_of_mut!(MP_RESP);
        mresp.bsp_mpidr = bsp_mpidr;
        mresp.cpu_count = count as u64;
        mresp.cpus = (HHDM_OFFSET + phys(addr_of!(MP_PTRS))) as *const *const MpInfo;

        let poll = ap_poll as *const () as u64;
        let ap_entry = ap_entry_phys as *const () as u64;
        let stacks = phys(addr_of!(AP_STACKS));
        for i in 0..count {
            if info.cpus[i] == bsp_mpidr {
                continue;
            }
            let boot = (addr_of_mut!(AP_BOOT) as *mut ApBoot).add(i);
            (*boot).ttbr0 = ttbr0;
            (*boot).ttbr1 = ttbr1;
            (*boot).tcr = TCR;
            (*boot).mair = MAIR;
            (*boot).sctlr = SCTLR;
            (*boot).stack_top = HHDM_OFFSET + stacks + (i as u64 + 1) * AP_STACK_SIZE as u64;
            (*boot).poll = poll;
            (*boot).mp_info = HHDM_OFFSET + phys((addr_of_mut!(MP_INFOS) as *mut MpInfo).add(i));
            let _ = psci_cpu_on(info.cpus[i], ap_entry, phys(boot), info.psci_smc);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stub_main(dtb: u64) -> ! {
    let elf = unsafe { core::slice::from_raw_parts(KERNEL_ELF_ADDR as *const u8, 0x1000_0000) };
    let (entry, image_size) = load_kernel(elf);
    let dtb = if dtb != 0 { dtb } else { 0x4000_0000 };
    let mut info = parse_dtb(dtb);
    let bsp_mpidr = read_mpidr();
    if info.mem_base != RAM_BASE || info.mem_size < 0x20_0000 {
        info.mem_base = RAM_BASE;
        info.mem_size = 512 * 1024 * 1024;
    }
    let ram_end = info.mem_base.saturating_add(info.mem_size).min(0x8000_0000);
    let kernel_blocks = image_size.div_ceil(0x20_0000).max(8);
    let usable_start = align_up(KERNEL_PHYS + image_size, 0x20_0000);
    let usable_end = ram_end;
    if usable_start >= usable_end || info.mem_base > KERNEL_PHYS {
        loop {
            unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
        }
    }

    unsafe {
        set_responses(usable_start, usable_end);
    }
    let (ttbr0, ttbr1) = unsafe { build_tables(kernel_blocks, info.mem_size) };
    unsafe {
        start_aps(&mut info, bsp_mpidr, ttbr0, ttbr1);
        let image = core::slice::from_raw_parts_mut(KERNEL_PHYS as *mut u8, image_size as usize);
        scan_kernel(image);
    }

    let stack = HHDM_OFFSET + phys(&raw const boot_stack_top);
    unsafe {
        boot_kernel(ttbr0, ttbr1, TCR, MAIR, SCTLR, entry, stack, dtb);
    }
}
