//! User processes: loading an ELF into a fresh address space and building the
//! Linux initial stack (argc, argv, envp, auxv) exactly as Linux does.

use alloc::vec::Vec;

use crate::elf::{self, PF_W, PF_X, PT_INTERP, PT_LOAD, PT_PHDR};
use crate::{arch, mm, sched};

pub const PAGE: usize = mm::PAGE_SIZE as usize;
const STACK_TOP: usize = 0x0000_7fff_ffff_f000;
// shortcut: stack is mapped up front and cannot grow; add demand paging for stack growth.
const STACK_SIZE: usize = 256 * 1024;
/// Where static-pie executables are loaded (Linux's ELF_ET_DYN_BASE).
const PIE_BASE: usize = 0x5555_5555_4000;
pub const MMAP_BASE: usize = 0x7000_0000_0000;
pub const MMAP_END: usize = STACK_TOP - STACK_SIZE;

// Linux auxiliary vector keys (include/uapi/linux/auxvec.h).
const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHENT: usize = 4;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
const AT_BASE: usize = 7;
const AT_ENTRY: usize = 9;
const AT_UID: usize = 11;
const AT_EUID: usize = 12;
const AT_GID: usize = 13;
const AT_EGID: usize = 14;
const AT_CLKTCK: usize = 17;
const AT_SECURE: usize = 23;
const AT_RANDOM: usize = 25;
const AT_EXECFN: usize = 31;

pub struct Process {
    pub brk_start: usize,
    pub brk: usize,
    pub mmap_next: usize,
}

pub fn page_up(x: usize) -> usize {
    x.next_multiple_of(PAGE)
}

/// Maps `[vaddr, vaddr + len)` in `root`, reusing pages already mapped there and
/// zero-filling new ones, then copies `data` (at most `len` bytes) to `vaddr`.
pub fn map(
    root: u64,
    vaddr: usize,
    len: usize,
    data: &[u8],
    writable: bool,
    exec: bool,
) -> Result<(), &'static str> {
    let end = vaddr
        .checked_add(len)
        .filter(|&e| e <= arch::USER_END)
        .ok_or("address outside user space")?;
    let mut page = vaddr & !(PAGE - 1);
    while page < end {
        let phys = match arch::user_page(root, page) {
            Some((phys, _)) => phys,
            None => {
                let frame = mm::alloc_frame().ok_or("out of memory")?;
                unsafe { core::ptr::write_bytes(mm::phys_to_virt(frame) as *mut u8, 0, PAGE) };
                arch::map_user(root, page, frame, writable, exec)?;
                frame
            }
        };
        let (lo, hi) = (page.max(vaddr), (page + PAGE).min(vaddr + data.len()));
        if lo < hi {
            let dst = (mm::phys_to_virt(phys) as usize + (lo - page)) as *mut u8;
            unsafe { core::ptr::copy_nonoverlapping(data[lo - vaddr..].as_ptr(), dst, hi - lo) };
        }
        page += PAGE;
    }
    Ok(())
}

/// Replaces the calling kernel thread with the program in `image`, like execve().
/// Returns only on failure, with the reason.
// shortcut: on failure the half-built address space leaks; free it once processes are torn down.
pub fn exec(image: &[u8], path: &str, args: &[&str], env: &[&str]) -> &'static str {
    match load(image, path, args, env) {
        Ok((entry, sp)) => unsafe { arch::enter_user(entry, sp) },
        Err(e) => e,
    }
}

fn load(
    image: &[u8],
    path: &str,
    args: &[&str],
    env: &[&str],
) -> Result<(usize, usize), &'static str> {
    let elf = elf::parse(image)?;
    if elf.phdrs.iter().any(|p| p.kind == PT_INTERP) {
        return Err("dynamically linked executable: needs the dynamic loader, not supported yet");
    }
    let base = if elf.pie { PIE_BASE } else { 0 };
    let root = arch::new_address_space().ok_or("out of memory")?;

    let mut end = 0;
    let mut phdr_addr = None;
    for p in &elf.phdrs {
        let start = base.checked_add(p.vaddr).ok_or("bad segment address")?;
        match p.kind {
            PT_PHDR => phdr_addr = Some(start),
            PT_LOAD => {
                let seg_end = start.checked_add(p.memsz).filter(|&e| e <= MMAP_BASE);
                let seg_end = seg_end.ok_or("segment outside the program area")?;
                let data = &image[p.offset..p.offset + p.filesz];
                map(
                    root,
                    start,
                    p.memsz,
                    data,
                    p.flags & PF_W != 0,
                    p.flags & PF_X != 0,
                )?;
                if p.offset == 0 && phdr_addr.is_none() {
                    phdr_addr = Some(start + elf.phoff); // headers are mapped with the first segment
                }
                end = end.max(seg_end);
            }
            _ => {}
        }
    }

    // Initial stack, top down: strings and random bytes, then (16-byte aligned)
    // argc, argv[], NULL, envp[], NULL, auxv pairs, AT_NULL.
    let mut strings = Vec::new();
    let random_at = strings.len();
    for _ in 0..2 {
        strings.extend_from_slice(&arch::random_u64().to_le_bytes());
    }
    let mut add = |s: &str| {
        let at = strings.len();
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        at
    };
    let execfn_at = add(path);
    let arg_at: Vec<usize> = args.iter().map(|s| add(s)).collect();
    let env_at: Vec<usize> = env.iter().map(|s| add(s)).collect();
    let strings_base = (STACK_TOP - strings.len()) & !15;

    let auxv = [
        (AT_PHDR, phdr_addr.unwrap_or(0)),
        (AT_PHENT, elf::PHDR_SIZE),
        (AT_PHNUM, elf.phdrs.len()),
        (AT_PAGESZ, PAGE),
        (AT_BASE, 0),
        (AT_ENTRY, base + elf.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, strings_base + random_at),
        (AT_EXECFN, strings_base + execfn_at),
        (AT_NULL, 0),
    ];
    let mut words = Vec::new();
    words.push(args.len());
    words.extend(arg_at.iter().map(|o| strings_base + o));
    words.push(0);
    words.extend(env_at.iter().map(|o| strings_base + o));
    words.push(0);
    words.extend(auxv.iter().flat_map(|&(k, v)| [k, v]));
    let sp = (strings_base - words.len() * 8) & !15;
    if STACK_TOP - sp > STACK_SIZE / 4 {
        return Err("argument list too long");
    }

    let mut stack = Vec::with_capacity(STACK_TOP - sp);
    stack.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    stack.resize(strings_base - sp, 0);
    stack.extend_from_slice(&strings);
    map(root, STACK_TOP - STACK_SIZE, STACK_SIZE, &[], true, false)?;
    map(root, sp, stack.len(), &stack, true, false)?;

    let brk = page_up(end);
    sched::become_user(
        root,
        Process {
            brk_start: brk,
            brk,
            mmap_next: MMAP_BASE,
        },
    );
    Ok((base + elf.entry, sp))
}
