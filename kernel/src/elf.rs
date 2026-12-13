//! ELF64 executable parsing. The image is untrusted: every offset and size is bounds-checked.

use alloc::vec::Vec;

use crate::arch;

pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PF_X: u32 = 1;
pub const PF_R: u32 = 4;
pub const PF_W: u32 = 2;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
pub const PHDR_SIZE: usize = 56;

pub struct Phdr {
    pub kind: u32,
    pub flags: u32,
    pub offset: usize,
    pub vaddr: usize,
    pub filesz: usize,
    pub memsz: usize,
}

pub struct Elf {
    pub entry: usize,
    pub phoff: usize,
    /// Position-independent (static-pie): loaded at a base address of our choosing.
    pub pie: bool,
    pub phdrs: Vec<Phdr>,
}

fn bytes<const N: usize>(data: &[u8], off: usize) -> Option<[u8; N]> {
    data.get(off..off.checked_add(N)?)?.try_into().ok()
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    bytes(data, off).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    bytes(data, off).map(u32::from_le_bytes)
}

fn usize_at(data: &[u8], off: usize) -> Option<usize> {
    bytes(data, off).map(|b| u64::from_le_bytes(b) as usize)
}

/// Parses the headers at the start (`data`) of an ELF file of `file_len` bytes.
pub fn parse(data: &[u8], file_len: usize) -> Result<Elf, &'static str> {
    const TRUNCATED: &str = "truncated ELF file";
    if data.get(..4) != Some(b"\x7fELF") {
        return Err("not an ELF file");
    }
    if data.get(4) != Some(&2) || data.get(5) != Some(&1) {
        return Err("not a 64-bit little-endian ELF");
    }
    let kind = u16_at(data, 16).ok_or(TRUNCATED)?;
    if u16_at(data, 18) != Some(arch::ELF_MACHINE) {
        return Err("ELF is for another CPU architecture");
    }
    if kind != ET_EXEC && kind != ET_DYN {
        return Err("ELF is not an executable");
    }
    if u16_at(data, 54) != Some(PHDR_SIZE as u16) {
        return Err("unexpected ELF program header size");
    }
    let entry = usize_at(data, 24).ok_or(TRUNCATED)?;
    let phoff = usize_at(data, 32).ok_or(TRUNCATED)?;
    let phnum = u16_at(data, 56).ok_or(TRUNCATED)?;

    let mut phdrs = Vec::with_capacity(phnum.into());
    for i in 0..usize::from(phnum) {
        let at = phoff.checked_add(i * PHDR_SIZE).ok_or(TRUNCATED)?;
        let p = Phdr {
            kind: u32_at(data, at).ok_or(TRUNCATED)?,
            flags: u32_at(data, at + 4).ok_or(TRUNCATED)?,
            offset: usize_at(data, at + 8).ok_or(TRUNCATED)?,
            vaddr: usize_at(data, at + 16).ok_or(TRUNCATED)?,
            filesz: usize_at(data, at + 32).ok_or(TRUNCATED)?,
            memsz: usize_at(data, at + 40).ok_or(TRUNCATED)?,
        };
        if p.kind == PT_LOAD {
            let in_file = p
                .offset
                .checked_add(p.filesz)
                .is_some_and(|end| end <= file_len);
            if !in_file || p.filesz > p.memsz {
                return Err("ELF segment out of bounds");
            }
        }
        phdrs.push(p);
    }
    Ok(Elf {
        entry,
        phoff,
        pie: kind == ET_DYN,
        phdrs,
    })
}
