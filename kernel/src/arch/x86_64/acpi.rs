//! ACPI firmware tables: just what powering off and resetting the machine need (the FADT and
//! the `\_S5` sleep values in the DSDT).
// shortcut: `\_S5` is found by scanning the DSDT's AML bytes, not by running it; add an AML
// interpreter for real hardware (power button, batteries, PCI interrupt routing).

use limine::request::RsdpRequest;

use super::{map_phys, outb, outw};
use crate::mm;

#[used]
#[unsafe(link_section = ".limine_requests")]
static RSDP: RsdpRequest = RsdpRequest::new();

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Maps the table at `phys` if its length and checksum are sane.
fn sdt(phys: u64) -> Option<&'static [u8]> {
    if phys == 0 {
        return None;
    }
    let len = u32_at(map(phys, 36), 4) as usize;
    if len < 36 {
        return None;
    }
    let t = map(phys, len);
    (t.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0).then_some(t)
}

fn map(phys: u64, len: usize) -> &'static [u8] {
    unsafe { core::slice::from_raw_parts(map_phys(phys, len, true) as *const u8, len) }
}

/// The table with signature `sig`, from the XSDT (or the RSDT on ACPI 1.0 firmware).
fn table(sig: &[u8; 4]) -> Option<&'static [u8]> {
    let addr = RSDP.response()?.address as u64;
    // Limine passes a physical address in some base revisions and an HHDM one in others.
    let hhdm = mm::phys_to_virt(0);
    let rsdp = map(addr.checked_sub(hhdm).unwrap_or(addr), 36);
    let (root, wide) = match rsdp[15] {
        0 => (sdt(u32_at(rsdp, 16) as u64)?, false),
        _ => (sdt(u64_at(rsdp, 24))?, true),
    };
    let size = if wide { 8 } else { 4 };
    root[36..]
        .chunks_exact(size)
        .map(|e| {
            if wide {
                u64_at(e, 0)
            } else {
                u32_at(e, 0) as u64
            }
        })
        .filter_map(sdt)
        .find(|t| &t[..4] == sig)
}

/// PCI segment 0's memory-mapped configuration space (MCFG): base, first and last bus.
// shortcut: segment 0 only; other segments exist only on large multi-socket servers.
pub fn mcfg() -> Option<(u64, u8, u8)> {
    let t = table(b"MCFG")?;
    t.get(44..)?
        .as_chunks::<16>()
        .0
        .iter()
        .find(|e| u16::from_le_bytes([e[8], e[9]]) == 0)
        .map(|e| (u64_at(e, 0), e[10], e[11]))
}

/// The MADT's interrupt controller entries, each starting with its type and length.
fn madt() -> impl Iterator<Item = &'static [u8]> {
    let mut rest = table(b"APIC").and_then(|t| t.get(44..)).unwrap_or(&[]);
    core::iter::from_fn(move || {
        let len = *rest.get(1)? as usize;
        let (e, tail) = rest.split_at_checked(len.max(2))?;
        rest = tail;
        Some(e)
    })
}

/// The I/O APIC whose inputs start nearest below `gsi`: (MMIO address, first GSI).
pub fn ioapic_for(gsi: u32) -> Option<(u64, u32)> {
    madt()
        .filter(|e| e[0] == 1 && e.len() >= 12)
        .map(|e| (u32_at(e, 4) as u64, u32_at(e, 8)))
        .filter(|&(_, base)| base <= gsi)
        .max_by_key(|&(_, base)| base)
}

/// Where ISA IRQ `irq` really arrives: (GSI, MPS polarity and trigger flags).
pub fn irq_override(irq: u8) -> Option<(u32, u16)> {
    madt()
        .find(|e| e[0] == 2 && e.len() >= 10 && e[3] == irq)
        .map(|e| (u32_at(e, 4), u16::from_le_bytes([e[8], e[9]])))
}

/// SLP_TYPa and SLP_TYPb for the S5 (soft off) state: the `\_S5` package in the DSDT.
fn s5(dsdt: &[u8]) -> Option<(u16, u16)> {
    let aml = &dsdt[36..];
    let at = aml.windows(4).position(|w| w == b"_S5_")?;
    // NameOp (0x08), optionally with a root prefix, then the name, then PackageOp (0x12).
    let named = aml.get(at.checked_sub(1)?) == Some(&0x08)
        || (aml.get(at.checked_sub(2)?) == Some(&0x08) && aml[at - 1] == b'\\');
    let mut p = aml.get(at + 4..)?;
    if !named || p.first() != Some(&0x12) {
        return None;
    }
    let extra = (*p.get(1)? >> 6) as usize; // PkgLength: bits 7-6 count its extra bytes
    p = p.get(2 + extra + 1..)?; // PackageOp, PkgLength, NumElements
    let mut value = || {
        let v = match *p.first()? {
            0x0A => {
                let v = *p.get(1)? as u16; // BytePrefix
                p = &p[2..];
                return Some(v);
            }
            0x00 => 0, // ZeroOp
            0x01 => 1, // OneOp
            _ => return None,
        };
        p = &p[1..];
        Some(v)
    };
    Some((value()?, value()?))
}

/// Powers the machine off through the ACPI PM1 control registers. Returns if it can't.
pub fn poweroff() {
    const SCI_EN: u16 = 1;
    const SLP_EN: u16 = 1 << 13;
    let Some(fadt) = table(b"FACP") else { return };
    let dsdt = match (fadt.len() >= 148).then(|| u64_at(fadt, 140)) {
        Some(x) if x != 0 => x,
        _ => u32_at(fadt, 40) as u64,
    };
    let Some((typ_a, typ_b)) = sdt(dsdt).and_then(s5) else {
        return;
    };
    let (pm1a, pm1b) = (u32_at(fadt, 64) as u16, u32_at(fadt, 68) as u16);
    if pm1a == 0 {
        return;
    }
    // Firmware may still own the hardware (SMM mode): ask it to switch to ACPI mode.
    let (smi_cmd, enable) = (u32_at(fadt, 48) as u16, fadt[52]);
    if unsafe { inw(pm1a) } & SCI_EN == 0 && smi_cmd != 0 && enable != 0 {
        unsafe { outb(smi_cmd, enable) };
        let start = super::now_us();
        while unsafe { inw(pm1a) } & SCI_EN == 0 && super::now_us() - start < 1_000_000 {
            core::hint::spin_loop();
        }
    }
    unsafe {
        outw(pm1a, typ_a << 10 | SLP_EN);
        if pm1b != 0 {
            outw(pm1b, typ_b << 10 | SLP_EN);
        }
    }
    let start = super::now_us();
    while super::now_us() - start < 1_000_000 {
        core::hint::spin_loop(); // the write takes effect asynchronously
    }
}

/// Resets the machine through the FADT reset register. Returns if it can't.
pub fn reset() {
    const RESET_REG_SUP: u32 = 1 << 10;
    let Some(fadt) = table(b"FACP").filter(|f| f.len() >= 129) else {
        return;
    };
    if u32_at(fadt, 112) & RESET_REG_SUP == 0 {
        return;
    }
    // Generic address structure: space (0 memory, 1 I/O port), ..., address at +4.
    let (space, addr, value) = (fadt[116], u64_at(fadt, 120), fadt[128]);
    match space {
        0 => unsafe { (map_phys(addr, 1, false) as *mut u8).write_volatile(value) },
        1 => unsafe { outb(addr as u16, value) },
        _ => {}
    }
}

unsafe fn inw(port: u16) -> u16 {
    let val;
    unsafe {
        core::arch::asm!("in ax, dx", out("ax") val, in("dx") port, options(nomem, nostack, preserves_flags))
    }
    val
}
