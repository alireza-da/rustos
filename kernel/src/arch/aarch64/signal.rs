//! The aarch64 Linux signal frame (`struct rt_sigframe`), as glibc and musl expect it.
//!
//! Layout from the frame address F, which the handler sees as its sp:
//! F+0 `siginfo_t` (128), F+128 `struct ucontext` (flags, link, stack, sigmask,
//! reserved bytes, sigcontext with regs/sp/pc/pstate and 4096-byte `__reserved` holding
//! the fpsimd context), F+4688 the 16-byte frame record (fp, lr) that the handler's x29
//! points at.

use super::{FpuState, UserRegs, restore_fpu, save_fpu};

const UC: usize = 128;
const STACK_FLAGS: usize = UC + 16 + 8;
const SIGMASK: usize = UC + 40;
const MCONTEXT: usize = UC + 176;
const REGS: usize = MCONTEXT + 8;
const SP: usize = MCONTEXT + 256;
const PC: usize = MCONTEXT + 264;
const PSTATE: usize = MCONTEXT + 272;
const RESERVED: usize = MCONTEXT + 288;
const FRAME_SIZE: usize = 4688;
const NEXT_FRAME: usize = FRAME_SIZE;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 536;
const SS_DISABLE: u32 = 2;
/// NZCV, DAIF, SSBS and DIT; mode stays EL0t and EL1-only bits are cleared.
const USER_PSTATE: u64 = 0xF000_0000 | 0x0000_03C0 | 0x0000_1000 | 0x0100_0000;

fn put(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

/// Saves the interrupted context in a frame below the user stack (via `write`, which
/// checks the memory) and points `regs` at `handler(sig, info, ucontext)`.
/// Returns false if the frame can't be written.
pub fn enter_signal_handler(
    regs: &mut UserRegs,
    sig: usize,
    handler: usize,
    restorer: usize,
    mask: u64,
    write: impl FnOnce(usize, &[u8]) -> bool,
) -> bool {
    let next = regs.sp.wrapping_sub(16) & !15;
    let frame = next.wrapping_sub(FRAME_SIZE as u64);
    let mut b = [0u8; FRAME_SIZE + 16];
    b[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
    b[STACK_FLAGS..STACK_FLAGS + 4].copy_from_slice(&SS_DISABLE.to_le_bytes());
    put(&mut b, SIGMASK, mask);
    for (i, v) in regs.x.iter().enumerate() {
        put(&mut b, REGS + i * 8, *v);
    }
    put(&mut b, SP, regs.sp);
    put(&mut b, PC, regs.elr);
    put(&mut b, PSTATE, regs.spsr);
    let mut fpu = FpuState::default();
    save_fpu(&mut fpu);
    b[RESERVED..RESERVED + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
    b[RESERVED + 4..RESERVED + 8].copy_from_slice(&FPSIMD_SIZE.to_le_bytes());
    b[RESERVED + 8..RESERVED + 8 + fpu.0.len()].copy_from_slice(&fpu.0);
    put(&mut b, NEXT_FRAME, regs.x[29]);
    put(&mut b, NEXT_FRAME + 8, regs.x[30]);
    if !write(frame as usize, &b) {
        return false;
    }
    regs.sp = frame;
    regs.elr = handler as u64;
    regs.x[0] = sig as u64;
    regs.x[1] = frame; // &frame->info
    regs.x[2] = frame + UC as u64; // &frame->uc
    regs.x[29] = frame + NEXT_FRAME as u64;
    regs.x[30] = restorer as u64;
    true
}

/// rt_sigreturn: restores registers and FPU state from the frame the handler returned
/// through (its stack pointer). Returns the saved signal mask, or None if the frame
/// can't be read.
pub fn return_from_signal_handler(
    regs: &mut UserRegs,
    read: impl Fn(usize, &mut [u8]) -> bool,
) -> Option<u64> {
    if regs.sp & 15 != 0 {
        return None;
    }
    let frame = usize::try_from(regs.sp).ok()?;
    let mut b = [0u8; FRAME_SIZE];
    if !read(frame, &mut b) {
        return None;
    }
    let mut fpu: Option<FpuState> = None;
    let mut off = 0;
    while off + 8 <= 4096 {
        let magic = u32::from_le_bytes(b[RESERVED + off..RESERVED + off + 4].try_into().unwrap());
        let size = u32::from_le_bytes(
            b[RESERVED + off + 4..RESERVED + off + 8]
                .try_into()
                .unwrap(),
        ) as usize;
        if magic == 0 {
            break;
        }
        if size < 8 || size > 4096 - off {
            return None;
        }
        if magic == FPSIMD_MAGIC {
            if size != FPSIMD_SIZE as usize {
                return None;
            }
            let mut f = FpuState::default();
            let end = RESERVED + off + 8 + f.0.len();
            f.0.copy_from_slice(&b[RESERVED + off + 8..end]);
            fpu = Some(f);
        }
        off += (size + 15) & !15;
    }
    for (i, v) in regs.x.iter_mut().enumerate() {
        *v = get(&b, REGS + i * 8);
    }
    regs.sp = get(&b, SP);
    regs.elr = get(&b, PC);
    regs.spsr = get(&b, PSTATE) & USER_PSTATE;
    if let Some(f) = fpu {
        restore_fpu(&f);
    }
    Some(get(&b, SIGMASK))
}

#[cfg(debug_assertions)]
/// Round-trips a frame through the layout and checks the handler/restored state.
pub fn selftest() -> bool {
    let mut regs = UserRegs::zero();
    for (i, v) in regs.x.iter_mut().enumerate() {
        *v = 0x100 + i as u64;
    }
    regs.sp = 0x2000_0000;
    regs.elr = 0x1000_1234;
    regs.spsr = 0x2000_0000;
    let mut saved = [0u8; FRAME_SIZE];
    let mut frame_addr = 0usize;
    let ok = enter_signal_handler(
        &mut regs,
        10,
        0x1000_5678,
        0x1000_9abc,
        0x55,
        |addr, bytes| {
            frame_addr = addr;
            let n = bytes.len().min(FRAME_SIZE);
            saved[..n].copy_from_slice(&bytes[..n]);
            true
        },
    );
    let expect = (0x2000_0000u64 - 16) - FRAME_SIZE as u64;
    if !ok || frame_addr != expect as usize || regs.sp != expect {
        return false;
    }
    if regs.x[0] != 10 || regs.x[1] != frame_addr as u64 || regs.x[2] != frame_addr as u64 + 128 {
        return false;
    }
    if regs.elr != 0x1000_5678 || regs.x[30] != 0x1000_9abc {
        return false;
    }
    let read = |addr: usize, buf: &mut [u8]| {
        if addr != frame_addr {
            return false;
        }
        buf.copy_from_slice(&saved[..buf.len()]);
        true
    };
    let Some(mask) = return_from_signal_handler(&mut regs, read) else {
        return false;
    };
    mask == 0x55
        && regs
            .x
            .iter()
            .enumerate()
            .all(|(i, &v)| v == 0x100 + i as u64)
        && regs.sp == 0x2000_0000
        && regs.elr == 0x1000_1234
        && regs.spsr == 0x2000_0000
}
