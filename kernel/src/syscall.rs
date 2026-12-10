//! Linux system calls. Numbers, arguments and errno values follow the Linux ABI exactly so
//! unmodified Linux binaries run. Unknown calls are logged and return -ENOSYS.

use crate::arch::{self, nr};
use crate::process::{self, MMAP_BASE, MMAP_END, PAGE, page_up};
use crate::sched;

// errno values (include/uapi/asm-generic/errno-base.h).
const EBADF: usize = 9;
const ENOMEM: usize = 12;
const EFAULT: usize = 14;
const ENODEV: usize = 19;
const EINVAL: usize = 22;
const ENOTTY: usize = 25;
const ENOSYS: usize = 38;

type Result = core::result::Result<usize, usize>;

pub fn dispatch(n: usize, a: [usize; 6]) -> isize {
    let r = match n {
        nr::WRITE => write(a[0], a[1], a[2]),
        nr::WRITEV => writev(a[0], a[1], a[2]),
        nr::POLL => poll(a[0], a[1]),
        nr::BRK => Ok(brk(a[0])),
        nr::MMAP => mmap(a[1], a[2], a[3]),
        // shortcut: munmap/mprotect succeed without unmapping or changing protection; implement with demand paging.
        nr::MUNMAP | nr::MPROTECT => Ok(0),
        // shortcut: signals are accepted and ignored until signal delivery exists.
        nr::RT_SIGACTION | nr::RT_SIGPROCMASK | nr::SIGALTSTACK => Ok(0),
        nr::IOCTL => Err(ENOTTY),
        nr::GETPID | nr::GETTID | nr::SET_TID_ADDRESS => Ok(sched::current_id() as usize),
        #[cfg(target_arch = "x86_64")]
        nr::ARCH_PRCTL => arch_prctl(a[0], a[1]),
        nr::EXIT | nr::EXIT_GROUP => exit(a[0] as i32 & 0xff),
        _ => {
            println!("syscall: {n} not implemented");
            Err(ENOSYS)
        }
    };
    match r {
        Ok(v) => v as isize,
        Err(e) => -(e as isize),
    }
}

/// Ends the current process after a fatal fault, like a signal Linux can't deliver.
pub fn kill(why: core::fmt::Arguments) -> ! {
    println!("user: pid {} killed: {why}", sched::current_id());
    sched::exit()
}

fn exit(status: i32) -> ! {
    println!(
        "user: pid {} exited with status {status}",
        sched::current_id()
    );
    // shortcut: the address space and its frames are not freed yet.
    sched::exit()
}

/// Checks `[ptr, ptr + len)` is mapped user memory (writable if `write`), so a process can't make
/// the kernel read or write kernel memory, or fault on an unmapped page.
// shortcut: check-then-use is only safe while processes are single-threaded and munmap is a no-op.
fn check_user(ptr: usize, len: usize, write: bool) -> core::result::Result<(), usize> {
    let end = ptr
        .checked_add(len)
        .filter(|&e| e <= arch::USER_END)
        .ok_or(EFAULT)?;
    let root = arch::current_root();
    let mut page = ptr & !(PAGE - 1);
    while page < end {
        match arch::user_page(root, page) {
            Some((_, writable)) if writable || !write => page += PAGE,
            _ => return Err(EFAULT),
        }
    }
    Ok(())
}

fn user_bytes<'a>(ptr: usize, len: usize) -> core::result::Result<&'a [u8], usize> {
    if len == 0 {
        return Ok(&[]);
    }
    check_user(ptr, len, false)?;
    Ok(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) })
}

fn write(fd: usize, buf: usize, len: usize) -> Result {
    let bytes = user_bytes(buf, len)?;
    match fd {
        // shortcut: stdout and stderr go to the serial console until there is a tty and VFS.
        1 | 2 => {
            crate::console_write(bytes);
            Ok(len)
        }
        _ => Err(EBADF),
    }
}

fn writev(fd: usize, iov: usize, count: usize) -> Result {
    let iov = user_bytes(iov, count.checked_mul(16).ok_or(EINVAL)?)?;
    let mut total = 0;
    for v in iov.as_chunks::<16>().0 {
        let base = usize::from_le_bytes(v[..8].try_into().unwrap());
        let len = usize::from_le_bytes(v[8..].try_into().unwrap());
        total += write(fd, base, len)?;
    }
    Ok(total)
}

/// Only reports which of the fds exist (Rust's std checks 0-2 this way at startup).
// shortcut: no events and no waiting; implement with a real fd table.
fn poll(fds: usize, count: usize) -> Result {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        _events: i16,
        revents: i16,
    }
    const POLLNVAL: i16 = 0x20;
    check_user(
        fds,
        count.checked_mul(size_of::<PollFd>()).ok_or(EINVAL)?,
        true,
    )?;
    let mut ready = 0;
    for i in 0..count {
        let p = (fds as *mut PollFd).wrapping_add(i);
        let mut pfd = unsafe { p.read_unaligned() };
        pfd.revents = if (0..=2).contains(&pfd.fd) {
            0
        } else {
            POLLNVAL
        };
        ready += usize::from(pfd.revents != 0);
        unsafe { p.write_unaligned(pfd) };
    }
    Ok(ready)
}

/// Linux semantics: returns the new break, or the old one if the request can't be met.
fn brk(addr: usize) -> usize {
    let Some(p) = sched::current_process() else {
        return 0;
    };
    let mut p = p.lock();
    if addr <= p.brk {
        if addr >= p.brk_start {
            p.brk = addr; // shortcut: shrinking keeps the pages mapped
        }
        return p.brk;
    }
    let from = page_up(p.brk);
    if addr > MMAP_BASE
        || process::map(
            arch::current_root(),
            from,
            page_up(addr) - from,
            &[],
            true,
            false,
        )
        .is_err()
    {
        return p.brk;
    }
    p.brk = addr;
    addr
}

fn mmap(len: usize, prot: usize, flags: usize) -> Result {
    const PROT_WRITE: usize = 2;
    const PROT_EXEC: usize = 4;
    const MAP_FIXED: usize = 0x10;
    const MAP_ANONYMOUS: usize = 0x20;
    if flags & MAP_ANONYMOUS == 0 {
        return Err(ENODEV); // shortcut: no file mappings until there is a VFS
    }
    if flags & MAP_FIXED != 0 || len == 0 {
        return Err(EINVAL); // shortcut: MAP_FIXED unsupported
    }
    let len = page_up(len);
    let p = sched::current_process().ok_or(EINVAL)?;
    let mut p = p.lock();
    let addr = p.mmap_next;
    if addr.checked_add(len).is_none_or(|end| end > MMAP_END) {
        return Err(ENOMEM);
    }
    // shortcut: pages are allocated up front, not on first touch.
    process::map(
        arch::current_root(),
        addr,
        len,
        &[],
        prot & PROT_WRITE != 0,
        prot & PROT_EXEC != 0,
    )
    .map_err(|_| ENOMEM)?;
    p.mmap_next = addr + len;
    Ok(addr)
}

#[cfg(target_arch = "x86_64")]
fn arch_prctl(code: usize, addr: usize) -> Result {
    const ARCH_SET_FS: usize = 0x1002;
    match code {
        // Must be a user address: a non-canonical FS base would fault inside the kernel.
        ARCH_SET_FS if addr < arch::USER_END => {
            sched::set_tls(addr as u64);
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
