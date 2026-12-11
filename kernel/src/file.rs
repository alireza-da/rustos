//! Open file descriptions (shared by dup'ed and inherited fds, as in Linux) and pipes.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::fs::{Device, Inode, Kind, S_IFIFO};
use crate::sync::IrqMutex as Mutex;
use crate::syscall::errno::{
    EACCES, EAGAIN, EBADF, EINVAL, EISDIR, ENOSPC, EPIPE, ERESTARTSYS, ESPIPE,
};
use crate::{arch, sched, signal};

const PIPE_CAPACITY: usize = 64 * 1024;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_APPEND: u32 = 0o2000;
const O_ACCMODE: u32 = 3;
const O_WRONLY: u32 = 1;
const O_RDONLY: u32 = 0;

pub enum Target {
    Inode(Arc<Inode>),
    PipeRead(Arc<Pipe>),
    PipeWrite(Arc<Pipe>),
}

pub struct OpenFile {
    pub target: Target,
    /// Absolute path it was opened by; used as the base for `*at()` calls on directories.
    pub path: String,
    pub offset: Mutex<usize>,
    pub flags: Mutex<u32>,
}

#[derive(Clone)]
pub struct Fd {
    pub file: Arc<OpenFile>,
    pub cloexec: bool,
}

pub struct Pipe {
    buf: Mutex<VecDeque<u8>>,
    readers: AtomicUsize,
    writers: AtomicUsize,
}

impl OpenFile {
    pub fn new(target: Target, path: String, flags: u32) -> Arc<Self> {
        Arc::new(OpenFile {
            target,
            path,
            offset: Mutex::new(0),
            flags: Mutex::new(flags),
        })
    }

    pub fn console() -> Arc<Self> {
        let node = crate::fs::resolve("/", "/dev/console", true).expect("/dev/console missing");
        Self::new(Target::Inode(node), "/dev/console".into(), 2)
    }

    pub fn pipe() -> (Arc<Self>, Arc<Self>) {
        let pipe = Arc::new(Pipe {
            buf: Mutex::new(VecDeque::new()),
            readers: AtomicUsize::new(1),
            writers: AtomicUsize::new(1),
        });
        (
            Self::new(Target::PipeRead(pipe.clone()), String::new(), 0),
            Self::new(Target::PipeWrite(pipe), String::new(), 1),
        )
    }

    fn nonblocking(&self) -> bool {
        *self.flags.lock() & O_NONBLOCK != 0
    }

    fn access(&self) -> u32 {
        *self.flags.lock() & O_ACCMODE
    }

    /// What /proc/pid/fd shows for it.
    pub fn describe(&self) -> String {
        match &self.target {
            Target::Inode(_) => self.path.clone(),
            Target::PipeRead(p) | Target::PipeWrite(p) => {
                format!("pipe:[{}]", Arc::as_ptr(p) as usize & 0xffff_ffff)
            }
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => {
                if self.access() == O_WRONLY {
                    return Err(EBADF);
                }
                if matches!(node.kind, Kind::File(_) | Kind::Proc(_)) {
                    let mut off = self.offset.lock();
                    let n = read_at(node, buf, *off)?;
                    *off += n;
                    return Ok(n);
                }
                read_device(node, buf, self.nonblocking())
            }
            // Blocks (by yielding) until data arrives or every writer is gone.
            // shortcut: busy-yield instead of a wait queue.
            Target::PipeRead(pipe) => loop {
                {
                    let mut q = pipe.buf.lock();
                    if !q.is_empty() || pipe.writers.load(Ordering::Acquire) == 0 {
                        let n = q.len().min(buf.len());
                        for (dst, src) in buf.iter_mut().zip(q.drain(..n)) {
                            *dst = src;
                        }
                        return Ok(n);
                    }
                }
                if self.nonblocking() {
                    return Err(EAGAIN);
                }
                if signal::interrupted() {
                    return Err(ERESTARTSYS);
                }
                sched::yield_now();
            },
            Target::PipeWrite(_) => Err(EBADF),
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => {
                if self.access() == O_RDONLY {
                    return Err(EBADF);
                }
                if let Kind::File(_) = node.kind {
                    let mut off = self.offset.lock();
                    if *self.flags.lock() & O_APPEND != 0 {
                        *off = node.size();
                    }
                    let n = write_at(node, data, *off)?;
                    *off += n;
                    return Ok(n);
                }
                write_device(node, data)
            }
            Target::PipeWrite(pipe) => {
                let mut done = 0;
                while done < data.len() {
                    if pipe.readers.load(Ordering::Acquire) == 0 {
                        signal::send_self(signal::SIGPIPE);
                        return if done > 0 { Ok(done) } else { Err(EPIPE) };
                    }
                    {
                        let mut q = pipe.buf.lock();
                        let n = (PIPE_CAPACITY - q.len()).min(data.len() - done);
                        q.extend(&data[done..done + n]);
                        done += n;
                    }
                    if done < data.len() {
                        if self.nonblocking() {
                            return if done > 0 { Ok(done) } else { Err(EAGAIN) };
                        }
                        if signal::interrupted() {
                            return if done > 0 { Ok(done) } else { Err(ERESTARTSYS) };
                        }
                        sched::yield_now();
                    }
                }
                Ok(done)
            }
            Target::PipeRead(_) => Err(EBADF),
        }
    }

    /// pread: reads at `offset` without moving the file offset.
    pub fn pread(&self, buf: &mut [u8], offset: usize) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) if self.access() != O_WRONLY => match node.kind {
                Kind::File(_) | Kind::Proc(_) => read_at(node, buf, offset),
                Kind::Dir(_) => Err(EISDIR),
                _ => Err(ESPIPE),
            },
            Target::Inode(_) => Err(EBADF),
            _ => Err(ESPIPE),
        }
    }

    /// pwrite: writes at `offset` without moving the file offset.
    pub fn pwrite(&self, data: &[u8], offset: usize) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) if self.access() != O_RDONLY => match node.kind {
                Kind::File(_) => write_at(node, data, offset),
                Kind::Dir(_) => Err(EISDIR),
                _ => Err(ESPIPE),
            },
            Target::Inode(_) => Err(EBADF),
            _ => Err(ESPIPE),
        }
    }

    pub fn seek(&self, offset: i64, whence: usize) -> Result<usize, usize> {
        let Target::Inode(node) = &self.target else {
            return Err(ESPIPE);
        };
        let mut off = self.offset.lock();
        let base = match whence {
            0 => 0,
            1 => *off as i64,
            2 => node.size() as i64,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        *off = new as usize;
        Ok(*off)
    }

    /// ftruncate: the file must be open for writing.
    pub fn truncate(&self, len: usize) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) if self.access() != O_RDONLY => truncate(node, len),
            _ => Err(EINVAL),
        }
    }

    /// A regular (or generated proc) file, where reads go on to the end of the request.
    pub fn is_regular(&self) -> bool {
        matches!(&self.target, Target::Inode(n) if matches!(n.kind, Kind::File(_) | Kind::Proc(_)))
    }

    pub fn inode(&self) -> Option<&Arc<Inode>> {
        match &self.target {
            Target::Inode(node) => Some(node),
            _ => None,
        }
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        match &self.target {
            Target::PipeRead(p) => p.readers.fetch_sub(1, Ordering::Release),
            Target::PipeWrite(p) => p.writers.fetch_sub(1, Ordering::Release),
            Target::Inode(_) => 0,
        };
    }
}

/// Reads a regular or proc file at `offset`.
fn read_at(node: &Inode, buf: &mut [u8], offset: usize) -> Result<usize, usize> {
    let data = node.contents().ok_or(EINVAL)?;
    let data = data.get(offset..).unwrap_or(&[]);
    let n = data.len().min(buf.len());
    buf[..n].copy_from_slice(&data[..n]);
    Ok(n)
}

/// Writes a regular file at `offset`, growing it (with zeros in any gap) as needed.
fn write_at(node: &Inode, data: &[u8], offset: usize) -> Result<usize, usize> {
    let end = offset.checked_add(data.len()).ok_or(EINVAL)?;
    node.modify(|v| {
        if v.len() < end {
            v.resize(end, 0);
        }
        v[offset..end].copy_from_slice(data);
    })?;
    Ok(data.len())
}

pub fn truncate(node: &Inode, len: usize) -> Result<usize, usize> {
    match node.kind {
        Kind::File(_) => node.modify(|v| v.resize(len, 0)).map(|_| 0),
        Kind::Dir(_) => Err(EISDIR),
        _ => Err(EINVAL),
    }
}

fn read_device(node: &Inode, buf: &mut [u8], nonblock: bool) -> Result<usize, usize> {
    match node.kind {
        Kind::Device(Device::Console) => crate::tty::read(buf, nonblock),
        Kind::Device(Device::Zero | Device::Full) => {
            buf.fill(0);
            Ok(buf.len())
        }
        Kind::Device(Device::Random) => {
            for chunk in buf.chunks_mut(8) {
                chunk.copy_from_slice(&arch::random_u64().to_le_bytes()[..chunk.len()]);
            }
            Ok(buf.len())
        }
        Kind::Dir(_) => Err(EISDIR),
        _ => Ok(0), // /dev/null
    }
}

fn write_device(node: &Inode, data: &[u8]) -> Result<usize, usize> {
    match node.kind {
        Kind::Device(Device::Console) => Ok(crate::tty::write(data)),
        Kind::Device(Device::Full) => Err(ENOSPC),
        Kind::Device(_) => Ok(data.len()), // null, zero and random discard writes
        Kind::Dir(_) => Err(EISDIR),
        _ => Err(EACCES), // procfs files are read-only
    }
}

/// Fields the stat calls report; `None` is a pipe.
struct Stat {
    dev: u64,
    ino: u64,
    meta: crate::fs::Meta,
    size: u64,
}

fn stat_fields(node: Option<&Inode>) -> Stat {
    match node {
        Some(n) => Stat {
            dev: n.fs as u64,
            ino: n.ino,
            meta: n.meta(),
            size: n.size() as u64,
        },
        None => {
            let t = crate::fs::now_ns();
            let meta = crate::fs::Meta {
                mode: S_IFIFO | 0o600,
                uid: 0,
                gid: 0,
                nlink: 1,
                rdev: (0, 0),
                atime: t,
                mtime: t,
                ctime: t,
            };
            Stat {
                dev: 0,
                ino: 0,
                meta,
                size: 0,
            }
        }
    }
}

fn put<const N: usize>(s: &mut [u8], at: usize, v: [u8; N]) {
    s[at..at + N].copy_from_slice(&v);
}

/// Linux `struct stat` for x86_64 (144 bytes).
pub fn stat_bytes(node: Option<&Inode>) -> [u8; 144] {
    let st = stat_fields(node);
    let m = st.meta;
    let rdev = (m.rdev.0 as u64) << 8 | m.rdev.1 as u64; // old encoding, exact for small numbers
    let mut s = [0u8; 144];
    put(&mut s, 0, st.dev.to_le_bytes());
    put(&mut s, 8, st.ino.to_le_bytes());
    put(&mut s, 16, (m.nlink as u64).to_le_bytes());
    put(&mut s, 24, m.mode.to_le_bytes());
    put(&mut s, 28, m.uid.to_le_bytes());
    put(&mut s, 32, m.gid.to_le_bytes());
    put(&mut s, 40, rdev.to_le_bytes());
    put(&mut s, 48, st.size.to_le_bytes());
    put(&mut s, 56, 4096u64.to_le_bytes()); // st_blksize
    put(&mut s, 64, st.size.div_ceil(512).to_le_bytes()); // st_blocks
    for (at, t) in [(72, m.atime), (88, m.mtime), (104, m.ctime)] {
        put(&mut s, at, (t / 1_000_000_000).to_le_bytes());
        put(&mut s, at + 8, (t % 1_000_000_000).to_le_bytes());
    }
    s
}

/// Linux `struct statx` (256 bytes) with the basic fields.
pub fn statx_bytes(node: Option<&Inode>) -> [u8; 256] {
    const STATX_BASIC_STATS: u32 = 0x7ff;
    let st = stat_fields(node);
    let m = st.meta;
    let mut s = [0u8; 256];
    put(&mut s, 0, STATX_BASIC_STATS.to_le_bytes());
    put(&mut s, 4, 4096u32.to_le_bytes()); // stx_blksize
    put(&mut s, 16, m.nlink.to_le_bytes());
    put(&mut s, 20, m.uid.to_le_bytes());
    put(&mut s, 24, m.gid.to_le_bytes());
    put(&mut s, 28, (m.mode as u16).to_le_bytes());
    put(&mut s, 32, st.ino.to_le_bytes());
    put(&mut s, 40, st.size.to_le_bytes());
    put(&mut s, 48, st.size.div_ceil(512).to_le_bytes());
    // atime, btime (reported as ctime), ctime, mtime.
    for (at, t) in [(64, m.atime), (80, m.ctime), (96, m.ctime), (112, m.mtime)] {
        put(&mut s, at, (t / 1_000_000_000).to_le_bytes());
        put(&mut s, at + 8, ((t % 1_000_000_000) as u32).to_le_bytes());
    }
    put(&mut s, 128, m.rdev.0.to_le_bytes());
    put(&mut s, 132, m.rdev.1.to_le_bytes());
    put(&mut s, 140, (st.dev as u32).to_le_bytes()); // stx_dev_minor
    s
}
