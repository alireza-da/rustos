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
use crate::wait::{self, WaitQueue};
use crate::{arch, signal};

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
    /// eventfd, timerfd, signalfd, epoll and sockets.
    Stream(Arc<dyn Stream>),
}

// poll(2) events; epoll uses the same bits.
pub const POLLIN: u32 = 0x1;
pub const POLLPRI: u32 = 0x2;
pub const POLLOUT: u32 = 0x4;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLNVAL: u32 = 0x20;
pub const POLLRDNORM: u32 = 0x40;
pub const POLLWRNORM: u32 = 0x100;
pub const POLLRDHUP: u32 = 0x2000;

/// A file that isn't a filesystem node or a pipe.
pub trait Stream: Send + Sync {
    /// Blocks unless `nonblock`; an interrupted wait gives ERESTARTSYS.
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, usize>;
    fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, usize>;
    /// Events (POLLIN...) ready now.
    fn poll(&self) -> u32;
    /// Woken when `poll` may have changed.
    fn queue(&self) -> &WaitQueue;
    /// When `poll` changes by itself (a timer expiring), in `arch::now_us` time.
    fn wake_at(&self) -> Option<u64> {
        None
    }
    /// What /proc/<pid>/fd shows.
    fn describe(&self) -> String;
    fn as_any(&self) -> &dyn core::any::Any;
    fn socket(&self) -> Option<&dyn crate::net::Socket> {
        None
    }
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
    /// Readers and writers waiting for data, room or the other end closing.
    wq: WaitQueue,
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
            wq: WaitQueue::new(),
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
            Target::Stream(s) => s.describe(),
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => {
                if self.access() == O_WRONLY {
                    return Err(EBADF);
                }
                if node.positional() {
                    // Not under the offset lock: it masks interrupts, and disk reads wait.
                    let off = *self.offset.lock();
                    let n = node.read_at(buf, off)?;
                    *self.offset.lock() = off + n;
                    return Ok(n);
                }
                read_device(node, buf, self.nonblocking())
            }
            // Sleeps until data arrives or every writer is gone.
            Target::PipeRead(pipe) => {
                let mut take = || {
                    let mut q = pipe.buf.lock();
                    if q.is_empty() && pipe.writers.load(Ordering::Acquire) != 0 {
                        return None;
                    }
                    let n = q.len().min(buf.len());
                    for (dst, src) in buf.iter_mut().zip(q.drain(..n)) {
                        *dst = src;
                    }
                    Some(n)
                };
                let n = match self.nonblocking() {
                    true => take().ok_or(EAGAIN)?,
                    false => wait::wait(&[&pipe.wq], None, true, take).map_err(|_| ERESTARTSYS)?,
                };
                pipe.wq.wake_all(); // room for writers
                Ok(n)
            }
            Target::PipeWrite(_) => Err(EBADF),
            Target::Stream(s) => s.read(buf, self.nonblocking()),
        }
    }

    /// Events (POLLIN...) ready now.
    pub fn poll(&self) -> u32 {
        let full = |p: &Pipe| p.buf.lock().len() >= PIPE_CAPACITY;
        match &self.target {
            Target::Inode(n) if matches!(n.kind, Kind::Device(Device::Console)) => {
                let input = if crate::tty::readable() {
                    POLLIN | POLLRDNORM
                } else {
                    0
                };
                input | POLLOUT | POLLWRNORM
            }
            Target::Inode(_) => POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM,
            Target::PipeRead(p) => {
                let data = if p.buf.lock().is_empty() {
                    0
                } else {
                    POLLIN | POLLRDNORM
                };
                data | if p.writers.load(Ordering::Acquire) == 0 {
                    POLLHUP
                } else {
                    0
                }
            }
            Target::PipeWrite(p) if p.readers.load(Ordering::Acquire) == 0 => POLLERR,
            Target::PipeWrite(p) if full(p) => 0,
            Target::PipeWrite(_) => POLLOUT | POLLWRNORM,
            Target::Stream(s) => s.poll(),
        }
    }

    /// Woken when `poll` may have changed; `None` if it never does.
    pub fn queue(&self) -> Option<&WaitQueue> {
        match &self.target {
            Target::Inode(n) if matches!(n.kind, Kind::Device(Device::Console)) => {
                Some(&crate::tty::INPUT)
            }
            Target::Inode(_) => None,
            Target::PipeRead(p) | Target::PipeWrite(p) => Some(&p.wq),
            Target::Stream(s) => Some(s.queue()),
        }
    }

    pub fn wake_at(&self) -> Option<u64> {
        match &self.target {
            Target::Stream(s) => s.wake_at(),
            _ => None,
        }
    }

    pub fn stream(&self) -> Option<&Arc<dyn Stream>> {
        match &self.target {
            Target::Stream(s) => Some(s),
            _ => None,
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => {
                if self.access() == O_RDONLY {
                    return Err(EBADF);
                }
                if node.positional() && !matches!(node.kind, Kind::Proc(_)) {
                    let append = *self.flags.lock() & O_APPEND; // not held across size()
                    let off = match append {
                        0 => *self.offset.lock(),
                        _ => node.size(),
                    };
                    let n = node.write_at(data, off)?;
                    *self.offset.lock() = off + n;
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
                    let n = {
                        let mut q = pipe.buf.lock();
                        let n = (PIPE_CAPACITY - q.len()).min(data.len() - done);
                        q.extend(&data[done..done + n]);
                        n
                    };
                    if n > 0 {
                        pipe.wq.wake_all();
                    }
                    done += n;
                    if done < data.len() {
                        if self.nonblocking() {
                            return if done > 0 { Ok(done) } else { Err(EAGAIN) };
                        }
                        let room = || {
                            let full = pipe.buf.lock().len() >= PIPE_CAPACITY;
                            (!full || pipe.readers.load(Ordering::Acquire) == 0).then_some(())
                        };
                        if wait::wait(&[&pipe.wq], None, true, room).is_err() {
                            return if done > 0 { Ok(done) } else { Err(ERESTARTSYS) };
                        }
                    }
                }
                Ok(done)
            }
            Target::PipeRead(_) => Err(EBADF),
            Target::Stream(s) => s.write(data, self.nonblocking()),
        }
    }

    /// pread: reads at `offset` without moving the file offset.
    pub fn pread(&self, buf: &mut [u8], offset: usize) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) if self.access() != O_WRONLY => match node {
                n if n.positional() => n.read_at(buf, offset),
                n if n.is_dir() => Err(EISDIR),
                _ => Err(ESPIPE),
            },
            Target::Inode(_) => Err(EBADF),
            _ => Err(ESPIPE),
        }
    }

    /// pwrite: writes at `offset` without moving the file offset.
    pub fn pwrite(&self, data: &[u8], offset: usize) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) if self.access() != O_RDONLY => match node {
                n if n.is_dir() => Err(EISDIR),
                n if n.positional() && !matches!(n.kind, Kind::Proc(_)) => n.write_at(data, offset),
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
            Target::Inode(node) if self.access() != O_RDONLY => node.truncate(len),
            _ => Err(EINVAL),
        }
    }

    /// A regular (or generated proc) file, where reads go on to the end of the request.
    pub fn is_regular(&self) -> bool {
        matches!(&self.target, Target::Inode(n) if n.is_regular())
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
            Target::Inode(_) | Target::Stream(_) => 0,
        };
        if let Target::PipeRead(p) | Target::PipeWrite(p) = &self.target {
            p.wq.wake_all(); // the other end sees end-of-file or a broken pipe
        }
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
