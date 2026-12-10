//! Open file descriptions (shared by dup'ed and inherited fds, as in Linux) and pipes.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::sync::IrqMutex as Mutex;

use crate::fs::{Device, Inode, Kind, S_IFCHR, S_IFMT};
use crate::sched;
use crate::syscall::errno::{EAGAIN, EBADF, EINVAL, EISDIR, EPIPE, ESPIPE};

const PIPE_CAPACITY: usize = 64 * 1024;
pub const O_NONBLOCK: u32 = 0o4000;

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

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => match &node.kind {
                Kind::File(data) => {
                    let mut off = self.offset.lock();
                    let n = data.len().saturating_sub(*off).min(buf.len());
                    buf[..n].copy_from_slice(&data[*off..*off + n]);
                    *off += n;
                    Ok(n)
                }
                Kind::Dir(_) => Err(EISDIR),
                // shortcut: console input is not wired up yet, so reads see end of file.
                Kind::Device(_) | Kind::Symlink(_) => Ok(0),
            },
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
                sched::yield_now();
            },
            Target::PipeWrite(_) => Err(EBADF),
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, usize> {
        match &self.target {
            Target::Inode(node) => match node.kind {
                Kind::Device(Device::Console) => {
                    crate::console_write(data);
                    Ok(data.len())
                }
                Kind::Device(Device::Null) => Ok(data.len()),
                // shortcut: the initramfs is read-only until there is a writable tmpfs.
                _ => Err(EBADF),
            },
            Target::PipeWrite(pipe) => {
                let mut done = 0;
                while done < data.len() {
                    // shortcut: should also raise SIGPIPE once signals exist.
                    if pipe.readers.load(Ordering::Acquire) == 0 {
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
                        sched::yield_now();
                    }
                }
                Ok(done)
            }
            Target::PipeRead(_) => Err(EBADF),
        }
    }

    pub fn seek(&self, offset: i64, whence: usize) -> Result<usize, usize> {
        let Target::Inode(node) = &self.target else {
            return Err(ESPIPE);
        };
        let size = match &node.kind {
            Kind::File(d) => d.len() as i64,
            _ => 0,
        };
        let mut off = self.offset.lock();
        let base = match whence {
            0 => 0,
            1 => *off as i64,
            2 => size,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        *off = new as usize;
        Ok(*off)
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

/// Linux `struct stat` for x86_64 (144 bytes).
pub fn stat_bytes(node: Option<&Inode>) -> [u8; 144] {
    const FIFO: u32 = 0o010000 | 0o600;
    let (ino, mode, size) = match node {
        Some(n) => {
            let size = match &n.kind {
                Kind::File(d) => d.len(),
                Kind::Symlink(t) => t.len(),
                _ => 0,
            };
            (n.ino, n.mode, size)
        }
        None => (0, FIFO, 0), // pipes
    };
    let rdev: u64 = match mode & S_IFMT {
        S_IFCHR => 5 << 8 | 1,
        _ => 0,
    };
    let mut s = [0u8; 144];
    s[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    s[8..16].copy_from_slice(&ino.to_le_bytes());
    s[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
    s[24..28].copy_from_slice(&mode.to_le_bytes());
    s[40..48].copy_from_slice(&rdev.to_le_bytes());
    s[48..56].copy_from_slice(&(size as u64).to_le_bytes());
    s[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
    s[64..72].copy_from_slice(&(size as u64).div_ceil(512).to_le_bytes()); // st_blocks
    s
}
