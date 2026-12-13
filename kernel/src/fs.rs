//! Virtual filesystem: in-memory filesystems (the root, tmpfs, devtmpfs, sysfs), the
//! generated procfs, and the mount table joining them, with Linux semantics.
//!
//! The root starts as a copy of the cpio "newc" initramfs, as on Linux. File contents stay
//! in the boot module (zero copy) until first written.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use crate::sync::IrqMutex as Mutex;
use crate::syscall::errno::{
    EBUSY, EEXIST, EINVAL, EISDIR, ELOOP, ENODEV, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EPERM, EROFS,
    EXDEV,
};
use crate::{block, cache, procfs};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFSOCK: u32 = 0o140000;

/// File contents: borrowed from the boot module until written, then a heap copy. Readers
/// (exec, mmap, read) take a cheap snapshot; a write while a snapshot is alive copies.
#[derive(Clone)]
pub enum Bytes {
    Static(&'static [u8]),
    Heap(Arc<Vec<u8>>),
}

impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Static(s) => s,
            Bytes::Heap(v) => v,
        }
    }
}

impl Bytes {
    pub fn make_mut(&mut self) -> &mut Vec<u8> {
        if let Bytes::Static(s) = self {
            *self = Bytes::Heap(Arc::new(s.to_vec()));
        }
        match self {
            Bytes::Heap(v) => Arc::make_mut(v),
            Bytes::Static(_) => unreachable!(),
        }
    }
}

pub struct Dir {
    entries: Mutex<BTreeMap<String, Arc<Inode>>>,
}

pub enum Kind {
    Dir(Dir),
    File(Mutex<Bytes>),
    Symlink(String),
    Device(Device),
    Proc(procfs::Node),
    /// A file, directory or symlink on a storage filesystem (ext2/ext4, FAT32).
    Disk(Disk),
    /// A disk or partition (/dev/vda1).
    Block(Arc<block::Disk>),
}

pub struct Disk {
    pub sb: Arc<Super>,
    /// A regular file's page cache.
    pub pages: cache::Pages,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Device {
    Null,
    Zero,
    Full,
    Random,
    /// The console terminal (/dev/console, /dev/tty).
    Console,
}

/// stat() metadata. Times are nanoseconds since the Unix epoch.
#[derive(Clone, Copy, Default)]
pub struct Meta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: (u32, u32),
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
}

/// statfs() numbers.
pub struct StatFs {
    pub magic: u64,
    pub block_size: u64,
    pub blocks: u64,
    pub free: u64,
    pub files: u64,
    pub free_files: u64,
    pub name_max: u64,
}

/// A storage filesystem driver. Files are named by inode number; the VFS keeps one
/// `Inode` per number in use and does the path walking, mount crossing and permission
/// and type checks. Methods that change anything are only called if not `read_only`.
pub trait FileSystem: Send + Sync {
    fn root(&self) -> u64;
    fn read_only(&self) -> bool;
    /// Metadata and size in bytes.
    fn stat(&self, ino: u64) -> Result<(Meta, u64), usize>;
    /// Stores mode, owner and times (not the link count, which the driver keeps).
    fn set_meta(&self, ino: u64, meta: &Meta) -> Result<(), usize>;
    fn lookup(&self, dir: u64, name: &str) -> Result<u64, usize>;
    /// Entries as (name, inode number, mode), without "." and "..".
    fn list(&self, dir: u64) -> Result<Vec<(String, u64, u32)>, usize>;
    /// New file, directory or symlink (to `target`) `name` in `dir`, which has no such
    /// entry yet; returns its inode number.
    fn create(&self, dir: u64, name: &str, mode: u32, target: &str) -> Result<u64, usize>;
    /// Another name for non-directory `ino`.
    fn link(&self, dir: u64, name: &str, ino: u64) -> Result<(), usize>;
    /// Removes entry `name`, naming `ino` (an empty directory or anything else). The
    /// inode itself goes at `evict` once no links are left.
    fn unlink(&self, dir: u64, name: &str, ino: u64) -> Result<(), usize>;
    /// Moves entry `from` of `src` to `to` of `dst`, which has no such entry.
    fn rename(&self, src: u64, from: &str, dst: u64, to: &str) -> Result<(), usize>;
    fn read_link(&self, ino: u64) -> Result<String, usize>;
    /// Page `index` of a regular file: zeros past the end and in holes.
    fn read_page(&self, ino: u64, index: u64, buf: &mut [u8]) -> Result<(), usize>;
    /// Stores page `index`, allocating space as needed; the part past the size is ignored.
    fn write_page(&self, ino: u64, index: u64, buf: &[u8]) -> Result<(), usize>;
    /// Sets the size: shrinking frees space, growing leaves a hole.
    fn set_size(&self, ino: u64, size: u64) -> Result<(), usize>;
    /// No `Inode` refers to `ino` any more: free it if it has no links left.
    fn evict(&self, ino: u64);
    /// Writes back cached metadata and flushes the device's write cache.
    fn sync(&self) -> Result<(), usize>;
    /// Last write-back before unmount or power off: marks the filesystem cleanly unmounted.
    fn unmount(&self) {}
    fn statfs(&self) -> StatFs;
}

/// A mounted storage filesystem: its driver, and the inodes in use (each file has one
/// `Inode`, so one page cache and one place to be mounted on).
pub struct Super {
    pub fs: u32,
    pub driver: Box<dyn FileSystem>,
    pub disk: Arc<block::Disk>,
    inodes: Mutex<BTreeMap<u64, Weak<Inode>>>,
}

/// Every storage filesystem, for sync().
static SUPERS: Mutex<Vec<Weak<Super>>> = Mutex::new(Vec::new());

impl Super {
    pub fn new(
        fstype: &'static str,
        driver: Box<dyn FileSystem>,
        disk: Arc<block::Disk>,
    ) -> Arc<Super> {
        let sb = Arc::new(Super {
            fs: new_fs(fstype),
            driver,
            disk,
            inodes: Mutex::new(BTreeMap::new()),
        });
        let mut all = SUPERS.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&sb));
        sb
    }

    /// The `Inode` of `ino`.
    pub fn node(self: &Arc<Self>, ino: u64) -> Arc<Inode> {
        let mut map = self.inodes.lock();
        if let Some(node) = map.get(&ino).and_then(Weak::upgrade) {
            return node;
        }
        map.retain(|_, w| w.strong_count() > 0);
        let node = Arc::new(Inode {
            ino,
            fs: self.fs,
            meta: Mutex::new(Meta::default()),
            mounted: Mutex::new(None),
            kind: Kind::Disk(Disk {
                sb: self.clone(),
                pages: cache::Pages::default(),
            }),
        });
        map.insert(ino, Arc::downgrade(&node));
        node
    }

    pub fn root(self: &Arc<Self>) -> Arc<Inode> {
        self.node(self.driver.root())
    }

    fn writable(&self) -> Result<(), usize> {
        if self.driver.read_only() {
            Err(EROFS)
        } else {
            Ok(())
        }
    }

    /// Writes back every changed page and block.
    pub fn sync(&self) -> Result<(), usize> {
        let nodes: Vec<_> = self
            .inodes
            .lock()
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for node in nodes {
            node.flush()?;
        }
        self.driver.sync()
    }
}

impl Drop for Super {
    fn drop(&mut self) {
        self.driver.unmount();
    }
}

fn supers() -> Vec<Arc<Super>> {
    SUPERS.lock().iter().filter_map(Weak::upgrade).collect()
}

/// Before power off or restart: writes everything back and marks filesystems clean.
pub fn shutdown() {
    sync_all();
    for sb in supers() {
        sb.driver.unmount();
    }
}

/// sync(): writes back every storage filesystem.
pub fn sync_all() {
    for sb in supers() {
        if let Err(e) = sb.sync() {
            println!("fs: sync of {} failed: errno {e}", fstype(sb.fs));
        }
    }
}

pub struct Inode {
    pub ino: u64,
    /// Filesystem (superblock) it belongs to; also its st_dev.
    pub fs: u32,
    /// In-memory nodes' metadata (storage filesystems keep their own).
    meta: Mutex<Meta>,
    /// Root of the filesystem mounted on this directory, if any.
    mounted: Mutex<Option<Arc<Inode>>>,
    pub kind: Kind,
}

impl Drop for Inode {
    fn drop(&mut self) {
        if let Kind::Disk(d) = &self.kind {
            if d.sb.driver.stat(self.ino).is_ok_and(|(m, _)| m.nlink > 0) {
                let _ = self.flush(); // shortcut: a failed write-back on close is dropped
            }
            d.pages.clear();
            d.sb.driver.evict(self.ino);
        }
    }
}

static NEXT_INO: AtomicU64 = AtomicU64::new(1);

pub fn now_ns() -> u64 {
    crate::syscall::realtime_us() * 1000
}

/// New in-memory inode with mode `mode` (type and permission bits) in filesystem `fs`.
pub fn new_inode(fs: u32, mode: u32, kind: Kind) -> Arc<Inode> {
    let ino = match &kind {
        Kind::Proc(node) => node.ino(),
        _ => NEXT_INO.fetch_add(1, Ordering::Relaxed),
    };
    let t = now_ns();
    let meta = Meta {
        mode,
        nlink: 1,
        atime: t,
        mtime: t,
        ctime: t,
        ..Meta::default()
    };
    Arc::new(Inode {
        ino,
        fs,
        meta: Mutex::new(meta),
        mounted: Mutex::new(None),
        kind,
    })
}

pub fn new_dir(fs: u32, perm: u32) -> Arc<Inode> {
    let dir = Dir {
        entries: Mutex::new(BTreeMap::new()),
    };
    new_inode(fs, S_IFDIR | perm, Kind::Dir(dir))
}

pub fn new_file(fs: u32, perm: u32, data: Bytes) -> Arc<Inode> {
    new_inode(fs, S_IFREG | perm, Kind::File(Mutex::new(data)))
}

pub fn new_symlink(fs: u32, target: &str) -> Arc<Inode> {
    new_inode(fs, S_IFLNK | 0o777, Kind::Symlink(target.to_string()))
}

fn new_device(fs: u32, perm: u32, dev: Device, rdev: (u32, u32)) -> Arc<Inode> {
    let node = new_inode(fs, S_IFCHR | perm, Kind::Device(dev));
    node.meta.lock().rdev = rdev;
    node
}

impl Inode {
    pub fn meta(&self) -> Meta {
        match &self.kind {
            Kind::Disk(d) => {
                d.sb.driver
                    .stat(self.ino)
                    .map_or_else(|_| Meta::default(), |s| s.0)
            }
            Kind::Dir(d) => {
                // "." plus the parent's entry, plus ".." in each subdirectory.
                let subdirs = d.entries.lock().values().filter(|n| n.is_dir()).count();
                let mut m = *self.meta.lock();
                m.nlink = 2 + subdirs as u32;
                m
            }
            _ => *self.meta.lock(),
        }
    }

    /// Changes mode, owner or times.
    pub fn update(&self, f: impl FnOnce(&mut Meta)) -> Result<(), usize> {
        match &self.kind {
            Kind::Disk(d) => {
                d.sb.writable()?;
                let mut m = self.meta();
                f(&mut m);
                d.sb.driver.set_meta(self.ino, &m)
            }
            _ => {
                f(&mut self.meta.lock());
                Ok(())
            }
        }
    }

    pub fn mode(&self) -> u32 {
        self.meta().mode
    }

    pub fn is_dir(&self) -> bool {
        self.mode() & S_IFMT == S_IFDIR
    }

    /// A regular file (or a generated proc file): data that reads go on through.
    pub fn is_regular(&self) -> bool {
        match &self.kind {
            Kind::File(_) | Kind::Proc(_) => true,
            Kind::Disk(_) => self.mode() & S_IFMT == S_IFREG,
            _ => false,
        }
    }

    /// Data size as stat() reports it.
    pub fn size(&self) -> usize {
        match &self.kind {
            Kind::File(data) => data.lock().len(),
            Kind::Symlink(target) => target.len(),
            Kind::Disk(d) => d.sb.driver.stat(self.ino).map_or(0, |s| s.1 as usize),
            Kind::Block(disk) => disk.size() as usize,
            _ => 0,
        }
    }

    /// Snapshot of a regular file's contents, or a generated proc file.
    pub fn contents(self: &Arc<Self>) -> Option<Bytes> {
        match &self.kind {
            Kind::File(data) => Some(data.lock().clone()),
            Kind::Proc(node) => node.read().map(|v| Bytes::Heap(Arc::new(v))),
            Kind::Disk(_) if self.is_regular() => {
                let mut v = vec![0; self.size()];
                let n = self.read_at(&mut v, 0).ok()?;
                v.truncate(n);
                Some(Bytes::Heap(Arc::new(v)))
            }
            _ => None,
        }
    }

    /// Read and written at a file offset: a regular file or a disk.
    pub fn positional(&self) -> bool {
        self.is_regular() || matches!(self.kind, Kind::Block(_))
    }

    /// Reads a regular or proc file, or a disk, at `offset`.
    pub fn read_at(self: &Arc<Self>, buf: &mut [u8], offset: usize) -> Result<usize, usize> {
        if let Kind::Block(disk) = &self.kind {
            let n = buf.len().min(self.size().saturating_sub(offset));
            disk.read(offset as u64, &mut buf[..n])?;
            return Ok(n);
        }
        if let Kind::Disk(d) = &self.kind {
            let size = d.sb.driver.stat(self.ino)?.1;
            return d.pages.read(self, &d.sb, size, buf, offset as u64);
        }
        let data = self.contents().ok_or(EINVAL)?;
        let data = data.get(offset..).unwrap_or(&[]);
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    /// The page cache frame holding page `index` of a storage file.
    pub fn page_frame(self: &Arc<Self>, index: u64) -> Result<u64, usize> {
        match &self.kind {
            Kind::Disk(d) => d.pages.frame(self, &d.sb, index),
            _ => Err(EINVAL),
        }
    }

    /// Page `index` is mapped shared and writable: written back while mapped.
    pub fn shared_write(&self, index: u64) {
        if let Kind::Disk(d) = &self.kind {
            d.pages.shared_write(index);
        }
    }

    /// Writes a regular file at `offset`, growing it (with zeros in any gap) as needed.
    pub fn write_at(self: &Arc<Self>, data: &[u8], offset: usize) -> Result<usize, usize> {
        let end = offset.checked_add(data.len()).ok_or(EINVAL)?;
        match &self.kind {
            Kind::Disk(d) => {
                d.sb.writable()?;
                d.pages.write(self, &d.sb, data, offset as u64)?;
                let (mut m, size) = d.sb.driver.stat(self.ino)?;
                if end as u64 > size {
                    d.sb.driver.set_size(self.ino, end as u64)?;
                }
                (m.mtime, m.ctime) = (now_ns(), now_ns());
                d.sb.driver.set_meta(self.ino, &m)?;
            }
            Kind::File(bytes) => {
                let mut bytes = bytes.lock();
                let v = bytes.make_mut();
                if v.len() < end {
                    v.resize(end, 0);
                }
                v[offset..end].copy_from_slice(data);
                drop(bytes);
                self.touch();
            }
            Kind::Block(disk) => {
                let n = data.len().min(self.size().saturating_sub(offset));
                if n == 0 && !data.is_empty() {
                    return Err(ENOSPC);
                }
                disk.write(offset as u64, &data[..n])?;
                return Ok(n);
            }
            _ => return Err(EINVAL),
        }
        Ok(data.len())
    }

    pub fn truncate(&self, len: usize) -> Result<usize, usize> {
        match &self.kind {
            _ if self.is_dir() => Err(EISDIR),
            Kind::Disk(d) if self.is_regular() => {
                d.sb.writable()?;
                d.pages.truncate(len as u64);
                d.sb.driver.set_size(self.ino, len as u64)?;
                self.update(|m| (m.mtime, m.ctime) = (now_ns(), now_ns()))?;
                Ok(0)
            }
            Kind::File(bytes) => {
                bytes.lock().make_mut().resize(len, 0);
                self.touch();
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }

    /// fsync: writes back the file and its filesystem's metadata, down to the disk.
    pub fn sync(&self) -> Result<usize, usize> {
        if let Kind::Block(disk) = &self.kind {
            return disk.flush().map(|_| 0);
        }
        self.flush()?;
        self.sync_fs()
    }

    /// syncfs: writes back the filesystem holding this file.
    pub fn sync_fs(&self) -> Result<usize, usize> {
        match &self.kind {
            Kind::Disk(d) => d.sb.sync().map(|_| 0),
            _ => Ok(0),
        }
    }

    /// Writes back a storage file's changed pages.
    pub fn flush(&self) -> Result<(), usize> {
        match &self.kind {
            Kind::Disk(d) => {
                let size = d.sb.driver.stat(self.ino)?.1;
                d.pages.flush(self.ino, &d.sb, size)
            }
            _ => Ok(()),
        }
    }

    pub fn link_target(&self) -> Option<String> {
        match &self.kind {
            Kind::Symlink(target) => Some(target.clone()),
            Kind::Proc(node) => node.link(),
            Kind::Disk(d) if self.mode() & S_IFMT == S_IFLNK => {
                d.sb.driver.read_link(self.ino).ok()
            }
            _ => None,
        }
    }

    /// The directory entry `name`, crossing into a filesystem mounted on it.
    pub fn lookup(&self, name: &str) -> Result<Arc<Inode>, usize> {
        let child = match &self.kind {
            Kind::Proc(node) => node.lookup(self.fs, name)?,
            _ => self.entry(name)?,
        };
        Ok(mount_root(child))
    }

    /// The directory entry `name` itself (a mount point, not what is mounted there).
    fn entry(&self, name: &str) -> Result<Arc<Inode>, usize> {
        match &self.kind {
            Kind::Dir(d) => d.entries.lock().get(name).cloned().ok_or(ENOENT),
            Kind::Disk(d) if self.is_dir() => Ok(d.sb.node(d.sb.driver.lookup(self.ino, name)?)),
            Kind::Proc(_) => Err(EPERM), // procfs is not writable
            _ => Err(ENOTDIR),
        }
    }

    /// Directory listing as (name, inode number, mode), without "." and "..".
    pub fn list(&self) -> Result<Vec<(String, u64, u32)>, usize> {
        match &self.kind {
            Kind::Dir(d) => {
                let entries = d.entries.lock().clone();
                Ok(entries
                    .into_iter()
                    .map(|(name, n)| {
                        let n = mount_root(n);
                        (name, n.ino, n.mode())
                    })
                    .collect())
            }
            Kind::Disk(d) if self.is_dir() => d.sb.driver.list(self.ino),
            Kind::Proc(node) => Ok(node.list()),
            _ => Err(ENOTDIR),
        }
    }

    fn dir(&self) -> Result<&Dir, usize> {
        match &self.kind {
            Kind::Dir(d) => Ok(d),
            Kind::Proc(_) => Err(EPERM), // procfs is not writable
            _ => Err(ENOTDIR),
        }
    }

    /// Adds in-memory `node` as entry `name`, which must not exist.
    pub fn add(&self, name: &str, node: Arc<Inode>) -> Result<(), usize> {
        let mut entries = self.dir()?.entries.lock();
        if entries.contains_key(name) {
            return Err(EEXIST);
        }
        entries.insert(name.to_string(), node);
        drop(entries);
        self.touch();
        Ok(())
    }

    /// Creates entry `name`: a regular file, directory or symlink (to `target`) by the type
    /// in `mode`.
    pub fn create(&self, name: &str, mode: u32, target: &str) -> Result<Arc<Inode>, usize> {
        if let Kind::Disk(d) = &self.kind {
            if !self.is_dir() {
                return Err(ENOTDIR);
            }
            d.sb.writable()?;
            if d.sb.driver.lookup(self.ino, name).is_ok() {
                return Err(EEXIST);
            }
            return Ok(d.sb.node(d.sb.driver.create(self.ino, name, mode, target)?));
        }
        let node = match mode & S_IFMT {
            S_IFDIR => new_dir(self.fs, mode & 0o7777),
            S_IFLNK => new_symlink(self.fs, target),
            // shortcut: socket files hold an empty file; opening one should fail with ENXIO.
            S_IFSOCK => new_inode(self.fs, mode, Kind::File(Mutex::new(Bytes::Static(&[])))),
            _ => new_file(self.fs, mode & 0o7777, Bytes::Static(&[])),
        };
        self.add(name, node.clone())?;
        Ok(node)
    }

    /// Adds `node` (not a directory, same filesystem) as entry `name` (link()).
    pub fn link(&self, name: &str, node: &Arc<Inode>) -> Result<(), usize> {
        if node.is_dir() {
            return Err(EPERM);
        }
        if node.fs != self.fs {
            return Err(EXDEV);
        }
        if let Kind::Disk(d) = &self.kind {
            d.sb.writable()?;
            if d.sb.driver.lookup(self.ino, name).is_ok() {
                return Err(EEXIST);
            }
            return d.sb.driver.link(self.ino, name, node.ino);
        }
        self.add(name, node.clone())?;
        node.update(|m| {
            m.nlink += 1;
            m.ctime = now_ns();
        })
    }

    /// Removes entry `name`: a directory only if `dir` (and then only if empty), anything
    /// else only if not. Returns the removed node.
    pub fn remove(&self, name: &str, dir: bool) -> Result<Arc<Inode>, usize> {
        let node = self.entry(name)?;
        if node.is_mounted() {
            return Err(EBUSY);
        }
        match (dir, node.is_dir()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            (true, true) if !node.list()?.is_empty() => return Err(ENOTEMPTY),
            _ => {}
        }
        if let Kind::Disk(d) = &self.kind {
            d.sb.writable()?;
            d.sb.driver.unlink(self.ino, name, node.ino)?;
            return Ok(node);
        }
        let mut entries = self.dir()?.entries.lock();
        match entries.get(name) {
            Some(n) if Arc::ptr_eq(n, &node) => entries.remove(name),
            _ => return Err(ENOENT), // changed meanwhile
        };
        drop(entries);
        let _ = node.update(|m| m.nlink = m.nlink.saturating_sub(1));
        self.touch();
        Ok(node)
    }

    fn touch(&self) {
        if !matches!(self.kind, Kind::Disk(_)) {
            let t = now_ns();
            let _ = self.update(|m| (m.mtime, m.ctime) = (t, t));
        }
    }

    fn is_mounted(&self) -> bool {
        self.mounted.lock().is_some()
    }
}

/// `node`, or the root of whatever is mounted on it (the topmost of stacked mounts).
fn mount_root(mut node: Arc<Inode>) -> Arc<Inode> {
    loop {
        let next = node.mounted.lock().clone();
        match next {
            Some(root) => node = root,
            None => return node,
        }
    }
}

// --- Filesystems and mounts ---

/// Filesystem type of each superblock, indexed by its number (st_dev) - 1.
static SUPERBLOCKS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

pub fn new_fs(fstype: &'static str) -> u32 {
    let mut sb = SUPERBLOCKS.lock();
    sb.push(fstype);
    sb.len() as u32
}

pub fn fstype(fs: u32) -> &'static str {
    SUPERBLOCKS.lock()[fs as usize - 1]
}

pub struct Mount {
    /// The directory mounted on, and the mounted filesystem's root.
    point: Arc<Inode>,
    pub root: Arc<Inode>,
    pub path: String,
    pub source: String,
    pub fstype: &'static str,
}

/// Mounts in the order they were made; /proc/mounts lists them.
pub static MOUNTS: Mutex<Vec<Mount>> = Mutex::new(Vec::new());

static ROOT: Once<Arc<Inode>> = Once::new();

pub fn root() -> Arc<Inode> {
    ROOT.call_once(|| new_dir(new_fs("rootfs"), 0o755)).clone()
}

/// Root of a new instance of filesystem `fstype`; storage filesystems are read from the
/// disk at path `source`.
fn make_fs(
    fstype: &str,
    source: &str,
    read_only: bool,
) -> Result<(Arc<Inode>, &'static str), usize> {
    Ok(match fstype {
        "ext2" | "ext3" | "ext4" | "vfat" | "" | "auto" => {
            // shortcut: a relative device path is taken from /, not the caller's directory.
            let node = resolve("/", source, true)?;
            let Kind::Block(disk) = &node.kind else {
                return Err(crate::syscall::errno::ENOTBLK);
            };
            open_disk(disk, fstype, read_only)?
        }
        "tmpfs" => (new_dir(new_fs("tmpfs"), 0o1777), "tmpfs"),
        "ramfs" => (new_dir(new_fs("ramfs"), 0o755), "ramfs"),
        "devtmpfs" => (devtmpfs(), "devtmpfs"),
        "proc" => (procfs::new_root(new_fs("proc")), "proc"),
        "sysfs" => (sysfs(), "sysfs"),
        _ => return Err(ENODEV),
    })
}

/// Root of the storage filesystem on `disk`: of type `fstype`, or found by probing.
fn open_disk(
    disk: &Arc<block::Disk>,
    fstype: &str,
    read_only: bool,
) -> Result<(Arc<Inode>, &'static str), usize> {
    if supers().iter().any(|sb| Arc::ptr_eq(&sb.disk, disk)) {
        return Err(EBUSY); // shortcut: a disk is mounted once (no shared superblocks)
    }
    // Like Linux, ext4 mounts any of the family, ext2 and ext3 only their own.
    let ext = crate::ext2::probe(disk);
    let name = match fstype {
        "ext4" if ext.is_some() => "ext4",
        "ext2" | "ext3" if ext == Some(fstype) => ext.unwrap(),
        "vfat" if crate::fat::probe(disk) => "vfat",
        "" | "auto" if ext.is_some() => ext.unwrap(),
        "" | "auto" if crate::fat::probe(disk) => "vfat",
        _ => return Err(EINVAL),
    };
    let driver = match name {
        "vfat" => crate::fat::mount(disk.clone(), read_only)?,
        _ => crate::ext2::mount(disk.clone(), read_only)?,
    };
    let sb = Super::new(name, driver, disk.clone());
    Ok((sb.root(), name))
}

/// Mounts the root filesystem from disk `name` (the kernel's root= argument) over the
/// initial RAM root, as Linux does.
pub fn mount_root_disk(name: &str, fstype: &str, read_only: bool) -> Result<(), usize> {
    let disk = block::find(name).ok_or(ENODEV)?;
    let (root_node, fstype) = open_disk(&disk, fstype, read_only)?;
    *root().mounted.lock() = Some(root_node.clone());
    MOUNTS.lock().push(Mount {
        point: root(),
        root: root_node,
        path: "/".into(),
        source: alloc::format!("/dev/{}", disk.name),
        fstype,
    });
    Ok(())
}

/// Mounts a new `fstype` filesystem (or, with `bind`, that directory again) on directory
/// `point`, whose absolute path is `path`.
pub fn mount(
    source: &str,
    point: Arc<Inode>,
    path: String,
    fstype: &str,
    bind: Option<Arc<Inode>>,
    read_only: bool,
) -> Result<(), usize> {
    if !point.is_dir() {
        return Err(ENOTDIR);
    }
    let (root, fstype) = match bind {
        Some(dir) => {
            let fstype = self::fstype(dir.fs);
            (dir, fstype)
        }
        None => make_fs(fstype, source, read_only)?,
    };
    let mut mounts = MOUNTS.lock();
    *point.mounted.lock() = Some(root.clone());
    let source = source.to_string();
    mounts.push(Mount {
        point,
        root,
        path,
        source,
        fstype,
    });
    Ok(())
}

/// Unmounts the filesystem whose root is `root` (what its mount point resolves to).
pub fn umount(root: &Arc<Inode>) -> Result<(), usize> {
    let mut mounts = MOUNTS.lock();
    let i = mounts
        .iter()
        .rposition(|m| Arc::ptr_eq(&m.root, root))
        .ok_or(EINVAL)?;
    // Open files, or mounts below this one, keep a storage filesystem's inodes alive.
    if let Kind::Disk(d) = &root.kind
        && Arc::strong_count(&d.sb) > 1
    {
        return Err(EBUSY);
    }
    let m = mounts.remove(i);
    // A mount below this one on the same point becomes visible again.
    let below = mounts
        .iter()
        .rev()
        .find(|x| Arc::ptr_eq(&x.point, &m.point));
    *m.point.mounted.lock() = below.map(|x| x.root.clone());
    drop(mounts);
    if let Kind::Disk(d) = &m.root.kind {
        d.sb.sync()?;
    }
    Ok(())
}

/// Like Linux with CONFIG_DEVTMPFS_MOUNT: device nodes appear in /dev without help.
pub fn mount_dev() {
    let top = mount_root(root());
    let dev = match top.lookup("dev") {
        Ok(dev) => dev,
        Err(_) => top
            .create("dev", S_IFDIR | 0o755, "")
            .expect("cannot create /dev"),
    };
    mount("devtmpfs", dev, "/dev".into(), "devtmpfs", None, false).expect("cannot mount /dev");
}

fn devtmpfs() -> Arc<Inode> {
    let fs = new_fs("devtmpfs");
    let dev = new_dir(fs, 0o755);
    let nodes = [
        ("null", 0o666, Device::Null, (1, 3)),
        ("zero", 0o666, Device::Zero, (1, 5)),
        ("full", 0o666, Device::Full, (1, 7)),
        ("random", 0o666, Device::Random, (1, 8)),
        ("urandom", 0o666, Device::Random, (1, 9)),
        ("tty", 0o666, Device::Console, (5, 0)),
        ("console", 0o600, Device::Console, (5, 1)),
    ];
    for (name, perm, d, rdev) in nodes {
        dev.add(name, new_device(fs, perm, d, rdev)).unwrap();
    }
    for disk in block::all() {
        let node = new_inode(fs, S_IFBLK | 0o660, Kind::Block(disk.clone()));
        node.meta.lock().rdev = disk.rdev;
        dev.add(&disk.name, node).unwrap();
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        dev.add(name, new_symlink(fs, target)).unwrap();
    }
    for name in ["pts", "shm"] {
        dev.add(name, new_dir(fs, 0o755)).unwrap();
    }
    dev
}

/// The directories programs probe in /sys.
// shortcut: no attributes yet; fill in /sys/class, /sys/devices etc. along with drivers.
fn sysfs() -> Arc<Inode> {
    let fs = new_fs("sysfs");
    let sys = new_dir(fs, 0o555);
    let dirs = [
        "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module",
    ];
    for name in dirs {
        sys.add(name, new_dir(fs, 0o755)).unwrap();
    }
    sys
}

// --- The initramfs ---

/// Adds `node` at absolute `path` of the root filesystem, creating missing directories.
/// A directory entry may come after the files inside it; it then just keeps them.
fn insert(path: &str, node: Arc<Inode>) -> Result<(), usize> {
    let mut dir = root();
    let mut parts = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .peekable();
    while let Some(name) = parts.next() {
        if parts.peek().is_none() {
            return match dir.add(name, node.clone()) {
                Err(EEXIST) if node.is_dir() && dir.lookup(name)?.is_dir() => Ok(()),
                r => r,
            };
        }
        dir = match dir.lookup(name) {
            Ok(next) => next,
            Err(_) => {
                let next = new_dir(dir.fs, 0o755);
                dir.add(name, next.clone())?;
                next
            }
        };
    }
    Ok(())
}

/// Unpacks a cpio "newc" archive into the root. Malformed archives stop with a message.
pub fn unpack_initramfs(data: &'static [u8]) {
    let fs = root().fs;
    let mut off = 0;
    let mut count = 0;
    while let Some(header) = data.get(off..off + 110) {
        let field = |i: usize| {
            let hex = core::str::from_utf8(&header[6 + i * 8..14 + i * 8]).ok();
            hex.and_then(|h| u32::from_str_radix(h, 16).ok())
        };
        let (Some(mode), Some(size), Some(name_len)) = (field(1), field(6), field(11)) else {
            break;
        };
        if &header[..6] != b"070701" {
            break;
        }
        let (size, name_len) = (size as usize, name_len as usize);
        let name_at = off + 110;
        let data_at = (name_at + name_len).next_multiple_of(4);
        let name = data.get(name_at..name_at + name_len.saturating_sub(1));
        let (Some(name), Some(body)) = (name, data.get(data_at..data_at + size)) else {
            break;
        };
        let Ok(name) = core::str::from_utf8(name) else {
            break;
        };
        if name == "TRAILER!!!" {
            println!("fs: initramfs unpacked, {count} entries");
            return;
        }
        let node = match mode & S_IFMT {
            S_IFDIR => Some(new_dir(fs, mode & 0o7777)),
            S_IFREG => Some(new_file(fs, mode & 0o7777, Bytes::Static(body))),
            S_IFLNK => core::str::from_utf8(body).ok().map(|t| new_symlink(fs, t)),
            _ => None, // device nodes etc. come from devtmpfs instead
        };
        if let Some(node) = node {
            let _ = insert(name, node);
            count += 1;
        }
        off = (data_at + size).next_multiple_of(4);
    }
    println!("fs: initramfs is malformed after {count} entries");
}

// --- Path lookup ---

/// Joins `path` onto directory `cwd` and removes `.`, `..` and empty parts (lexically).
pub fn normalize(cwd: &str, path: &str) -> String {
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        alloc::format!("{cwd}/{path}")
    };
    let mut out: Vec<&str> = vec![];
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    alloc::format!("/{}", out.join("/"))
}

/// Resolves `path` (relative to absolute directory `cwd`), following symlinks, including
/// the last component only if `follow`.
pub fn resolve(cwd: &str, path: &str, follow: bool) -> Result<Arc<Inode>, usize> {
    resolve_path(cwd, path, follow).map(|(node, _)| node)
}

/// `resolve`, also returning the absolute path without symlinks (what realpath() gives).
pub fn resolve_path(cwd: &str, path: &str, follow: bool) -> Result<(Arc<Inode>, String), usize> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        alloc::format!("{cwd}/{path}")
    };
    let mut todo: VecDeque<String> = full
        .split('/')
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect();
    let mut stack = vec![mount_root(root())];
    let mut names: Vec<String> = vec![];
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        match name.as_str() {
            "." => continue,
            ".." => {
                if stack.len() > 1 {
                    stack.pop();
                    names.pop();
                }
                continue;
            }
            _ => {}
        }
        let child = stack.last().unwrap().lookup(&name)?;
        if let Some(target) = child.link_target()
            && (follow || !todo.is_empty())
        {
            links += 1;
            if links > 40 {
                return Err(ELOOP);
            }
            if target.starts_with('/') {
                stack.truncate(1);
                names.clear();
            }
            for part in target.split('/').filter(|p| !p.is_empty()).rev() {
                todo.push_front(part.to_string());
            }
            continue;
        }
        stack.push(child);
        names.push(name);
    }
    Ok((stack.pop().unwrap(), alloc::format!("/{}", names.join("/"))))
}

/// The directory that would hold `path`, and the last component's name.
/// A trailing slash is allowed ("dir/"); ".", ".." and "/" have no parent entry.
pub fn resolve_parent(cwd: &str, path: &str) -> Result<(Arc<Inode>, String), usize> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(if path.is_empty() { ENOENT } else { EBUSY });
    }
    let (dir, name) = match trimmed.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => (".", trimmed),
    };
    if name == "." || name == ".." {
        return Err(EINVAL);
    }
    let dir = resolve(cwd, dir, true)?;
    if !dir.is_dir() {
        return Err(ENOTDIR);
    }
    Ok((dir, name.to_string()))
}

/// rename(): moves entry `from` of `src` to `to` of `dst`, replacing a compatible target.
pub fn rename(
    src: &Arc<Inode>,
    from: &str,
    dst: &Arc<Inode>,
    to: &str,
    noreplace: bool,
) -> Result<(), usize> {
    let node = src.entry(from)?;
    if src.fs != dst.fs || node.fs != src.fs {
        return Err(EXDEV);
    }
    // A directory can't move into itself or below it.
    if node.is_dir() && (Arc::ptr_eq(&node, dst) || contains(&node, dst)) {
        return Err(EINVAL);
    }
    if let Ok(existing) = dst.entry(to) {
        if Arc::ptr_eq(&existing, &node) {
            return Ok(()); // same file: nothing to do, as POSIX says
        }
        if noreplace {
            return Err(EEXIST);
        }
        match (node.is_dir(), existing.is_dir()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
        dst.remove(to, existing.is_dir())?;
    }
    if let Kind::Disk(d) = &src.kind {
        d.sb.writable()?;
        return d.sb.driver.rename(src.ino, from, dst.ino, to);
    }
    let node = src.dir()?.entries.lock().remove(from).ok_or(ENOENT)?;
    dst.dir()?.entries.lock().insert(to.to_string(), node);
    src.touch();
    dst.touch();
    Ok(())
}

/// Whether directory `dir` is below `ancestor`.
fn contains(ancestor: &Arc<Inode>, dir: &Arc<Inode>) -> bool {
    if let Kind::Disk(d) = &dir.kind {
        // Up the ".." entries to the filesystem's root.
        let (root, mut at) = (d.sb.driver.root(), dir.ino);
        while at != root {
            match d.sb.driver.lookup(at, "..") {
                Ok(up) if up == ancestor.ino => return true,
                Ok(up) => at = up,
                Err(_) => return false,
            }
        }
        return false;
    }
    let Kind::Dir(d) = &ancestor.kind else {
        return false;
    };
    let children: Vec<_> = d.entries.lock().values().cloned().collect();
    children
        .iter()
        .filter(|c| c.is_dir())
        .any(|c| Arc::ptr_eq(c, dir) || contains(c, dir))
}
