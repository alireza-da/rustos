//! Virtual filesystem: in-memory filesystems (the root, tmpfs, devtmpfs, sysfs), the
//! generated procfs, and the mount table joining them, with Linux semantics.
//!
//! The root starts as a copy of the cpio "newc" initramfs, as on Linux. File contents stay
//! in the boot module (zero copy) until first written.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use crate::procfs;
use crate::sync::IrqMutex as Mutex;
use crate::syscall::errno::{
    EBUSY, EEXIST, EINVAL, EISDIR, ELOOP, ENODEV, ENOENT, ENOTDIR, ENOTEMPTY, EPERM, EXDEV,
};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFIFO: u32 = 0o010000;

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
    /// Root of the filesystem mounted here, if any.
    mounted: Mutex<Option<Arc<Inode>>>,
}

pub enum Kind {
    Dir(Dir),
    File(Mutex<Bytes>),
    Symlink(String),
    Device(Device),
    Proc(procfs::Node),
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
#[derive(Clone, Copy)]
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

pub struct Inode {
    pub ino: u64,
    /// Filesystem (superblock) it belongs to; also its st_dev.
    pub fs: u32,
    meta: Mutex<Meta>,
    pub kind: Kind,
}

static NEXT_INO: AtomicU64 = AtomicU64::new(1);

pub fn now_ns() -> u64 {
    crate::syscall::realtime_us() * 1000
}

/// New inode with mode `mode` (type and permission bits) in filesystem `fs`.
pub fn new_inode(fs: u32, mode: u32, kind: Kind) -> Arc<Inode> {
    let ino = match &kind {
        Kind::Proc(node) => node.ino(),
        _ => NEXT_INO.fetch_add(1, Ordering::Relaxed),
    };
    let t = now_ns();
    let meta = Meta {
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        rdev: (0, 0),
        atime: t,
        mtime: t,
        ctime: t,
    };
    Arc::new(Inode {
        ino,
        fs,
        meta: Mutex::new(meta),
        kind,
    })
}

pub fn new_dir(fs: u32, perm: u32) -> Arc<Inode> {
    let dir = Dir {
        entries: Mutex::new(BTreeMap::new()),
        mounted: Mutex::new(None),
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
        let mut m = *self.meta.lock();
        if let Kind::Dir(d) = &self.kind {
            // "." plus the parent's entry, plus ".." in each subdirectory.
            let subdirs = d.entries.lock().values().filter(|n| n.is_dir()).count();
            m.nlink = 2 + subdirs as u32;
        }
        m
    }

    pub fn update(&self, f: impl FnOnce(&mut Meta)) {
        f(&mut self.meta.lock());
    }

    pub fn mode(&self) -> u32 {
        self.meta.lock().mode
    }

    pub fn is_dir(&self) -> bool {
        self.mode() & S_IFMT == S_IFDIR
    }

    /// Data size as stat() reports it.
    pub fn size(&self) -> usize {
        match &self.kind {
            Kind::File(data) => data.lock().len(),
            Kind::Symlink(target) => target.len(),
            _ => 0,
        }
    }

    /// Snapshot of a regular file's contents, or a generated proc file.
    pub fn contents(&self) -> Option<Bytes> {
        match &self.kind {
            Kind::File(data) => Some(data.lock().clone()),
            Kind::Proc(node) => node.read().map(|v| Bytes::Heap(Arc::new(v))),
            _ => None,
        }
    }

    /// Changes a regular file's contents in place (writes, truncate).
    pub fn modify<R>(&self, f: impl FnOnce(&mut Vec<u8>) -> R) -> Result<R, usize> {
        let Kind::File(data) = &self.kind else {
            return Err(EINVAL);
        };
        let r = f(data.lock().make_mut());
        self.touch();
        Ok(r)
    }

    pub fn link_target(&self) -> Option<String> {
        match &self.kind {
            Kind::Symlink(target) => Some(target.clone()),
            Kind::Proc(node) => node.link(),
            _ => None,
        }
    }

    /// The directory entry `name`, crossing into a filesystem mounted on it.
    pub fn lookup(&self, name: &str) -> Result<Arc<Inode>, usize> {
        let child = match &self.kind {
            Kind::Dir(d) => d.entries.lock().get(name).cloned().ok_or(ENOENT)?,
            Kind::Proc(node) => node.lookup(self.fs, name)?,
            _ => return Err(ENOTDIR),
        };
        Ok(mount_root(child))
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

    /// Adds `node` as entry `name`, which must not exist.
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

    /// Removes entry `name`: a directory only if `dir` (and then only if empty), anything
    /// else only if not. Returns the removed node.
    pub fn remove(&self, name: &str, dir: bool) -> Result<Arc<Inode>, usize> {
        let mut entries = self.dir()?.entries.lock();
        let node = entries.get(name).ok_or(ENOENT)?;
        if node.is_mounted() {
            return Err(EBUSY);
        }
        match (dir, node.is_dir()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            (true, true) if !node.list()?.is_empty() => return Err(ENOTEMPTY),
            _ => {}
        }
        let node = entries.remove(name).unwrap();
        drop(entries);
        node.update(|m| m.nlink = m.nlink.saturating_sub(1));
        self.touch();
        Ok(node)
    }

    fn touch(&self) {
        let t = now_ns();
        self.update(|m| (m.mtime, m.ctime) = (t, t));
    }

    fn is_mounted(&self) -> bool {
        matches!(&self.kind, Kind::Dir(d) if d.mounted.lock().is_some())
    }
}

/// `node`, or the root of whatever is mounted on it (the topmost of stacked mounts).
fn mount_root(mut node: Arc<Inode>) -> Arc<Inode> {
    loop {
        let next = match &node.kind {
            Kind::Dir(d) => d.mounted.lock().clone(),
            _ => None,
        };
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
    root: Arc<Inode>,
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

/// Root of a new instance of filesystem `fstype`.
fn make_fs(fstype: &str) -> Result<(Arc<Inode>, &'static str), usize> {
    Ok(match fstype {
        "tmpfs" => (new_dir(new_fs("tmpfs"), 0o1777), "tmpfs"),
        "ramfs" => (new_dir(new_fs("ramfs"), 0o755), "ramfs"),
        "devtmpfs" => (devtmpfs(), "devtmpfs"),
        "proc" => (procfs::new_root(new_fs("proc")), "proc"),
        "sysfs" => (sysfs(), "sysfs"),
        _ => return Err(ENODEV),
    })
}

/// Mounts a new `fstype` filesystem (or, with `bind`, that directory again) on directory
/// `point`, whose absolute path is `path`.
pub fn mount(
    source: &str,
    point: Arc<Inode>,
    path: String,
    fstype: &str,
    bind: Option<Arc<Inode>>,
) -> Result<(), usize> {
    let Kind::Dir(dir) = &point.kind else {
        return Err(ENOTDIR);
    };
    let (root, fstype) = match bind {
        Some(dir) => {
            let fstype = self::fstype(dir.fs);
            (dir, fstype)
        }
        None => make_fs(fstype)?,
    };
    let mut mounts = MOUNTS.lock();
    *dir.mounted.lock() = Some(root.clone());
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
    let m = mounts.remove(i);
    // A mount below this one on the same point becomes visible again.
    let below = mounts
        .iter()
        .rev()
        .find(|x| Arc::ptr_eq(&x.point, &m.point));
    let Kind::Dir(dir) = &m.point.kind else {
        unreachable!()
    };
    *dir.mounted.lock() = below.map(|x| x.root.clone());
    Ok(())
}

/// Like Linux with CONFIG_DEVTMPFS_MOUNT: device nodes appear in /dev without help.
pub fn mount_dev() {
    let dev = match root().lookup("dev") {
        Ok(dev) => dev,
        Err(_) => {
            let dev = new_dir(root().fs, 0o755);
            root().add("dev", dev.clone()).expect("cannot create /dev");
            dev
        }
    };
    mount("devtmpfs", dev, "/dev".into(), "devtmpfs", None).expect("cannot mount /dev");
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
    let node = src.lookup(from)?;
    if src.fs != dst.fs || node.fs != src.fs {
        return Err(EXDEV);
    }
    // A directory can't move into itself or below it.
    if node.is_dir() && (Arc::ptr_eq(&node, dst) || contains(&node, dst)) {
        return Err(EINVAL);
    }
    if let Ok(existing) = dst.lookup(to) {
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
    let node = src.dir()?.entries.lock().remove(from).ok_or(ENOENT)?;
    dst.dir()?.entries.lock().insert(to.to_string(), node);
    src.touch();
    dst.touch();
    Ok(())
}

/// Whether directory `dir` is below `ancestor`.
fn contains(ancestor: &Arc<Inode>, dir: &Arc<Inode>) -> bool {
    let Kind::Dir(d) = &ancestor.kind else {
        return false;
    };
    let children: Vec<_> = d.entries.lock().values().cloned().collect();
    children
        .iter()
        .filter(|c| c.is_dir())
        .any(|c| Arc::ptr_eq(c, dir) || contains(c, dir))
}
