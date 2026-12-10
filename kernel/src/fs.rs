//! In-memory filesystem, filled from a cpio "newc" initramfs exactly like Linux's rootfs.
//! File contents stay in the boot module (zero copy).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use crate::sync::IrqMutex as Mutex;

use crate::syscall::errno::{EEXIST, ELOOP, ENOENT, ENOTDIR};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

pub enum Kind {
    Dir(Mutex<BTreeMap<String, Arc<Inode>>>),
    File(&'static [u8]),
    Symlink(String),
    Device(Device),
}

#[derive(Clone, Copy)]
pub enum Device {
    Null,
    Console,
}

pub struct Inode {
    pub ino: u64,
    /// Type and permission bits, as in `st_mode`.
    pub mode: u32,
    pub kind: Kind,
}

static ROOT: Once<Arc<Inode>> = Once::new();
static NEXT_INO: AtomicU64 = AtomicU64::new(1);

fn inode(mode: u32, kind: Kind) -> Arc<Inode> {
    Arc::new(Inode {
        ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
        mode,
        kind,
    })
}

fn new_dir(mode: u32) -> Arc<Inode> {
    inode(S_IFDIR | mode, Kind::Dir(Mutex::new(BTreeMap::new())))
}

pub fn root() -> Arc<Inode> {
    ROOT.call_once(|| new_dir(0o755)).clone()
}

/// Adds `node` at absolute `path`, creating missing parent directories.
fn insert(path: &str, node: Arc<Inode>) -> Result<(), usize> {
    let mut dir = root();
    let mut parts = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .peekable();
    while let Some(name) = parts.next() {
        let Kind::Dir(entries) = &dir.kind else {
            return Err(ENOTDIR);
        };
        let mut entries = entries.lock();
        if parts.peek().is_none() {
            // A directory entry in the archive may come after files inside it.
            if entries.contains_key(name) && !matches!(node.kind, Kind::Dir(_)) {
                return Err(EEXIST);
            }
            entries.entry(name.to_string()).or_insert(node);
            return Ok(());
        }
        let next = entries
            .entry(name.to_string())
            .or_insert_with(|| new_dir(0o755))
            .clone();
        drop(entries);
        dir = next;
    }
    Ok(())
}

/// Unpacks a cpio "newc" archive. Malformed archives stop the unpacking with a message.
pub fn unpack_initramfs(data: &'static [u8]) {
    let mut off = 0;
    let mut count = 0;
    while let Some(header) = data.get(off..off + 110) {
        let field = |i: usize| {
            let hex = core::str::from_utf8(&header[6 + i * 8..14 + i * 8]).ok();
            hex.and_then(|h| usize::from_str_radix(h, 16).ok())
        };
        let (Some(mode), Some(size), Some(name_len)) = (field(1), field(6), field(11)) else {
            break;
        };
        if &header[..6] != b"070701" {
            break;
        }
        let name_at = off + 110;
        let data_at = (name_at + name_len).next_multiple_of(4);
        let (Some(name), Some(body)) = (
            data.get(name_at..name_at + name_len.saturating_sub(1)),
            data.get(data_at..data_at + size),
        ) else {
            break;
        };
        let Ok(name) = core::str::from_utf8(name) else {
            break;
        };
        if name == "TRAILER!!!" {
            println!("fs: initramfs unpacked, {count} entries");
            return;
        }
        let mode = mode as u32;
        let node = match mode & S_IFMT {
            S_IFDIR => Some(new_dir(mode & 0o7777)),
            S_IFREG => Some(inode(mode, Kind::File(body))),
            S_IFLNK => core::str::from_utf8(body)
                .ok()
                .map(|t| inode(mode, Kind::Symlink(t.to_string()))),
            _ => None, // device nodes etc. are created by the kernel instead
        };
        if let Some(node) = node {
            let _ = insert(name, node);
            count += 1;
        }
        off = (data_at + size).next_multiple_of(4);
    }
    println!("fs: initramfs is malformed after {count} entries");
}

pub fn create_devices() {
    let _ = insert(
        "/dev/null",
        inode(S_IFCHR | 0o666, Kind::Device(Device::Null)),
    );
    let _ = insert(
        "/dev/console",
        inode(S_IFCHR | 0o600, Kind::Device(Device::Console)),
    );
    let _ = insert(
        "/dev/tty",
        inode(S_IFCHR | 0o666, Kind::Device(Device::Console)),
    );
}

/// Joins `path` onto directory `cwd` and removes `.`, `..` and empty parts (lexically).
pub fn normalize(cwd: &str, path: &str) -> String {
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        alloc::format!("{cwd}/{path}")
    };
    let mut out: alloc::vec::Vec<&str> = vec![];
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
    let mut stack = vec![root()];
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        match name.as_str() {
            "." => continue,
            ".." => {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            _ => {}
        }
        let Kind::Dir(entries) = &stack.last().unwrap().kind else {
            return Err(ENOTDIR);
        };
        let child = entries.lock().get(&name).cloned().ok_or(ENOENT)?;
        if let Kind::Symlink(target) = &child.kind
            && (follow || !todo.is_empty())
        {
            links += 1;
            if links > 40 {
                return Err(ELOOP);
            }
            if target.starts_with('/') {
                stack.truncate(1);
            }
            for part in target.split('/').filter(|p| !p.is_empty()).rev() {
                todo.push_front(part.to_string());
            }
            continue;
        }
        stack.push(child);
    }
    Ok(stack.pop().unwrap())
}
