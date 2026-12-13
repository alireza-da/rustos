//! System calls that create, change and remove files, and mount filesystems.

use super::*;
use crate::fs::{Inode, S_IFLNK};

const AT_REMOVEDIR: usize = 0x200;
const AT_SYMLINK_FOLLOW: usize = 0x400;

/// What `path` names relative to `dirfd` (`dirfd` itself for an empty path with
/// AT_EMPTY_PATH); `None` is a pipe.
pub(super) fn node_at(dirfd: usize, path: &str, flags: usize) -> Res<Option<Arc<Inode>>> {
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd as i32 != AT_FDCWD {
        return Ok(current()?.lock().file(dirfd)?.inode().cloned());
    }
    let path = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        "."
    } else {
        path
    };
    let base = base_dir(dirfd, path)?;
    fs::resolve(&base, path, flags & AT_SYMLINK_NOFOLLOW == 0).map(Some)
}

/// Like `node_at`, but pipes have no metadata to change.
fn inode_at(dirfd: usize, path: &str, flags: usize) -> Res<Arc<Inode>> {
    node_at(dirfd, path, flags)?.ok_or(EINVAL)
}

/// The directory that holds (or would hold) `path` relative to `dirfd`, and the name in it.
fn parent_at(dirfd: usize, path: usize) -> Res<(Arc<Inode>, String)> {
    let path = user_path(path)?;
    fs::resolve_parent(&base_dir(dirfd, &path)?, &path)
}

fn umask() -> Res<u32> {
    Ok(current()?.lock().umask)
}

pub(super) fn openat(dirfd: usize, path: usize, flags: usize, mode: usize) -> Result {
    let path = user_path(path)?;
    let base = base_dir(dirfd, &path)?;
    let node = match fs::resolve(&base, &path, flags & O_NOFOLLOW == 0) {
        Err(ENOENT) if flags & O_CREAT != 0 => {
            let (dir, name) = fs::resolve_parent(&base, &path)?;
            let perm = mode as u32 & 0o7777 & !umask()?;
            dir.create(&name, S_IFREG | perm, "")?
        }
        Ok(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => return Err(EEXIST),
        r => r?,
    };
    let writing = flags & O_ACCMODE != 0 || flags & O_TRUNC != 0;
    if node.is_dir() {
        if writing {
            return Err(EISDIR);
        }
    } else if flags & O_DIRECTORY != 0 {
        return Err(ENOTDIR);
    }
    match node.kind {
        _ if node.mode() & S_IFMT == S_IFLNK => return Err(ELOOP), // O_NOFOLLOW on a symlink
        Kind::Proc(_) if writing => return Err(EACCES),
        _ if flags & O_TRUNC != 0 && node.is_regular() => {
            node.truncate(0)?;
        }
        _ => {}
    }
    let keep = O_ACCMODE | O_APPEND | O_NONBLOCK as usize;
    let path = fs::normalize(&base, &path);
    let file = OpenFile::new(Target::Inode(node), path, (flags & keep) as u32);
    let cloexec = flags & O_CLOEXEC != 0;
    current()?.lock().add_fd(Fd { file, cloexec }, 0)
}

pub(super) fn mkdirat(dirfd: usize, path: usize, mode: usize) -> Result {
    let (dir, name) = parent_at(dirfd, path)?;
    let perm = mode as u32 & 0o7777 & !umask()?;
    dir.create(&name, S_IFDIR | perm, "").map(|_| 0)
}

pub(super) fn unlinkat(dirfd: usize, path: usize, flags: usize) -> Result {
    let (dir, name) = parent_at(dirfd, path)?;
    dir.remove(&name, flags & AT_REMOVEDIR != 0).map(|_| 0)
}

pub(super) fn renameat2(odir: usize, old: usize, ndir: usize, new: usize, flags: usize) -> Result {
    const RENAME_NOREPLACE: usize = 1;
    if flags & !RENAME_NOREPLACE != 0 {
        return Err(EINVAL); // shortcut: no RENAME_EXCHANGE or RENAME_WHITEOUT
    }
    let (src, from) = parent_at(odir, old)?;
    let (dst, to) = parent_at(ndir, new)?;
    fs::rename(&src, &from, &dst, &to, flags & RENAME_NOREPLACE != 0).map(|_| 0)
}

pub(super) fn linkat(odir: usize, old: usize, ndir: usize, new: usize, flags: usize) -> Result {
    let old = user_path(old)?;
    let follow = match flags & AT_SYMLINK_FOLLOW {
        0 => AT_SYMLINK_NOFOLLOW,
        _ => 0,
    };
    let node = inode_at(odir, &old, flags & AT_EMPTY_PATH | follow)?;
    let (dir, name) = parent_at(ndir, new)?;
    dir.link(&name, &node).map(|_| 0)
}

pub(super) fn symlinkat(target: usize, dirfd: usize, path: usize) -> Result {
    let target = user_path(target)?;
    if target.is_empty() {
        return Err(ENOENT);
    }
    let (dir, name) = parent_at(dirfd, path)?;
    dir.create(&name, S_IFLNK | 0o777, &target).map(|_| 0)
}

pub(super) fn truncate(path: usize, len: usize) -> Result {
    if (len as i64) < 0 {
        return Err(EINVAL);
    }
    let path = user_path(path)?;
    inode_at(AT_FDCWD as usize, &path, 0)?.truncate(len)
}

pub(super) fn ftruncate(fd: usize, len: usize) -> Result {
    if (len as i64) < 0 {
        return Err(EINVAL);
    }
    with_file(fd, |f| f.truncate(len))
}

/// chmod, fchmod and fchmodat: `path` NULL means `dirfd` itself.
pub(super) fn chmod(dirfd: usize, path: usize, mode: usize, flags: usize) -> Result {
    let node = path_node(dirfd, path, flags)?;
    node.update(|m| {
        m.mode = m.mode & S_IFMT | mode as u32 & 0o7777;
        m.ctime = fs::now_ns();
    })?;
    Ok(0)
}

/// chown, fchown, lchown and fchownat; an id of -1 leaves it unchanged.
pub(super) fn chown(dirfd: usize, path: usize, uid: usize, gid: usize, flags: usize) -> Result {
    let node = path_node(dirfd, path, flags)?;
    node.update(|m| {
        if uid as u32 != u32::MAX {
            m.uid = uid as u32;
        }
        if gid as u32 != u32::MAX {
            m.gid = gid as u32;
        }
        m.ctime = fs::now_ns();
    })?;
    Ok(0)
}

/// For the f*() calls the kernel passes `path` NULL, meaning `dirfd` itself.
fn path_node(dirfd: usize, path: usize, flags: usize) -> Res<Arc<Inode>> {
    if path == 0 {
        return inode_at(dirfd, "", AT_EMPTY_PATH);
    }
    inode_at(dirfd, &user_path(path)?, flags)
}

/// utimensat (and futimens, which passes `path` NULL).
// shortcut: times before 1970 are rejected (EINVAL); timestamps are unsigned.
pub(super) fn utimensat(dirfd: usize, path: usize, times: usize, flags: usize) -> Result {
    const UTIME_NOW: u64 = (1 << 30) - 1;
    const UTIME_OMIT: u64 = (1 << 30) - 2;
    let now = fs::now_ns();
    let mut t = [Some(now); 2];
    if times != 0 {
        let b = user_bytes(times, 32)?;
        for (i, slot) in t.iter_mut().enumerate() {
            let w = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
            let (secs, nsecs) = (w(i * 16), w(i * 16 + 8));
            *slot = match nsecs {
                UTIME_NOW => Some(now),
                UTIME_OMIT => None,
                0..1_000_000_000 if (secs as i64) >= 0 => {
                    Some(secs.saturating_mul(1_000_000_000).saturating_add(nsecs))
                }
                _ => return Err(EINVAL),
            };
        }
    }
    let node = match path {
        0 => node_at(dirfd, "", AT_EMPTY_PATH)?,
        _ => node_at(dirfd, &user_path(path)?, flags)?,
    };
    if let Some(node) = node {
        node.update(|m| {
            m.atime = t[0].unwrap_or(m.atime);
            m.mtime = t[1].unwrap_or(m.mtime);
            m.ctime = now;
        })?;
    }
    Ok(0)
}

pub(super) fn set_umask(mask: usize) -> Result {
    let p = current()?;
    let mut p = p.lock();
    let old = core::mem::replace(&mut p.umask, mask as u32 & 0o777);
    Ok(old as usize)
}

pub(super) fn fchdir(fd: usize) -> Result {
    let p = current()?;
    let mut p = p.lock();
    let file = p.file(fd)?;
    match file.inode() {
        Some(node) if node.is_dir() => p.cwd = file.path.clone(),
        _ => return Err(ENOTDIR),
    }
    Ok(0)
}

/// sendfile: copies up to `count` bytes (one chunk per call; callers loop on short counts)
/// from a file to any fd, at `*offset` if given, else at and advancing the file's offset.
pub(super) fn sendfile(out: usize, input: usize, offset: usize, count: usize) -> Result {
    let (src, dst) = {
        let p = current()?;
        let p = p.lock();
        (p.file(input)?, p.file(out)?)
    };
    let start = match offset {
        0 => *src.offset.lock(),
        _ => usize::from_le_bytes(user_bytes(offset, 8)?.try_into().unwrap()),
    };
    let mut buf = vec![0u8; count.min(64 * 1024)];
    let n = src
        .pread(&mut buf, start)
        .map_err(|e| if e == ESPIPE { EINVAL } else { e })?;
    let done = if n == 0 { 0 } else { dst.write(&buf[..n])? };
    match offset {
        0 => *src.offset.lock() = start + done,
        _ => {
            copy_out(offset, &(start + done).to_le_bytes())?;
        }
    }
    Ok(done)
}

pub(super) fn mount(source: usize, target: usize, fstype: usize, flags: usize) -> Result {
    const MS_REMOUNT: usize = 32;
    const MS_BIND: usize = 4096;
    // MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED: there is one mount namespace.
    const MS_PROPAGATION: usize = 0xf << 17;
    let target = user_path(target)?;
    let cwd = current()?.lock().cwd.clone();
    let point = fs::resolve(&cwd, &target, true)?;
    if flags & (MS_REMOUNT | MS_PROPAGATION) != 0 {
        return Ok(0); // shortcut: mount options (ro, nosuid, ...) are accepted and ignored
    }
    let source = match source {
        0 => String::from("none"),
        _ => user_path(source)?,
    };
    // shortcut: the path is normalized lexically; symlinks in it show up in /proc/mounts.
    let path = fs::normalize(&cwd, &target);
    let bind = match flags & MS_BIND {
        0 => None,
        _ => Some(fs::resolve(&cwd, &source, true)?).filter(|d| d.is_dir()),
    };
    if flags & MS_BIND != 0 && bind.is_none() {
        return Err(ENOTDIR); // shortcut: only directories can be bind-mounted
    }
    let fstype = match fstype {
        0 => String::new(),
        _ => user_str(fstype, 256)?,
    };
    const MS_RDONLY: usize = 1;
    fs::mount(&source, point, path, &fstype, bind, flags & MS_RDONLY != 0).map(|_| 0)
}

// shortcut: unmounting never fails with EBUSY; open files keep the old tree alive.
pub(super) fn umount2(target: usize) -> Result {
    let target = user_path(target)?;
    let cwd = current()?.lock().cwd.clone();
    fs::umount(&fs::resolve(&cwd, &target, true)?).map(|_| 0)
}

/// statfs/fstatfs, with each filesystem type's Linux magic number.
pub(super) fn statfs(path: Option<usize>, fd: Option<usize>, buf: usize) -> Result {
    let node = match (path, fd) {
        (Some(path), _) => node_at(AT_FDCWD as usize, &user_path(path)?, 0)?,
        (_, Some(fd)) => node_at(fd, "", AT_EMPTY_PATH)?,
        _ => unreachable!(),
    };
    if let Some(Kind::Disk(d)) = node.as_ref().map(|n| &n.kind) {
        let st = d.sb.driver.statfs();
        let mut s = [0u8; 120];
        let ro = u64::from(d.sb.driver.read_only()); // ST_RDONLY
        for (i, v) in [
            (0, st.magic),
            (8, st.block_size),
            (16, st.blocks),
            (24, st.free),
            (32, st.free),
            (40, st.files),
            (48, st.free_files),
            (64, st.name_max),
            (72, st.block_size),
            (80, ro),
        ] {
            s[i..i + 8].copy_from_slice(&v.to_le_bytes());
        }
        return copy_out(buf, &s);
    }
    let fstype = node.map_or("pipefs", |n| fs::fstype(n.fs));
    let magic: u64 = match fstype {
        "tmpfs" | "devtmpfs" => 0x0102_1994,
        "proc" => 0x9fa0,
        "sysfs" => 0x6265_6572,
        "pipefs" => 0x5049_5045,
        _ => 0x8584_58f6, // rootfs and ramfs
    };
    // Memory-backed filesystems share RAM, so report it (as tmpfs does by default).
    let (blocks, free) = match fstype {
        "proc" | "sysfs" | "pipefs" => (0, 0),
        _ => {
            let total = mm::usable_bytes() / 4096;
            (total, total.saturating_sub(mm::used_bytes() / 4096))
        }
    };
    // struct statfs: type, bsize, blocks, bfree, bavail, files, ffree, fsid, namelen,
    // frsize, flags, spare[4].
    let mut s = [0u8; 120];
    for (i, v) in [
        (0, magic),
        (8, 4096),
        (16, blocks),
        (24, free),
        (32, free),
        (64, 255),
        (72, 4096),
    ] {
        s[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
    copy_out(buf, &s)
}
