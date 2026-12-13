//! The ext2 family: ext2 and ext3 read-write (ext3 without its journal, like Linux's ext2
//! driver), and ext4 read-only (extents, 64-bit block numbers, flex_bg). A filesystem with
//! features this can't keep consistent when writing (extents, checksums) is mounted
//! read-only.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::{Buffers, Disk};
use crate::fs::{FileSystem, Meta, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, StatFs, now_ns};
use crate::sync::Lock;
use crate::syscall::errno::{EFBIG, EINVAL, EIO, EMLINK, ENAMETOOLONG, ENOENT, ENOSPC, EUCLEAN};

const MAGIC: u16 = 0xEF53;
const ROOT: u64 = 2;
const PAGE: u64 = 4096;

const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_RECOVER: u32 = 0x4;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_MMP: u32 = 0x100;
const INCOMPAT_FLEX_BG: u32 = 0x200;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_LARGEDIR: u32 = 0x4000;
/// Incompatible features this reads; any other refuses the mount, as on Linux.
const READABLE: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_MMP
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR;
const RO_SPARSE_SUPER: u32 = 0x1;
const RO_LARGE_FILE: u32 = 0x2;
const RO_BTREE_DIR: u32 = 0x4;
const RO_EXTRA_ISIZE: u32 = 0x40;
/// Read-only-compatible features this keeps consistent when writing.
const WRITABLE_RO: u32 = RO_SPARSE_SUPER | RO_LARGE_FILE | RO_BTREE_DIR | RO_EXTRA_ISIZE;

const INDEX_FL: u32 = 0x1000;
const EXTENTS_FL: u32 = 0x80000;
const INLINE_DATA_FL: u32 = 0x1000_0000;

// Superblock fields.
const SB_FREE_BLOCKS: usize = 12;
const SB_FREE_INODES: usize = 16;
const SB_MTIME: usize = 44;
const SB_WTIME: usize = 48;
const SB_MNT_COUNT: usize = 52;
const SB_STATE: usize = 58;
const SB_RO_COMPAT: usize = 100;
const SB_FREE_BLOCKS_HI: usize = 0x158;
const STATE_CLEAN: u16 = 1;

// Inode fields.
const I_ATIME: usize = 0x08;
const I_CTIME: usize = 0x0C;
const I_MTIME: usize = 0x10;
const I_DTIME: usize = 0x14;
const I_BLOCK: usize = 0x28;
const I_EXTRA_ISIZE: usize = 0x80;

fn get16(b: &[u8], at: usize) -> u64 {
    u16::from_le_bytes([b[at], b[at + 1]]) as u64
}

fn get32(b: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as u64
}

fn put16(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

/// Which of ext2, ext3 and ext4 `disk` holds, by its features, if any.
pub fn probe(disk: &Disk) -> Option<&'static str> {
    let mut sb = [0u8; 1024];
    disk.read(1024, &mut sb).ok()?;
    if get16(&sb, 56) as u16 != MAGIC {
        return None;
    }
    const HAS_JOURNAL: u64 = 4;
    let ext4 = INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG;
    Some(if get32(&sb, 96) as u32 & ext4 != 0 {
        "ext4"
    } else if get32(&sb, 92) & HAS_JOURNAL != 0 {
        "ext3"
    } else {
        "ext2"
    })
}

/// One on-disk inode record.
struct Ino(Vec<u8>);

impl Ino {
    fn mode(&self) -> u32 {
        get16(&self.0, 0) as u32
    }

    fn kind(&self) -> u32 {
        self.mode() & S_IFMT
    }

    fn links(&self) -> u32 {
        get16(&self.0, 0x1A) as u32
    }

    fn set_links(&mut self, n: u32) {
        put16(&mut self.0, 0x1A, n as u64);
    }

    fn size(&self) -> u64 {
        get32(&self.0, 4) | get32(&self.0, 0x6C) << 32
    }

    fn set_size(&mut self, size: u64) {
        put32(&mut self.0, 4, size);
        put32(&mut self.0, 0x6C, size >> 32);
    }

    fn flags(&self) -> u32 {
        get32(&self.0, 0x20) as u32
    }

    fn set_flags(&mut self, f: u32) {
        put32(&mut self.0, 0x20, f as u64);
    }

    fn block(&self, i: usize) -> u64 {
        get32(&self.0, I_BLOCK + 4 * i)
    }

    fn set_block(&mut self, i: usize, b: u64) {
        put32(&mut self.0, I_BLOCK + 4 * i, b);
    }

    /// Space used, in 512-byte sectors.
    fn sectors(&self) -> u64 {
        get32(&self.0, 0x1C) | get16(&self.0, 0x74) << 32
    }

    fn add_sectors(&mut self, n: i64) {
        let v = self.sectors().saturating_add_signed(n);
        put32(&mut self.0, 0x1C, v);
        put16(&mut self.0, 0x74, v >> 32);
    }

    /// Extended attribute block.
    fn acl(&self) -> u64 {
        get32(&self.0, 0x68) | get16(&self.0, 0x76) << 32
    }

    /// Whether the large-inode field at `at` (4 bytes) is in use.
    fn has_extra(&self, at: usize) -> bool {
        self.0.len() > 128 && 128 + get16(&self.0, I_EXTRA_ISIZE) as usize >= at + 4
    }

    /// A time in nanoseconds: seconds at `at`, and nanoseconds and epoch bits in the
    /// large-inode field at `extra`.
    fn time(&self, at: usize, extra: usize) -> u64 {
        let mut secs = get32(&self.0, at) as i32 as i64;
        let mut ns = 0;
        if self.has_extra(extra) {
            let e = get32(&self.0, extra);
            secs += ((e & 3) as i64) << 32;
            ns = e >> 2;
        }
        (secs.max(0) as u64) * 1_000_000_000 + ns
    }

    fn set_time(&mut self, at: usize, extra: usize, t: u64) {
        let secs = t / 1_000_000_000;
        put32(&mut self.0, at, secs);
        if self.has_extra(extra) {
            put32(
                &mut self.0,
                extra,
                (t % 1_000_000_000) << 2 | (secs >> 32) & 3,
            );
        }
    }

    fn is_fast_symlink(&self, block_size: u64) -> bool {
        let acl = if self.acl() != 0 { block_size / 512 } else { 0 };
        self.kind() == S_IFLNK
            && self.flags() & (EXTENTS_FL | INLINE_DATA_FL) == 0
            && self.sectors() == acl
    }
}

#[derive(Clone, Copy)]
struct Group {
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
    free_blocks: u64,
    free_inodes: u64,
    used_dirs: u64,
}

/// What changes: the superblock and the block groups' counts.
struct State {
    sb: Vec<u8>,
    groups: Vec<Group>,
}

pub struct Ext2 {
    buf: Buffers,
    bs: u64,
    read_only: bool,
    blocks: u64,
    inodes: u64,
    inode_size: usize,
    inodes_per_group: u64,
    blocks_per_group: u64,
    first_data_block: u64,
    first_ino: u64,
    desc_size: usize,
    filetype: bool,
    state: Lock<State>,
}

/// Mounts the filesystem on `disk`; read-only if asked or if it has features this can only
/// read.
pub fn mount(disk: Arc<Disk>, mut read_only: bool) -> Result<Box<dyn FileSystem>, usize> {
    let mut sb = vec![0u8; 1024];
    disk.read(1024, &mut sb)?;
    if get16(&sb, 56) as u16 != MAGIC {
        return Err(EINVAL);
    }
    let rev = get32(&sb, 76);
    let (compat_in, ro) = if rev >= 1 {
        (get32(&sb, 96) as u32, get32(&sb, SB_RO_COMPAT) as u32)
    } else {
        (0, 0)
    };
    if compat_in & !READABLE != 0 {
        println!("ext2: unsupported features {:#x}", compat_in & !READABLE);
        return Err(EINVAL);
    }
    let writable = compat_in & !INCOMPAT_FILETYPE == 0 && ro & !WRITABLE_RO == 0;
    if !writable && !read_only {
        println!(
            "ext2: {}: mounting read-only: features this can't write",
            disk.name
        );
        read_only = true;
    }
    if compat_in & INCOMPAT_RECOVER != 0 {
        println!(
            "ext2: {}: journal needs recovery; reading without it",
            disk.name
        );
    }
    let log = get32(&sb, 24);
    if log > 6 {
        return Err(EINVAL);
    }
    let bs = 1024u64 << log;
    let wide = compat_in & INCOMPAT_64BIT != 0;
    let blocks = get32(&sb, 4) | if wide { get32(&sb, 0x150) << 32 } else { 0 };
    let (inode_size, first_ino) = if rev >= 1 {
        (get16(&sb, 88) as usize, get32(&sb, 84))
    } else {
        (128, 11)
    };
    let desc_size = if wide {
        get16(&sb, 0xFE).max(32) as usize
    } else {
        32
    };
    let fs = Ext2 {
        buf: Buffers::new(disk, bs as usize),
        bs,
        read_only,
        blocks,
        inodes: get32(&sb, 0),
        inode_size,
        inodes_per_group: get32(&sb, 40),
        blocks_per_group: get32(&sb, 32),
        first_data_block: get32(&sb, 20),
        first_ino,
        desc_size,
        filetype: compat_in & INCOMPAT_FILETYPE != 0,
        state: Lock::new(State {
            sb,
            groups: Vec::new(),
        }),
    };
    if !(128..=bs as usize).contains(&inode_size)
        || !inode_size.is_power_of_two()
        || fs.inodes_per_group == 0
        || fs.blocks_per_group == 0
        || fs.blocks <= fs.first_data_block
    {
        return Err(EUCLEAN);
    }
    let count = (blocks - fs.first_data_block).div_ceil(fs.blocks_per_group);
    let gdt = fs.first_data_block + 1;
    let mut groups = Vec::with_capacity(count as usize);
    for g in 0..count {
        let at = g * desc_size as u64;
        let d = fs.buf.read(gdt + at / bs, |b| {
            b[(at % bs) as usize..][..desc_size].to_vec()
        })?;
        let hi = |at: usize, half: bool| -> u64 {
            match (desc_size >= 64, half) {
                (false, _) => 0,
                (true, false) => get32(&d, at) << 32,
                (true, true) => get16(&d, at) << 16,
            }
        };
        groups.push(Group {
            block_bitmap: get32(&d, 0) | hi(0x20, false),
            inode_bitmap: get32(&d, 4) | hi(0x24, false),
            inode_table: get32(&d, 8) | hi(0x28, false),
            free_blocks: get16(&d, 12) | hi(0x2C, true),
            free_inodes: get16(&d, 14) | hi(0x2E, true),
            used_dirs: get16(&d, 16) | hi(0x30, true),
        });
    }
    {
        let mut st = fs.state.lock();
        st.groups = groups;
        if !read_only {
            let state = get16(&st.sb, SB_STATE);
            put16(&mut st.sb, SB_STATE, state & !(STATE_CLEAN as u64));
            let count = get16(&st.sb, SB_MNT_COUNT);
            put16(&mut st.sb, SB_MNT_COUNT, count + 1);
            put32(&mut st.sb, SB_MTIME, now_ns() / 1_000_000_000);
            fs.write_super(&mut st)?;
            fs.buf.sync()?;
        }
    }
    Ok(Box::new(fs))
}

impl Ext2 {
    fn ptrs(&self) -> u64 {
        self.bs / 4
    }

    fn group_count(&self, st: &State) -> usize {
        st.groups.len()
    }

    /// Where inode `ino`'s record is: block and offset.
    fn locate(&self, st: &State, ino: u64) -> Result<(u64, usize), usize> {
        if ino == 0 || ino > self.inodes {
            return Err(EUCLEAN);
        }
        let g = (ino - 1) / self.inodes_per_group;
        let table = st.groups.get(g as usize).ok_or(EUCLEAN)?.inode_table;
        let at = ((ino - 1) % self.inodes_per_group) * self.inode_size as u64;
        Ok((table + at / self.bs, (at % self.bs) as usize))
    }

    fn get(&self, st: &State, ino: u64) -> Result<Ino, usize> {
        let (block, off) = self.locate(st, ino)?;
        let size = self.inode_size;
        self.buf.read(block, |b| Ino(b[off..off + size].to_vec()))
    }

    fn put(&self, st: &State, ino: u64, node: &Ino) -> Result<(), usize> {
        let (block, off) = self.locate(st, ino)?;
        self.buf.modify(block, |b| {
            b[off..off + node.0.len()].copy_from_slice(&node.0)
        })
    }

    // --- Allocation ---

    /// A free block, preferably in group `near`.
    fn alloc_block(&self, st: &mut State, near: usize) -> Result<u64, usize> {
        let n = self.group_count(st);
        for g in (near..n).chain(0..near.min(n)) {
            if st.groups[g].free_blocks == 0 {
                continue;
            }
            let base = self.first_data_block + g as u64 * self.blocks_per_group;
            let limit = self.blocks_per_group.min(self.blocks - base);
            if let Some(bit) = self.take_bit(st.groups[g].block_bitmap, limit)? {
                st.groups[g].free_blocks -= 1;
                return Ok(base + bit);
            }
        }
        Err(ENOSPC)
    }

    fn free_block(&self, st: &mut State, block: u64) -> Result<(), usize> {
        if block < self.first_data_block || block >= self.blocks {
            return Err(EUCLEAN);
        }
        let g = ((block - self.first_data_block) / self.blocks_per_group) as usize;
        let bit = (block - self.first_data_block) % self.blocks_per_group;
        self.clear_bit(st.groups[g].block_bitmap, bit)?;
        st.groups[g].free_blocks += 1;
        self.buf.forget(block);
        Ok(())
    }

    fn alloc_inode(&self, st: &mut State, dir: bool, near: usize) -> Result<u64, usize> {
        let n = self.group_count(st);
        for g in (near..n).chain(0..near.min(n)) {
            if st.groups[g].free_inodes == 0 {
                continue;
            }
            if let Some(bit) = self.take_bit(st.groups[g].inode_bitmap, self.inodes_per_group)? {
                let ino = g as u64 * self.inodes_per_group + bit + 1;
                if ino < self.first_ino {
                    continue; // reserved inodes are marked in use; a clear bit is corruption
                }
                st.groups[g].free_inodes -= 1;
                st.groups[g].used_dirs += dir as u64;
                return Ok(ino);
            }
        }
        Err(ENOSPC)
    }

    fn free_inode(&self, st: &mut State, ino: u64, dir: bool) -> Result<(), usize> {
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        self.clear_bit(st.groups[g].inode_bitmap, (ino - 1) % self.inodes_per_group)?;
        st.groups[g].free_inodes += 1;
        if dir {
            st.groups[g].used_dirs = st.groups[g].used_dirs.saturating_sub(1);
        }
        Ok(())
    }

    /// Finds a clear bit below `limit` in bitmap block `block` and sets it.
    fn take_bit(&self, block: u64, limit: u64) -> Result<Option<u64>, usize> {
        self.buf.modify(block, |b| {
            let bytes = (limit as usize).div_ceil(8).min(b.len());
            let i = b[..bytes].iter().position(|&x| x != 0xFF)?;
            let bit = i as u64 * 8 + b[i].trailing_ones() as u64;
            if bit >= limit {
                return None;
            }
            b[i] |= 1 << (bit % 8);
            Some(bit)
        })
    }

    fn clear_bit(&self, block: u64, bit: u64) -> Result<(), usize> {
        let was = self.buf.modify(block, |b| {
            let byte = &mut b[(bit / 8) as usize];
            let was = *byte & 1 << (bit % 8) != 0;
            *byte &= !(1 << (bit % 8));
            was
        })?;
        if was { Ok(()) } else { Err(EUCLEAN) }
    }

    fn group_of(&self, ino: u64) -> usize {
        ((ino - 1) / self.inodes_per_group) as usize
    }

    // --- Block maps ---

    /// Physical block of logical block `n`, or 0 in a hole. With `alloc`, a hole gets a
    /// block (and the indirect blocks leading to it); never for extent-mapped files.
    fn bmap(
        &self,
        st: &mut State,
        ino: u64,
        node: &mut Ino,
        n: u64,
        alloc: bool,
    ) -> Result<u64, usize> {
        if node.flags() & EXTENTS_FL != 0 {
            return self.extent(node, n);
        }
        if node.flags() & INLINE_DATA_FL != 0 {
            return Err(EIO);
        }
        let p = self.ptrs();
        let (slot, path): (usize, &[u64]) = if n < 12 {
            (n as usize, &[])
        } else if n - 12 < p {
            (12, &[n - 12][..])
        } else if n - 12 - p < p * p {
            let m = n - 12 - p;
            (13, &[m / p, m % p][..])
        } else if n - 12 - p - p * p < p * p * p {
            let m = n - 12 - p - p * p;
            (14, &[m / (p * p), m / p % p, m % p][..])
        } else {
            return Err(EFBIG);
        };
        let path = path.to_vec();
        let near = self.group_of(ino);
        let mut b = node.block(slot);
        if b == 0 {
            if !alloc {
                return Ok(0);
            }
            b = self.alloc_block(st, near)?;
            if !path.is_empty() {
                self.buf.zero(b);
            }
            node.set_block(slot, b);
            node.add_sectors((self.bs / 512) as i64);
        }
        for (level, &i) in path.iter().enumerate() {
            let at = 4 * i as usize;
            let mut next = self.buf.read(b, |d| get32(d, at))?;
            if next == 0 {
                if !alloc {
                    return Ok(0);
                }
                next = self.alloc_block(st, near)?;
                if level + 1 < path.len() {
                    self.buf.zero(next);
                }
                self.buf.modify(b, |d| put32(d, at, next))?;
                node.add_sectors((self.bs / 512) as i64);
            }
            b = next;
        }
        if b >= self.blocks {
            return Err(EUCLEAN);
        }
        Ok(b)
    }

    /// Extent tree lookup (ext4).
    fn extent(&self, node: &Ino, n: u64) -> Result<u64, usize> {
        let mut data = node.0[I_BLOCK..I_BLOCK + 60].to_vec();
        for _ in 0..8 {
            if data.len() < 12 || get16(&data, 0) != 0xF30A {
                return Err(EUCLEAN);
            }
            let entries = (get16(&data, 2) as usize).min((data.len() - 12) / 12);
            let at = |e: usize| 12 + 12 * e;
            if get16(&data, 6) == 0 {
                for e in (0..entries).map(at) {
                    let first = get32(&data, e);
                    let (mut len, start) = (
                        get16(&data, e + 4),
                        get16(&data, e + 6) << 32 | get32(&data, e + 8),
                    );
                    let unwritten = len > 32768;
                    if unwritten {
                        len -= 32768;
                    }
                    if (first..first + len).contains(&n) {
                        return Ok(if unwritten { 0 } else { start + n - first });
                    }
                }
                return Ok(0);
            }
            let child = (0..entries)
                .map(at)
                .take_while(|&e| get32(&data, e) <= n)
                .last()
                .map(|e| get32(&data, e + 4) | get16(&data, e + 8) << 32);
            let Some(child) = child else { return Ok(0) };
            if child >= self.blocks {
                return Err(EUCLEAN);
            }
            data = self.buf.read(child, |b| b.to_vec())?;
        }
        Err(EUCLEAN)
    }

    /// Frees the blocks from logical block `keep` on.
    fn trim(&self, st: &mut State, node: &mut Ino, keep: u64) -> Result<(), usize> {
        if node.flags() & (EXTENTS_FL | INLINE_DATA_FL) != 0 {
            return Err(EIO); // read-only filesystems only have these
        }
        for i in (keep.min(12) as usize)..12 {
            let b = node.block(i);
            if b != 0 {
                self.free_block(st, b)?;
                node.set_block(i, 0);
                node.add_sectors(-((self.bs / 512) as i64));
            }
        }
        let p = self.ptrs();
        for (slot, depth, base) in [(12, 1, 12), (13, 2, 12 + p), (14, 3, 12 + p + p * p)] {
            let b = node.block(slot);
            if b != 0 && self.trim_tree(st, node, b, depth, base, keep)? {
                self.free_block(st, b)?;
                node.set_block(slot, 0);
                node.add_sectors(-((self.bs / 512) as i64));
            }
        }
        Ok(())
    }

    /// Trims indirect block `b` (`depth` levels above data, mapping from logical block
    /// `base`); returns whether nothing is left under it.
    fn trim_tree(
        &self,
        st: &mut State,
        node: &mut Ino,
        b: u64,
        depth: u32,
        base: u64,
        keep: u64,
    ) -> Result<bool, usize> {
        let span = self.ptrs().pow(depth - 1);
        let ptrs: Vec<u64> = self.buf.read(b, |d| {
            d.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c) as u64)
                .collect()
        })?;
        let mut empty = true;
        for (i, &c) in ptrs.iter().enumerate() {
            if c == 0 {
                continue;
            }
            let start = base + i as u64 * span;
            let gone = if start + span <= keep {
                false
            } else if depth == 1 {
                start >= keep
            } else {
                self.trim_tree(st, node, c, depth - 1, start, keep)?
            };
            if gone {
                self.free_block(st, c)?;
                node.add_sectors(-((self.bs / 512) as i64));
                self.buf.modify(b, |d| put32(d, 4 * i, 0))?;
            } else {
                empty = false;
            }
        }
        Ok(empty)
    }

    // --- Directories ---

    /// Calls `f(block, offset, inode, name, type)` on each entry until it returns `Some`.
    fn scan<R>(
        &self,
        st: &mut State,
        ino: u64,
        node: &mut Ino,
        mut f: impl FnMut(u64, usize, u64, &[u8], u8) -> Option<R>,
    ) -> Result<Option<R>, usize> {
        let filetype = self.filetype;
        for i in 0..node.size() / self.bs {
            let b = self.bmap(st, ino, node, i, false)?;
            if b == 0 {
                continue;
            }
            let found = self.buf.read(b, |d| {
                let mut off = 0;
                while off + 8 <= d.len() {
                    let (e, rec) = (get32(d, off), get16(d, off + 4) as usize);
                    let len = if filetype {
                        d[off + 6] as usize
                    } else {
                        get16(d, off + 6) as usize
                    };
                    if rec < 8 || rec % 4 != 0 || off + rec > d.len() || 8 + len > rec {
                        return Err(EUCLEAN);
                    }
                    if e != 0
                        && let Some(r) = f(
                            b,
                            off,
                            e,
                            &d[off + 8..off + 8 + len],
                            if filetype { d[off + 7] } else { 0 },
                        )
                    {
                        return Ok(Some(r));
                    }
                    off += rec;
                }
                Ok(None)
            })??;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    fn find(&self, st: &mut State, dir: u64, name: &str) -> Result<u64, usize> {
        let mut node = self.get(st, dir)?;
        if node.kind() != S_IFDIR {
            return Err(crate::syscall::errno::ENOTDIR);
        }
        self.scan(st, dir, &mut node, |_, _, e, n, _| {
            (n == name.as_bytes()).then_some(e)
        })?
        .ok_or(ENOENT)
    }

    /// Adds entry `name` for inode `ino` of type `kind` to directory `node`.
    fn add_entry(
        &self,
        st: &mut State,
        dir: u64,
        node: &mut Ino,
        name: &str,
        ino: u64,
        kind: u32,
    ) -> Result<(), usize> {
        if name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        let need = (8 + name.len()).next_multiple_of(4);
        let ftype = if self.filetype { file_type(kind) } else { 0 };
        let write = |d: &mut [u8], off: usize, rec: usize| {
            put32(d, off, ino);
            put16(d, off + 4, rec as u64);
            d[off + 6] = name.len() as u8;
            d[off + 7] = ftype;
            d[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
        };
        let filetype = self.filetype;
        let blocks = node.size() / self.bs;
        let mut done = false;
        for i in 0..blocks {
            let b = self.bmap(st, dir, node, i, false)?;
            if b == 0 {
                continue;
            }
            done = self.buf.modify(b, |d| {
                let mut off = 0;
                while off + 8 <= d.len() {
                    let (e, rec) = (get32(d, off), get16(d, off + 4) as usize);
                    if rec < 8 || off + rec > d.len() {
                        return false;
                    }
                    let len = if filetype {
                        d[off + 6] as usize
                    } else {
                        get16(d, off + 6) as usize
                    };
                    let used = if e == 0 {
                        0
                    } else {
                        (8 + len).next_multiple_of(4)
                    };
                    if rec - used >= need {
                        if used > 0 {
                            put16(d, off + 4, used as u64);
                        }
                        write(d, off + used, rec - used);
                        return true;
                    }
                    off += rec;
                }
                false
            })?;
            if done {
                break;
            }
        }
        if !done {
            let b = self.bmap(st, dir, node, blocks, true)?;
            self.buf.zero(b);
            self.buf.modify(b, |d| write(d, 0, d.len()))?;
            node.set_size((blocks + 1) * self.bs);
        }
        // A changed directory is no longer in hashed-index order: make it a plain one.
        node.set_flags(node.flags() & !INDEX_FL);
        let t = now_ns();
        node.set_time(I_MTIME, 0x88, t);
        node.set_time(I_CTIME, 0x84, t);
        Ok(())
    }

    /// Removes entry `name` from directory `node`; returns the inode it named.
    fn remove_entry(
        &self,
        st: &mut State,
        dir: u64,
        node: &mut Ino,
        name: &str,
    ) -> Result<u64, usize> {
        let (b, off, ino) = self
            .scan(st, dir, node, |b, off, e, n, _| {
                (n == name.as_bytes()).then_some((b, off, e))
            })?
            .ok_or(ENOENT)?;
        self.buf.modify(b, |d| {
            // Merge into the previous entry in the block, or blank it if it is the first.
            let mut prev = None;
            let mut at = 0;
            while at < off {
                prev = Some(at);
                at += get16(d, at + 4) as usize;
            }
            match prev {
                Some(p) => {
                    let rec = get16(d, p + 4) + get16(d, off + 4);
                    put16(d, p + 4, rec);
                }
                None => put32(d, off, 0),
            }
        })?;
        node.set_flags(node.flags() & !INDEX_FL);
        let t = now_ns();
        node.set_time(I_MTIME, 0x88, t);
        node.set_time(I_CTIME, 0x84, t);
        Ok(ino)
    }

    /// Frees inode `ino` and its blocks (its last link is gone and nothing uses it).
    fn destroy(&self, st: &mut State, ino: u64, mut node: Ino) -> Result<(), usize> {
        let dir = node.kind() == S_IFDIR;
        if !node.is_fast_symlink(self.bs) {
            self.trim(st, &mut node, 0)?;
        }
        let acl = node.acl();
        if acl != 0 {
            // Shared extended attribute block: free it with its last user.
            let refs = self.buf.modify(acl, |d| {
                let r = get32(d, 4).saturating_sub(1);
                put32(d, 4, r);
                r
            })?;
            if refs == 0 {
                self.free_block(st, acl)?;
            }
            put32(&mut node.0, 0x68, 0);
            put16(&mut node.0, 0x76, 0);
        }
        node.set_size(0);
        node.0[0x1C..0x20].fill(0);
        put16(&mut node.0, 0x74, 0);
        node.0[I_BLOCK..I_BLOCK + 60].fill(0);
        put32(&mut node.0, I_DTIME, now_ns() / 1_000_000_000);
        self.put(st, ino, &node)?;
        self.free_inode(st, ino, dir)
    }

    /// Copies the group counts into the descriptor table and the totals into the
    /// superblock buffer.
    fn write_super(&self, st: &mut State) -> Result<(), usize> {
        let gdt = self.first_data_block + 1;
        let wide = self.desc_size >= 64;
        for (g, grp) in st.groups.iter().enumerate() {
            let at = g as u64 * self.desc_size as u64;
            let off = (at % self.bs) as usize;
            self.buf.modify(gdt + at / self.bs, |d| {
                let d = &mut d[off..];
                put16(d, 12, grp.free_blocks);
                put16(d, 14, grp.free_inodes);
                put16(d, 16, grp.used_dirs);
                if wide {
                    put16(d, 0x2C, grp.free_blocks >> 16);
                    put16(d, 0x2E, grp.free_inodes >> 16);
                    put16(d, 0x30, grp.used_dirs >> 16);
                }
            })?;
        }
        let free_blocks: u64 = st.groups.iter().map(|g| g.free_blocks).sum();
        let free_inodes: u64 = st.groups.iter().map(|g| g.free_inodes).sum();
        put32(&mut st.sb, SB_FREE_BLOCKS, free_blocks);
        if wide {
            put32(&mut st.sb, SB_FREE_BLOCKS_HI, free_blocks >> 32);
        }
        put32(&mut st.sb, SB_FREE_INODES, free_inodes);
        put32(&mut st.sb, SB_WTIME, now_ns() / 1_000_000_000);
        let sb = st.sb.clone();
        let (block, off) = (1024 / self.bs, (1024 % self.bs) as usize);
        self.buf
            .modify(block, |d| d[off..off + 1024].copy_from_slice(&sb))
    }

    /// Blocks of a page: (offset in the page, logical block, offset in it, length).
    fn page_parts(&self, index: u64) -> impl Iterator<Item = (usize, u64, u64, usize)> + '_ {
        let chunk = self.bs.min(PAGE);
        (0..PAGE / chunk).map(move |k| {
            let at = index * PAGE + k * chunk;
            (
                (k * chunk) as usize,
                at / self.bs,
                at % self.bs,
                chunk as usize,
            )
        })
    }
}

fn file_type(kind: u32) -> u8 {
    match kind {
        S_IFREG => 1,
        S_IFDIR => 2,
        S_IFLNK => 7,
        0o020000 => 3,
        0o060000 => 4,
        0o010000 => 5,
        0o140000 => 6,
        _ => 0,
    }
}

fn type_mode(t: u8) -> u32 {
    match t {
        1 => S_IFREG,
        2 => S_IFDIR,
        3 => 0o020000,
        4 => 0o060000,
        5 => 0o010000,
        6 => 0o140000,
        7 => S_IFLNK,
        _ => 0,
    }
}

impl FileSystem for Ext2 {
    fn root(&self) -> u64 {
        ROOT
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn stat(&self, ino: u64) -> Result<(Meta, u64), usize> {
        let st = self.state.lock();
        let n = self.get(&st, ino)?;
        let b = &n.0;
        let meta = Meta {
            mode: n.mode(),
            uid: (get16(b, 2) | get16(b, 0x78) << 16) as u32,
            gid: (get16(b, 0x18) | get16(b, 0x7A) << 16) as u32,
            nlink: n.links(),
            rdev: (0, 0),
            atime: n.time(I_ATIME, 0x8C),
            mtime: n.time(I_MTIME, 0x88),
            ctime: n.time(I_CTIME, 0x84),
        };
        Ok((meta, n.size()))
    }

    fn set_meta(&self, ino: u64, meta: &Meta) -> Result<(), usize> {
        let st = self.state.lock();
        let mut n = self.get(&st, ino)?;
        let mode = n.kind() | meta.mode & 0o7777;
        let b = &mut n.0;
        put16(b, 0, mode as u64);
        put16(b, 2, meta.uid as u64);
        put16(b, 0x78, (meta.uid >> 16) as u64);
        put16(b, 0x18, meta.gid as u64);
        put16(b, 0x7A, (meta.gid >> 16) as u64);
        n.set_time(I_ATIME, 0x8C, meta.atime);
        n.set_time(I_MTIME, 0x88, meta.mtime);
        n.set_time(I_CTIME, 0x84, meta.ctime);
        self.put(&st, ino, &n)
    }

    fn lookup(&self, dir: u64, name: &str) -> Result<u64, usize> {
        let mut st = self.state.lock();
        self.find(&mut st, dir, name)
    }

    fn list(&self, dir: u64) -> Result<Vec<(String, u64, u32)>, usize> {
        let mut st = self.state.lock();
        let mut node = self.get(&st, dir)?;
        let mut out = Vec::new();
        self.scan::<()>(&mut st, dir, &mut node, |_, _, e, name, t| {
            if name != b"." && name != b".." {
                out.push((String::from_utf8_lossy(name).into_owned(), e, type_mode(t)));
            }
            None
        })?;
        if !self.filetype {
            for entry in &mut out {
                entry.2 = self.get(&st, entry.1)?.kind();
            }
        }
        Ok(out)
    }

    fn create(&self, dir: u64, name: &str, mode: u32, target: &str) -> Result<u64, usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut parent = self.get(st, dir)?;
        let kind = mode & S_IFMT;
        if kind == S_IFDIR && parent.links() >= 65000 {
            return Err(EMLINK);
        }
        if kind == S_IFLNK && target.len() as u64 >= self.bs {
            return Err(ENAMETOOLONG);
        }
        let ino = self.alloc_inode(st, kind == S_IFDIR, self.group_of(dir))?;
        let mut node = Ino(vec![0; self.inode_size]);
        put16(&mut node.0, 0, mode as u64);
        node.set_links(if kind == S_IFDIR { 2 } else { 1 });
        if self.inode_size > 128 {
            put16(&mut node.0, I_EXTRA_ISIZE, 32);
        }
        let t = now_ns();
        for (at, extra) in [(I_ATIME, 0x8C), (I_MTIME, 0x88), (I_CTIME, 0x84)] {
            node.set_time(at, extra, t);
        }
        let made = (|| {
            match kind {
                S_IFDIR => {
                    let b = self.bmap(st, ino, &mut node, 0, true)?;
                    self.buf.zero(b);
                    let bs = self.bs as usize;
                    let ft = if self.filetype { 2 } else { 0 };
                    self.buf.modify(b, |d| {
                        put32(d, 0, ino);
                        put16(d, 4, 12);
                        d[6] = 1;
                        d[7] = ft;
                        d[8] = b'.';
                        put32(d, 12, dir);
                        put16(d, 16, bs as u64 - 12);
                        d[18] = 2;
                        d[19] = ft;
                        d[20..22].copy_from_slice(b"..");
                    })?;
                    node.set_size(self.bs);
                }
                S_IFLNK if target.len() < 60 => {
                    node.0[I_BLOCK..I_BLOCK + target.len()].copy_from_slice(target.as_bytes());
                    node.set_size(target.len() as u64);
                }
                S_IFLNK => {
                    let b = self.bmap(st, ino, &mut node, 0, true)?;
                    self.buf.zero(b);
                    self.buf
                        .modify(b, |d| d[..target.len()].copy_from_slice(target.as_bytes()))?;
                    node.set_size(target.len() as u64);
                }
                _ => {}
            }
            self.put(st, ino, &node)?;
            self.add_entry(st, dir, &mut parent, name, ino, kind)
        })();
        if let Err(e) = made {
            node.set_links(0);
            let _ = self.destroy(st, ino, node);
            return Err(e);
        }
        if kind == S_IFDIR {
            parent.set_links(parent.links() + 1);
        }
        self.put(st, dir, &parent)?;
        Ok(ino)
    }

    fn link(&self, dir: u64, name: &str, ino: u64) -> Result<(), usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut node = self.get(st, ino)?;
        if node.links() >= 65000 {
            return Err(EMLINK);
        }
        let mut parent = self.get(st, dir)?;
        self.add_entry(st, dir, &mut parent, name, ino, node.kind())?;
        self.put(st, dir, &parent)?;
        node.set_links(node.links() + 1);
        node.set_time(I_CTIME, 0x84, now_ns());
        self.put(st, ino, &node)
    }

    fn unlink(&self, dir: u64, name: &str, ino: u64) -> Result<(), usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut parent = self.get(st, dir)?;
        self.remove_entry(st, dir, &mut parent, name)?;
        let mut node = self.get(st, ino)?;
        if node.kind() == S_IFDIR {
            node.set_links(0);
            parent.set_links(parent.links().saturating_sub(1));
        } else {
            node.set_links(node.links().saturating_sub(1));
        }
        node.set_time(I_CTIME, 0x84, now_ns());
        self.put(st, dir, &parent)?;
        self.put(st, ino, &node)
    }

    fn rename(&self, src: u64, from: &str, dst: u64, to: &str) -> Result<(), usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut sdir = self.get(st, src)?;
        let ino = self.remove_entry(st, src, &mut sdir, from)?;
        let mut node = self.get(st, ino)?;
        if src == dst {
            self.add_entry(st, src, &mut sdir, to, ino, node.kind())?;
            self.put(st, src, &sdir)?;
        } else {
            let mut ddir = self.get(st, dst)?;
            self.add_entry(st, dst, &mut ddir, to, ino, node.kind())?;
            if node.kind() == S_IFDIR {
                // Its ".." now names the new parent.
                let b = self.bmap(st, ino, &mut node, 0, false)?;
                self.buf.modify(b, |d| {
                    let second = get16(d, 4) as usize;
                    put32(d, second, dst);
                })?;
                sdir.set_links(sdir.links().saturating_sub(1));
                ddir.set_links(ddir.links() + 1);
            }
            self.put(st, src, &sdir)?;
            self.put(st, dst, &ddir)?;
        }
        node.set_time(I_CTIME, 0x84, now_ns());
        self.put(st, ino, &node)
    }

    fn read_link(&self, ino: u64) -> Result<String, usize> {
        let mut st = self.state.lock();
        let mut node = self.get(&st, ino)?;
        let size = node.size() as usize;
        let bytes = if node.is_fast_symlink(self.bs) {
            node.0[I_BLOCK..I_BLOCK + size.min(60)].to_vec()
        } else {
            let b = self.bmap(&mut st, ino, &mut node, 0, false)?;
            if b == 0 || size > self.bs as usize {
                return Err(EUCLEAN);
            }
            self.buf.read(b, |d| d[..size].to_vec())?
        };
        String::from_utf8(bytes).map_err(|_| EINVAL)
    }

    fn read_page(&self, ino: u64, index: u64, buf: &mut [u8]) -> Result<(), usize> {
        // Map the blocks under the lock; read them without it.
        let (parts, size) = {
            let mut st = self.state.lock();
            let mut node = self.get(&st, ino)?;
            let size = node.size();
            let mut parts = Vec::new();
            for (at, lb, off, len) in self.page_parts(index) {
                if index * PAGE + at as u64 >= size {
                    break;
                }
                parts.push((at, self.bmap(&mut st, ino, &mut node, lb, false)?, off, len));
            }
            (parts, size)
        };
        buf.fill(0);
        for (at, b, off, len) in parts {
            if b != 0 {
                self.buf
                    .disk
                    .read(b * self.bs + off, &mut buf[at..at + len])?;
            }
        }
        let valid = size.saturating_sub(index * PAGE).min(PAGE) as usize;
        buf[valid..].fill(0);
        Ok(())
    }

    fn write_page(&self, ino: u64, index: u64, buf: &[u8]) -> Result<(), usize> {
        let parts = {
            let mut st = self.state.lock();
            let mut node = self.get(&st, ino)?;
            let size = node.size();
            let mut parts = Vec::new();
            for (at, lb, off, len) in self.page_parts(index) {
                if index * PAGE + at as u64 >= size {
                    break;
                }
                parts.push((at, self.bmap(&mut st, ino, &mut node, lb, true)?, off, len));
            }
            self.put(&st, ino, &node)?;
            parts
        };
        for (at, b, off, len) in parts {
            self.buf.disk.write(b * self.bs + off, &buf[at..at + len])?;
        }
        Ok(())
    }

    fn set_size(&self, ino: u64, size: u64) -> Result<(), usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut node = self.get(st, ino)?;
        if size < node.size() {
            self.trim(st, &mut node, size.div_ceil(self.bs))?;
            // Zero the rest of the last block, so growing the file again reads zeros.
            let tail = size % self.bs;
            if tail != 0 {
                let b = self.bmap(st, ino, &mut node, size / self.bs, false)?;
                if b != 0 {
                    let zeros = vec![0; (self.bs - tail) as usize];
                    self.buf.disk.write(b * self.bs + tail, &zeros)?;
                }
            }
        }
        if size >= 1 << 31 && get32(&st.sb, SB_RO_COMPAT) as u32 & RO_LARGE_FILE == 0 {
            let ro = get32(&st.sb, SB_RO_COMPAT);
            put32(&mut st.sb, SB_RO_COMPAT, ro | RO_LARGE_FILE as u64);
        }
        node.set_size(size);
        self.put(st, ino, &node)
    }

    fn evict(&self, ino: u64) {
        if self.read_only {
            return;
        }
        let mut st = self.state.lock();
        if let Ok(node) = self.get(&st, ino)
            && node.links() == 0
            && node.mode() != 0
            && let Err(e) = self.destroy(&mut st, ino, node)
        {
            println!("ext2: freeing inode {ino} failed: errno {e}");
        }
    }

    fn sync(&self) -> Result<(), usize> {
        if self.read_only {
            return Ok(());
        }
        {
            let mut st = self.state.lock();
            self.write_super(&mut st)?;
        }
        self.buf.sync()?;
        self.buf.disk.flush()
    }

    fn unmount(&self) {
        if self.read_only {
            return;
        }
        {
            let mut st = self.state.lock();
            let state = get16(&st.sb, SB_STATE);
            put16(&mut st.sb, SB_STATE, state | STATE_CLEAN as u64);
        }
        if let Err(e) = self.sync() {
            println!("ext2: {}: write-back failed: errno {e}", self.buf.disk.name);
        }
    }

    fn statfs(&self) -> StatFs {
        let st = self.state.lock();
        StatFs {
            magic: MAGIC as u64,
            block_size: self.bs,
            blocks: self.blocks,
            free: st.groups.iter().map(|g| g.free_blocks).sum(),
            files: self.inodes,
            free_files: st.groups.iter().map(|g| g.free_inodes).sum(),
            name_max: 255,
        }
    }
}
