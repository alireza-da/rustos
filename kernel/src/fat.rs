//! FAT32 read-write, with long (VFAT) names, as Linux's vfat mounts it: names are
//! case-insensitive, every file is mode 0755, and there are no symlinks or hard links.
//! FAT has no inodes; inode numbers name directory entries while mounted.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::{Buffers, Disk};
use crate::fs::{FileSystem, Meta, S_IFDIR, S_IFMT, S_IFREG, StatFs, now_ns};
use crate::sync::Lock;
use crate::syscall::errno::{
    EFBIG, EINVAL, EIO, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, EPERM, EUCLEAN,
};

const ROOT: u64 = 1;
const PAGE: u64 = 4096;
const EOC: u32 = 0x0FFF_FFFF;
const MAGIC: u64 = 0x4d44; // MSDOS_SUPER_MAGIC

const ATTR_RO: u8 = 0x01;
const ATTR_VOLUME: u8 = 0x08;
const ATTR_DIR: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;

fn get16(b: &[u8], at: usize) -> u32 {
    u16::from_le_bytes([b[at], b[at + 1]]) as u32
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn put16(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

type Entry = [u8; 32];
/// A directory entry: name, short entry position, all its slots, the short entry.
type Listed = (String, u64, Vec<u64>, Entry);

fn first_cluster(e: &Entry) -> u32 {
    get16(e, 20) << 16 | get16(e, 26)
}

fn set_first_cluster(e: &mut Entry, c: u32) {
    put16(e, 20, c >> 16);
    put16(e, 26, c);
}

/// Whether `disk` holds a FAT32 filesystem.
pub fn probe(disk: &Disk) -> bool {
    let mut b = [0u8; 512];
    disk.read(0, &mut b).is_ok() && bpb(&b).is_some()
}

type Geometry = (u32, u32, u32, u32, u32, u32, u32, u32);

/// Geometry from the boot sector: bytes per sector, sectors per cluster, reserved
/// sectors, FAT count, sectors per FAT, total sectors, root cluster, FSInfo sector.
fn bpb(b: &[u8]) -> Option<Geometry> {
    let bps = get16(b, 11);
    let spc = b[13] as u32;
    let (reserved, fats) = (get16(b, 14), b[16] as u32);
    let fat16 = get16(b, 22);
    let total = match get16(b, 19) {
        0 => get32(b, 32),
        n => n,
    };
    let ok = b[510..512] == [0x55, 0xAA]
        && matches!(bps, 512 | 1024 | 2048 | 4096)
        && spc.is_power_of_two()
        && reserved > 0
        && fats > 0
        && get16(b, 17) == 0 // no fixed root directory: FAT32
        && fat16 == 0
        && get32(b, 36) > 0;
    ok.then(|| {
        (
            bps,
            spc,
            reserved,
            fats,
            get32(b, 36),
            total,
            get32(b, 44),
            get16(b, 48),
        )
    })
}

/// Where a file's entry is.
#[derive(Clone)]
enum Loc {
    Root,
    /// Byte position of its short entry on the disk.
    At(u64),
    /// Unlinked while still open: the entry, kept until the file is let go.
    Orphan(Box<Entry>),
}

struct State {
    nodes: BTreeMap<u64, Loc>,
    by_pos: BTreeMap<u64, u64>,
    next_ino: u64,
    /// FSInfo's free cluster count and search hint (count u32::MAX: unknown).
    free: u32,
    hint: u32,
    /// Last cluster looked up per file (index in its chain, cluster), for sequential I/O.
    cursor: BTreeMap<u64, (u32, u32)>,
}

pub struct Fat {
    buf: Buffers,
    read_only: bool,
    bps: u64,
    cluster: u64,
    fat_start: u64,
    fat_size: u64,
    fats: u64,
    /// Only this FAT is written if mirroring is off.
    active: Option<u64>,
    data_start: u64,
    clusters: u32,
    root_cluster: u32,
    fsinfo: u64,
    state: Lock<State>,
}

pub fn mount(disk: Arc<Disk>, read_only: bool) -> Result<Box<dyn FileSystem>, usize> {
    let mut b = [0u8; 512];
    disk.read(0, &mut b)?;
    let (bps, spc, reserved, fats, fat_size, total, root, fsinfo) = bpb(&b).ok_or(EINVAL)?;
    let flags = get16(&b, 40);
    let data_start = reserved as u64 + fats as u64 * fat_size as u64;
    if total as u64 <= data_start || total as u64 * bps as u64 > disk.size() {
        return Err(EUCLEAN);
    }
    let clusters = ((total as u64 - data_start) / spc as u64) as u32;
    let fs = Fat {
        buf: Buffers::new(disk, bps as usize),
        read_only,
        bps: bps as u64,
        cluster: (bps * spc) as u64,
        fat_start: reserved as u64,
        fat_size: fat_size as u64,
        fats: fats as u64,
        active: (flags & 0x80 != 0).then_some((flags & 0xF) as u64),
        data_start,
        clusters,
        root_cluster: root,
        fsinfo: fsinfo as u64,
        state: Lock::new(State {
            nodes: BTreeMap::from([(ROOT, Loc::Root)]),
            by_pos: BTreeMap::new(),
            next_ino: ROOT + 1,
            free: u32::MAX,
            hint: 2,
            cursor: BTreeMap::new(),
        }),
    };
    if !(2..clusters + 2).contains(&root) {
        return Err(EUCLEAN);
    }
    if (1..reserved).contains(&fsinfo) {
        let info = fs.buf.read(fsinfo as u64, |d| d.to_vec())?;
        if get32(&info, 0) == 0x4161_5252 && get32(&info, 484) == 0x6141_7272 {
            let mut st = fs.state.lock();
            let free = get32(&info, 488);
            st.free = if free <= clusters { free } else { u32::MAX };
            st.hint = get32(&info, 492).clamp(2, clusters + 1);
        }
    }
    Ok(Box::new(fs))
}

impl Fat {
    // --- The FAT ---

    fn fat_get(&self, c: u32) -> Result<u32, usize> {
        let at = self.fat_start * self.bps + c as u64 * 4;
        let (s, off) = (at / self.bps, (at % self.bps) as usize);
        Ok(self.buf.read(s, |d| get32(d, off))? & 0x0FFF_FFFF)
    }

    fn fat_set(&self, c: u32, v: u32) -> Result<(), usize> {
        for i in 0..self.fats {
            if self.active.is_some_and(|a| a != i) {
                continue;
            }
            let at = (self.fat_start + i * self.fat_size) * self.bps + c as u64 * 4;
            let (s, off) = (at / self.bps, (at % self.bps) as usize);
            self.buf.modify(s, |d| {
                let old = get32(d, off);
                put32(d, off, old & 0xF000_0000 | v & 0x0FFF_FFFF);
            })?;
        }
        Ok(())
    }

    fn valid(&self, c: u32) -> bool {
        (2..self.clusters + 2).contains(&c)
    }

    /// The cluster after `c`, or `None` at the end of the chain.
    fn next(&self, c: u32) -> Result<Option<u32>, usize> {
        match self.fat_get(c)? {
            n if n >= 0x0FFF_FFF8 => Ok(None),
            n if self.valid(n) => Ok(Some(n)),
            _ => Err(EUCLEAN),
        }
    }

    /// A free cluster, zeroed if `zero`, marked as the end of a chain and linked after `prev`.
    fn alloc(&self, st: &mut State, prev: Option<u32>, zero: bool) -> Result<u32, usize> {
        let n = self.clusters;
        let start = st.hint.clamp(2, n + 1);
        let mut found = None;
        for i in 0..n {
            let c = 2 + (start - 2 + i) % n;
            if self.fat_get(c)? == 0 {
                found = Some(c);
                break;
            }
        }
        let c = found.ok_or(ENOSPC)?;
        self.fat_set(c, EOC)?;
        if let Some(p) = prev {
            self.fat_set(p, c)?;
        }
        st.hint = if c + 1 < n + 2 { c + 1 } else { 2 };
        if st.free != u32::MAX {
            st.free -= 1;
        }
        if zero {
            let first = self.sector_of(c);
            for s in first..first + self.cluster / self.bps {
                self.buf.zero(s);
            }
        }
        Ok(c)
    }

    /// Frees the chain from cluster `c` on.
    fn free_chain(&self, st: &mut State, mut c: u32) -> Result<(), usize> {
        let mut left = self.clusters;
        while self.valid(c) && left > 0 {
            let next = self.next(c)?;
            self.fat_set(c, 0)?;
            let first = self.sector_of(c);
            for s in first..first + self.cluster / self.bps {
                self.buf.forget(s);
            }
            st.free = st.free.saturating_add(1); // u32::MAX: unknown, stays so
            left -= 1;
            match next {
                Some(n) => c = n,
                None => break,
            }
        }
        Ok(())
    }

    fn sector_of(&self, c: u32) -> u64 {
        self.data_start + (c as u64 - 2) * (self.cluster / self.bps)
    }

    /// Cluster number `index` of the chain starting at `first` (with a per-file cursor).
    fn nth(&self, st: &mut State, ino: u64, first: u32, index: u32) -> Result<Option<u32>, usize> {
        let (mut i, mut c) = match st.cursor.get(&ino) {
            Some(&(i, c)) if i <= index => (i, c),
            _ => (0, first),
        };
        if !self.valid(c) {
            return Ok(None);
        }
        while i < index {
            match self.next(c)? {
                Some(n) => (i, c) = (i + 1, n),
                None => return Ok(None),
            }
        }
        st.cursor.insert(ino, (i, c));
        Ok(Some(c))
    }

    // --- Entries ---

    fn entry(&self, st: &State, ino: u64) -> Result<Entry, usize> {
        match st.nodes.get(&ino).ok_or(ENOENT)? {
            Loc::Root => {
                let mut e = [0u8; 32];
                e[11] = ATTR_DIR;
                set_first_cluster(&mut e, self.root_cluster);
                Ok(e)
            }
            Loc::At(pos) => self.slot(*pos),
            Loc::Orphan(e) => Ok(**e),
        }
    }

    fn set_entry(&self, st: &mut State, ino: u64, e: &Entry) -> Result<(), usize> {
        match st.nodes.get_mut(&ino).ok_or(ENOENT)? {
            Loc::Root => Ok(()),
            Loc::At(pos) => {
                let pos = *pos;
                self.set_slot(pos, e)
            }
            Loc::Orphan(old) => {
                **old = *e;
                Ok(())
            }
        }
    }

    fn slot(&self, pos: u64) -> Result<Entry, usize> {
        let off = (pos % self.bps) as usize;
        self.buf
            .read(pos / self.bps, |d| d[off..off + 32].try_into().unwrap())
    }

    fn set_slot(&self, pos: u64, e: &Entry) -> Result<(), usize> {
        let off = (pos % self.bps) as usize;
        self.buf
            .modify(pos / self.bps, |d| d[off..off + 32].copy_from_slice(e))
    }

    fn ino_at(&self, st: &mut State, pos: u64) -> u64 {
        if let Some(&ino) = st.by_pos.get(&pos) {
            return ino;
        }
        let ino = st.next_ino;
        st.next_ino += 1;
        st.nodes.insert(ino, Loc::At(pos));
        st.by_pos.insert(pos, ino);
        ino
    }

    /// First cluster of directory `ino`.
    fn dir_cluster(&self, st: &State, ino: u64) -> Result<u32, usize> {
        let e = self.entry(st, ino)?;
        if e[11] & ATTR_DIR == 0 {
            return Err(ENOTDIR);
        }
        Ok(first_cluster(&e))
    }

    /// Positions of every 32-byte slot of the directory starting at cluster `first`.
    fn slots(&self, first: u32) -> Result<Vec<u64>, usize> {
        let mut out = Vec::new();
        let mut c = first;
        for _ in 0..self.clusters {
            if !self.valid(c) {
                return Err(EUCLEAN);
            }
            let start = self.sector_of(c) * self.bps;
            out.extend((0..self.cluster / 32).map(|i| start + 32 * i));
            match self.next(c)? {
                Some(n) => c = n,
                None => return Ok(out),
            }
        }
        Err(EUCLEAN) // a loop in the chain
    }

    /// The directory's entries: (long or short name, short entry position, all slots of
    /// the entry, the short entry). Skips the volume label.
    fn list_dir(&self, first: u32) -> Result<Vec<Listed>, usize> {
        let mut out = Vec::new();
        let mut lfn: Vec<u16> = Vec::new();
        let mut lfn_slots: Vec<u64> = Vec::new();
        let mut lfn_sum = None;
        for pos in self.slots(first)? {
            let e = self.slot(pos)?;
            match e[0] {
                0x00 => break,
                0xE5 => {
                    lfn_slots.clear();
                    continue;
                }
                _ => {}
            }
            if e[11] & 0x3F == ATTR_LFN {
                if e[0] & 0x40 != 0 {
                    lfn = vec![0xFFFF; 13 * (e[0] & 0x1F) as usize];
                    lfn_slots.clear();
                    lfn_sum = Some(e[13]);
                }
                let n = (e[0] & 0x1F) as usize;
                if n == 0 || n * 13 > lfn.len() || lfn_sum != Some(e[13]) {
                    lfn_slots.clear();
                    continue;
                }
                let part = &mut lfn[(n - 1) * 13..n * 13];
                for (i, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
                    .iter()
                    .enumerate()
                {
                    part[i] = get16(&e, *at) as u16;
                }
                lfn_slots.push(pos);
                continue;
            }
            if e[11] & ATTR_VOLUME != 0 {
                lfn_slots.clear();
                continue;
            }
            let long = (!lfn_slots.is_empty() && lfn_sum == Some(checksum(&e)))
                .then(|| {
                    let end = lfn
                        .iter()
                        .position(|&c| c == 0 || c == 0xFFFF)
                        .unwrap_or(lfn.len());
                    String::from_utf16(&lfn[..end]).ok()
                })
                .flatten();
            let mut all = if long.is_some() {
                core::mem::take(&mut lfn_slots)
            } else {
                Vec::new()
            };
            lfn_slots.clear();
            all.push(pos);
            out.push((long.unwrap_or_else(|| short_name(&e)), pos, all, e));
        }
        Ok(out)
    }

    fn find(&self, first: u32, name: &str) -> Result<(u64, Vec<u64>, Entry), usize> {
        self.list_dir(first)?
            .into_iter()
            .find(|(n, ..)| n.eq_ignore_ascii_case(name))
            .map(|(_, pos, all, e)| (pos, all, e))
            .ok_or(ENOENT)
    }

    /// Writes entry `e` as `name` into the directory starting at `first`, with long-name
    /// entries if needed; returns the short entry's position.
    fn add_entry(
        &self,
        st: &mut State,
        first: u32,
        name: &str,
        mut e: Entry,
    ) -> Result<u64, usize> {
        let existing = self.list_dir(first)?;
        let (short, case, long) =
            make_short(name, |s| existing.iter().any(|x| x.3[..11] == s[..]))?;
        e[..11].copy_from_slice(&short);
        e[12] = case;
        let units: Vec<u16> = name.encode_utf16().collect();
        let parts = if long { units.len().div_ceil(13) } else { 0 };
        // A run of free slots, growing the directory if there is none.
        let need = parts + 1;
        let mut slots = self.slots(first)?;
        let run = loop {
            let mut run = Vec::new();
            for &pos in &slots {
                let b = self.slot(pos)?[0];
                if b == 0 || b == 0xE5 {
                    run.push(pos);
                    if run.len() == need {
                        break;
                    }
                } else {
                    run.clear();
                }
            }
            if run.len() == need {
                break run;
            }
            let last = self.chain_end(first)?;
            let c = self.alloc(st, Some(last), true)?;
            let start = self.sector_of(c) * self.bps;
            slots.extend((0..self.cluster / 32).map(|i| start + 32 * i));
        };
        let sum = checksum(&e);
        for (k, &pos) in run[..parts].iter().enumerate() {
            let n = parts - k; // highest part first
            let mut l = [0u8; 32];
            l[0] = n as u8 | if k == 0 { 0x40 } else { 0 };
            l[11] = ATTR_LFN;
            l[13] = sum;
            for (i, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
                .iter()
                .enumerate()
            {
                let u = match (n - 1) * 13 + i {
                    j if j < units.len() => units[j],
                    j if j == units.len() => 0,
                    _ => 0xFFFF,
                };
                put16(&mut l, *at, u as u32);
            }
            self.set_slot(pos, &l)?;
        }
        let pos = run[parts];
        self.set_slot(pos, &e)?;
        Ok(pos)
    }

    fn chain_end(&self, mut c: u32) -> Result<u32, usize> {
        for _ in 0..self.clusters {
            match self.next(c)? {
                Some(n) => c = n,
                None => return Ok(c),
            }
        }
        Err(EUCLEAN)
    }

    fn remove_slots(&self, slots: &[u64]) -> Result<(), usize> {
        for &pos in slots {
            let off = (pos % self.bps) as usize;
            self.buf.modify(pos / self.bps, |d| d[off] = 0xE5)?;
        }
        Ok(())
    }

    /// Inode number of the directory starting at cluster `c`.
    fn dir_ino(&self, st: &mut State, c: u32) -> Result<u64, usize> {
        if c == 0 || c == self.root_cluster {
            return Ok(ROOT);
        }
        // Its parent is named by its ".." entry; find its entry there.
        let up = first_cluster(&self.find(c, "..")?.2);
        let parent = if up == 0 { self.root_cluster } else { up };
        let pos = self
            .list_dir(parent)?
            .into_iter()
            .find(|x| {
                x.3[11] & ATTR_DIR != 0 && first_cluster(&x.3) == c && x.0 != "." && x.0 != ".."
            })
            .ok_or(EUCLEAN)?
            .1;
        Ok(self.ino_at(st, pos))
    }

    fn page_parts(&self, index: u64) -> impl Iterator<Item = (usize, u64, u64, usize)> + '_ {
        let chunk = self.cluster.min(PAGE);
        (0..PAGE / chunk).map(move |k| {
            let at = index * PAGE + k * chunk;
            (
                (k * chunk) as usize,
                at / self.cluster,
                at % self.cluster,
                chunk as usize,
            )
        })
    }

    /// Clusters of file `ino` to hold `size` bytes: allocates (zeroed) or frees the
    /// difference.
    fn resize(&self, st: &mut State, ino: u64, e: &mut Entry, size: u64) -> Result<(), usize> {
        let want = size.div_ceil(self.cluster) as u32;
        let first = first_cluster(e);
        st.cursor.remove(&ino);
        if want == 0 {
            if self.valid(first) {
                self.free_chain(st, first)?;
            }
            set_first_cluster(e, 0);
            return Ok(());
        }
        let mut have = 0;
        let mut last = None;
        let mut c = first;
        while self.valid(c) && have < want {
            have += 1;
            last = Some(c);
            c = self.next(c)?.unwrap_or_default();
        }
        if have == want {
            if self.valid(c) {
                self.fat_set(last.unwrap(), EOC)?;
                self.free_chain(st, c)?; // the rest
            }
            return Ok(());
        }
        // Grow: new clusters are zeroed on the disk, as FAT files have no holes.
        let zeros = vec![0u8; self.cluster as usize];
        while have < want {
            let n = self.alloc(st, last, false)?;
            self.buf.disk.write(self.sector_of(n) * self.bps, &zeros)?;
            if last.is_none() {
                set_first_cluster(e, n);
            }
            last = Some(n);
            have += 1;
        }
        Ok(())
    }
}

fn checksum(e: &Entry) -> u8 {
    e[..11]
        .iter()
        .fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

/// A short entry's name as Linux shows it ("README.TXT", or lowercase by the NT flags).
fn short_name(e: &Entry) -> String {
    let lower = |s: &[u8], on: bool| -> String {
        let s = core::str::from_utf8(s).unwrap_or("_").trim_end();
        if on { s.to_ascii_lowercase() } else { s.into() }
    };
    let mut base = e[..8].to_vec();
    if base[0] == 0x05 {
        base[0] = 0xE5;
    }
    let base = lower(&base, e[12] & 0x08 != 0);
    let ext = lower(&e[8..11], e[12] & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        alloc::format!("{base}.{ext}")
    }
}

/// The 8.3 name for `name`, its lowercase flags, and whether it needs long-name entries.
/// `taken` says whether a short name is in use already.
fn make_short(
    name: &str,
    taken: impl Fn(&[u8; 11]) -> bool,
) -> Result<([u8; 11], u8, bool), usize> {
    if name.encode_utf16().count() > 255 {
        return Err(ENAMETOOLONG);
    }
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c))
    {
        return Err(EINVAL);
    }
    if name == "." || name == ".." {
        let mut s = [b' '; 11];
        s[..name.len()].copy_from_slice(name.as_bytes());
        return Ok((s, 0, false));
    }
    let special = "!#$%&'()-@^_`{}~";
    let ok = |c: char| c.is_ascii_alphanumeric() || special.contains(c);
    let (base, ext) = match name.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (name, ""),
    };
    // Fits 8.3 as is: all one case in each part.
    let fits = (1..=8).contains(&base.len())
        && ext.len() <= 3
        && base.chars().chain(ext.chars()).all(ok)
        && !(name.ends_with('.'));
    let one_case = |s: &str| {
        !s.chars().any(|c| c.is_ascii_lowercase()) || !s.chars().any(|c| c.is_ascii_uppercase())
    };
    if fits && one_case(base) && one_case(ext) {
        let mut s = [b' '; 11];
        s[..base.len()].copy_from_slice(base.to_ascii_uppercase().as_bytes());
        s[8..8 + ext.len()].copy_from_slice(ext.to_ascii_uppercase().as_bytes());
        let lower = |p: &str| p.chars().any(|c| c.is_ascii_lowercase());
        let case = if lower(base) { 0x08 } else { 0 } | if lower(ext) { 0x10 } else { 0 };
        if !taken(&s) {
            return Ok((s, case, false));
        }
    }
    // A generated alias, BASENA~N.EXT, plus the long name.
    let clean = |s: &str, n: usize| -> Vec<u8> {
        s.chars()
            .filter(|&c| c != ' ' && c != '.')
            .map(|c| {
                if ok(c) {
                    c.to_ascii_uppercase() as u8
                } else {
                    b'_'
                }
            })
            .take(n)
            .collect()
    };
    let (b, e) = (clean(base, 6), clean(ext, 3));
    for n in 1..1_000_000u32 {
        let tail = alloc::format!("~{n}");
        let keep = b.len().min(8 - tail.len());
        let mut s = [b' '; 11];
        s[..keep].copy_from_slice(&b[..keep]);
        s[keep..keep + tail.len()].copy_from_slice(tail.as_bytes());
        s[8..8 + e.len()].copy_from_slice(&e);
        if !taken(&s) {
            return Ok((s, 0, true));
        }
    }
    Err(ENOSPC)
}

// --- DOS times (treated as UTC) ---

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn from_dos(date: u32, time: u32) -> u64 {
    if date == 0 {
        return 0;
    }
    let (y, m, d) = (
        1980 + (date >> 9) as i64,
        ((date >> 5) & 15) as i64,
        (date & 31) as i64,
    );
    let days = days_from_civil(y, m.clamp(1, 12), d.clamp(1, 31));
    let secs = days * 86400
        + (time >> 11) as i64 * 3600
        + ((time >> 5) & 63) as i64 * 60
        + (time & 31) as i64 * 2;
    secs.max(0) as u64 * 1_000_000_000
}

fn to_dos(ns: u64) -> (u32, u32) {
    let secs = (ns / 1_000_000_000) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil_from_days
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    if y < 1980 {
        return (0x21, 0); // 1980-01-01
    }
    let date = ((y - 1980).min(127) << 9 | m << 5 | d) as u32;
    let time = ((rem / 3600) << 11 | (rem % 3600 / 60) << 5 | ((rem % 60) / 2)) as u32;
    (date, time)
}

fn stamp(e: &mut Entry, ns: u64, create: bool) {
    let (date, time) = to_dos(ns);
    put16(e, 22, time);
    put16(e, 24, date);
    put16(e, 18, date);
    if create {
        e[13] = 0;
        put16(e, 14, time);
        put16(e, 16, date);
    }
}

impl FileSystem for Fat {
    fn root(&self) -> u64 {
        ROOT
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn stat(&self, ino: u64) -> Result<(Meta, u64), usize> {
        let st = self.state.lock();
        let e = self.entry(&st, ino)?;
        let dir = e[11] & ATTR_DIR != 0;
        let write = if e[11] & ATTR_RO != 0 { 0 } else { 0o200 };
        let mode = if dir {
            S_IFDIR | 0o555 | write
        } else {
            S_IFREG | 0o555 | write
        };
        let mtime = from_dos(get16(&e, 24), get16(&e, 22));
        let meta = Meta {
            mode,
            nlink: if dir { 2 } else { 1 },
            atime: from_dos(get16(&e, 18), 0),
            mtime,
            ctime: mtime,
            ..Meta::default()
        };
        Ok((meta, if dir { 0 } else { get32(&e, 28) as u64 }))
    }

    fn set_meta(&self, ino: u64, meta: &Meta) -> Result<(), usize> {
        let mut st = self.state.lock();
        let mut e = self.entry(&st, ino)?;
        // Like Linux's vfat: only the write permission (the read-only attribute) changes.
        if meta.mode & 0o222 == 0 {
            e[11] |= ATTR_RO;
        } else {
            e[11] &= !ATTR_RO;
        }
        let (date, time) = to_dos(meta.mtime);
        put16(&mut e, 22, time);
        put16(&mut e, 24, date);
        put16(&mut e, 18, to_dos(meta.atime).0);
        self.set_entry(&mut st, ino, &e)
    }

    fn lookup(&self, dir: u64, name: &str) -> Result<u64, usize> {
        let mut st = self.state.lock();
        let first = self.dir_cluster(&st, dir)?;
        match name {
            "." => return Ok(dir),
            ".." if dir == ROOT => return Ok(ROOT),
            ".." => {
                let up = first_cluster(&self.find(first, "..")?.2);
                return self.dir_ino(&mut st, up);
            }
            _ => {}
        }
        let (pos, ..) = self.find(first, name)?;
        Ok(self.ino_at(&mut st, pos))
    }

    fn list(&self, dir: u64) -> Result<Vec<(String, u64, u32)>, usize> {
        let mut st = self.state.lock();
        let first = self.dir_cluster(&st, dir)?;
        let mut out = Vec::new();
        for (name, pos, _, e) in self.list_dir(first)? {
            if name == "." || name == ".." {
                continue;
            }
            let mode = if e[11] & ATTR_DIR != 0 {
                S_IFDIR
            } else {
                S_IFREG
            };
            out.push((name, self.ino_at(&mut st, pos), mode));
        }
        Ok(out)
    }

    fn create(&self, dir: u64, name: &str, mode: u32, _target: &str) -> Result<u64, usize> {
        let kind = mode & S_IFMT;
        if kind != S_IFREG && kind != S_IFDIR {
            return Err(EPERM); // no symlinks or device files on FAT
        }
        let mut st = self.state.lock();
        let st = &mut *st;
        let parent = self.dir_cluster(st, dir)?;
        let mut e = [0u8; 32];
        e[11] = if kind == S_IFDIR {
            ATTR_DIR
        } else {
            ATTR_ARCHIVE
        };
        stamp(&mut e, now_ns(), true);
        if kind == S_IFDIR {
            // A cluster with "." and ".." (cluster 0 when the parent is the root).
            let c = self.alloc(st, None, true)?;
            set_first_cluster(&mut e, c);
            let mut dot = e;
            dot[..11].copy_from_slice(b".          ");
            let mut dotdot = e;
            dotdot[..11].copy_from_slice(b"..         ");
            set_first_cluster(&mut dotdot, if dir == ROOT { 0 } else { parent });
            let at = self.sector_of(c) * self.bps;
            self.set_slot(at, &dot)?;
            self.set_slot(at + 32, &dotdot)?;
        }
        match self.add_entry(st, parent, name, e) {
            Ok(pos) => Ok(self.ino_at(st, pos)),
            Err(err) => {
                if kind == S_IFDIR {
                    let _ = self.free_chain(st, first_cluster(&e));
                }
                Err(err)
            }
        }
    }

    fn link(&self, _dir: u64, _name: &str, _ino: u64) -> Result<(), usize> {
        Err(EPERM)
    }

    fn unlink(&self, dir: u64, name: &str, ino: u64) -> Result<(), usize> {
        let mut st = self.state.lock();
        let first = self.dir_cluster(&st, dir)?;
        let (pos, slots, e) = self.find(first, name)?;
        self.remove_slots(&slots)?;
        // The data stays until the file is let go (evict), as it may still be open.
        st.by_pos.remove(&pos);
        st.nodes.insert(ino, Loc::Orphan(Box::new(e)));
        Ok(())
    }

    fn rename(&self, src: u64, from: &str, dst: u64, to: &str) -> Result<(), usize> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let (sdir, ddir) = (self.dir_cluster(st, src)?, self.dir_cluster(st, dst)?);
        let (pos, slots, e) = self.find(sdir, from)?;
        let ino = self.ino_at(st, pos);
        self.remove_slots(&slots)?;
        let new = self.add_entry(st, ddir, to, e)?;
        st.by_pos.remove(&pos);
        st.by_pos.insert(new, ino);
        st.nodes.insert(ino, Loc::At(new));
        if e[11] & ATTR_DIR != 0 && src != dst {
            // Its ".." now names the new parent.
            let c = first_cluster(&e);
            let (dd, _, mut dotdot) = self.find(c, "..")?;
            set_first_cluster(&mut dotdot, if dst == ROOT { 0 } else { ddir });
            self.set_slot(dd, &dotdot)?;
        }
        Ok(())
    }

    fn read_link(&self, _ino: u64) -> Result<String, usize> {
        Err(EINVAL)
    }

    fn read_page(&self, ino: u64, index: u64, buf: &mut [u8]) -> Result<(), usize> {
        let (parts, size) = {
            let mut st = self.state.lock();
            let e = self.entry(&st, ino)?;
            let (first, size) = (first_cluster(&e), get32(&e, 28) as u64);
            let mut parts = Vec::new();
            for (at, n, off, len) in self.page_parts(index) {
                if index * PAGE + at as u64 >= size {
                    break;
                }
                let c = self.nth(&mut st, ino, first, n as u32)?.ok_or(EIO)?;
                parts.push((at, c, off, len));
            }
            (parts, size)
        };
        buf.fill(0);
        for (at, c, off, len) in parts {
            self.buf
                .disk
                .read(self.sector_of(c) * self.bps + off, &mut buf[at..at + len])?;
        }
        let valid = size.saturating_sub(index * PAGE).min(PAGE) as usize;
        buf[valid..].fill(0);
        Ok(())
    }

    fn write_page(&self, ino: u64, index: u64, buf: &[u8]) -> Result<(), usize> {
        let parts = {
            let mut st = self.state.lock();
            let e = self.entry(&st, ino)?;
            let (first, size) = (first_cluster(&e), get32(&e, 28) as u64);
            let mut parts = Vec::new();
            for (at, n, off, len) in self.page_parts(index) {
                if index * PAGE + at as u64 >= size {
                    break;
                }
                // set_size allocated the clusters for the whole size.
                let c = self.nth(&mut st, ino, first, n as u32)?.ok_or(EUCLEAN)?;
                parts.push((at, c, off, len));
            }
            parts
        };
        for (at, c, off, len) in parts {
            self.buf
                .disk
                .write(self.sector_of(c) * self.bps + off, &buf[at..at + len])?;
        }
        Ok(())
    }

    fn set_size(&self, ino: u64, size: u64) -> Result<(), usize> {
        if size > u32::MAX as u64 {
            return Err(EFBIG);
        }
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut e = self.entry(st, ino)?;
        if e[11] & ATTR_DIR != 0 {
            return Err(EINVAL);
        }
        self.resize(st, ino, &mut e, size)?;
        put32(&mut e, 28, size as u32);
        stamp(&mut e, now_ns(), false);
        self.set_entry(st, ino, &e)
    }

    fn evict(&self, ino: u64) {
        let mut st = self.state.lock();
        st.cursor.remove(&ino);
        if let Some(Loc::Orphan(e)) = st.nodes.get(&ino).cloned() {
            st.nodes.remove(&ino);
            let first = first_cluster(&e);
            if !self.read_only
                && self.valid(first)
                && let Err(err) = self.free_chain(&mut st, first)
            {
                println!("fat: freeing a deleted file failed: errno {err}");
            }
        }
    }

    fn sync(&self) -> Result<(), usize> {
        if self.read_only {
            return Ok(());
        }
        {
            let st = self.state.lock();
            if st.free != u32::MAX && (1..self.fat_start).contains(&self.fsinfo) {
                let (free, hint) = (st.free, st.hint);
                self.buf.modify(self.fsinfo, |d| {
                    put32(d, 488, free);
                    put32(d, 492, hint);
                })?;
            }
        }
        self.buf.sync()?;
        self.buf.disk.flush()
    }

    fn statfs(&self) -> StatFs {
        let st = self.state.lock();
        let free = match st.free {
            u32::MAX => (2..self.clusters + 2)
                .filter(|&c| self.fat_get(c) == Ok(0))
                .count() as u64,
            n => n as u64,
        };
        StatFs {
            magic: MAGIC,
            block_size: self.cluster,
            blocks: self.clusters as u64,
            free,
            files: 0,
            free_files: 0,
            name_max: 255,
        }
    }
}
