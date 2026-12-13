//! procfs: process and system information generated on every read, in Linux's formats
//! (what ps, top, free, uptime, mount and friends parse).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::fs::{self, Inode, Kind, MOUNTS, S_IFDIR, S_IFLNK, S_IFREG};
use crate::process::{self, Info};
use crate::syscall::errno::ENOENT;
use crate::{arch, mm, net};

#[derive(Clone, Copy, PartialEq)]
pub enum Node {
    Root,
    SelfLink,
    Global(Global),
    Pid(u64),
    Entry(u64, Entry),
    Fds(u64),
    Fd(u64, usize),
    NetDir,
    /// /proc/net/`net::proc::FILES[n]`.
    Net(usize),
}

#[derive(Clone, Copy, PartialEq)]
pub enum Global {
    Meminfo,
    Cpuinfo,
    Uptime,
    Mounts,
    Filesystems,
    Version,
    Loadavg,
}

const GLOBALS: [(&str, Global); 7] = [
    ("meminfo", Global::Meminfo),
    ("cpuinfo", Global::Cpuinfo),
    ("uptime", Global::Uptime),
    ("mounts", Global::Mounts),
    ("filesystems", Global::Filesystems),
    ("version", Global::Version),
    ("loadavg", Global::Loadavg),
];

#[derive(Clone, Copy, PartialEq)]
pub enum Entry {
    Stat,
    Status,
    Cmdline,
    Comm,
    Maps,
    Mounts,
    Exe,
    Cwd,
    Root,
}

const ENTRIES: [(&str, Entry); 9] = [
    ("stat", Entry::Stat),
    ("status", Entry::Status),
    ("cmdline", Entry::Cmdline),
    ("comm", Entry::Comm),
    ("maps", Entry::Maps),
    ("mounts", Entry::Mounts),
    ("exe", Entry::Exe),
    ("cwd", Entry::Cwd),
    ("root", Entry::Root),
];

pub fn new_root(fs: u32) -> Arc<Inode> {
    inode(fs, Node::Root)
}

fn inode(fs: u32, node: Node) -> Arc<Inode> {
    fs::new_inode(fs, node.mode(), Kind::Proc(node))
}

impl Node {
    /// Stable inode numbers: per-process nodes are numbered from pid << 16.
    pub fn ino(&self) -> u64 {
        match *self {
            Node::Root => 1,
            Node::SelfLink => 2,
            Node::NetDir => 3,
            Node::Net(n) => 48 + n as u64,
            Node::Global(g) => 16 + g as u64,
            Node::Pid(p) => p << 16 | 1,
            Node::Entry(p, e) => p << 16 | (2 + e as u64),
            Node::Fds(p) => p << 16 | 32,
            Node::Fd(p, n) => p << 16 | (256 + n as u64),
        }
    }

    fn mode(&self) -> u32 {
        match self {
            Node::Root | Node::Pid(_) | Node::Fds(_) | Node::NetDir => S_IFDIR | 0o555,
            Node::SelfLink | Node::Fd(..) => S_IFLNK | 0o777,
            Node::Entry(_, Entry::Exe | Entry::Cwd | Entry::Root) => S_IFLNK | 0o777,
            _ => S_IFREG | 0o444,
        }
    }

    pub fn lookup(&self, fs: u32, name: &str) -> Result<Arc<Inode>, usize> {
        let found = match *self {
            Node::Root if name == "self" => Some(Node::SelfLink),
            Node::Root if name == "net" => Some(Node::NetDir),
            Node::NetDir => net::proc::FILES
                .iter()
                .position(|f| *f == name)
                .map(Node::Net),
            Node::Root => match name.parse::<u64>() {
                Ok(pid) => process::info(pid).map(|_| Node::Pid(pid)),
                Err(_) => GLOBALS
                    .iter()
                    .find(|g| g.0 == name)
                    .map(|g| Node::Global(g.1)),
            },
            Node::Pid(p) if name == "fd" => Some(Node::Fds(p)),
            Node::Pid(p) => ENTRIES
                .iter()
                .find(|e| e.0 == name)
                .map(|e| Node::Entry(p, e.1)),
            Node::Fds(p) => {
                let n = name.parse::<usize>().ok();
                n.filter(|&n| fds(p).iter().any(|f| f.0 == n))
                    .map(|n| Node::Fd(p, n))
            }
            _ => None,
        };
        found.map(|node| inode(fs, node)).ok_or(ENOENT)
    }

    pub fn list(&self) -> Vec<(String, u64, u32)> {
        let nodes: Vec<(String, Node)> = match *self {
            Node::Root => {
                let globals = GLOBALS.iter().map(|g| (g.0.to_string(), Node::Global(g.1)));
                let pids = process::pids()
                    .into_iter()
                    .map(|p| (p.to_string(), Node::Pid(p)));
                globals
                    .chain([
                        ("self".into(), Node::SelfLink),
                        ("net".into(), Node::NetDir),
                    ])
                    .chain(pids)
                    .collect()
            }
            Node::Pid(p) => ENTRIES
                .iter()
                .map(|e| (e.0.to_string(), Node::Entry(p, e.1)))
                .chain([("fd".into(), Node::Fds(p))])
                .collect(),
            Node::NetDir => (0..net::proc::FILES.len())
                .map(|n| (net::proc::FILES[n].into(), Node::Net(n)))
                .collect(),
            Node::Fds(p) => fds(p)
                .into_iter()
                .map(|(n, _)| (n.to_string(), Node::Fd(p, n)))
                .collect(),
            _ => Vec::new(),
        };
        nodes
            .into_iter()
            .map(|(name, n)| (name, n.ino(), n.mode()))
            .collect()
    }

    pub fn link(&self) -> Option<String> {
        match *self {
            Node::SelfLink => Some(process::current_pid().to_string()),
            Node::Entry(p, Entry::Exe) => Some(with_process(p, |p| p.exe.clone())?),
            Node::Entry(p, Entry::Cwd) => Some(with_process(p, |p| p.cwd.clone())?),
            Node::Entry(_, Entry::Root) => Some("/".into()),
            Node::Fd(p, n) => fds(p).into_iter().find(|f| f.0 == n).map(|f| f.1),
            _ => None,
        }
    }

    pub fn read(&self) -> Option<Vec<u8>> {
        let text = match *self {
            Node::Global(g) => global(g),
            Node::Net(n) => net::proc::read(n),
            Node::Entry(_, Entry::Exe | Entry::Cwd | Entry::Root) => return None,
            Node::Entry(_, Entry::Mounts) => global(Global::Mounts),
            Node::Entry(pid, e) => {
                let info = process::info(pid)?;
                match e {
                    Entry::Stat => stat(pid, &info),
                    Entry::Status => status(pid, &info),
                    Entry::Cmdline => return Some(cmdline(&info)),
                    Entry::Comm => format!("{}\n", comm(&info)),
                    Entry::Maps => maps(&info),
                    _ => unreachable!(),
                }
            }
            _ => return None,
        };
        Some(text.into_bytes())
    }
}

fn with_process<R>(pid: u64, f: impl FnOnce(&process::Process) -> R) -> Option<R> {
    let p = process::info(pid)?.process?;
    let p = p.lock();
    Some(f(&p))
}

/// Open fds of `pid` and what each refers to.
fn fds(pid: u64) -> Vec<(usize, String)> {
    let files = with_process(pid, |p| {
        let open = p.fds.iter().enumerate();
        open.filter_map(|(n, f)| Some((n, f.as_ref()?.file.clone())))
            .collect::<Vec<_>>()
    });
    files
        .unwrap_or_default()
        .into_iter()
        .map(|(n, f)| (n, f.describe()))
        .collect()
}

fn global(g: Global) -> String {
    let mut s = String::new();
    match g {
        Global::Meminfo => {
            let kb = |b: u64| b / 1024;
            let total = mm::usable_bytes();
            let free = total.saturating_sub(mm::used_bytes());
            for (name, v) in [
                ("MemTotal", kb(total)),
                ("MemFree", kb(free)),
                ("MemAvailable", kb(free)),
                ("Buffers", 0),
                ("Cached", 0),
                ("SwapCached", 0),
                ("Shmem", 0),
                ("SwapTotal", 0),
                ("SwapFree", 0),
            ] {
                let _ = writeln!(s, "{:<16}{v:>8} kB", format!("{name}:"));
            }
        }
        Global::Cpuinfo => s = arch::cpuinfo(),
        Global::Uptime => {
            let cs = arch::now_us() / 10_000;
            let _ = writeln!(s, "{}.{:02} 0.00", cs / 100, cs % 100);
        }
        Global::Mounts => {
            for m in MOUNTS.lock().iter() {
                let ro = match &m.root.kind {
                    Kind::Disk(d) if d.sb.driver.read_only() => "ro",
                    _ => "rw",
                };
                let _ = writeln!(s, "{} {} {} {ro} 0 0", m.source, m.path, m.fstype);
            }
            if s.is_empty() || !s.contains(" / ") {
                s.insert_str(0, "rootfs / rootfs rw 0 0\n");
            }
        }
        Global::Filesystems => {
            for name in ["sysfs", "tmpfs", "devtmpfs", "proc", "ramfs", "rootfs"] {
                let _ = writeln!(s, "nodev\t{name}");
            }
            for name in ["ext2", "ext3", "ext4", "vfat"] {
                let _ = writeln!(s, "\t{name}");
            }
        }
        Global::Version => {
            s = "Linux version 6.6.0-rustos (rustos) #1 SMP\n".into();
        }
        Global::Loadavg => {
            let pids = process::pids();
            let last = pids.last().copied().unwrap_or(0);
            let _ = writeln!(s, "0.00 0.00 0.00 1/{} {last}", pids.len());
        }
    }
    s
}

fn comm(info: &Info) -> String {
    info.process
        .as_ref()
        .map(|p| p.lock().comm.clone())
        .unwrap_or_default()
}

fn cmdline(info: &Info) -> Vec<u8> {
    let args = info
        .process
        .as_ref()
        .map(|p| p.lock().args.clone())
        .unwrap_or_default();
    args.iter().flat_map(|a| a.bytes().chain([0])).collect()
}

/// Mapped and resident (present in RAM) user memory, in bytes.
fn memory(info: &Info) -> (usize, usize) {
    let Some(mm) = info.process.as_ref().and_then(|p| p.lock().mm.clone()) else {
        return (0, 0);
    };
    let size = mm.vm.lock().areas.iter().map(|(s, a)| a.end - s).sum();
    (size, arch::resident_pages(mm.root) * 4096)
}

fn tty(info: &Info) -> (u64, i64) {
    let tty = crate::tty::TTY.lock();
    if tty.sid == info.sid {
        ((5 << 8) | 1, tty.pgrp as i64) // /dev/console
    } else {
        (0, -1)
    }
}

fn stat(pid: u64, info: &Info) -> String {
    const HZ: u64 = 100; // clock ticks, as AT_CLKTCK says
    let (tty_nr, tpgid) = tty(info);
    let (vsize, rss) = memory(info);
    let rss = rss / 4096;
    let start = info.start_us * HZ / 1_000_000;
    let threads = info.signals.thread_count();
    // shortcut: CPU times and fault counts aren't tracked yet, so they read as zero.
    format!(
        "{pid} ({}) {} {} {} {} {tty_nr} {tpgid} 4194304 0 0 0 0 0 0 0 0 20 0 {threads} 0 {start} \
         {vsize} {rss} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 {} 0 0 0 0 0 0 0 0 0 0 \
         0 0 0\n",
        comm(info),
        info.state,
        info.ppid,
        info.pgid,
        info.sid,
        info.cpu,
    )
}

fn status(pid: u64, info: &Info) -> String {
    let state = match info.state {
        'R' => "R (running)",
        'T' => "T (stopped)",
        'Z' => "Z (zombie)",
        _ => "S (sleeping)",
    };
    let (umask, fds) = info.process.as_ref().map_or((0o022, 0), |p| {
        let p = p.lock();
        (p.umask, p.fds.len())
    });
    let (size, rss) = memory(info);
    let (kb, rss_kb) = (size / 1024, rss / 1024);
    let [pending, blocked, ignored, caught] = info.signals.sets();
    let threads = info.signals.thread_count();
    format!(
        "Name:\t{}\nUmask:\t{umask:04o}\nState:\t{state}\nTgid:\t{pid}\nNgid:\t0\nPid:\t{pid}\n\
         PPid:\t{}\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t{fds}\n\
         VmSize:\t{kb:>8} kB\nVmRSS:\t{rss_kb:>8} kB\nThreads:\t{threads}\nSigPnd:\t{pending:016x}\n\
         ShdPnd:\t0000000000000000\nSigBlk:\t{blocked:016x}\nSigIgn:\t{ignored:016x}\n\
         SigCgt:\t{caught:016x}\n",
        comm(info),
        info.ppid,
    )
}

fn maps(info: &Info) -> String {
    let Some(p) = &info.process else {
        return String::new();
    };
    let mut s = String::new();
    let Some(mm) = p.lock().mm.clone() else {
        return s;
    };
    let vm = mm.vm.lock();
    let (brk_start, brk) = (vm.brk_start, vm.brk);
    for (&start, area) in &vm.areas {
        let (end, prot) = (area.end, area.prot);
        let offset = area.file.as_ref().map_or(0, |f| f.offset);
        let shared = if area.shared { 's' } else { 'p' };
        let name = if start < process::STACK_TOP && process::STACK_TOP <= end {
            "[stack]"
        } else if start >= brk_start && start < brk.max(brk_start + 1) {
            "[heap]"
        } else {
            ""
        };
        let flag = |on: bool, c: char| if on { c } else { '-' };
        let _ = writeln!(
            s,
            "{start:08x}-{end:08x} {}{}{}{shared} {offset:08x} 00:00 0 {:>20}{name}",
            flag(prot.read, 'r'),
            flag(prot.write, 'w'),
            flag(prot.exec, 'x'),
            "",
        );
    }
    s
}
