//! Socket system calls: the family-independent part (sockaddr and msghdr copying, fd
//! passing); each family implements `net::Socket`.

use alloc::vec;
use alloc::vec::Vec;

use super::errno::*;
use super::event::install;
use super::{Result, copy_out, current, user_bytes};
use crate::file::{Fd, O_NONBLOCK};
use crate::net::ifreq;
use crate::net::inet::{self, Inet, Proto};
use crate::net::netlink::{self, Netlink};
use crate::net::unix::{self, Unix};
use crate::net::{MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_TRUNC, SOL_SOCKET, Socket};

const SOCK_NONBLOCK: usize = 0o4000;
const SOCK_CLOEXEC: usize = 0o2000000;
const AF_UNIX: usize = unix::AF_UNIX as usize;
const AF_INET: usize = 2;
const AF_INET6: usize = 10;
const AF_NETLINK: usize = netlink::AF_NETLINK as usize;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
/// Most files one message may pass (Linux's SCM_MAX_FD).
const SCM_MAX_FD: usize = 253;
const MSG_CTRUNC: u32 = 0x8;
/// Largest sockaddr (struct sockaddr_storage).
const ADDR_MAX: usize = 128;

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Runs `f` on socket `fd`, with whether the file is in non-blocking mode.
fn with_socket<T>(
    fd: usize,
    f: impl FnOnce(&dyn Socket, bool) -> core::result::Result<T, usize>,
) -> core::result::Result<T, usize> {
    let file = current()?.lock().file(fd)?;
    let sock = file.stream().and_then(|s| s.socket()).ok_or(ENOTSOCK)?;
    // Read first: the flags lock masks interrupts and must not be held across `f`.
    let nonblock = *file.flags.lock() & O_NONBLOCK != 0;
    f(sock, nonblock)
}

fn check_flags(ty: usize) -> core::result::Result<(usize, usize), usize> {
    let flags = ty & (SOCK_NONBLOCK | SOCK_CLOEXEC);
    Ok((ty & !flags, flags))
}

pub fn socket(domain: usize, ty: usize, protocol: usize) -> Result {
    let (ty, flags) = check_flags(ty)?;
    match domain {
        AF_UNIX if protocol != 0 => Err(EPROTONOSUPPORT),
        AF_UNIX => install(Unix::new(unix::Type::new(ty)?), flags),
        AF_INET | AF_INET6 => {
            const STREAM: usize = 1;
            const DGRAM: usize = 2;
            const RAW: usize = 3;
            let v6 = domain == AF_INET6;
            let icmp = if v6 {
                inet::IPPROTO_ICMPV6
            } else {
                inet::IPPROTO_ICMP
            };
            let proto = match (ty, protocol) {
                (STREAM, 0 | inet::IPPROTO_TCP) => Proto::Tcp,
                (DGRAM, 0 | inet::IPPROTO_UDP) => Proto::Udp,
                (DGRAM, p) if p == icmp => Proto::Icmp,
                (RAW, p) if p == icmp => Proto::Raw,
                // shortcut: raw sockets for ICMP only.
                (RAW, _) => return Err(EPROTONOSUPPORT),
                (STREAM | DGRAM, _) => return Err(EPROTONOSUPPORT),
                _ => return Err(ESOCKTNOSUPPORT),
            };
            install(Inet::new(v6, proto), flags)
        }
        // SOCK_RAW or SOCK_DGRAM
        AF_NETLINK if ty != 2 && ty != 3 => Err(ESOCKTNOSUPPORT),
        // shortcut: route netlink only (no uevents, sock_diag, generic netlink).
        AF_NETLINK if protocol != netlink::NETLINK_ROUTE => Err(EPROTONOSUPPORT),
        AF_NETLINK => install(Netlink::new(ty), flags),
        _ => Err(EAFNOSUPPORT),
    }
}

pub fn socketpair(domain: usize, ty: usize, protocol: usize, out: usize) -> Result {
    let (ty, flags) = check_flags(ty)?;
    match domain {
        AF_UNIX if protocol != 0 => return Err(EPROTONOSUPPORT),
        AF_UNIX => {}
        AF_INET | AF_INET6 => return Err(EOPNOTSUPP),
        _ => return Err(EAFNOSUPPORT),
    }
    let (a, b) = Unix::pair(unix::Type::new(ty)?);
    let a = install(a, flags)?;
    let b = match install(b, flags) {
        Ok(b) => b,
        Err(e) => {
            current()?.lock().set_fd(a, None);
            return Err(e);
        }
    };
    let fds: Vec<u8> = [a as i32, b as i32]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    copy_out(out, &fds)?;
    Ok(0)
}

fn user_addr(ptr: usize, len: usize) -> core::result::Result<Vec<u8>, usize> {
    if len > ADDR_MAX {
        return Err(EINVAL);
    }
    user_bytes(ptr, len)
}

/// Writes address `addr` to a user (sockaddr, socklen_t) pair: as much as fits, and its
/// full length.
fn put_addr(ptr: usize, len_ptr: usize, addr: &[u8]) -> Result {
    if ptr == 0 || len_ptr == 0 {
        return Ok(0);
    }
    let room = u32_at(&user_bytes(len_ptr, 4)?, 0) as usize;
    if (room as i32) < 0 {
        return Err(EINVAL);
    }
    copy_out(ptr, &addr[..addr.len().min(room)])?;
    copy_out(len_ptr, &(addr.len() as u32).to_le_bytes())
}

pub fn bind(fd: usize, addr: usize, len: usize) -> Result {
    let addr = user_addr(addr, len)?;
    with_socket(fd, |s, _| s.bind(&addr)).map(|_| 0)
}

pub fn connect(fd: usize, addr: usize, len: usize) -> Result {
    let addr = user_addr(addr, len)?;
    with_socket(fd, |s, nonblock| s.connect(&addr, nonblock)).map(|_| 0)
}

pub fn listen(fd: usize, backlog: usize) -> Result {
    with_socket(fd, |s, _| s.listen(backlog)).map(|_| 0)
}

pub fn accept4(fd: usize, addr: usize, len_ptr: usize, flags: usize) -> Result {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let (conn, peer) = with_socket(fd, |s, nonblock| s.accept(nonblock))?;
    let new = install(conn, flags)?;
    put_addr(addr, len_ptr, &peer)?;
    Ok(new)
}

pub fn getsockname(fd: usize, addr: usize, len_ptr: usize) -> Result {
    let name = with_socket(fd, |s, _| Ok(s.name()))?;
    put_addr(addr, len_ptr, &name)
}

pub fn getpeername(fd: usize, addr: usize, len_ptr: usize) -> Result {
    let name = with_socket(fd, |s, _| s.peer_name())?;
    put_addr(addr, len_ptr, &name)
}

pub fn shutdown(fd: usize, how: usize) -> Result {
    with_socket(fd, |s, _| s.shutdown(how)).map(|_| 0)
}

pub fn setsockopt(fd: usize, level: usize, opt: usize, val: usize, len: usize) -> Result {
    if len > 4096 {
        return Err(EINVAL);
    }
    let val = user_bytes(val, len)?;
    with_socket(fd, |s, _| s.setsockopt(level, opt, &val)).map(|_| 0)
}

pub fn getsockopt(fd: usize, level: usize, opt: usize, val: usize, len_ptr: usize) -> Result {
    let v = with_socket(fd, |s, _| s.getsockopt(level, opt))?;
    let room = u32_at(&user_bytes(len_ptr, 4)?, 0) as usize;
    let n = v.len().min(room);
    copy_out(val, &v[..n])?;
    copy_out(len_ptr, &(n as u32).to_le_bytes())
}

pub fn sendto(fd: usize, buf: usize, len: usize, flags: usize, addr: usize, alen: usize) -> Result {
    let data = user_bytes(buf, len)?;
    let to = match addr {
        0 => None,
        _ => Some(user_addr(addr, alen)?),
    };
    let flags = flags as u32;
    with_socket(fd, |s, nonblock| {
        s.send(
            &data,
            Vec::new(),
            to.as_deref(),
            flags,
            nonblock || flags & MSG_DONTWAIT != 0,
        )
    })
}

pub fn recvfrom(
    fd: usize,
    buf: usize,
    len: usize,
    flags: usize,
    addr: usize,
    len_ptr: usize,
) -> Result {
    let flags = flags as u32;
    let mut data = vec![0u8; len.min(1 << 20)];
    let got = with_socket(fd, |s, nonblock| {
        s.recv(&mut data, flags, nonblock || flags & MSG_DONTWAIT != 0)
    })?;
    copy_out(buf, &data[..got.len])?;
    put_addr(addr, len_ptr, got.from.as_deref().unwrap_or(&[]))?;
    Ok(if flags & MSG_TRUNC != 0 {
        got.full
    } else {
        got.len
    })
}

/// The parts of a struct msghdr.
struct MsgHdr {
    name: usize,
    name_len: usize,
    iov: Vec<(usize, usize)>,
    control: usize,
    control_len: usize,
}

fn read_msghdr(ptr: usize) -> core::result::Result<MsgHdr, usize> {
    const IOV_MAX: usize = 1024;
    let m = user_bytes(ptr, 56)?;
    let (iov, iov_len) = (u64_at(&m, 16) as usize, u64_at(&m, 24) as usize);
    if iov_len > IOV_MAX {
        return Err(EMSGSIZE);
    }
    let iov = user_bytes(iov, iov_len * 16)?
        .as_chunks::<16>()
        .0
        .iter()
        .map(|v| (u64_at(v, 0) as usize, u64_at(v, 8) as usize))
        .collect();
    Ok(MsgHdr {
        name: u64_at(&m, 0) as usize,
        name_len: u32_at(&m, 8) as usize,
        iov,
        control: u64_at(&m, 32) as usize,
        control_len: u64_at(&m, 40) as usize,
    })
}

pub fn sendmsg(fd: usize, msg: usize, flags: usize) -> Result {
    let m = read_msghdr(msg)?;
    let mut data = Vec::new();
    for &(base, len) in &m.iov {
        data.extend_from_slice(&user_bytes(base, len)?);
    }
    let to = match m.name {
        0 => None,
        p => Some(user_addr(p, m.name_len)?),
    };
    // Control messages: struct cmsghdr {len: u64, level: i32, type: i32}, data, padding.
    let control = user_bytes(m.control, m.control_len.min(64 * 1024))?;
    let mut files = Vec::new();
    let mut at = 0;
    while at + 16 <= control.len() {
        let len = u64_at(&control, at) as usize;
        if len < 16 || at + len > control.len() {
            return Err(EINVAL);
        }
        let (level, ty) = (
            u32_at(&control, at + 8) as i32,
            u32_at(&control, at + 12) as i32,
        );
        match (level as usize, ty) {
            (SOL_SOCKET, SCM_RIGHTS) => {
                let p = current()?;
                let p = p.lock();
                for fd in control[at + 16..at + len].as_chunks::<4>().0 {
                    let fd = i32::from_le_bytes(*fd);
                    files.push(p.file(usize::try_from(fd).map_err(|_| EBADF)?)?);
                }
                if files.len() > SCM_MAX_FD {
                    return Err(EINVAL);
                }
            }
            (SOL_SOCKET, SCM_CREDENTIALS) => {} // shortcut: credentials aren't passed on
            _ => return Err(EINVAL),
        }
        at += len.next_multiple_of(8);
    }
    let flags = flags as u32;
    with_socket(fd, |s, nonblock| {
        s.send(
            &data,
            files,
            to.as_deref(),
            flags,
            nonblock || flags & MSG_DONTWAIT != 0,
        )
    })
}

pub fn recvmsg(fd: usize, msg: usize, flags: usize) -> Result {
    let m = read_msghdr(msg)?;
    let total = m.iov.iter().map(|v| v.1).sum::<usize>().min(1 << 20);
    let flags = flags as u32;
    let mut data = vec![0u8; total];
    let got = with_socket(fd, |s, nonblock| {
        s.recv(&mut data, flags, nonblock || flags & MSG_DONTWAIT != 0)
    })?;
    let mut done = 0;
    for &(base, len) in &m.iov {
        let n = len.min(got.len - done);
        copy_out(base, &data[done..done + n])?;
        done += n;
    }
    let mut out_flags = 0;
    if got.full > got.len {
        out_flags |= MSG_TRUNC;
    }
    // Passed files get new fds, as many as the control buffer has room for.
    let mut control = Vec::new();
    if !got.fds.is_empty() {
        let room = m.control_len.saturating_sub(16) / 4;
        if room < got.fds.len() {
            out_flags |= MSG_CTRUNC;
        }
        let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
        let mut fds = Vec::new();
        {
            let p = current()?;
            let mut p = p.lock();
            for file in got.fds.into_iter().take(room) {
                fds.push(p.add_fd(Fd { file, cloexec }, 0)? as i32);
            }
        }
        if !fds.is_empty() {
            let len = 16 + 4 * fds.len();
            control.extend_from_slice(&(len as u64).to_le_bytes());
            control.extend_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            control.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
            fds.iter()
                .for_each(|fd| control.extend_from_slice(&fd.to_le_bytes()));
            control.resize(len.next_multiple_of(8).min(m.control_len), 0);
        }
    }
    for (level, ty, data) in got.cmsgs {
        let len = 16 + data.len();
        if control.len() + len > m.control_len {
            out_flags |= MSG_CTRUNC;
            continue;
        }
        control.extend_from_slice(&(len as u64).to_le_bytes());
        control.extend_from_slice(&level.to_le_bytes());
        control.extend_from_slice(&ty.to_le_bytes());
        control.extend_from_slice(&data);
        control.resize(control.len().next_multiple_of(8).min(m.control_len), 0);
    }
    copy_out(m.control, &control)?;
    let name = got.from.as_deref().unwrap_or(&[]);
    if m.name != 0 {
        copy_out(m.name, &name[..name.len().min(m.name_len)])?;
    }
    copy_out(msg + 8, &(name.len() as u32).to_le_bytes())?;
    copy_out(msg + 40, &(control.len() as u64).to_le_bytes())?;
    copy_out(msg + 48, &out_flags.to_le_bytes())?;
    Ok(if flags & MSG_TRUNC != 0 {
        got.full
    } else {
        got.len
    })
}

/// The SIOC* interface and route ioctls, on any socket.
pub(super) fn ioctl(cmd: usize, arg: usize) -> Result {
    match cmd {
        ifreq::SIOCGIFCONF => {
            // struct ifconf { int len; struct ifreq *buf; }
            let conf = user_bytes(arg, 16)?;
            let room = i32::from_le_bytes(conf[..4].try_into().unwrap()).max(0) as usize;
            let buf = usize::from_le_bytes(conf[8..].try_into().unwrap());
            let reqs = ifreq::ifconf();
            let n = if buf == 0 {
                reqs.len()
            } else {
                reqs.len().min(room / ifreq::IFREQ)
            };
            if buf != 0 {
                copy_out(buf, &reqs[..n].concat())?;
            }
            copy_out(arg, &((n * ifreq::IFREQ) as i32).to_le_bytes())?;
            Ok(0)
        }
        ifreq::SIOCADDRT | ifreq::SIOCDELRT => {
            // struct rtentry: dst at 8, gateway at 24, genmask at 40, flags at 56, dev at 88.
            let rt = user_bytes(arg, 120)?;
            let dev = usize::from_le_bytes(rt[88..96].try_into().unwrap());
            let dev = (dev != 0).then(|| super::user_str(dev, 16)).transpose()?;
            ifreq::route(
                cmd == ifreq::SIOCADDRT,
                ifreq::ipv4_of(&rt[8..24]),
                ifreq::ipv4_of(&rt[24..40]),
                ifreq::ipv4_of(&rt[40..56]),
                u16::from_le_bytes([rt[56], rt[57]]),
                dev.as_deref(),
            )?;
            Ok(0)
        }
        _ if ifreq::is_ifreq(cmd) => {
            let mut req: [u8; ifreq::IFREQ] = user_bytes(arg, ifreq::IFREQ)?.try_into().unwrap();
            if ifreq::ifreq(cmd, &mut req)? {
                copy_out(arg, &req)?;
            }
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}
