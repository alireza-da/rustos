//! AF_INET and AF_INET6 sockets: TCP, UDP and ICMP echo ("ping") sockets on smoltcp.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;
use core::net::{Ipv4Addr, Ipv6Addr};

use smoltcp::iface::SocketHandle;
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};

use super::stack::{self, NET, Net};
use super::{MSG_NOSIGNAL, MSG_PEEK, Received, SOL_SOCKET, Socket};
use crate::file::{
    OpenFile, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRNORM, Stream,
};
use crate::signal;
use crate::sync::Lock;
use crate::syscall::errno::*;
use crate::wait::{self, WaitQueue};

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_ICMP: usize = 1;
pub const IPPROTO_TCP: usize = 6;
pub const IPPROTO_UDP: usize = 17;
pub const IPPROTO_IPV6: usize = 41;
pub const IPPROTO_ICMPV6: usize = 58;
const SOL_RAW: usize = 255;

/// An ICMP message as an IPv4 raw socket receives it: inside its IP header.
fn with_ipv4_header(icmp: &[u8], src: Ipv4Addr, dst: Ipv4Addr, ttl: u8) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45; // version 4, 20-byte header
    p[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    p[8] = ttl;
    p[9] = 1; // ICMP
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = p
        .chunks(2)
        .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
        .sum::<u32>();
    let sum = (sum & 0xFFFF) + (sum >> 16);
    let sum = !(((sum & 0xFFFF) + (sum >> 16)) as u16);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(icmp);
    p
}
const IPPROTO_IP: usize = 0;
const IP_TTL: i32 = 2;
const IP_RECVTTL: usize = 12;
/// RFC 2292's option, which also names its control message (busybox ping6 uses it).
const IPV6_2292HOPLIMIT: usize = 8;
const IPV6_RECVHOPLIMIT: usize = 51;
const IPV6_HOPLIMIT: i32 = 52;
/// Largest UDP payload over IPv4.
const UDP_MAX: usize = 65507;
const UDP_BUF: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Proto {
    Tcp,
    Udp,
    /// Ping sockets: datagram ICMP, echo identifier chosen by the kernel.
    Icmp,
    /// Raw ICMP sockets (what ping opens): the program's own identifiers, and IPv4 replies
    /// arrive with their IP header.
    // shortcut: echo replies only (smoltcp hands raw sockets nothing else), to the first
    // identifier sent; full raw sockets with smoltcp's socket-raw when needed.
    Raw,
}

impl Proto {
    /// The number its ports are kept under.
    fn number(self) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::Icmp | Proto::Raw => 1,
        }
    }
}

#[derive(Clone)]
enum Sock {
    None,
    /// A connection (or one being made) on interface `.0`.
    Tcp(usize, SocketHandle),
    Listen(u64),
    /// UDP or ICMP: one smoltcp socket per interface it hears on.
    Each(Vec<(usize, SocketHandle)>),
}

struct State {
    /// Bound address and port (ICMP: echo identifier).
    local: Option<IpListenEndpoint>,
    /// Whether the port is this socket's to give back (accepted sockets share their
    /// listener's).
    owns_port: bool,
    sock: Sock,
    /// UDP and ICMP: where sends go by default, and the only source received from.
    peer: Option<IpEndpoint>,
    rd_shut: bool,
    connecting: bool,
    /// Pending SO_ERROR.
    error: usize,
    /// Options set and read back as given.
    opts: BTreeMap<(usize, usize), Vec<u8>>,
}

pub struct Inet {
    v6: bool,
    proto: Proto,
    st: Lock<State>,
}

/// Runs `f` once if `nonblock` (EAGAIN if it can't go on), else sleeps until it can,
/// woken by stack polls.
fn block<T>(nonblock: bool, mut f: impl FnMut() -> Option<Result<T, usize>>) -> Result<T, usize> {
    match nonblock {
        true => f().unwrap_or(Err(EAGAIN)),
        false => wait::wait(&[&stack::WQ], None, true, f).unwrap_or(Err(ERESTARTSYS)),
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// A sockaddr_in or sockaddr_in6 (v4-mapped IPv6 addresses become IPv4); `None` for
/// AF_UNSPEC.
pub fn parse_addr(a: &[u8]) -> Result<Option<IpEndpoint>, usize> {
    if a.len() < 2 {
        return Err(EINVAL);
    }
    match u16::from_le_bytes([a[0], a[1]]) {
        0 => Ok(None),
        AF_INET if a.len() >= 16 => {
            let ip = Ipv4Addr::new(a[4], a[5], a[6], a[7]);
            Ok(Some(IpEndpoint::new(IpAddress::Ipv4(ip), be16(a, 2))))
        }
        AF_INET6 if a.len() >= 24 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&a[8..24]).unwrap());
            let addr = match ip.to_ipv4_mapped() {
                Some(v4) => IpAddress::Ipv4(v4),
                None => IpAddress::Ipv6(ip),
            };
            Ok(Some(IpEndpoint::new(addr, be16(a, 2))))
        }
        AF_INET | AF_INET6 => Err(EINVAL),
        _ => Err(EAFNOSUPPORT),
    }
}

/// `ep` as a sockaddr of the socket's family.
pub fn format_addr(v6: bool, ep: IpEndpoint) -> Vec<u8> {
    if !v6 {
        let mut a = vec![0u8; 16];
        a[..2].copy_from_slice(&AF_INET.to_le_bytes());
        a[2..4].copy_from_slice(&ep.port.to_be_bytes());
        if let IpAddress::Ipv4(ip) = ep.addr {
            a[4..8].copy_from_slice(&ip.octets());
        }
        return a;
    }
    let mut a = vec![0u8; 28];
    a[..2].copy_from_slice(&AF_INET6.to_le_bytes());
    a[2..4].copy_from_slice(&ep.port.to_be_bytes());
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => v4.to_ipv6_mapped(),
        IpAddress::Ipv6(v6) => v6,
    };
    a[8..24].copy_from_slice(&ip.octets());
    a
}

fn unspecified(v6: bool) -> IpAddress {
    match v6 {
        true => IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED),
        false => IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
    }
}

/// Connecting to "any address" means this machine, as in Linux.
fn or_loopback(addr: IpAddress) -> IpAddress {
    match addr {
        IpAddress::Ipv4(a) if a.is_unspecified() => IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
        IpAddress::Ipv6(a) if a.is_unspecified() => IpAddress::Ipv6(Ipv6Addr::LOCALHOST),
        a => a,
    }
}

impl Inet {
    pub fn new(v6: bool, proto: Proto) -> Arc<Inet> {
        Arc::new(Self::with(
            v6,
            proto,
            State {
                local: None,
                owns_port: false,
                sock: Sock::None,
                peer: None,
                rd_shut: false,
                connecting: false,
                error: 0,
                opts: BTreeMap::new(),
            },
        ))
    }

    fn with(v6: bool, proto: Proto, st: State) -> Inet {
        Inet {
            v6,
            proto,
            st: Lock::new(st),
        }
    }

    /// The bound endpoint, taking an ephemeral port first if there is none.
    fn local(&self, st: &mut State, net: &mut Net) -> Result<IpListenEndpoint, usize> {
        if let Some(l) = st.local {
            return Ok(l);
        }
        let port = net.alloc_port(self.proto.number(), 0)?;
        let l = IpListenEndpoint { addr: None, port };
        (st.local, st.owns_port) = (Some(l), true);
        Ok(l)
    }

    /// UDP and ICMP: the per-interface smoltcp sockets, made on first use.
    fn each(&self, st: &mut State, net: &mut Net) -> Result<Vec<(usize, SocketHandle)>, usize> {
        if let Sock::Each(v) = &st.sock {
            return Ok(v.clone());
        }
        let local = self.local(st, net)?;
        let mut made = Vec::new();
        for i in net.ifaces_for(local.addr) {
            let sockets = &mut net.ifaces[i].sockets;
            let h = match self.proto {
                Proto::Udp => {
                    let meta = || vec![udp::PacketMetadata::EMPTY; 64];
                    let mut s = udp::Socket::new(
                        udp::PacketBuffer::new(meta(), vec![0; UDP_BUF]),
                        udp::PacketBuffer::new(meta(), vec![0; UDP_BUF]),
                    );
                    s.bind(local).map_err(|_| EINVAL)?;
                    sockets.add(s)
                }
                _ => {
                    let meta = || vec![icmp::PacketMetadata::EMPTY; 16];
                    let mut s = icmp::Socket::new(
                        icmp::PacketBuffer::new(meta(), vec![0; 16 * 1024]),
                        icmp::PacketBuffer::new(meta(), vec![0; 16 * 1024]),
                    );
                    s.bind(icmp::Endpoint::Ident(local.port))
                        .map_err(|_| EINVAL)?;
                    sockets.add(s)
                }
            };
            made.push((i, h));
        }
        if self.v6 && local.addr.is_none() {
            net.v6_any.extend(made.iter().copied());
        }
        st.sock = Sock::Each(made.clone());
        Ok(made)
    }

    /// The connection's state, noting how a connect ended (for SO_ERROR).
    fn tcp_state(st: &mut State, net: &mut Net) -> Option<tcp::State> {
        let Sock::Tcp(i, h) = st.sock else {
            return None;
        };
        let state = net.tcp(i, h).state();
        if st.connecting && !matches!(state, tcp::State::SynSent | tcp::State::SynReceived) {
            st.connecting = false;
            if state == tcp::State::Closed {
                st.error = ECONNREFUSED;
            }
        }
        Some(state)
    }

    fn connect_tcp(&self, remote: IpEndpoint, nonblock: bool) -> Result<(), usize> {
        {
            let mut st = self.st.lock();
            let mut net = NET.lock();
            match Self::tcp_state(&mut st, &mut net) {
                Some(tcp::State::SynSent | tcp::State::SynReceived) if nonblock => {
                    return Err(EALREADY);
                }
                Some(tcp::State::SynSent | tcp::State::SynReceived) => {}
                Some(tcp::State::Closed) if st.error != 0 => {
                    return Err(core::mem::take(&mut st.error));
                }
                Some(_) => return Err(EISCONN),
                None if matches!(st.sock, Sock::Listen(_)) => return Err(EISCONN),
                None => {
                    let remote = IpEndpoint::new(or_loopback(remote.addr), remote.port);
                    let i = net.route(remote.addr).ok_or(ENETUNREACH)?;
                    let mut local = self.local(&mut st, &mut net)?;
                    if i == stack::LO && local.addr.is_none() && !stack::loopback(remote.addr) {
                        local.addr = Some(remote.addr); // to a card's address, from it, as in Linux
                    }
                    let mut s = stack::new_tcp();
                    let iface = &mut net.ifaces[i];
                    s.connect(iface.iface.context(), remote, local)
                        .map_err(|_| ENETUNREACH)?;
                    st.sock = Sock::Tcp(i, iface.sockets.add(s));
                    st.connecting = true;
                }
            }
        }
        stack::poll();
        if nonblock {
            return Err(EINPROGRESS);
        }
        block(false, || {
            let mut st = self.st.lock();
            let mut net = NET.lock();
            match Self::tcp_state(&mut st, &mut net)? {
                tcp::State::SynSent | tcp::State::SynReceived => None,
                tcp::State::Closed => Some(Err(core::mem::take(&mut st.error).max(ECONNREFUSED))),
                _ => Some(Ok(())),
            }
        })
    }

    fn send_tcp(&self, data: &[u8], nonblock: bool) -> Result<usize, usize> {
        let mut done = 0;
        loop {
            let r = block(nonblock, || {
                let mut st = self.st.lock();
                let mut net = NET.lock();
                let state = match Self::tcp_state(&mut st, &mut net) {
                    Some(s) => s,
                    None => return Some(Err(ENOTCONN)),
                };
                let Sock::Tcp(i, h) = st.sock else {
                    unreachable!()
                };
                let s = net.tcp(i, h);
                match state {
                    tcp::State::SynSent | tcp::State::SynReceived => None,
                    _ if !s.may_send() => Some(Err(EPIPE)),
                    _ if !s.can_send() => None,
                    _ => Some(Ok(s.send_slice(&data[done..]).unwrap_or(0))),
                }
            });
            stack::poll();
            match r {
                Ok(n) => done += n,
                Err(_) if done > 0 => return Ok(done),
                Err(e) => return Err(e),
            }
            if done == data.len() {
                return Ok(done);
            }
        }
    }

    fn recv_tcp(&self, buf: &mut [u8], peek: bool, nonblock: bool) -> Result<Received, usize> {
        let n = block(nonblock, || {
            let mut st = self.st.lock();
            if st.rd_shut {
                return Some(Ok(0));
            }
            let mut net = NET.lock();
            let state = match Self::tcp_state(&mut st, &mut net) {
                Some(s) => s,
                None => return Some(Err(ENOTCONN)),
            };
            let Sock::Tcp(i, h) = st.sock else {
                unreachable!()
            };
            let s = net.tcp(i, h);
            if s.can_recv() {
                let n = if peek {
                    s.peek_slice(buf)
                } else {
                    s.recv_slice(buf)
                };
                return Some(Ok(n.unwrap_or(0)));
            }
            match state {
                tcp::State::SynSent | tcp::State::SynReceived => None,
                _ if s.may_recv() => None,
                tcp::State::Closed if st.error != 0 => Some(Err(core::mem::take(&mut st.error))),
                _ => Some(Ok(0)), // the peer finished sending
            }
        })?;
        if n > 0 && !peek {
            stack::poll(); // the window opened
        }
        Ok(Received {
            len: n,
            full: n,
            ..Received::default()
        })
    }

    fn send_dgram(&self, data: &[u8], to: Option<&[u8]>, nonblock: bool) -> Result<usize, usize> {
        let dst = match to.map(parse_addr).transpose()?.flatten() {
            Some(ep) => ep,
            None => self.st.lock().peer.ok_or(EDESTADDRREQ)?,
        };
        let dst = IpEndpoint::new(or_loopback(dst.addr), dst.port);
        let mut packet = data.to_vec();
        if self.proto == Proto::Icmp {
            // An echo request; the identifier is the socket's, as in Linux.
            let echo = if self.v6 { 128 } else { 8 };
            if packet.len() < 8 || packet[0] != echo {
                return Err(EINVAL);
            }
        } else if self.proto == Proto::Raw {
            if packet.len() < 8 {
                return Err(EINVAL);
            }
            // Replies come to the identifier the program put in its first echo request.
            let mut st = self.st.lock();
            if st.local.is_none() {
                let id = u16::from_be_bytes([packet[4], packet[5]]);
                let mut net = NET.lock();
                let port = net.alloc_port(1, id)?;
                (st.local, st.owns_port) = (Some(IpListenEndpoint { addr: None, port }), true);
            }
        } else if data.len() > UDP_MAX {
            return Err(EMSGSIZE);
        }
        let r = block(nonblock, || {
            let mut st = self.st.lock();
            let mut net = NET.lock();
            let socks = match self.each(&mut st, &mut net) {
                Ok(s) => s,
                Err(e) => return Some(Err(e)),
            };
            let Some(i) = net.route(dst.addr) else {
                return Some(Err(ENETUNREACH));
            };
            let Some(&(_, h)) = socks.iter().find(|s| s.0 == i) else {
                return Some(Err(EINVAL)); // bound to an address that can't reach it
            };
            let sockets = &mut net.ifaces[i].sockets;
            let sent = match self.proto {
                Proto::Udp => {
                    let s = sockets.get_mut::<udp::Socket>(h);
                    let mut meta = udp::UdpMetadata::from(dst);
                    let unbound = st.local.is_some_and(|l| l.addr.is_none());
                    if i == stack::LO && unbound && !stack::loopback(dst.addr) {
                        meta.local_address = Some(dst.addr); // to a card's address, from it
                    }
                    match s.send_slice(&packet, meta) {
                        Err(udp::SendError::BufferFull) => return None,
                        r => r.map_err(|_| ENETUNREACH),
                    }
                }
                _ => {
                    if self.proto == Proto::Icmp {
                        packet[4..6].copy_from_slice(&st.local.unwrap().port.to_be_bytes());
                    }
                    let s = sockets.get_mut::<icmp::Socket>(h);
                    match s.send_slice(&packet, dst.addr) {
                        Err(icmp::SendError::BufferFull) => return None,
                        r => r.map_err(|_| ENETUNREACH),
                    }
                }
            };
            Some(sent)
        });
        stack::poll();
        r.map(|_| data.len())
    }

    fn recv_dgram(&self, buf: &mut [u8], peek: bool, nonblock: bool) -> Result<Received, usize> {
        let got = block(nonblock, || {
            let mut st = self.st.lock();
            let mut net = NET.lock();
            let socks = match self.each(&mut st, &mut net) {
                Ok(s) => s,
                Err(e) => return Some(Err(e)),
            };
            for (i, h) in socks {
                let own_v4 = net.ifaces[i]
                    .iface
                    .ipv4_addr()
                    .unwrap_or(Ipv4Addr::LOCALHOST);
                loop {
                    let sockets = &mut net.ifaces[i].sockets;
                    let (data, from) = match self.proto {
                        Proto::Udp => {
                            let s = sockets.get_mut::<udp::Socket>(h);
                            match s.peek() {
                                Ok((d, meta)) => (d.to_vec(), meta.endpoint),
                                Err(_) => break,
                            }
                        }
                        _ => {
                            let s = sockets.get_mut::<icmp::Socket>(h);
                            match s.recv() {
                                Ok((d, from)) => (d.to_vec(), IpEndpoint::new(from, 0)),
                                Err(_) => break,
                            }
                        }
                    };
                    let wanted = st.peer.is_none_or(|p| {
                        p.addr == from.addr && (p.port == from.port || self.proto != Proto::Udp)
                    });
                    // ICMP/raw was already recv()'d from smoltcp; UDP is drained below unless peeking.
                    let consume = self.proto != Proto::Udp || !peek || !wanted;
                    let hops = net.ifaces[i].hop_limit(from.addr, consume).unwrap_or(64);
                    let data = match (self.proto, from.addr) {
                        (Proto::Raw, IpAddress::Ipv4(src)) => {
                            with_ipv4_header(&data, src, own_v4, hops)
                        }
                        _ => data,
                    };
                    if self.proto == Proto::Udp && (!peek || !wanted) {
                        let _ = net.ifaces[i].sockets.get_mut::<udp::Socket>(h).recv();
                    }
                    if !wanted {
                        continue; // not from the connected peer: dropped, as in Linux
                    }
                    // shortcut: a peeked ICMP reply is consumed; nobody peeks at pings.
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    // The hop limit (TTL), if asked for.
                    let on = |level, opt| {
                        st.opts
                            .get(&(level, opt))
                            .is_some_and(|v| Self::sockopt_int(v) != 0)
                    };
                    let mut cmsgs = Vec::new();
                    let hops = (hops as i32).to_le_bytes().to_vec();
                    match from.addr {
                        IpAddress::Ipv4(_) if on(IPPROTO_IP, IP_RECVTTL) => {
                            cmsgs.push((IPPROTO_IP as i32, IP_TTL, hops));
                        }
                        IpAddress::Ipv6(_) => {
                            let level = IPPROTO_IPV6 as i32;
                            if on(IPPROTO_IPV6, IPV6_RECVHOPLIMIT) {
                                cmsgs.push((level, IPV6_HOPLIMIT, hops.clone()));
                            }
                            if on(IPPROTO_IPV6, IPV6_2292HOPLIMIT) {
                                cmsgs.push((level, IPV6_2292HOPLIMIT as i32, hops));
                            }
                        }
                        _ => {}
                    }
                    let from = format_addr(self.v6, from);
                    return Some(Ok(Received {
                        len: n,
                        full: data.len(),
                        from: Some(from),
                        fds: Vec::new(),
                        cmsgs,
                    }));
                }
            }
            None
        })?;
        Ok(got)
    }

    fn sockopt_int(v: &[u8]) -> i32 {
        v.get(..4)
            .map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()))
    }
}

impl Drop for Inet {
    fn drop(&mut self) {
        let st = self.st.get_mut();
        {
            let mut net = NET.lock();
            match core::mem::replace(&mut st.sock, Sock::None) {
                Sock::None => {}
                Sock::Tcp(i, h) => net.orphan(i, h),
                Sock::Listen(id) => net.remove_listener(id),
                Sock::Each(v) => {
                    for (i, h) in v {
                        net.ifaces[i].sockets.remove(h);
                        net.v6_any.remove(&(i, h));
                    }
                }
            }
            if let (true, Some(l)) = (st.owns_port, st.local) {
                net.free_port(self.proto.number(), l.port);
            }
        }
        stack::poll();
    }
}

impl Socket for Inet {
    fn bind(&self, addr: &[u8]) -> Result<(), usize> {
        let ep = parse_addr(addr)?.ok_or(EAFNOSUPPORT)?;
        let mut st = self.st.lock();
        if st.local.is_some() {
            return Err(EINVAL);
        }
        let mut net = NET.lock();
        let addr = (!ep.addr.is_unspecified()).then_some(ep.addr);
        if addr.is_some_and(|a| !net.is_local(a)) {
            return Err(EADDRNOTAVAIL);
        }
        let port = net.alloc_port(self.proto.number(), ep.port)?;
        (st.local, st.owns_port) = (Some(IpListenEndpoint { addr, port }), true);
        if self.proto != Proto::Tcp {
            self.each(&mut st, &mut net)?; // datagrams may arrive from now on
        }
        Ok(())
    }

    fn connect(&self, addr: &[u8], nonblock: bool) -> Result<(), usize> {
        let ep = parse_addr(addr)?;
        if self.proto == Proto::Tcp {
            return self.connect_tcp(ep.ok_or(EAFNOSUPPORT)?, nonblock);
        }
        let mut st = self.st.lock();
        st.peer = ep.map(|e| IpEndpoint::new(or_loopback(e.addr), e.port));
        let mut net = NET.lock();
        self.each(&mut st, &mut net)?;
        Ok(())
    }

    fn listen(&self, backlog: usize) -> Result<(), usize> {
        if self.proto != Proto::Tcp {
            return Err(EOPNOTSUPP);
        }
        let backlog = (backlog as i32).clamp(1, 4096) as usize;
        let mut st = self.st.lock();
        let mut net = NET.lock();
        match st.sock {
            Sock::None => {}
            Sock::Listen(id) => {
                net.listeners.get_mut(&id).unwrap().backlog = backlog;
                return Ok(());
            }
            _ => return Err(EINVAL),
        }
        let local = self.local(&mut st, &mut net)?;
        st.sock = Sock::Listen(net.add_listener(local, backlog, self.v6));
        Ok(())
    }

    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn Stream>, Vec<u8>), usize> {
        let (i, h) = block(nonblock, || {
            let st = self.st.lock();
            let Sock::Listen(id) = st.sock else {
                return Some(Err(EINVAL));
            };
            let mut net = NET.lock();
            net.listeners.get_mut(&id)?.ready.pop_front().map(Ok)
        })?;
        let (local, remote) = {
            let mut net = NET.lock();
            let s = net.tcp(i, h);
            (s.local_endpoint(), s.remote_endpoint())
        };
        let local = local.map(|l| IpListenEndpoint {
            addr: Some(l.addr),
            port: l.port,
        });
        let conn = Inet::with(
            self.v6,
            Proto::Tcp,
            State {
                local,
                owns_port: false,
                sock: Sock::Tcp(i, h),
                peer: None,
                rd_shut: false,
                connecting: false,
                error: 0,
                opts: self.st.lock().opts.clone(),
            },
        );
        let peer = remote.unwrap_or(IpEndpoint::new(unspecified(self.v6), 0));
        Ok((Arc::new(conn), format_addr(self.v6, peer)))
    }

    fn send(
        &self,
        data: &[u8],
        _fds: Vec<Arc<OpenFile>>,
        to: Option<&[u8]>,
        flags: u32,
        nonblock: bool,
    ) -> Result<usize, usize> {
        let r = match self.proto {
            Proto::Tcp => self.send_tcp(data, nonblock),
            _ => self.send_dgram(data, to, nonblock),
        };
        if r == Err(EPIPE) && flags & MSG_NOSIGNAL == 0 {
            signal::send_self(signal::SIGPIPE);
        }
        r
    }

    fn recv(&self, buf: &mut [u8], flags: u32, nonblock: bool) -> Result<Received, usize> {
        let peek = flags & MSG_PEEK != 0;
        match self.proto {
            Proto::Tcp => self.recv_tcp(buf, peek, nonblock),
            _ => self.recv_dgram(buf, peek, nonblock),
        }
    }

    fn shutdown(&self, how: usize) -> Result<(), usize> {
        if how > 2 {
            return Err(EINVAL);
        }
        let mut st = self.st.lock();
        let Sock::Tcp(i, h) = st.sock else {
            return match st.sock {
                Sock::Each(_) => Ok(()),
                _ => Err(ENOTCONN),
            };
        };
        if how != 1 {
            st.rd_shut = true;
        }
        if how != 0 {
            NET.lock().tcp(i, h).close(); // FIN
        }
        drop(st);
        stack::poll();
        stack::WQ.wake_all();
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        let st = self.st.lock();
        let local = match st.sock {
            Sock::Tcp(i, h) => NET.lock().tcp(i, h).local_endpoint(),
            _ => None,
        };
        let ep = local.unwrap_or_else(|| {
            let l = st.local.unwrap_or_default();
            IpEndpoint::new(l.addr.unwrap_or(unspecified(self.v6)), l.port)
        });
        format_addr(self.v6, ep)
    }

    fn peer_name(&self) -> Result<Vec<u8>, usize> {
        let st = self.st.lock();
        let peer = match st.sock {
            Sock::Tcp(i, h) => {
                let mut net = NET.lock();
                let s = net.tcp(i, h);
                s.remote_endpoint()
                    .filter(|_| s.state() != tcp::State::SynSent)
            }
            _ => st.peer,
        };
        peer.map(|p| format_addr(self.v6, p)).ok_or(ENOTCONN)
    }

    fn getsockopt(&self, level: usize, opt: usize) -> Result<Vec<u8>, usize> {
        const SO_TYPE: usize = 3;
        const SO_ERROR: usize = 4;
        const SO_SNDBUF: usize = 7;
        const SO_RCVBUF: usize = 8;
        const SO_ACCEPTCONN: usize = 30;
        const SO_PROTOCOL: usize = 38;
        const SO_DOMAIN: usize = 39;
        let int = |v: i32| Ok(v.to_le_bytes().to_vec());
        let mut st = self.st.lock();
        match (level, opt) {
            (SOL_SOCKET, SO_TYPE) => int(match self.proto {
                Proto::Tcp => 1,
                Proto::Raw => 3,
                _ => 2,
            }),
            (SOL_SOCKET, SO_ERROR) => {
                let mut net = NET.lock();
                Self::tcp_state(&mut st, &mut net);
                int(core::mem::take(&mut st.error) as i32)
            }
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => int(64 * 1024),
            (SOL_SOCKET, SO_ACCEPTCONN) => int(matches!(st.sock, Sock::Listen(_)) as i32),
            (SOL_SOCKET, SO_DOMAIN) => int(if self.v6 { AF_INET6 } else { AF_INET } as i32),
            (SOL_SOCKET, SO_PROTOCOL) => int(match self.proto {
                Proto::Tcp => IPPROTO_TCP,
                Proto::Udp => IPPROTO_UDP,
                Proto::Icmp | Proto::Raw if self.v6 => IPPROTO_ICMPV6,
                Proto::Icmp | Proto::Raw => IPPROTO_ICMP,
            } as i32),
            (SOL_SOCKET | IPPROTO_IP | IPPROTO_TCP | IPPROTO_UDP | IPPROTO_IPV6, _)
            | (IPPROTO_ICMPV6 | SOL_RAW, _) => {
                Ok(st.opts.get(&(level, opt)).cloned().unwrap_or(vec![0; 4]))
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    // shortcut: besides TCP_NODELAY and SO_KEEPALIVE, options are kept to be read back but
    // have no effect (buffer sizes, timeouts, TTL, multicast).
    fn setsockopt(&self, level: usize, opt: usize, val: &[u8]) -> Result<(), usize> {
        const SO_KEEPALIVE: usize = 9;
        const TCP_NODELAY: usize = 1;
        if !matches!(
            level,
            SOL_SOCKET
                | IPPROTO_IP
                | IPPROTO_TCP
                | IPPROTO_UDP
                | IPPROTO_IPV6
                | IPPROTO_ICMPV6
                | SOL_RAW
        ) {
            return Err(ENOPROTOOPT);
        }
        let mut st = self.st.lock();
        let on = Self::sockopt_int(val) != 0;
        if let Sock::Tcp(i, h) = st.sock {
            let mut net = NET.lock();
            let s = net.tcp(i, h);
            match (level, opt) {
                (IPPROTO_TCP, TCP_NODELAY) => s.set_nagle_enabled(!on),
                (SOL_SOCKET, SO_KEEPALIVE) => {
                    s.set_keep_alive(on.then(|| smoltcp::time::Duration::from_secs(75)));
                }
                _ => {}
            }
        }
        st.opts.insert((level, opt), val.to_vec());
        Ok(())
    }
}

impl Stream for Inet {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, usize> {
        Ok(self.recv(buf, 0, nonblock)?.len)
    }

    fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, usize> {
        self.send(data, Vec::new(), None, 0, nonblock)
    }

    fn poll(&self) -> u32 {
        let mut st = self.st.lock();
        let mut net = NET.lock();
        let readable = POLLIN | POLLRDNORM;
        let writable = POLLOUT | POLLWRNORM;
        match st.sock.clone() {
            Sock::None if self.proto == Proto::Tcp => writable | POLLHUP,
            Sock::None => writable,
            Sock::Listen(id) => match net.listeners.get(&id).is_some_and(|l| !l.ready.is_empty()) {
                true => readable,
                false => 0,
            },
            Sock::Tcp(i, h) => {
                let state = Self::tcp_state(&mut st, &mut net).unwrap();
                let s = net.tcp(i, h);
                let mut ev = 0;
                let handshake = matches!(state, tcp::State::SynSent | tcp::State::SynReceived);
                if s.can_recv() || (!s.may_recv() && !handshake) || st.rd_shut {
                    ev |= readable;
                }
                if !s.may_recv() && !handshake {
                    ev |= POLLRDHUP;
                }
                if s.can_send() {
                    ev |= writable;
                }
                if state == tcp::State::Closed {
                    ev |= POLLHUP | if st.error != 0 { POLLERR } else { 0 };
                }
                ev
            }
            Sock::Each(socks) => {
                let mut ev = writable;
                for (i, h) in socks {
                    let sockets = &net.ifaces[i].sockets;
                    let can = match self.proto {
                        Proto::Udp => sockets.get::<udp::Socket>(h).can_recv(),
                        _ => sockets.get::<icmp::Socket>(h).can_recv(),
                    };
                    if can {
                        ev |= readable;
                    }
                }
                ev
            }
        }
    }

    fn queue(&self) -> &WaitQueue {
        &stack::WQ
    }

    fn describe(&self) -> String {
        format!("socket:[{}]", self as *const Inet as usize & 0xffff_ffff)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn socket(&self) -> Option<&dyn Socket> {
        Some(self)
    }
}
