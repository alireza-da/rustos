//! Netlink route sockets (NETLINK_ROUTE): how `ip` and getifaddrs list interfaces,
//! addresses and routes, and change addresses, routes and whether an interface is up.
//! Requests are answered as they are sent; the replies wait to be received.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use smoltcp::wire::{IpAddress, IpCidr, Ipv6Address};

use super::stack::{self, LO, NET, Net};
use super::unix::block;
use super::{MSG_PEEK, Received, SOL_SOCKET, Socket, ifreq};
use crate::file::{OpenFile, POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, Stream};
use crate::process;
use crate::sync::IrqMutex;
use crate::syscall::errno::*;
use crate::wait::WaitQueue;

pub const AF_NETLINK: u16 = 16;
pub const NETLINK_ROUTE: usize = 0;
const SOL_NETLINK: usize = 270;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
/// An error message carries only the request's header.
const NLM_F_CAPPED: u16 = 0x100;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IFA_F_PERMANENT: u8 = 0x80;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_BOOT: u8 = 3;
const RTPROT_RA: u8 = 9;
const RTN_UNICAST: u8 = 1;
const IFF_UP: u32 = 0x1;
const IFF_LOWER_UP: u32 = 0x10000;
const IF_OPER_UNKNOWN: u8 = 0;
const IF_OPER_DOWN: u8 = 2;
const IF_OPER_UP: u8 = 6;

/// Most reply bytes waiting to be received (Linux's default socket buffer).
const BUF: usize = 212_992;
/// Dump replies are packed into datagrams of about this size, as Linux does.
const DATAGRAM: usize = 4096;

/// Port ids in use.
static PORTS: IrqMutex<BTreeSet<u32>> = IrqMutex::new(BTreeSet::new());
/// Port ids for a process's second and later sockets count down from here, as in Linux.
static NEXT_PORT: AtomicU32 = AtomicU32::new(0xFFFF_F000);

/// One message being built: header, fixed part, attributes.
struct Msg(Vec<u8>);

impl Msg {
    fn new(ty: u16, flags: u16, req: &Req, body: &[u8]) -> Msg {
        let mut v = Vec::with_capacity(128);
        v.extend(0u32.to_le_bytes()); // length, filled in by `done`
        v.extend(ty.to_le_bytes());
        v.extend(flags.to_le_bytes());
        v.extend(req.seq.to_le_bytes());
        v.extend(req.port.to_le_bytes());
        v.extend_from_slice(body);
        Msg(v)
    }

    fn attr(mut self, ty: u16, data: &[u8]) -> Msg {
        self.0.extend(((4 + data.len()) as u16).to_le_bytes());
        self.0.extend(ty.to_le_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn done(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_le_bytes());
        self.0
    }
}

/// What a reply needs from its request.
struct Req<'a> {
    ty: u16,
    flags: u16,
    seq: u32,
    /// The requesting socket's port id.
    port: u32,
    header: &'a [u8],
    body: &'a [u8],
}

/// A message's attributes (type, data).
fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let len = u16::from_le_bytes(b.get(..2)?.try_into().unwrap()) as usize;
        let ty = u16::from_le_bytes(b.get(2..4)?.try_into().unwrap());
        let data = b.get(4..len.max(4))?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        Some((ty & 0x3FFF, data)) // without the nested and byte-order flags
    })
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn index_of(net: &Net, index: u32) -> Result<usize, usize> {
    net.ifaces
        .iter()
        .position(|i| i.index == index)
        .ok_or(ENODEV)
}

fn link(net: &Net, n: usize, req: &Req, flags: u16) -> Vec<u8> {
    let i = &net.ifaces[n];
    let (kind, mac, brd) = match i.mac() {
        Some(mac) => (ifreq::ARPHRD_ETHER, mac, [0xFF; 6]),
        None => (ifreq::ARPHRD_LOOPBACK, [0; 6], [0; 6]),
    };
    let mut iff = ifreq::flags(net, n) as u32;
    if i.up {
        iff |= IFF_LOWER_UP;
    }
    let oper = match (n, i.up) {
        (LO, _) => IF_OPER_UNKNOWN,
        (_, true) => IF_OPER_UP,
        (_, false) => IF_OPER_DOWN,
    };
    // struct ifinfomsg: family, pad, type, index, flags, change.
    let mut body = [0u8; 16];
    body[2..4].copy_from_slice(&kind.to_le_bytes());
    body[4..8].copy_from_slice(&i.index.to_le_bytes());
    body[8..12].copy_from_slice(&iff.to_le_bytes());
    let mut name = Vec::from(i.name.as_bytes());
    name.push(0);
    Msg::new(RTM_NEWLINK, flags, req, &body)
        .attr(IFLA_IFNAME, &name)
        .attr(IFLA_TXQLEN, &1000u32.to_le_bytes())
        .attr(IFLA_OPERSTATE, &[oper])
        .attr(IFLA_MTU, &(i.mtu() as u32).to_le_bytes())
        .attr(IFLA_ADDRESS, &mac)
        .attr(IFLA_BROADCAST, &brd)
        .done()
}

/// Interface `n`'s addresses of `family` (0: all).
fn addrs(net: &Net, n: usize, family: u8, req: &Req, out: &mut Vec<Vec<u8>>) {
    let i = &net.ifaces[n];
    for c in i.iface.ip_addrs() {
        // struct ifaddrmsg: family, prefix length, flags, scope, index.
        let mut body = [0u8; 8];
        body[1] = c.prefix_len();
        body[2] = IFA_F_PERMANENT;
        body[4..8].copy_from_slice(&i.index.to_le_bytes());
        let msg = match *c {
            IpCidr::Ipv4(c) if family != AF_INET6 => {
                body[0] = AF_INET;
                body[3] = if n == LO {
                    RT_SCOPE_HOST
                } else {
                    RT_SCOPE_UNIVERSE
                };
                let a = c.address().octets();
                let mut name = Vec::from(i.name.as_bytes());
                name.push(0);
                let mut m = Msg::new(RTM_NEWADDR, NLM_F_MULTI, req, &body)
                    .attr(IFA_ADDRESS, &a)
                    .attr(IFA_LOCAL, &a);
                if c.prefix_len() < 31 && n != LO {
                    let host = !u32::from(c.netmask());
                    let brd = Ipv4Addr::from(u32::from(c.address()) | host);
                    m = m.attr(IFA_BROADCAST, &brd.octets());
                }
                m.attr(IFA_LABEL, &name)
            }
            IpCidr::Ipv6(c) if family != AF_INET => {
                let a = c.address();
                body[0] = AF_INET6;
                body[3] = match a {
                    _ if a.is_loopback() => RT_SCOPE_HOST,
                    _ if a.segments()[0] & 0xFFC0 == 0xFE80 => RT_SCOPE_LINK,
                    _ => RT_SCOPE_UNIVERSE,
                };
                Msg::new(RTM_NEWADDR, NLM_F_MULTI, req, &body).attr(IFA_ADDRESS, &a.octets())
            }
            _ => continue,
        };
        out.push(msg.done());
    }
}

/// A route in the main table, as struct rtmsg and its attributes.
struct Route {
    dst: IpCidr,
    gw: Option<IpAddress>,
    src: Option<IpAddress>,
    proto: u8,
    scope: u8,
    oif: u32,
}

fn octets(a: IpAddress) -> Vec<u8> {
    match a {
        IpAddress::Ipv4(a) => a.octets().to_vec(),
        IpAddress::Ipv6(a) => a.octets().to_vec(),
    }
}

fn route_msg(r: Route, req: &Req) -> Vec<u8> {
    let v6 = matches!(r.dst, IpCidr::Ipv6(_));
    let family = if v6 { AF_INET6 } else { AF_INET };
    let (len, table) = (r.dst.prefix_len(), RT_TABLE_MAIN);
    let body = [
        family,
        len,
        0,
        0,
        table,
        r.proto,
        r.scope,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_MULTI, req, &body)
        .attr(RTA_TABLE, &(RT_TABLE_MAIN as u32).to_le_bytes());
    if len > 0 {
        m = m.attr(RTA_DST, &octets(r.dst.address()));
    }
    if v6 {
        // As in Linux: 256 for a network, 1024 through a router.
        let metric: u32 = if r.gw.is_some() { 1024 } else { 256 };
        m = m.attr(RTA_PRIORITY, &metric.to_le_bytes());
    }
    if let Some(gw) = r.gw {
        m = m.attr(RTA_GATEWAY, &octets(gw));
    }
    if let Some(src) = r.src {
        m = m.attr(RTA_PREFSRC, &octets(src));
    }
    m.attr(RTA_OIF, &r.oif.to_le_bytes()).done()
}

/// The main table's routes of `family` (0: all) through interface `n`: its own networks,
/// routes through routers, and SLAAC's default route.
fn routes(net: &Net, n: usize, family: u8, req: &Req, out: &mut Vec<Vec<u8>>) {
    let i = &net.ifaces[n];
    if !i.up {
        return;
    }
    let wanted = |a: IpAddress| match a {
        IpAddress::Ipv4(_) => family != AF_INET6 && n != LO,
        IpAddress::Ipv6(_) => family != AF_INET,
    };
    let mut done = Vec::new();
    for c in i.iface.ip_addrs() {
        let network = IpCidr::new(stack::network(*c), c.prefix_len());
        let host = matches!(c, IpCidr::Ipv4(c) if c.prefix_len() == 32);
        // One route per network, however many of the card's addresses are on it.
        if host || !wanted(c.address()) || done.contains(&network) {
            continue;
        }
        done.push(network);
        let v4 = matches!(c, IpCidr::Ipv4(_));
        let route = Route {
            dst: network,
            gw: None,
            src: v4.then_some(c.address()),
            proto: RTPROT_KERNEL,
            scope: if v4 { RT_SCOPE_LINK } else { RT_SCOPE_UNIVERSE },
            oif: i.index,
        };
        out.push(route_msg(route, req));
    }
    let mine = |dst: IpCidr, gw: IpAddress| {
        net.routes
            .iter()
            .any(|r| r.iface == n && r.dst == dst && r.gw == gw)
    };
    for r in net
        .routes
        .iter()
        .filter(|r| r.iface == n && wanted(r.dst.address()))
    {
        let route = Route {
            dst: r.dst,
            gw: Some(r.gw),
            src: None,
            proto: RTPROT_BOOT,
            scope: RT_SCOPE_UNIVERSE,
            oif: i.index,
        };
        out.push(route_msg(route, req));
    }
    let slaac = i.iface.routes().get_default_ipv6_route();
    if let Some(r) = slaac.filter(|r| wanted(r.via_router) && !mine(r.cidr, r.via_router)) {
        let route = Route {
            dst: r.cidr,
            gw: Some(r.via_router),
            src: None,
            proto: RTPROT_RA,
            scope: RT_SCOPE_UNIVERSE,
            oif: i.index,
        };
        out.push(route_msg(route, req));
    }
}

/// Answers a dump request: one message per object, then NLMSG_DONE.
fn dump(req: &Req) -> Result<Vec<Vec<u8>>, usize> {
    let net = NET.lock();
    let family = req.body.first().copied().unwrap_or(0);
    let mut out = Vec::new();
    for n in 0..net.ifaces.len() {
        match req.ty {
            RTM_GETLINK => out.push(link(&net, n, req, NLM_F_MULTI)),
            RTM_GETADDR => addrs(&net, n, family, req, &mut out),
            _ => routes(&net, n, family, req, &mut out),
        }
    }
    out.push(Msg::new(NLMSG_DONE, NLM_F_MULTI, req, &0i32.to_le_bytes()).done());
    Ok(out)
}

/// RTM_GETLINK for one interface, by index or name.
fn get_link(req: &Req) -> Result<Vec<Vec<u8>>, usize> {
    let net = NET.lock();
    let n = link_of(&net, req)?;
    Ok(Vec::from([link(&net, n, req, 0)]))
}

/// The interface a struct ifinfomsg request names: by index, else by IFLA_IFNAME.
fn link_of(net: &Net, req: &Req) -> Result<usize, usize> {
    let body = req.body.get(..16).ok_or(EINVAL)?;
    match u32_at(body, 4) {
        0 => {
            let (_, name) = attrs(&req.body[16..])
                .find(|a| a.0 == IFLA_IFNAME)
                .ok_or(EINVAL)?;
            let name = name.split(|&b| b == 0).next().unwrap_or(&[]);
            let name = core::str::from_utf8(name).map_err(|_| ENODEV)?;
            net.find(name).ok_or(ENODEV)
        }
        index => index_of(net, index),
    }
}

/// RTM_NEWLINK/RTM_SETLINK: bringing an interface up or down.
// shortcut: other changes (name, MTU, address) are ignored.
fn set_link(req: &Req) -> Result<(), usize> {
    let mut net = NET.lock();
    let n = link_of(&net, req)?;
    let flags = u32_at(req.body, 8);
    let change = match u32_at(req.body, 12) {
        0 => u32::MAX, // older programs: every flag
        c => c,
    };
    if change & IFF_UP != 0 {
        net.set_up(n, flags & IFF_UP != 0);
    }
    Ok(())
}

/// An address of `family` in netlink's form.
fn ip_of(family: u8, d: &[u8]) -> Option<IpAddress> {
    match (family, d.len()) {
        (AF_INET, 4) => Some(IpAddress::v4(d[0], d[1], d[2], d[3])),
        (AF_INET6, 16) => Some(IpAddress::Ipv6(Ipv6Address::from_octets(
            d.try_into().unwrap(),
        ))),
        _ => None,
    }
}

/// The longest prefix of `family`; EAFNOSUPPORT for others.
fn max_prefix(family: u8) -> Result<u8, usize> {
    match family {
        AF_INET => Ok(32),
        AF_INET6 => Ok(128),
        _ => Err(EAFNOSUPPORT),
    }
}

/// RTM_NEWADDR/RTM_DELADDR.
fn set_addr(req: &Req) -> Result<(), usize> {
    let body = req.body.get(..8).ok_or(EINVAL)?;
    let (family, prefix) = (body[0], body[1]);
    if prefix > max_prefix(family)? {
        return Err(EINVAL);
    }
    let mut addr = None;
    for (ty, data) in attrs(&req.body[8..]) {
        // IFA_LOCAL is the address itself; IFA_ADDRESS is it too, unless point-to-point.
        if ty == IFA_LOCAL || ty == IFA_ADDRESS && addr.is_none() {
            addr = Some(data);
        }
    }
    let a = addr.and_then(|d| ip_of(family, d)).ok_or(EINVAL)?;
    let mut net = NET.lock();
    let n = index_of(&net, u32_at(body, 4))?;
    match req.ty {
        RTM_NEWADDR => net.add_addr(n, IpCidr::new(a, prefix)),
        _ => net.del_addr(n, a),
    }
}

/// RTM_NEWROUTE/RTM_DELROUTE.
fn set_route(req: &Req) -> Result<(), usize> {
    let body = req.body.get(..12).ok_or(EINVAL)?;
    let (family, dst_len) = (body[0], body[1]);
    if dst_len > max_prefix(family)? {
        return Err(EINVAL);
    }
    let mut dst = match family {
        AF_INET => IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
        _ => IpAddress::Ipv6(Ipv6Address::UNSPECIFIED),
    };
    let (mut gw, mut oif) = (None, None);
    for (ty, data) in attrs(&req.body[12..]) {
        match ty {
            RTA_DST => dst = ip_of(family, data).ok_or(EINVAL)?,
            RTA_GATEWAY => gw = Some(ip_of(family, data).ok_or(EINVAL)?),
            RTA_OIF if data.len() == 4 => oif = Some(u32_at(data, 0)),
            _ => {}
        }
    }
    let mut net = NET.lock();
    let dev = oif.map(|i| index_of(&net, i)).transpose()?;
    net.change_route(req.ty == RTM_NEWROUTE, IpCidr::new(dst, dst_len), gw, dev)
}

/// Netlink groups (RTNLGRP_*) a socket can join to hear of changes; bit g-1 of nl_groups.
const RTNLGRP_LINK: u32 = 1;
const RTNLGRP_IPV4_IFADDR: u32 = 5;
const RTNLGRP_IPV4_ROUTE: u32 = 7;
const RTNLGRP_IPV6_IFADDR: u32 = 9;
const RTNLGRP_IPV6_ROUTE: u32 = 11;
const NETLINK_ADD_MEMBERSHIP: usize = 1;
const NETLINK_DROP_MEMBERSHIP: usize = 2;

/// Sockets that joined a group.
static LISTENERS: IrqMutex<Vec<Weak<Netlink>>> = IrqMutex::new(Vec::new());

/// Tells the sockets in each group what changed since the last call: interfaces,
/// addresses and routes, found by comparing with what was reported then.
pub fn notify(net: &mut Net) {
    let req = Req {
        ty: 0,
        flags: 0,
        seq: 0,
        port: 0,
        header: &[],
        body: &[],
    };
    let mut now = BTreeMap::new();
    for n in 0..net.ifaces.len() {
        let mut msgs = Vec::from([link(net, n, &req, 0)]);
        addrs(net, n, 0, &req, &mut msgs);
        routes(net, n, 0, &req, &mut msgs);
        for m in msgs {
            // An interface is known by its index (in its ifinfomsg); the rest by all they say.
            let key = match u16::from_le_bytes([m[4], m[5]]) {
                RTM_NEWLINK => [&m[4..6], &m[20..24]].concat(),
                _ => m[4..].to_vec(),
            };
            now.insert(key, m);
        }
    }
    let old = core::mem::replace(&mut net.reported, now);
    for (k, m) in &net.reported {
        if old.get(k) != Some(m) {
            broadcast(m, false);
        }
    }
    for (k, m) in &old {
        if !net.reported.contains_key(k) {
            broadcast(m, true);
        }
    }
}

/// Queues event `m` (a RTM_NEW* message; `del`: the object went away) for its group.
fn broadcast(m: &[u8], del: bool) {
    let ty = u16::from_le_bytes([m[4], m[5]]);
    let group = match (ty, m[16]) {
        (RTM_NEWLINK, _) => RTNLGRP_LINK,
        (RTM_NEWADDR, AF_INET) => RTNLGRP_IPV4_IFADDR,
        (RTM_NEWADDR, _) => RTNLGRP_IPV6_IFADDR,
        (_, AF_INET) => RTNLGRP_IPV4_ROUTE,
        _ => RTNLGRP_IPV6_ROUTE,
    };
    let mut m = m.to_vec();
    m[4..6].copy_from_slice(&(ty + del as u16).to_le_bytes()); // RTM_DEL* follows RTM_NEW*
    m[6..8].fill(0); // not part of a dump
    let mut listeners = LISTENERS.lock();
    listeners.retain(|l| l.strong_count() > 0);
    for l in listeners.iter().filter_map(Weak::upgrade) {
        let mut st = l.st.lock();
        if !st.groups.contains(&group) {
            continue;
        }
        if st.queued < BUF {
            st.queued += m.len();
            st.replies.push_back(m.clone());
            drop(st);
            l.wq.wake_all();
        } else {
            // Linux reports an overrun as ENOBUFS on the next recv.
            st.err = ENOBUFS;
            drop(st);
            l.wq.wake_all();
        }
    }
}

/// Answers one request.
fn answer(req: &Req) -> Vec<Vec<u8>> {
    let done = match req.ty {
        RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE if req.flags & NLM_F_DUMP != 0 => dump(req),
        RTM_GETLINK => get_link(req),
        RTM_NEWLINK | RTM_SETLINK => set_link(req).map(|()| Vec::new()),
        RTM_NEWADDR | RTM_DELADDR => set_addr(req).map(|()| Vec::new()),
        RTM_NEWROUTE | RTM_DELROUTE => set_route(req).map(|()| Vec::new()),
        _ => Err(EOPNOTSUPP),
    };
    let error = match done {
        Ok(replies) if req.flags & NLM_F_ACK == 0 || !replies.is_empty() => return replies,
        Ok(_) => 0,
        Err(e) => -(e as i32),
    };
    // struct nlmsgerr: the error (0 acknowledges), then the request's header.
    let mut body = Vec::from(error.to_le_bytes());
    body.extend_from_slice(req.header);
    Vec::from([Msg::new(NLMSG_ERROR, NLM_F_CAPPED, req, &body).done()])
}

struct State {
    /// Port id: 0 until bound (explicitly, or by the first send).
    port: u32,
    /// Datagrams waiting to be received.
    replies: VecDeque<Vec<u8>>,
    queued: usize,
    /// Groups joined (netlink group ids, 1-based).
    groups: BTreeSet<u32>,
    /// Whether it is in LISTENERS.
    listed: bool,
    /// A receive error to report (e.g. ENOBUFS when a multicast event was dropped).
    err: usize,
}

pub struct Netlink {
    me: Weak<Netlink>,
    /// SOCK_RAW or SOCK_DGRAM; they behave the same.
    ty: usize,
    st: IrqMutex<State>,
    wq: WaitQueue,
}

impl Netlink {
    pub fn new(ty: usize) -> Arc<Netlink> {
        Arc::new_cyclic(|me| Netlink {
            me: me.clone(),
            ty,
            st: IrqMutex::new(State {
                port: 0,
                replies: VecDeque::new(),
                queued: 0,
                groups: BTreeSet::new(),
                listed: false,
                err: 0,
            }),
            wq: WaitQueue::new(),
        })
    }

    /// Joins/leaves group ids from a 32-bit sockaddr_nl bitmask (bit g-1 = group g).
    fn set_groups_mask(&self, mask: u32) {
        let first = {
            let mut st = self.st.lock();
            st.groups.clear();
            for g in 1..=32u32 {
                if mask & (1 << (g - 1)) != 0 {
                    st.groups.insert(g);
                }
            }
            let first = !st.groups.is_empty() && !st.listed;
            st.listed |= first;
            first
        };
        if first {
            LISTENERS.lock().push(self.me.clone());
        }
    }

    /// Joins or leaves one multicast group.
    fn change_group(&self, group: u32, join: bool) {
        let first = {
            let mut st = self.st.lock();
            if join {
                st.groups.insert(group);
            } else {
                st.groups.remove(&group);
            }
            let first = !st.groups.is_empty() && !st.listed;
            st.listed |= first;
            first
        };
        if first {
            LISTENERS.lock().push(self.me.clone());
        }
    }

    /// Takes port id `want`, or (0) the process id, or else a free one.
    fn bind_port(st: &mut State, want: u32) -> Result<(), usize> {
        if st.port != 0 {
            return if want == 0 || want == st.port {
                Ok(())
            } else {
                Err(EINVAL)
            };
        }
        let mut ports = PORTS.lock();
        let port = match want {
            0 => {
                let pid = process::current_pid() as u32;
                let mut p = pid;
                while ports.contains(&p) {
                    p = NEXT_PORT.fetch_sub(1, Relaxed);
                }
                p
            }
            p if ports.contains(&p) => return Err(EADDRINUSE),
            p => p,
        };
        ports.insert(port);
        st.port = port;
        Ok(())
    }
}

/// A struct sockaddr_nl: family, pad, port id, multicast groups.
fn sockaddr_nl(port: u32, groups: u32) -> Vec<u8> {
    let mut a = Vec::from(AF_NETLINK.to_le_bytes());
    a.extend([0, 0]);
    a.extend(port.to_le_bytes());
    a.extend(groups.to_le_bytes());
    a
}

/// The port id in a struct sockaddr_nl.
fn parse(addr: &[u8]) -> Result<u32, usize> {
    if addr.len() < 12 {
        return Err(EINVAL);
    }
    if u16::from_le_bytes([addr[0], addr[1]]) != AF_NETLINK {
        return Err(EAFNOSUPPORT);
    }
    Ok(u32_at(addr, 4))
}

impl Drop for Netlink {
    fn drop(&mut self) {
        let port = self.st.lock().port;
        if port != 0 {
            PORTS.lock().remove(&port);
        }
    }
}

impl Socket for Netlink {
    fn bind(&self, addr: &[u8]) -> Result<(), usize> {
        let port = parse(addr)?;
        Self::bind_port(&mut self.st.lock(), port)?;
        self.set_groups_mask(u32_at(addr, 8));
        Ok(())
    }

    fn connect(&self, addr: &[u8], _nonblock: bool) -> Result<(), usize> {
        parse(addr).map(|_| ())
    }

    fn listen(&self, _backlog: usize) -> Result<(), usize> {
        Err(EOPNOTSUPP)
    }

    fn accept(&self, _nonblock: bool) -> Result<(Arc<dyn Stream>, Vec<u8>), usize> {
        Err(EOPNOTSUPP)
    }

    fn send(
        &self,
        data: &[u8],
        _fds: Vec<Arc<OpenFile>>,
        to: Option<&[u8]>,
        _flags: u32,
        _nonblock: bool,
    ) -> Result<usize, usize> {
        // shortcut: only the kernel (port 0) is reachable, not other netlink sockets.
        if to.map(parse).transpose()?.is_some_and(|p| p != 0) {
            return Err(ECONNREFUSED);
        }
        let port = {
            let mut st = self.st.lock();
            Self::bind_port(&mut st, 0)?;
            if st.queued >= BUF {
                return Err(ENOBUFS);
            }
            st.port
        };
        let mut replies: Vec<Vec<u8>> = Vec::new();
        let mut rest = data;
        while rest.len() >= 16 {
            let len = u32_at(rest, 0) as usize;
            if len < 16 || len > rest.len() {
                break;
            }
            let req = Req {
                ty: u16::from_le_bytes([rest[4], rest[5]]),
                flags: u16::from_le_bytes([rest[6], rest[7]]),
                seq: u32_at(rest, 8),
                port,
                header: &rest[..16],
                body: &rest[16..len],
            };
            if req.flags & NLM_F_REQUEST != 0 {
                // A dump's messages share datagrams; other replies get one each.
                let multi = req.flags & NLM_F_DUMP != 0;
                let mut first = true;
                for m in answer(&req) {
                    match replies.last_mut() {
                        Some(d) if multi && !first && d.len() + m.len() <= DATAGRAM => d.extend(m),
                        _ => replies.push(m),
                    }
                    first = false;
                }
            }
            rest = rest.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        }
        if !replies.is_empty() {
            let mut st = self.st.lock();
            st.queued += replies.iter().map(|r| r.len()).sum::<usize>();
            st.replies.extend(replies);
            drop(st);
            self.wq.wake_all();
        }
        Ok(data.len())
    }

    fn recv(&self, buf: &mut [u8], flags: u32, nonblock: bool) -> Result<Received, usize> {
        let peek = flags & MSG_PEEK != 0;
        block(&self.wq, nonblock, || {
            let mut st = self.st.lock();
            if st.err != 0 {
                let err = st.err;
                if !peek {
                    st.err = 0;
                }
                return Some(Err(err));
            }
            let d = st.replies.front()?;
            let len = d.len().min(buf.len());
            buf[..len].copy_from_slice(&d[..len]);
            let full = d.len();
            if !peek {
                st.replies.pop_front();
                st.queued -= full;
            }
            Some(Ok(Received {
                len,
                full,
                from: Some(sockaddr_nl(0, 0)),
                fds: Vec::new(),
                cmsgs: Vec::new(),
            }))
        })
    }

    fn shutdown(&self, _how: usize) -> Result<(), usize> {
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        let st = self.st.lock();
        let mut mask = 0u32;
        for &g in &st.groups {
            if (1..=32).contains(&g) {
                mask |= 1 << (g - 1);
            }
        }
        sockaddr_nl(st.port, mask)
    }

    fn peer_name(&self) -> Result<Vec<u8>, usize> {
        Ok(sockaddr_nl(0, 0))
    }

    fn getsockopt(&self, level: usize, opt: usize) -> Result<Vec<u8>, usize> {
        const SO_TYPE: usize = 3;
        const SO_ERROR: usize = 4;
        const SO_SNDBUF: usize = 7;
        const SO_RCVBUF: usize = 8;
        const SO_PROTOCOL: usize = 38;
        const SO_DOMAIN: usize = 39;
        let int = |v: usize| Ok((v as i32).to_le_bytes().to_vec());
        match (level, opt) {
            (SOL_SOCKET, SO_TYPE) => int(self.ty),
            (SOL_SOCKET, SO_ERROR) => {
                let mut st = self.st.lock();
                let err = st.err;
                st.err = 0;
                int(err)
            }
            (SOL_SOCKET, SO_PROTOCOL) => int(0),
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => int(BUF),
            (SOL_SOCKET, SO_DOMAIN) => int(AF_NETLINK as usize),
            _ => Err(ENOPROTOOPT),
        }
    }

    // shortcut: buffer sizes and the other netlink options (extended acks, strict
    // checking) are accepted and ignored.
    fn setsockopt(&self, level: usize, opt: usize, val: &[u8]) -> Result<(), usize> {
        match (level, opt) {
            (SOL_NETLINK, NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP) => {
                let g = val.get(..4).ok_or(EINVAL)?;
                let g = u32::from_le_bytes(g.try_into().unwrap());
                if g >= 1 {
                    self.change_group(g, opt == NETLINK_ADD_MEMBERSHIP);
                }
                Ok(())
            }
            (SOL_SOCKET | SOL_NETLINK, _) => Ok(()),
            _ => Err(ENOPROTOOPT),
        }
    }
}

impl Stream for Netlink {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, usize> {
        Ok(self.recv(buf, 0, nonblock)?.len)
    }

    fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, usize> {
        self.send(data, Vec::new(), None, 0, nonblock)
    }

    fn poll(&self) -> u32 {
        let st = self.st.lock();
        let mut flags = POLLOUT | POLLWRNORM;
        if !st.replies.is_empty() {
            flags |= POLLIN | POLLRDNORM;
        }
        if st.err != 0 {
            flags |= POLLERR;
        }
        flags
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn describe(&self) -> String {
        format!("socket:[{}]", self as *const Netlink as usize & 0xffff_ffff)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn socket(&self) -> Option<&dyn Socket> {
        Some(self)
    }
}
