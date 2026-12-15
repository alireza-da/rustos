//! The SIOC* ioctls ifconfig and route use to inspect and configure interfaces.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::wire::{IpCidr, Ipv4Cidr};

use super::stack::{LO, NET, Net};
use crate::syscall::errno::{EADDRNOTAVAIL, EINVAL, ENETUNREACH, ENODEV, EOPNOTSUPP, ESRCH};

pub const SIOCADDRT: usize = 0x890B;
pub const SIOCDELRT: usize = 0x890C;
const SIOCGIFNAME: usize = 0x8910;
pub const SIOCGIFCONF: usize = 0x8912;
const SIOCGIFFLAGS: usize = 0x8913;
const SIOCSIFFLAGS: usize = 0x8914;
const SIOCGIFADDR: usize = 0x8915;
const SIOCSIFADDR: usize = 0x8916;
const SIOCGIFDSTADDR: usize = 0x8917;
const SIOCSIFDSTADDR: usize = 0x8918;
const SIOCGIFBRDADDR: usize = 0x8919;
const SIOCSIFBRDADDR: usize = 0x891A;
const SIOCGIFNETMASK: usize = 0x891B;
const SIOCSIFNETMASK: usize = 0x891C;
const SIOCGIFMETRIC: usize = 0x891D;
const SIOCSIFMETRIC: usize = 0x891E;
const SIOCGIFMTU: usize = 0x8921;
const SIOCGIFHWADDR: usize = 0x8927;
const SIOCGIFINDEX: usize = 0x8933;
const SIOCGIFTXQLEN: usize = 0x8942;
const SIOCGIFMAP: usize = 0x8970;

pub const IFREQ: usize = 40;
const IFF_UP: u16 = 0x1;
const IFF_BROADCAST: u16 = 0x2;
const IFF_LOOPBACK: u16 = 0x8;
const IFF_RUNNING: u16 = 0x40;
const IFF_MULTICAST: u16 = 0x1000;
pub const RTF_GATEWAY: u16 = 0x2;
const RTF_HOST: u16 = 0x4;
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;

pub fn is_ifreq(cmd: usize) -> bool {
    (0x8910..=0x8970).contains(&cmd) && cmd != SIOCGIFCONF
}

fn sockaddr_in(a: Ipv4Addr) -> [u8; 16] {
    let mut s = [0; 16];
    s[0..2].copy_from_slice(&2u16.to_le_bytes());
    s[4..8].copy_from_slice(&a.octets());
    s
}

/// The IPv4 address in a sockaddr_in.
pub fn ipv4_of(s: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(s[4], s[5], s[6], s[7])
}

fn name_of(req: &[u8]) -> &str {
    let name = &req[..16];
    let len = name.iter().position(|&b| b == 0).unwrap_or(16);
    core::str::from_utf8(&name[..len]).unwrap_or("")
}

/// Interface `n`'s IFF_* flags.
pub fn flags(net: &Net, n: usize) -> u16 {
    let kind = if n == LO {
        IFF_LOOPBACK
    } else {
        IFF_BROADCAST | IFF_MULTICAST
    };
    let up = if net.ifaces[n].up {
        IFF_UP | IFF_RUNNING
    } else {
        0
    };
    kind | up
}

fn v4(net: &Net, n: usize) -> Option<Ipv4Cidr> {
    net.ifaces[n].iface.ip_addrs().iter().find_map(|c| match c {
        IpCidr::Ipv4(c) => Some(*c),
        _ => None,
    })
}

/// Handles an ifreq ioctl in place; returns whether `req` must be copied back.
pub fn ifreq(cmd: usize, req: &mut [u8; IFREQ]) -> Result<bool, usize> {
    let mut net = NET.lock();
    if cmd == SIOCGIFNAME {
        let index = u32::from_le_bytes(req[16..20].try_into().unwrap());
        let i = net.ifaces.iter().find(|i| i.index == index).ok_or(ENODEV)?;
        req[..16].fill(0);
        req[..i.name.len()].copy_from_slice(i.name.as_bytes());
        return Ok(true);
    }
    let n = net.find(name_of(req)).ok_or(ENODEV)?;
    let int = |v: u32| v.to_le_bytes();
    let data = &mut req[16..];
    let addr = || v4(&net, n).ok_or(EADDRNOTAVAIL);
    let out: Option<[u8; 16]> = match cmd {
        SIOCGIFFLAGS => {
            let mut s = [0; 16];
            s[..2].copy_from_slice(&flags(&net, n).to_le_bytes());
            Some(s)
        }
        SIOCGIFADDR => Some(sockaddr_in(addr()?.address())),
        SIOCGIFNETMASK => Some(sockaddr_in(addr()?.netmask())),
        SIOCGIFBRDADDR => {
            let c = addr()?;
            let host = !u32::from(c.netmask());
            Some(sockaddr_in(Ipv4Addr::from(u32::from(c.address()) | host)))
        }
        SIOCGIFDSTADDR => Some(sockaddr_in(Ipv4Addr::UNSPECIFIED)),
        SIOCGIFHWADDR => {
            let mut s = [0; 16];
            let (family, mac) = match net.ifaces[n].mac() {
                Some(mac) => (ARPHRD_ETHER, mac),
                None => (ARPHRD_LOOPBACK, [0; 6]),
            };
            s[..2].copy_from_slice(&family.to_le_bytes());
            s[2..8].copy_from_slice(&mac);
            Some(s)
        }
        SIOCGIFMTU | SIOCGIFINDEX | SIOCGIFMETRIC | SIOCGIFTXQLEN => {
            let v = match cmd {
                SIOCGIFMTU => net.ifaces[n].mtu() as u32,
                SIOCGIFINDEX => net.ifaces[n].index,
                SIOCGIFTXQLEN => 1000,
                _ => 0,
            };
            let mut s = [0; 16];
            s[..4].copy_from_slice(&int(v));
            Some(s)
        }
        SIOCGIFMAP => {
            req[16..].fill(0); // struct ifmap fills the whole 24-byte union
            return Ok(true);
        }
        SIOCSIFFLAGS => {
            let up = u16::from_le_bytes([data[0], data[1]]) & IFF_UP != 0;
            // shortcut: lo stays up.
            if n != LO {
                net.ifaces[n].up = up;
            }
            None
        }
        SIOCSIFADDR => {
            let a = ipv4_of(data);
            // Like Linux: a new address gets its class's netmask.
            let prefix = match a.octets()[0] {
                0..128 => 8,
                128..192 => 16,
                _ => 24,
            };
            let cidr = (!a.is_unspecified()).then(|| Ipv4Cidr::new(a, prefix));
            net.set_ipv4(n, cidr);
            None
        }
        SIOCSIFNETMASK => {
            let mask = u32::from(ipv4_of(data));
            if mask.leading_ones() != mask.count_ones() {
                return Err(EINVAL);
            }
            let c = addr()?;
            net.set_ipv4(n, Some(Ipv4Cidr::new(c.address(), mask.count_ones() as u8)));
            None
        }
        // shortcut: broadcast and point-to-point addresses follow from the netmask; metric is unused.
        SIOCSIFBRDADDR | SIOCSIFDSTADDR | SIOCSIFMETRIC => None,
        _ => return Err(EOPNOTSUPP),
    };
    match out {
        Some(s) => {
            req[16..32].copy_from_slice(&s);
            Ok(true)
        }
        None => Ok(false),
    }
}

/// SIOCGIFCONF: one ifreq (name and address) per interface with an IPv4 address.
pub fn ifconf() -> Vec<[u8; IFREQ]> {
    let net = NET.lock();
    (0..net.ifaces.len())
        .filter_map(|n| {
            let c = v4(&net, n)?;
            let name = net.ifaces[n].name.as_bytes();
            let mut r = [0; IFREQ];
            r[..name.len()].copy_from_slice(name);
            r[16..32].copy_from_slice(&sockaddr_in(c.address()));
            Some(r)
        })
        .collect()
}

/// SIOCADDRT/SIOCDELRT: routes through routers. Routes to a card's own network exist while
/// it has an address.
pub fn route(
    add: bool,
    dst: Ipv4Addr,
    gw: Ipv4Addr,
    mask: Ipv4Addr,
    flags: u16,
    dev: Option<&str>,
) -> Result<(), usize> {
    let mut net = NET.lock();
    let dev = dev.map(|d| net.find(d).ok_or(ENODEV)).transpose()?;
    let on_link = |net: &Net, a: Ipv4Addr| {
        (1..net.ifaces.len()).find(|&n| {
            dev.is_none_or(|d| d == n) && v4(net, n).is_some_and(|c| c.contains_addr(&a))
        })
    };
    let mask = u32::from(if flags & RTF_HOST != 0 {
        Ipv4Addr::BROADCAST
    } else {
        mask
    });
    if mask.leading_ones() != mask.count_ones() || u32::from(dst) & !mask != 0 {
        return Err(EINVAL);
    }
    let cidr = Ipv4Cidr::new(dst, mask.count_ones() as u8);
    let own = on_link(&net, dst).is_some_and(|n| v4(&net, n).is_some_and(|c| c.network() == cidr));
    if flags & RTF_GATEWAY == 0 || gw.is_unspecified() && !add {
        if own {
            return Ok(()); // a card's own network: there while it has the address
        }
        if add {
            // shortcut: no device routes to other networks (smoltcp only reaches
            // neighbours on its own networks).
            return Err(EOPNOTSUPP);
        }
    }
    if add {
        let n = on_link(&net, gw).ok_or(ENETUNREACH)?;
        return net.add_route(cidr, gw, n);
    }
    let gone = net.remove_routes(|r| {
        r.dst == cidr && (gw.is_unspecified() || r.gw == gw) && dev.is_none_or(|d| d == r.iface)
    });
    if gone == 0 { Err(ESRCH) } else { Ok(()) }
}
