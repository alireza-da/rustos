//! /proc/net: interfaces, routes, DNS servers and sockets, in Linux's formats (what
//! ifconfig, route, netstat and the resolver read).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use core::net::{Ipv4Addr, Ipv6Addr};

use smoltcp::socket::{Socket, tcp};
use smoltcp::wire::{IpAddress, IpCidr};

use super::stack::NET;

pub const FILES: [&str; 9] = [
    "dev",
    "route",
    "ipv6_route",
    "pnp",
    "if_inet6",
    "tcp",
    "tcp6",
    "udp",
    "udp6",
];

/// The text of /proc/net/`FILES[n]`.
pub fn read(n: usize) -> String {
    let net = NET.lock();
    let mut s = String::new();
    match FILES[n] {
        "dev" => {
            s.push_str(
                "Inter-|   Receive                                                |  Transmit\n",
            );
            s.push_str(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
            for i in &net.ifaces {
                let t = i.stats();
                let _ = writeln!(
                    s,
                    "{:>6}:{:>8} {:>7}    0    0    0     0          0         0 {:>8} {:>7}    0    0    0     0       0          0",
                    i.name, t.rx_bytes, t.rx_packets, t.tx_bytes, t.tx_packets
                );
            }
        }
        "route" => {
            s.push_str("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
            for i in net.ifaces.iter().skip(1).filter(|i| i.up) {
                let v4 = i.iface.ip_addrs().iter().filter_map(|c| match c {
                    IpCidr::Ipv4(c) => Some(*c),
                    _ => None,
                });
                let mut route = |dst: Ipv4Addr, gw: Ipv4Addr, flags: u16, mask: Ipv4Addr| {
                    let _ = writeln!(
                        s,
                        "{}\t{}\t{}\t{flags:04X}\t0\t0\t0\t{}\t0\t0\t0",
                        i.name,
                        hex4(dst),
                        hex4(gw),
                        hex4(mask)
                    );
                };
                const UP: u16 = 1;
                const GATEWAY: u16 = 2;
                const HOST: u16 = 4;
                for r in net
                    .routes
                    .iter()
                    .filter(|r| net.ifaces[r.iface].name == i.name)
                {
                    let (IpCidr::Ipv4(dst), IpAddress::Ipv4(gw)) = (r.dst, r.gw) else {
                        continue; // the file is IPv4 only, as in Linux
                    };
                    let host = if dst.prefix_len() == 32 { HOST } else { 0 };
                    route(dst.address(), gw, UP | GATEWAY | host, dst.netmask());
                }
                for c in v4 {
                    route(
                        c.network().address(),
                        Ipv4Addr::UNSPECIFIED,
                        0x1,
                        c.netmask(),
                    );
                }
            }
        }
        "ipv6_route" => {
            // Linux /proc/net/ipv6_route: dst dst_prefix src src_prefix next_hop metric refcnt use flags ifname
            for (n, i) in net.ifaces.iter().enumerate().filter(|(_, i)| i.up) {
                let mut done: BTreeSet<IpCidr> = BTreeSet::new();
                let mut row = |dst: IpCidr, gw: IpAddress, flags: u32| {
                    let IpCidr::Ipv6(d) = dst else { return };
                    let gw = match gw {
                        IpAddress::Ipv6(g) => g.octets(),
                        _ => Ipv6Addr::UNSPECIFIED.octets(),
                    };
                    let _ = writeln!(
                        s,
                        "{} {:02x} {} 00 {} {:08x} {:08x} {:08x} {:08x} {:>8}",
                        hex6(d.address().octets()),
                        d.prefix_len(),
                        hex6(Ipv6Addr::UNSPECIFIED.octets()),
                        hex6(gw),
                        0u32,
                        0u32,
                        0u32,
                        flags,
                        i.name
                    );
                };
                const UP: u32 = 0x0001;
                const GATEWAY: u32 = 0x0002;
                const HOST: u32 = 0x0004;
                for c in i.iface.ip_addrs() {
                    let IpCidr::Ipv6(c) = *c else { continue };
                    // connected network route (skip host /128, like a Linux on-link route)
                    if c.prefix_len() == 128 {
                        continue;
                    }
                    let net_addr =
                        IpCidr::new(super::stack::network(IpCidr::Ipv6(c)), c.prefix_len());
                    if !done.insert(net_addr) {
                        continue;
                    }
                    row(net_addr, IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED), UP);
                }
                for r in net.routes.iter().filter(|r| r.iface == n) {
                    let IpCidr::Ipv6(_) = r.dst else { continue };
                    let host = if r.dst.prefix_len() == 128 { HOST } else { 0 };
                    row(r.dst, r.gw, UP | GATEWAY | host);
                }
                if let Some(r) = i.iface.routes().get_default_ipv6_route() {
                    let dst = r.cidr;
                    let gw = r.via_router;
                    let present = net
                        .routes
                        .iter()
                        .any(|rr| rr.iface == n && rr.dst == dst && rr.gw == gw);
                    if !present {
                        row(dst, gw, UP | GATEWAY);
                    }
                }
            }
        }
        "pnp" => {
            for d in &net.dns {
                let _ = writeln!(s, "nameserver {d}");
            }
        }
        "if_inet6" => {
            for i in &net.ifaces {
                for c in i.iface.ip_addrs() {
                    let IpCidr::Ipv6(c) = c else { continue };
                    let a = c.address();
                    let scope = match a {
                        _ if a.is_loopback() => 0x10,
                        _ if a.segments()[0] & 0xffc0 == 0xfe80 => 0x20,
                        _ => 0,
                    };
                    let hex: String = a.octets().iter().map(|b| format!("{b:02x}")).collect();
                    let _ = writeln!(
                        s,
                        "{hex} {:02x} {:02x} {scope:02x} 80 {:>8}",
                        i.index,
                        c.prefix_len(),
                        i.name
                    );
                }
            }
        }
        file => {
            let (is_tcp, v6) = (file.starts_with("tcp"), file.ends_with('6'));
            // Sockets on several interfaces show once (UDP bound to any address has one per
            // interface). The any address is IPv6 if an IPv6 socket asked for it.
            let mut lines = BTreeSet::new();
            let any = |a: Option<IpAddress>, tagged_v6: bool| match a {
                Some(a) => (is_v6(a) == v6).then_some(a),
                None => (tagged_v6 == v6).then_some(unspecified(v6)),
            };
            let listen = |a: IpAddress, port: u16, st: u8| {
                format!(
                    "{}:{port:04X} {}:0000 {st:02X}",
                    addr(a),
                    addr(unspecified(v6))
                )
            };
            if is_tcp {
                for l in net.listeners.values() {
                    if let Some(a) = any(l.endpoint.addr, l.v6) {
                        lines.insert(listen(a, l.endpoint.port, 0xA));
                    }
                }
            }
            for (n, i) in net.ifaces.iter().enumerate() {
                for (h, sock) in i.sockets.iter() {
                    let line = match sock {
                        Socket::Tcp(t) if is_tcp => {
                            // Listening ones were listed above.
                            let (Some(l), Some(r)) = (t.local_endpoint(), t.remote_endpoint())
                            else {
                                continue;
                            };
                            if is_v6(l.addr) != v6 {
                                continue;
                            }
                            format!(
                                "{}:{:04X} {}:{:04X} {:02X}",
                                addr(l.addr),
                                l.port,
                                addr(r.addr),
                                r.port,
                                state(t.state())
                            )
                        }
                        Socket::Udp(u) if !is_tcp => {
                            let l = u.endpoint();
                            let Some(a) = any(l.addr, net.v6_any.contains(&(n, h))) else {
                                continue;
                            };
                            listen(a, l.port, 7)
                        }
                        _ => continue,
                    };
                    lines.insert(line);
                }
            }
            let pad = if v6 { 32 } else { 8 };
            let _ = writeln!(
                s,
                "  sl  {:<w$} {:<w$} st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
                "local_address",
                "rem_address",
                w = pad + 5
            );
            for (n, l) in lines.iter().enumerate() {
                let _ = writeln!(
                    s,
                    "{n:>4}: {l} 00000000:00000000 00:00000000 00000000     0        0 0"
                );
            }
        }
    }
    s
}

fn unspecified(v6: bool) -> IpAddress {
    match v6 {
        true => IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED),
        false => IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
    }
}

fn is_v6(a: IpAddress) -> bool {
    matches!(a, IpAddress::Ipv6(_))
}

/// An IPv4 address as the host-order hex word Linux prints.
fn hex4(a: Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(a.octets()))
}

fn hex6(a: [u8; 16]) -> String {
    a.chunks(4)
        .map(|w| format!("{:08X}", u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
        .collect()
}

fn addr(a: IpAddress) -> String {
    match a {
        IpAddress::Ipv4(a) => hex4(a),
        IpAddress::Ipv6(a) => a
            .octets()
            .chunks(4)
            .map(|w| format!("{:08X}", u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
            .collect(),
    }
}

fn state(s: tcp::State) -> u8 {
    use tcp::State::*;
    match s {
        Established => 1,
        SynSent => 2,
        SynReceived => 3,
        FinWait1 => 4,
        FinWait2 => 5,
        TimeWait => 6,
        Closed => 7,
        CloseWait => 8,
        LastAck => 9,
        Listen => 0xA,
        Closing => 0xB,
    }
}
