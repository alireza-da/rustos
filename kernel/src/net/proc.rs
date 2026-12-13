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

pub const FILES: [&str; 8] = [
    "dev", "route", "pnp", "if_inet6", "tcp", "tcp6", "udp", "udp6",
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
                if let Some(gw) = i.gateway {
                    route(Ipv4Addr::UNSPECIFIED, gw, 0x3, Ipv4Addr::UNSPECIFIED);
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
            // Sockets on several interfaces show once (a listener has one per interface).
            let mut lines = BTreeSet::new();
            for i in &net.ifaces {
                for (_, sock) in i.sockets.iter() {
                    let line = match sock {
                        Socket::Tcp(t) if is_tcp => {
                            let (Some(l), r) = (t.local_endpoint(), t.remote_endpoint()) else {
                                if t.state() != tcp::State::Listen {
                                    continue;
                                }
                                let l = t.listen_endpoint();
                                let a = l.addr.unwrap_or(unspecified(v6));
                                if is_v6(a) != v6 {
                                    continue;
                                }
                                lines.insert(format!(
                                    "{}:{:04X} {}:0000 0A",
                                    addr(a),
                                    l.port,
                                    addr(unspecified(v6))
                                ));
                                continue;
                            };
                            if is_v6(l.addr) != v6 {
                                continue;
                            }
                            let r = r.map_or((unspecified(v6), 0), |r| (r.addr, r.port));
                            format!(
                                "{}:{:04X} {}:{:04X} {:02X}",
                                addr(l.addr),
                                l.port,
                                addr(r.0),
                                r.1,
                                state(t.state())
                            )
                        }
                        Socket::Udp(u) if !is_tcp => {
                            let l = u.endpoint();
                            // shortcut: an unbound-address UDP socket shows in both udp and udp6.
                            let a = l.addr.unwrap_or(unspecified(v6));
                            if is_v6(a) != v6 {
                                continue;
                            }
                            format!(
                                "{}:{:04X} {}:0000 07",
                                addr(a),
                                l.port,
                                addr(unspecified(v6))
                            )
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
