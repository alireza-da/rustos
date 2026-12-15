//! The TCP/IP stack (smoltcp) and the interfaces it runs on: `lo`, and one per network
//! card. Each interface has its own smoltcp sockets; a socket that must hear on every
//! interface (a listener or UDP socket bound to any address) has one per interface.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use smoltcp::iface::{
    self, Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet,
};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, tcp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Cidr, Ipv6Address,
    Ipv6Cidr,
};

use crate::sync::Lock;
use crate::syscall::errno::{EADDRINUSE, EEXIST, ENOMEM};
use crate::wait::{self, WaitQueue};
use crate::{arch, drivers, sched};

/// A network card, as the stack sees it.
pub trait Nic: Send {
    /// Its Ethernet address; `None` for a link without one (loopback).
    fn mac(&self) -> Option<[u8; 6]>;
    /// The next received frame.
    fn recv(&mut self) -> Option<Vec<u8>>;
    /// Sends `frame`, or drops it if the card has no room.
    fn send(&mut self, frame: &[u8]);
    /// Whether `recv` has more right now without waiting for the device (loopback).
    fn pending(&self) -> bool {
        false
    }
    /// Whether the card raises no interrupts, so it must be polled.
    fn polled(&self) -> bool {
        false
    }
    fn mtu(&self) -> usize {
        1500
    }
}

#[derive(Default, Clone, Copy, PartialEq)]
pub struct Stats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

struct Phy {
    nic: Box<dyn Nic>,
    stats: Stats,
}

pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut Phy);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        self.0.stats.tx_packets += 1;
        self.0.stats.tx_bytes += len as u64;
        self.0.nic.send(&frame);
        r
    }
}

impl Device for Phy {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.nic.recv()?;
        self.stats.rx_packets += 1;
        self.stats.rx_bytes += frame.len() as u64;
        Some((Rx(frame), Tx(self)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        let ethernet = self.nic.mac().is_some();
        caps.medium = if ethernet {
            Medium::Ethernet
        } else {
            Medium::Ip
        };
        caps.max_transmission_unit = self.nic.mtu() + if ethernet { 14 } else { 0 };
        caps
    }
}

/// The loopback device: whatever is sent comes straight back.
struct Loopback(VecDeque<Vec<u8>>);

impl Nic for Loopback {
    fn mac(&self) -> Option<[u8; 6]> {
        None
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        self.0.pop_front()
    }

    fn send(&mut self, frame: &[u8]) {
        if self.0.len() < 1024 {
            self.0.push_back(frame.to_vec());
        }
    }

    fn pending(&self) -> bool {
        !self.0.is_empty()
    }

    fn mtu(&self) -> usize {
        65535 // the largest IPv4 packet
    }
}

pub struct Iface {
    pub name: String,
    /// Linux interface index (lo is 1).
    pub index: u32,
    pub iface: Interface,
    phy: Phy,
    pub sockets: SocketSet<'static>,
    pub up: bool,
    dhcp: Option<SocketHandle>,
}

impl Iface {
    pub fn stats(&self) -> Stats {
        self.phy.stats
    }

    pub fn mac(&self) -> Option<[u8; 6]> {
        self.phy.nic.mac()
    }

    pub fn mtu(&self) -> usize {
        self.phy.nic.mtu()
    }
}

/// A listening TCP socket: smoltcp sockets waiting in Listen on each interface, and the
/// connections they turned into, waiting for accept.
pub struct Listener {
    pub endpoint: IpListenEndpoint,
    /// Whether an IPv6 socket listens (it matters only for the any address).
    pub v6: bool,
    ifaces: Vec<usize>,
    pub backlog: usize,
    pool: Vec<(usize, SocketHandle)>,
    pub ready: VecDeque<(usize, SocketHandle)>,
}

/// Listening smoltcp sockets kept per interface per listener: how many connections can be
/// in the handshake at once.
const POOL: usize = 4;
/// TCP buffer sizes: the receive window and how much a send can queue.
// shortcut: under 64 KiB, so no window scaling. With it, smoltcp 0.14 rounds the window it
// advertises, drops the byte past it, and its zero-window probes skip that byte: the
// connection wedges. Raise past 64 KiB (for fast long-distance links) once that is fixed.
const TCP_BUF: usize = 65535;
/// How long a closed connection may take to say goodbye before it is reset.
const LINGER_US: u64 = 60_000_000;
pub const LO: usize = 0;

pub struct Net {
    pub ifaces: Vec<Iface>,
    /// Ports in use as (protocol, port); ICMP echo identifiers count as ports.
    ports: BTreeSet<(u8, u16)>,
    next_port: u16,
    pub listeners: BTreeMap<u64, Listener>,
    next_listener: u64,
    /// Closed TCP sockets finishing their goodbyes, with when to give up.
    orphans: Vec<(usize, SocketHandle, u64)>,
    /// DNS servers learned by DHCP.
    pub dns: Vec<Ipv4Addr>,
    /// IPv4 routes through routers; each card's own network needs none.
    // shortcut: IPv6 has only the default routes SLAAC learns (no DHCPv6, no static ones).
    pub routes: Vec<Route>,
    /// UDP and ICMP sockets of IPv6 sockets bound to the any address, which smoltcp keeps
    /// without an address family.
    pub v6_any: BTreeSet<(usize, SocketHandle)>,
}

pub struct Route {
    pub dst: Ipv4Cidr,
    pub gw: Ipv4Addr,
    pub iface: usize,
}

/// Routes per interface: smoltcp's table size (the iface-max-route-count feature).
const MAX_ROUTES: usize = 16;

pub static NET: Lock<Net> = Lock::new(Net {
    ifaces: Vec::new(),
    ports: BTreeSet::new(),
    next_port: 0,
    listeners: BTreeMap::new(),
    next_listener: 1,
    orphans: Vec::new(),
    dns: Vec::new(),
    routes: Vec::new(),
    v6_any: BTreeSet::new(),
});

/// Woken whenever a poll may have changed some socket's state.
pub static WQ: WaitQueue = WaitQueue::new();
/// The stack thread: woken when a poll by someone else set an earlier timer.
static KICK: WaitQueue = WaitQueue::new();
static KICKED: AtomicBool = AtomicBool::new(false);
/// When the stack thread next polls by itself (`arch::now_us` time).
static NEXT: AtomicU64 = AtomicU64::new(u64::MAX);

fn now() -> Instant {
    Instant::from_micros(arch::now_us() as i64)
}

pub fn new_tcp() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUF]),
        tcp::SocketBuffer::new(vec![0; TCP_BUF]),
    );
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
    s
}

impl Net {
    fn add(&mut self, name: String, nic: Box<dyn Nic>) -> usize {
        let mut phy = Phy {
            nic,
            stats: Stats::default(),
        };
        let hw = match phy.nic.mac() {
            Some(mac) => HardwareAddress::Ethernet(EthernetAddress(mac)),
            None => HardwareAddress::Ip,
        };
        let mut config = Config::new(hw);
        config.random_seed = arch::now_us() ^ 0x9e37_79b9_7f4a_7c15;
        // A card learns its IPv6 addresses and router from router advertisements.
        config.slaac = matches!(hw, HardwareAddress::Ethernet(_));
        let mut iface = Interface::new(config, &mut phy, now());
        // Its link-local address (fe80::, from the MAC); SLAAC sends from it.
        let link = Ipv6Cidr::new(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 64);
        if let Some(ll) = Ipv6Cidr::from_link_prefix(&link, hw) {
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::Ipv6(ll));
            });
        }
        self.ifaces.push(Iface {
            name,
            index: self.ifaces.len() as u32 + 1,
            iface,
            phy,
            sockets: SocketSet::new(Vec::new()),
            up: true,
            dhcp: None,
        });
        self.ifaces.len() - 1
    }

    pub fn find(&self, name: &str) -> Option<usize> {
        self.ifaces.iter().position(|i| i.name == name)
    }

    /// Gives interface `n` IPv4 address `cidr` (or none), replacing its old one. lo also
    /// gets it, so this machine reaches itself there.
    pub fn set_ipv4(&mut self, n: usize, cidr: Option<Ipv4Cidr>) {
        let old = self.ifaces[n].iface.ipv4_addr();
        let replace = |iface: &mut Interface, keep_prefix: bool, new: Option<Ipv4Cidr>| {
            iface.update_ip_addrs(|a| {
                a.retain(|c| !matches!(c, IpCidr::Ipv4(v) if Some(v.address()) == old));
                if let Some(c) = new {
                    let c = if keep_prefix {
                        c
                    } else {
                        Ipv4Cidr::new(c.address(), 32)
                    };
                    let _ = a.push(IpCidr::Ipv4(c));
                }
            });
        };
        replace(&mut self.ifaces[n].iface, true, cidr);
        if n != LO {
            replace(&mut self.ifaces[LO].iface, false, cidr);
        }
    }

    /// Replaces interface `n`'s default route (DHCP's router).
    pub fn set_gateway(&mut self, n: usize, gw: Option<Ipv4Addr>) {
        self.remove_routes(|r| r.iface == n && r.dst.prefix_len() == 0);
        if let Some(gw) = gw {
            let _ = self.add_route(Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0), gw, n);
        }
    }

    /// Adds a route to network `dst` through router `gw`, on interface `n`.
    pub fn add_route(&mut self, dst: Ipv4Cidr, gw: Ipv4Addr, n: usize) -> Result<(), usize> {
        if self.routes.iter().any(|r| r.dst == dst && r.gw == gw) {
            return Err(EEXIST);
        }
        if self.routes.iter().filter(|r| r.iface == n).count() >= MAX_ROUTES {
            return Err(ENOMEM);
        }
        self.routes.push(Route { dst, gw, iface: n });
        self.sync_routes(n);
        Ok(())
    }

    /// Removes the routes `which` picks; returns how many.
    pub fn remove_routes(&mut self, which: impl Fn(&Route) -> bool) -> usize {
        let before = self.routes.len();
        self.routes.retain(|r| !which(r));
        for n in 0..self.ifaces.len() {
            self.sync_routes(n);
        }
        before - self.routes.len()
    }

    /// Gives smoltcp interface `n`'s routes: it picks the router for each packet.
    fn sync_routes(&mut self, n: usize) {
        let mine = self
            .routes
            .iter()
            .filter(|r| r.iface == n)
            .map(|r| iface::Route {
                cidr: IpCidr::Ipv4(r.dst),
                via_router: IpAddress::Ipv4(r.gw),
                preferred_until: None,
                expires_at: None,
            });
        let mine: Vec<_> = mine.collect();
        self.ifaces[n].iface.routes_mut().update(|t| {
            // SLAAC keeps the IPv6 ones.
            t.retain(|r| !matches!(r.cidr, IpCidr::Ipv4(_)));
            for r in mine {
                let _ = t.push(r);
            }
        });
    }

    /// Starts DHCP on every card.
    fn start_dhcp(&mut self) {
        for i in self.ifaces.iter_mut().skip(1) {
            if i.dhcp.is_none() {
                i.dhcp = Some(i.sockets.add(dhcpv4::Socket::new()));
            }
        }
    }

    /// Applies what DHCP learned on interface `n`.
    fn dhcp_event(&mut self, n: usize) {
        let Some(h) = self.ifaces[n].dhcp else { return };
        let learned = match self.ifaces[n].sockets.get_mut::<dhcpv4::Socket>(h).poll() {
            None => return,
            Some(dhcpv4::Event::Configured(c)) => {
                Some((c.address, c.router, c.dns_servers.to_vec()))
            }
            Some(dhcpv4::Event::Deconfigured) => None,
        };
        let name = self.ifaces[n].name.clone();
        match learned {
            Some((cidr, router, dns)) => {
                self.set_ipv4(n, Some(cidr));
                self.set_gateway(n, router);
                self.dns = dns;
                match router {
                    Some(r) => println!("net: {name} {cidr} via {r} (dhcp)"),
                    None => println!("net: {name} {cidr} (dhcp)"),
                }
            }
            // smoltcp also reports this when DHCP starts.
            None if self.ifaces[n].iface.ipv4_addr().is_none() => {}
            None => {
                self.set_ipv4(n, None);
                self.set_gateway(n, None);
                println!("net: {name} lost its dhcp lease");
            }
        }
    }

    /// Whether some card got an address by DHCP.
    fn dhcp_done(&self) -> bool {
        let configured = |i: &Iface| i.dhcp.is_some() && i.iface.ipv4_addr().is_some();
        self.ifaces.iter().any(configured)
    }

    /// Interface that reaches `dst`: lo for this machine's own addresses.
    pub fn route(&self, dst: IpAddress) -> Option<usize> {
        let loopback = match dst {
            IpAddress::Ipv4(a) => a.is_loopback(),
            IpAddress::Ipv6(a) => a.is_loopback(),
        };
        if loopback || self.ifaces.iter().any(|i| i.iface.has_ip_addr(dst)) {
            return Some(LO);
        }
        // The most specific match among the cards' own networks and the routes; a card's
        // own network wins a tie.
        let up = |i: usize| i != LO && self.ifaces[i].up;
        let on_link = (0..self.ifaces.len()).filter(|&i| up(i)).flat_map(|i| {
            let own = self.ifaces[i].iface.ip_addrs().iter();
            own.filter(|c| c.contains_addr(&dst))
                .map(move |c| (c.prefix_len(), i))
        });
        let routed = self
            .routes
            .iter()
            .filter(|r| up(r.iface))
            .filter_map(|r| match dst {
                IpAddress::Ipv4(a) if r.dst.contains_addr(&a) => {
                    Some((r.dst.prefix_len(), r.iface))
                }
                _ => None,
            });
        // IPv6 default routes, which SLAAC learned.
        let v6_default = (0..self.ifaces.len())
            .filter(|&i| up(i) && matches!(dst, IpAddress::Ipv6(_)))
            .filter(|&i| {
                self.ifaces[i]
                    .iface
                    .routes()
                    .get_default_ipv6_route()
                    .is_some()
            })
            .map(|i| (0, i));
        let mut best: Option<(u8, usize)> = None;
        for (len, i) in on_link.chain(routed).chain(v6_default) {
            if best.is_none_or(|b| len > b.0) {
                best = Some((len, i));
            }
        }
        best.map(|b| b.1)
    }

    /// Interfaces a socket bound to `addr` hears on.
    pub fn ifaces_for(&self, addr: Option<IpAddress>) -> Vec<usize> {
        (0..self.ifaces.len())
            .filter(|&i| addr.is_none_or(|a| self.ifaces[i].iface.has_ip_addr(a)))
            .collect()
    }

    /// Whether `addr` is one of this machine's.
    pub fn is_local(&self, addr: IpAddress) -> bool {
        self.ifaces.iter().any(|i| i.iface.has_ip_addr(addr))
    }

    /// Takes port `want` of `proto`, or a free ephemeral one if `want` is 0.
    pub fn alloc_port(&mut self, proto: u8, want: u16) -> Result<u16, usize> {
        if want != 0 {
            return match self.ports.insert((proto, want)) {
                true => Ok(want),
                false => Err(EADDRINUSE),
            };
        }
        for _ in 0..16384 {
            let port = 49152 + self.next_port % 16384;
            self.next_port = self.next_port.wrapping_add(1);
            if self.ports.insert((proto, port)) {
                return Ok(port);
            }
        }
        Err(EADDRINUSE)
    }

    pub fn free_port(&mut self, proto: u8, port: u16) {
        self.ports.remove(&(proto, port));
    }

    pub fn tcp(&mut self, i: usize, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.ifaces[i].sockets.get_mut::<tcp::Socket>(h)
    }

    pub fn add_listener(&mut self, endpoint: IpListenEndpoint, backlog: usize, v6: bool) -> u64 {
        let id = self.next_listener;
        self.next_listener += 1;
        let ifaces = self.ifaces_for(endpoint.addr);
        let l = Listener {
            endpoint,
            v6,
            ifaces,
            backlog,
            pool: Vec::new(),
            ready: VecDeque::new(),
        };
        self.listeners.insert(id, l);
        self.tend_listeners();
        id
    }

    /// Closes listener `id`, resetting connections not yet accepted.
    pub fn remove_listener(&mut self, id: u64) {
        if let Some(l) = self.listeners.remove(&id) {
            for (i, h) in l.pool.into_iter().chain(l.ready) {
                self.tcp(i, h).abort();
                self.orphans.push((i, h, 0));
            }
        }
    }

    /// Hands TCP socket (`i`, `h`) over to finish closing by itself.
    pub fn orphan(&mut self, i: usize, h: SocketHandle) {
        let s = self.tcp(i, h);
        if s.recv_queue() > 0 {
            s.abort(); // unread data: reset, as Linux does
        } else {
            s.close();
        }
        self.orphans.push((i, h, arch::now_us() + LINGER_US));
    }

    fn tend_listeners(&mut self) {
        let ifaces = &mut self.ifaces;
        for l in self.listeners.values_mut() {
            let mut gone = Vec::new();
            // Connections past the handshake wait for accept; failed ones go away.
            l.pool.retain(
                |&(i, h)| match ifaces[i].sockets.get::<tcp::Socket>(h).state() {
                    tcp::State::Listen | tcp::State::SynReceived => true,
                    tcp::State::Closed => {
                        gone.push((i, h));
                        false
                    }
                    _ if l.ready.len() < l.backlog => {
                        l.ready.push_back((i, h));
                        false
                    }
                    _ => true,
                },
            );
            for (i, h) in gone {
                ifaces[i].sockets.remove(h);
            }
            for &i in &l.ifaces {
                // Handshakes in progress count against the backlog, as Linux's SYN queue does.
                let handshakes = l.pool.len();
                let listening = l
                    .pool
                    .iter()
                    .filter(|&&(j, h)| {
                        j == i
                            && ifaces[j].sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen
                    })
                    .count();
                let room =
                    (l.backlog + POOL).saturating_sub(l.ready.len() + handshakes - listening);
                for _ in listening..POOL.min(room + listening) {
                    let mut s = new_tcp();
                    if s.listen(l.endpoint).is_ok() {
                        l.pool.push((i, ifaces[i].sockets.add(s)));
                    }
                }
            }
        }
    }

    fn reap_orphans(&mut self) {
        let now = arch::now_us();
        let ifaces = &mut self.ifaces;
        self.orphans.retain(|&(i, h, deadline)| {
            let s = ifaces[i].sockets.get_mut::<tcp::Socket>(h);
            if matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) {
                ifaces[i].sockets.remove(h);
                return false;
            }
            if now >= deadline {
                s.abort(); // removed once a poll has sent the reset
            }
            true
        });
    }

    /// Runs every interface; returns whether sockets may have changed.
    fn poll_all(&mut self) -> bool {
        let mut changed = false;
        for n in 0..self.ifaces.len() {
            // Loopback answers itself: go round until it is quiet.
            for _ in 0..64 {
                let t = now();
                self.ifaces[n].iface.poll_maintenance(t);
                // One packet at a time, so listeners have a fresh socket for each SYN.
                for _ in 0..256 {
                    let i = &mut self.ifaces[n];
                    match i.iface.poll_ingress_single(t, &mut i.phy, &mut i.sockets) {
                        PollIngressSingleResult::None => break,
                        _ => changed = true,
                    }
                    self.tend_listeners();
                }
                self.dhcp_event(n);
                let i = &mut self.ifaces[n];
                while i.iface.poll_egress(t, &mut i.phy, &mut i.sockets)
                    == PollResult::SocketStateChanged
                {
                    changed = true;
                }
                if !i.phy.nic.pending() {
                    break;
                }
            }
        }
        self.tend_listeners();
        self.reap_orphans();
        changed
    }

    /// When the stack next needs a poll by itself.
    fn next_poll(&mut self) -> Option<u64> {
        let t = now();
        let mut next = None::<u64>;
        let mut at = |us: u64| next = Some(next.map_or(us, |n| n.min(us)));
        for i in &mut self.ifaces {
            if let Some(when) = i.iface.poll_at(t, &i.sockets) {
                at(when.total_micros().max(0) as u64);
            }
            if i.phy.nic.polled() {
                at(arch::now_us() + 1000);
            }
        }
        if let Some(d) = self.orphans.iter().map(|o| o.2).min() {
            at(d);
        }
        next
    }
}

/// Runs the stack: delivers what arrived, sends what is queued, fires timers. Returns when
/// it next needs to run by itself.
fn run() -> Option<u64> {
    let (changed, next) = {
        let mut net = NET.lock();
        (net.poll_all(), net.next_poll())
    };
    if changed {
        WQ.wake_all();
    }
    next
}

/// `run`, for socket operations: wakes the stack thread if they set an earlier timer.
pub fn poll() {
    if run().is_some_and(|n| n < NEXT.load(SeqCst)) {
        KICKED.store(true, SeqCst);
        KICK.wake_all();
    }
}

/// Adds a network card as the next ethN.
pub fn add_nic(nic: Box<dyn Nic>) -> usize {
    let mut net = NET.lock();
    let n = net.ifaces.len() - 1;
    net.add(alloc::format!("eth{n}"), nic)
}

/// Configures every card by DHCP (Linux's `ip=dhcp`), waiting up to `timeout_us` for the
/// first to get an address; the others carry on without holding up boot.
pub fn dhcp(timeout_us: u64) {
    NET.lock().start_dhcp();
    let start = arch::now_us();
    let end = start + timeout_us;
    loop {
        poll();
        if NET.lock().dhcp_done() {
            println!("net: dhcp done in {} us", arch::now_us() - start);
            return;
        }
        if arch::now_us() >= end {
            println!("net: dhcp: no answer");
            return;
        }
        let _ = wait::until(Some(arch::now_us() + 5000), false, || false);
    }
}

/// Starts the stack with `lo` up; cards are added as their drivers find them.
pub fn init() {
    {
        let mut net = NET.lock();
        let lo = net.add("lo".into(), Box::new(Loopback(VecDeque::new())));
        net.ifaces[lo].iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 128));
        });
    }
    sched::spawn(|| {
        loop {
            NEXT.store(u64::MAX, SeqCst); // awake: anyone setting a timer kicks
            let irqs = drivers::interrupts();
            let next = run();
            NEXT.store(next.unwrap_or(u64::MAX), SeqCst);
            let woken =
                || (drivers::interrupts() != irqs || KICKED.swap(false, SeqCst)).then_some(());
            let _ = wait::wait(&[drivers::irq_queue(), &KICK], next, false, woken);
        }
    });
}
