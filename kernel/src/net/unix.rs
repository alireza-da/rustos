//! AF_UNIX sockets: stream, datagram and seqpacket; named by a filesystem path, in the
//! abstract namespace, or unnamed (socketpair); passing open files (SCM_RIGHTS).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::{MSG_NOSIGNAL, MSG_PEEK, Received, SOL_SOCKET, Socket};
use crate::file::{OpenFile, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRNORM, Stream};
use crate::fs::{self, S_IFSOCK};
use crate::sync::IrqMutex;
use crate::syscall::errno::*;
use crate::wait::{self, WaitQueue};
use crate::{process, sched, signal};

pub const AF_UNIX: u16 = 1;
/// Most bytes queued for receiving (Linux's default socket buffer).
const BUF: usize = 212_992;
const MAX_PACKETS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Type {
    Stream = 1,
    Dgram = 2,
    SeqPacket = 5,
}

impl Type {
    pub fn new(ty: usize) -> Result<Type, usize> {
        match ty {
            1 => Ok(Type::Stream),
            2 => Ok(Type::Dgram),
            5 => Ok(Type::SeqPacket),
            _ => Err(ESOCKTNOSUPPORT),
        }
    }
}

/// What a bound socket is found by.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    /// The socket file's (filesystem, inode).
    Path(u32, u64),
    Abstract(Vec<u8>),
}

/// Bound sockets.
static NAMES: IrqMutex<BTreeMap<Key, Weak<Unix>>> = IrqMutex::new(BTreeMap::new());

// shortcut: a socket passed over itself (or a cycle of them) is never freed; Linux has a
// garbage collector for these. Upgrade if long-running programs leak sockets this way.
struct Packet {
    data: Vec<u8>,
    /// Bytes already read (stream sockets read packets piecemeal).
    off: usize,
    fds: Vec<Arc<OpenFile>>,
    /// Sender's address (datagrams from a named socket).
    from: Option<Vec<u8>>,
}

#[derive(Default)]
struct State {
    /// The sockaddr bytes getsockname gives; accepted sockets share their listener's.
    name: Option<Vec<u8>>,
    key: Option<Key>,
    /// The other end (stream, seqpacket), or where datagrams go by default.
    peer: Weak<Unix>,
    connected: bool,
    rx: VecDeque<Packet>,
    rx_bytes: usize,
    /// Listening: connections waiting for accept, and how many may wait.
    backlog: Option<(VecDeque<Arc<Unix>>, usize)>,
    /// Nothing more will arrive (shut down for reading, or the peer stopped writing).
    rd_closed: bool,
    /// Nothing more may be sent (shut down for writing, or the peer stopped reading).
    wr_closed: bool,
}

impl State {
    fn room(&self) -> usize {
        match self.rx.len() >= MAX_PACKETS {
            true => 0,
            false => BUF.saturating_sub(self.rx_bytes),
        }
    }
}

pub struct Unix {
    me: Weak<Unix>,
    ty: Type,
    st: IrqMutex<State>,
    /// Woken on anything that changes this socket's state: data arriving or being read
    /// at the peer, connections, shutdowns.
    wq: WaitQueue,
    /// Process on whose behalf it was made (SO_PEERCRED).
    pid: u64,
}

/// Runs `f` once if `nonblock` (EAGAIN if it can't go on), else sleeps on `wq` until it can.
pub(super) fn block<T>(
    wq: &WaitQueue,
    nonblock: bool,
    mut f: impl FnMut() -> Option<Result<T, usize>>,
) -> Result<T, usize> {
    match nonblock {
        true => f().unwrap_or(Err(EAGAIN)),
        false => wait::wait(&[wq], None, true, f).unwrap_or(Err(ERESTARTSYS)),
    }
}

enum Name {
    Unnamed,
    Path(String),
    Abstract(Vec<u8>),
}

/// A struct sockaddr_un.
fn parse(addr: &[u8]) -> Result<Name, usize> {
    if addr.len() < 2 || addr.len() > 110 || u16::from_le_bytes([addr[0], addr[1]]) != AF_UNIX {
        return Err(EINVAL);
    }
    let path = &addr[2..];
    match path.first() {
        None => Ok(Name::Unnamed),
        Some(0) => Ok(Name::Abstract(path[1..].to_vec())),
        Some(_) => {
            let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
            let path = String::from_utf8(path[..end].to_vec()).map_err(|_| EINVAL)?;
            Ok(Name::Path(path))
        }
    }
}

fn cwd() -> Result<String, usize> {
    Ok(sched::current_process().ok_or(EINVAL)?.lock().cwd.clone())
}

/// The bound socket at `addr`.
fn lookup(addr: &[u8]) -> Result<Arc<Unix>, usize> {
    let key = match parse(addr)? {
        Name::Path(p) => {
            let node = fs::resolve(&cwd()?, &p, true)?;
            Key::Path(node.fs, node.ino)
        }
        Name::Abstract(a) => Key::Abstract(a),
        Name::Unnamed => return Err(EINVAL),
    };
    // Upgraded with the lock released: dropping the last reference unregisters the name.
    let found = NAMES.lock().get(&key).cloned();
    found.and_then(|w| w.upgrade()).ok_or(ECONNREFUSED)
}

impl Unix {
    pub fn new(ty: Type) -> Arc<Unix> {
        Self::with_pid(ty, process::current_pid())
    }

    fn with_pid(ty: Type, pid: u64) -> Arc<Unix> {
        Arc::new_cyclic(|me| Unix {
            me: me.clone(),
            ty,
            st: IrqMutex::new(State::default()),
            wq: WaitQueue::new(),
            pid,
        })
    }

    /// socketpair: two sockets connected to each other.
    pub fn pair(ty: Type) -> (Arc<Unix>, Arc<Unix>) {
        let (a, b) = (Self::new(ty), Self::new(ty));
        Self::link(&a, &b);
        (a, b)
    }

    fn link(a: &Arc<Unix>, b: &Arc<Unix>) {
        for (x, y) in [(a, b), (b, a)] {
            let mut st = x.st.lock();
            st.peer = Arc::downgrade(y);
            st.connected = true;
        }
    }

    fn peer(&self) -> Option<Arc<Unix>> {
        let peer = self.st.lock().peer.clone();
        peer.upgrade()
    }

    fn connection(&self) -> bool {
        self.ty != Type::Dgram
    }

    /// Stream and seqpacket: queues `data` at the peer, all of it unless `nonblock`.
    fn send_connected(
        &self,
        data: &[u8],
        fds: Vec<Arc<OpenFile>>,
        nonblock: bool,
    ) -> Result<usize, usize> {
        let mut fds = Some(fds);
        let mut done = 0;
        loop {
            // Waits on its own queue: the peer wakes it when it reads or goes away.
            let r = block(&self.wq, nonblock, || {
                let (peer, connected, closed) = {
                    let st = self.st.lock();
                    (st.peer.clone(), st.connected, st.wr_closed)
                };
                if closed {
                    return Some(Err(EPIPE));
                }
                let Some(peer) = peer.upgrade() else {
                    return Some(Err(if connected { EPIPE } else { ENOTCONN }));
                };
                let left = data.len() - done;
                if left == 0 && self.ty == Type::Stream && fds.as_ref().is_none_or(|f| f.is_empty())
                {
                    return Some(Ok(0)); // an empty packet would read as end of file
                }
                let n = {
                    let mut ps = peer.st.lock();
                    let room = ps.room();
                    let fits = if self.ty == Type::Stream {
                        room > 0
                    } else {
                        room >= left
                    };
                    if !fits && !ps.rx.is_empty() {
                        return None;
                    }
                    let n = left.min(room.max(1));
                    let n = if self.ty == Type::Stream { n } else { left };
                    ps.rx.push_back(Packet {
                        data: data[done..done + n].to_vec(),
                        off: 0,
                        fds: fds.take().unwrap_or_default(),
                        from: None,
                    });
                    ps.rx_bytes += n;
                    n
                };
                peer.wq.wake_all();
                Some(Ok(n))
            });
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

    fn send_dgram(
        &self,
        data: &[u8],
        fds: Vec<Arc<OpenFile>>,
        to: Option<&[u8]>,
        nonblock: bool,
    ) -> Result<usize, usize> {
        let target = match to {
            Some(addr) => lookup(addr)?,
            None => {
                let st = self.st.lock();
                match st.peer.upgrade() {
                    Some(p) => p,
                    None if st.connected => return Err(ECONNREFUSED),
                    None => return Err(ENOTCONN),
                }
            }
        };
        if target.ty != Type::Dgram {
            return Err(EPROTOTYPE);
        }
        let from = self.st.lock().name.clone();
        let mut packet = Some(Packet {
            data: data.to_vec(),
            off: 0,
            fds,
            from,
        });
        // shortcut: a sender blocked on a full queue keeps the receiver alive; Linux wakes it
        // when the receiver closes.
        block(&target.wq, nonblock, || {
            let mut ts = target.st.lock();
            if ts.connected && !Weak::ptr_eq(&ts.peer, &self.me) {
                return Some(Err(EPERM)); // it only takes datagrams from its peer
            }
            if ts.room() < data.len().max(1) && !ts.rx.is_empty() {
                return None;
            }
            ts.rx_bytes += data.len();
            ts.rx.push_back(packet.take().unwrap());
            Some(Ok(()))
        })?;
        target.wq.wake_all();
        Ok(data.len())
    }

    /// Copies out what is queued; `None` if nothing is and more may come.
    fn take(&self, buf: &mut [u8], peek: bool) -> Option<Result<Received, usize>> {
        let mut guard = self.st.lock();
        let st = &mut *guard;
        if st.rx.is_empty() {
            return if st.rd_closed {
                Some(Ok(Received::default())) // end of file
            } else if self.connection() && !st.connected {
                Some(Err(ENOTCONN))
            } else {
                None
            };
        }
        let mut got = Received::default();
        if self.ty == Type::Stream {
            // Bytes from consecutive writes, up to one that passes files.
            for p in st.rx.iter_mut() {
                if got.len == buf.len() || (got.len > 0 && !p.fds.is_empty()) {
                    break;
                }
                match peek {
                    true => got.fds.extend(p.fds.iter().cloned()),
                    false => got.fds.append(&mut p.fds),
                }
                let n = (p.data.len() - p.off).min(buf.len() - got.len);
                buf[got.len..got.len + n].copy_from_slice(&p.data[p.off..p.off + n]);
                got.len += n;
                if !peek {
                    p.off += n;
                }
            }
            got.full = got.len;
            if !peek {
                st.rx_bytes -= got.len;
                while st
                    .rx
                    .front()
                    .is_some_and(|p| p.off == p.data.len() && p.fds.is_empty())
                {
                    st.rx.pop_front();
                }
            }
        } else {
            let p = st.rx.front_mut().unwrap();
            got.full = p.data.len();
            got.len = got.full.min(buf.len());
            buf[..got.len].copy_from_slice(&p.data[..got.len]);
            got.from = p.from.clone();
            got.fds = if peek {
                p.fds.clone()
            } else {
                core::mem::take(&mut p.fds)
            };
            if !peek {
                st.rx_bytes -= got.full;
                st.rx.pop_front();
            }
        }
        Some(Ok(got))
    }
}

impl Drop for Unix {
    fn drop(&mut self) {
        let (key, peer) = {
            let mut st = self.st.lock();
            (st.key.take(), st.peer.clone())
        };
        if let Some(key) = key {
            let mut names = NAMES.lock();
            if names.get(&key).is_some_and(|w| w.ptr_eq(&self.me)) {
                names.remove(&key);
            }
        }
        if self.connection()
            && let Some(peer) = peer.upgrade()
        {
            {
                let mut ps = peer.st.lock();
                ps.rd_closed = true;
                ps.wr_closed = true;
            }
            peer.wq.wake_all();
        }
    }
}

impl Socket for Unix {
    fn bind(&self, addr: &[u8]) -> Result<(), usize> {
        static AUTOBIND: AtomicU32 = AtomicU32::new(0);
        if self.st.lock().name.is_some() {
            return Err(EINVAL);
        }
        let (key, name) = match parse(addr)? {
            Name::Path(p) => {
                let (dir, file) = fs::resolve_parent(&cwd()?, &p)?;
                let node = dir
                    .create(&file, S_IFSOCK | 0o777, "")
                    .map_err(|e| if e == EEXIST { EADDRINUSE } else { e })?;
                let mut name = addr[..2 + p.len()].to_vec();
                name.push(0);
                (Key::Path(node.fs, node.ino), name)
            }
            Name::Abstract(a) => (Key::Abstract(a), addr.to_vec()),
            Name::Unnamed => {
                // autobind: a unique abstract name of five hex digits
                let a = format!("{:05x}", AUTOBIND.fetch_add(1, Relaxed) & 0xfffff).into_bytes();
                let name = [&[1, 0, 0][..], &a].concat();
                (Key::Abstract(a), name)
            }
        };
        {
            let mut names = NAMES.lock();
            if names.get(&key).is_some_and(|w| w.strong_count() > 0) {
                return Err(EADDRINUSE);
            }
            names.insert(key.clone(), self.me.clone());
        }
        let mut st = self.st.lock();
        (st.name, st.key) = (Some(name), Some(key));
        Ok(())
    }

    fn connect(&self, addr: &[u8], nonblock: bool) -> Result<(), usize> {
        if !self.connection() {
            if addr.len() >= 2 && addr[..2] == [0, 0] {
                let mut st = self.st.lock(); // AF_UNSPEC: dissolve the association
                (st.peer, st.connected) = (Weak::new(), false);
                return Ok(());
            }
            let target = lookup(addr)?;
            if target.ty != self.ty {
                return Err(EPROTOTYPE);
            }
            let mut st = self.st.lock();
            (st.peer, st.connected) = (Arc::downgrade(&target), true);
            return Ok(());
        }
        {
            let st = self.st.lock();
            if st.connected {
                return Err(EISCONN);
            }
            if st.backlog.is_some() {
                return Err(EINVAL);
            }
        }
        let listener = lookup(addr)?;
        if listener.ty != self.ty {
            return Err(EPROTOTYPE);
        }
        let me = self.me.upgrade().ok_or(EINVAL)?;
        // The listener's end, handed out by accept.
        let server = Unix::with_pid(self.ty, listener.pid);
        let mut server = Some(server);
        block(&listener.wq, nonblock, || {
            let mut ls = listener.st.lock();
            let name = ls.name.clone();
            let Some((queue, max)) = &mut ls.backlog else {
                return Some(Err(ECONNREFUSED));
            };
            if queue.len() > *max {
                return None;
            }
            let s = server.take().unwrap();
            s.st.lock().name = name;
            Unix::link(&me, &s);
            queue.push_back(s);
            Some(Ok(()))
        })?;
        listener.wq.wake_all();
        Ok(())
    }

    fn listen(&self, backlog: usize) -> Result<(), usize> {
        if !self.connection() {
            return Err(EOPNOTSUPP);
        }
        let mut st = self.st.lock();
        if st.connected || st.name.is_none() {
            return Err(EINVAL);
        }
        let max = (backlog as i32).clamp(0, 4096) as usize;
        match &mut st.backlog {
            Some((_, m)) => *m = max,
            None => st.backlog = Some((VecDeque::new(), max)),
        }
        Ok(())
    }

    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn Stream>, Vec<u8>), usize> {
        if !self.connection() {
            return Err(EOPNOTSUPP);
        }
        let s = block(&self.wq, nonblock, || {
            let mut st = self.st.lock();
            let Some((queue, _)) = &mut st.backlog else {
                return Some(Err(EINVAL));
            };
            queue.pop_front().map(Ok)
        })?;
        self.wq.wake_all(); // room for blocked connects
        let peer = s.peer().map_or(vec![1, 0], |p| p.name());
        Ok((s, peer))
    }

    fn send(
        &self,
        data: &[u8],
        fds: Vec<Arc<OpenFile>>,
        to: Option<&[u8]>,
        flags: u32,
        nonblock: bool,
    ) -> Result<usize, usize> {
        if self.ty != Type::Stream && data.len() > BUF {
            return Err(EMSGSIZE);
        }
        let r = match self.ty {
            Type::Dgram => self.send_dgram(data, fds, to, nonblock),
            _ => self.send_connected(data, fds, nonblock),
        };
        if r == Err(EPIPE) && flags & MSG_NOSIGNAL == 0 {
            signal::send_self(signal::SIGPIPE);
        }
        r
    }

    fn recv(&self, buf: &mut [u8], flags: u32, nonblock: bool) -> Result<Received, usize> {
        let peek = flags & MSG_PEEK != 0;
        let got = block(&self.wq, nonblock, || self.take(buf, peek))?;
        if !peek {
            // Room for senders: they wait on their own queue (or, for datagrams, this one).
            self.wq.wake_all();
            if let Some(p) = self.peer() {
                p.wq.wake_all();
            }
        }
        Ok(got)
    }

    fn shutdown(&self, how: usize) -> Result<(), usize> {
        let (rd, wr) = match how {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(EINVAL),
        };
        {
            let mut st = self.st.lock();
            if self.connection() && !st.connected {
                return Err(ENOTCONN);
            }
            st.rd_closed |= rd;
            st.wr_closed |= wr;
        }
        if let Some(p) = self.peer().filter(|_| self.connection()) {
            {
                let mut ps = p.st.lock();
                ps.rd_closed |= wr;
                ps.wr_closed |= rd;
            }
            p.wq.wake_all();
        }
        self.wq.wake_all();
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        self.st.lock().name.clone().unwrap_or(vec![1, 0])
    }

    fn peer_name(&self) -> Result<Vec<u8>, usize> {
        if !self.st.lock().connected {
            return Err(ENOTCONN);
        }
        Ok(self.peer().map_or(vec![1, 0], |p| p.name()))
    }

    fn getsockopt(&self, level: usize, opt: usize) -> Result<Vec<u8>, usize> {
        const SO_TYPE: usize = 3;
        const SO_ERROR: usize = 4;
        const SO_SNDBUF: usize = 7;
        const SO_RCVBUF: usize = 8;
        const SO_PEERCRED: usize = 17;
        const SO_ACCEPTCONN: usize = 30;
        const SO_PROTOCOL: usize = 38;
        const SO_DOMAIN: usize = 39;
        if level != SOL_SOCKET {
            return Err(ENOPROTOOPT);
        }
        let int = |v: i32| Ok(v.to_le_bytes().to_vec());
        match opt {
            SO_TYPE => int(self.ty as i32),
            SO_ERROR | SO_PROTOCOL => int(0),
            SO_SNDBUF | SO_RCVBUF => int(BUF as i32),
            SO_ACCEPTCONN => int(self.st.lock().backlog.is_some() as i32),
            SO_DOMAIN => int(AF_UNIX as i32),
            SO_PEERCRED => {
                // struct ucred; everyone is root
                let (pid, id) = self.peer().map_or((0, u32::MAX), |p| (p.pid as u32, 0));
                Ok([pid, id, id].iter().flat_map(|v| v.to_le_bytes()).collect())
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    // shortcut: SOL_SOCKET options are accepted and ignored (buffer sizes, timeouts, SO_PASSCRED).
    fn setsockopt(&self, level: usize, _opt: usize, _val: &[u8]) -> Result<(), usize> {
        match level {
            SOL_SOCKET => Ok(()),
            _ => Err(ENOPROTOOPT),
        }
    }
}

impl Stream for Unix {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, usize> {
        Ok(self.recv(buf, 0, nonblock)?.len) // passed files are dropped, as in Linux
    }

    fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, usize> {
        self.send(data, Vec::new(), None, 0, nonblock)
    }

    fn poll(&self) -> u32 {
        let (mut ev, peer) = {
            let st = self.st.lock();
            if let Some((queue, _)) = &st.backlog {
                return if queue.is_empty() {
                    0
                } else {
                    POLLIN | POLLRDNORM
                };
            }
            let mut ev = 0;
            if !st.rx.is_empty() || st.rd_closed {
                ev |= POLLIN | POLLRDNORM;
            }
            if st.rd_closed {
                ev |= POLLRDHUP;
            }
            if (st.rd_closed && st.wr_closed) || (self.connection() && !st.connected) {
                ev |= POLLHUP;
            }
            (ev, st.peer.clone())
        };
        let writable = peer.upgrade().is_none_or(|p| p.st.lock().room() > 0);
        if writable {
            ev |= POLLOUT | POLLWRNORM;
        }
        ev
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn describe(&self) -> String {
        format!("socket:[{}]", self as *const Unix as usize & 0xffff_ffff)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn socket(&self) -> Option<&dyn Socket> {
        Some(self)
    }
}
