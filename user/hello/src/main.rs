//! Ordinary Linux program (static musl build), booted as /init to prove Linux binaries run.
//! Every check here also passes on real Linux.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "netlink-events") {
        return netlink_events();
    }
    // 800 KB: forces the allocator to grow the heap through brk/mmap.
    let v: Vec<u64> = (0..100_000).collect();
    assert_eq!(v.iter().sum::<u64>(), 4_999_950_000);

    #[cfg(target_arch = "x86_64")]
    {
        const EFAULT: isize = -14;
        const ENOSYS: isize = -38;
        assert_eq!(
            syscall3(1, 1, 0xffff_8000_0000_0000, 8),
            EFAULT,
            "write from kernel memory"
        );
        assert_eq!(
            syscall3(1, 1, 0x10, 8),
            EFAULT,
            "write from unmapped memory"
        );
        assert_eq!(syscall3(999, 0, 0, 0), ENOSYS, "unknown syscall");
    }

    #[cfg(target_arch = "x86_64")]
    memory();
    #[cfg(target_arch = "x86_64")]
    events(); // before threads(), which leaves a thread running that would take SIGUSR1
    #[cfg(target_arch = "x86_64")]
    unix_sockets();
    inet_sockets();
    interfaces();
    #[cfg(target_arch = "x86_64")]
    epoll_server();
    threads();
    println!("hello from Linux userspace: args={args:?}");
}

/// Threads contend on a mutex (futex wait and wake), get joined (the kernel clears and wakes
/// their tid word on exit) and run in parallel. One is left running: returning from main must
/// end it along with the process.
fn threads() {
    let pid = std::process::id();
    let total = Arc::new(Mutex::new(0u64));
    let cpus = Arc::new(Mutex::new(BTreeSet::new()));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (total, cpus) = (total.clone(), cpus.clone());
            thread::spawn(move || {
                assert_eq!(std::process::id(), pid, "threads share the pid");
                for _ in 0..20_000 {
                    *total.lock().unwrap() += 1;
                }
                let start = Instant::now();
                while start.elapsed() < Duration::from_millis(100) {
                    cpus.lock().unwrap().insert(cpu()); // busy, so the threads spread out
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(*total.lock().unwrap(), 80_000);
    let cpus = cpus.lock().unwrap().len();
    let parallel = thread::available_parallelism().map_or(1, |n| n.get());
    assert!(
        cpus >= 2.min(parallel),
        "threads ran on {cpus} of {parallel} CPUs"
    );
    thread::spawn(|| {
        loop {
            std::hint::spin_loop();
        }
    });
    println!("hello: 4 threads ran on {cpus} of {parallel} CPUs");
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

/// poll, select and epoll sleep until a pipe, eventfd, timerfd or signalfd is ready, or
/// their timeout passes.
#[cfg(target_arch = "x86_64")]
fn events() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    const POLLIN: i16 = 1;
    const CLOEXEC: usize = 0o2000000;
    const NONBLOCK: usize = 0o4000;
    const EAGAIN: isize = -11;
    let fd = |r: isize, what: &str| -> usize {
        assert!(r >= 0, "{what}: {r}");
        r as usize
    };
    let read8 = |fd: usize| {
        let mut v = 0u64;
        let n = syscall3(0, fd, &raw mut v as usize, 8);
        if n == 8 { Ok(v) } else { Err(n) }
    };

    // poll: times out on an empty pipe, then wakes when another thread writes.
    let (r, mut w) = std::io::pipe().unwrap();
    let mut p = PollFd {
        fd: r.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    let start = Instant::now();
    assert_eq!(syscall3(7, &raw mut p as usize, 1, 50), 0, "poll timeout");
    assert!(
        start.elapsed() >= Duration::from_millis(45),
        "poll returned early"
    );
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        w.write_all(b"x").unwrap();
        w
    });
    assert_eq!(
        syscall3(7, &raw mut p as usize, 1, usize::MAX),
        1,
        "poll wake"
    );
    assert_eq!(p.revents, POLLIN);
    let _w = writer.join().unwrap();

    // select with a zero timeout: the pipe is readable.
    let mut set = [0u64; 16];
    let n = r.as_raw_fd() as usize;
    set[n / 64] |= 1 << (n % 64);
    let zero = [0u64; 2];
    assert_eq!(
        syscall6(
            23,
            n + 1,
            set.as_mut_ptr() as usize,
            0,
            0,
            zero.as_ptr() as usize,
            0
        ),
        1,
        "select"
    );
    assert_eq!(set[n / 64], 1 << (n % 64));

    // epoll over an eventfd written by another thread and a 60 ms timerfd.
    let ep = fd(syscall3(291, CLOEXEC, 0, 0), "epoll_create1");
    let efd = fd(syscall3(290, 0, CLOEXEC | NONBLOCK, 0), "eventfd2");
    let tfd = fd(syscall3(283, 1, CLOEXEC, 0), "timerfd_create");
    for (f, data) in [(efd, 1), (tfd, 2)] {
        let ev = EpollEvent {
            events: POLLIN as u32,
            data,
        };
        assert_eq!(
            syscall6(233, ep, 1, f, &raw const ev as usize, 0, 0),
            0,
            "epoll_ctl"
        );
    }
    let spec = [0i64, 0, 0, 60_000_000]; // no interval, first expiry in 60 ms
    assert_eq!(
        syscall6(286, tfd, 0, spec.as_ptr() as usize, 0, 0, 0),
        0,
        "timerfd_settime"
    );
    let start = Instant::now();
    let poster = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        syscall3(1, efd, &3u64 as *const u64 as usize, 8)
    });
    let mut evs = [EpollEvent { events: 0, data: 0 }; 4];
    let mut wait = || {
        let n = syscall6(232, ep, evs.as_mut_ptr() as usize, 4, 1000, 0, 0);
        assert_eq!(n, 1, "epoll_wait");
        evs[0].data
    };
    assert_eq!(wait(), 1, "eventfd first");
    assert_eq!(poster.join().unwrap(), 8);
    assert_eq!(read8(efd), Ok(3));
    assert_eq!(read8(efd), Err(EAGAIN));
    assert_eq!(wait(), 2, "then the timer");
    assert!(
        start.elapsed() >= Duration::from_millis(55),
        "timer fired early"
    );
    assert_eq!(read8(tfd), Ok(1));

    // signalfd: a blocked SIGUSR1 is read as data instead of being delivered.
    const SIGUSR1: usize = 10;
    let mask: u64 = 1 << (SIGUSR1 - 1);
    let mask_ptr = &raw const mask as usize;
    assert_eq!(syscall6(14, 0, mask_ptr, 0, 8, 0, 0), 0, "block SIGUSR1");
    let sfd = fd(
        syscall6(289, usize::MAX, mask_ptr, 8, CLOEXEC, 0, 0),
        "signalfd4",
    );
    let (pid, tid) = (
        syscall3(39, 0, 0, 0) as usize,
        syscall3(186, 0, 0, 0) as usize,
    );
    assert_eq!(syscall3(234, pid, tid, SIGUSR1), 0, "tgkill");
    let mut p = PollFd {
        fd: sfd as i32,
        events: POLLIN,
        revents: 0,
    };
    assert_eq!(
        syscall3(7, &raw mut p as usize, 1, 1000),
        1,
        "poll signalfd"
    );
    let mut info = [0u8; 128];
    assert_eq!(syscall3(0, sfd, info.as_mut_ptr() as usize, 128), 128);
    assert_eq!(
        u32::from_le_bytes(info[..4].try_into().unwrap()),
        SIGUSR1 as u32
    );
    assert_eq!(syscall6(14, 1, mask_ptr, 0, 8, 0, 0), 0, "unblock SIGUSR1");

    // alarm and setitimer: SIGALRM comes when the timer runs out (read here by signalfd).
    const SIGALRM: usize = 14;
    let alrm: u64 = 1 << (SIGALRM - 1);
    let alrm_ptr = &raw const alrm as usize;
    assert_eq!(syscall6(14, 0, alrm_ptr, 0, 8, 0, 0), 0, "block SIGALRM");
    let afd = fd(
        syscall6(289, usize::MAX, alrm_ptr, 8, CLOEXEC, 0, 0),
        "signalfd4",
    );
    assert_eq!(syscall3(37, 5, 0, 0), 0, "alarm");
    assert_eq!(syscall3(37, 0, 0, 0), 5, "alarm: seconds left");
    let once = [0i64, 0, 0, 40_000]; // no interval, fire in 40 ms
    let mut old = [1i64; 4];
    let (once_ptr, old_ptr) = (once.as_ptr() as usize, old.as_mut_ptr() as usize);
    assert_eq!(syscall3(38, 0, once_ptr, old_ptr), 0, "setitimer");
    assert_eq!(old, [0; 4], "no timer before");
    let start = Instant::now();
    assert_eq!(syscall3(0, afd, info.as_mut_ptr() as usize, 128), 128);
    assert!(
        start.elapsed() >= Duration::from_millis(35),
        "SIGALRM early"
    );
    assert_eq!(
        u32::from_le_bytes(info[..4].try_into().unwrap()),
        SIGALRM as u32
    );
    let mut now = [1i64; 4];
    assert_eq!(
        syscall3(36, 0, now.as_mut_ptr() as usize, 0),
        0,
        "getitimer"
    );
    assert_eq!(now, [0; 4], "a fired one-shot timer is off");
    assert_eq!(syscall6(14, 1, alrm_ptr, 0, 8, 0, 0), 0, "unblock SIGALRM");
    syscall3(3, afd, 0, 0);
    for f in [ep, efd, tfd, sfd] {
        syscall3(3, f, 0, 0);
    }
    println!("hello: poll, select, epoll, eventfd, timerfd, signalfd and alarm wait and wake");
}

/// AF_UNIX: stream sockets by path, datagrams, seqpacket boundaries, peer credentials and
/// passing an open pipe to another socket.
#[cfg(target_arch = "x86_64")]
fn unix_sockets() {
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

    // A listener on a path; a client thread connects and talks.
    let dir = std::env::temp_dir();
    let path = dir.join(format!("hello-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    listener.set_nonblocking(false).unwrap();
    let p = path.clone();
    let client = thread::spawn(move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.write_all(b"ping").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        reply
    });
    let (mut conn, _) = listener.accept().unwrap();
    assert_eq!(
        conn.local_addr().unwrap().as_pathname(),
        Some(path.as_path())
    );
    let mut got = String::new();
    conn.read_to_string(&mut got).unwrap(); // ends when the client shuts down writing
    assert_eq!(got, "ping");
    conn.write_all(b"pong").unwrap();
    drop(conn);
    assert_eq!(client.join().unwrap(), "pong");
    assert!(UnixStream::connect(dir.join("no-such.sock")).is_err());
    drop(listener);
    std::fs::remove_file(&path).unwrap();

    // Datagrams carry the sender's address; seqpacket keeps message boundaries.
    let (a_path, b_path) = (path.with_extension("a"), path.with_extension("b"));
    let a = UnixDatagram::bind(&a_path).unwrap();
    let b = UnixDatagram::bind(&b_path).unwrap();
    a.send_to(b"one", &b_path).unwrap();
    a.send_to(b"two", &b_path).unwrap();
    let mut buf = [0u8; 16];
    let (n, from) = b.recv_from(&mut buf).unwrap();
    assert_eq!(
        (&buf[..n], from.as_pathname()),
        (&b"one"[..], Some(a_path.as_path()))
    );
    assert_eq!(b.recv(&mut buf).unwrap(), 3);
    std::fs::remove_file(&a_path).unwrap();
    std::fs::remove_file(&b_path).unwrap();
    let mut sv = [0i32; 2];
    const AF_UNIX: usize = 1;
    const SOCK_SEQPACKET: usize = 5;
    assert_eq!(
        syscall6(
            53,
            AF_UNIX,
            SOCK_SEQPACKET,
            0,
            sv.as_mut_ptr() as usize,
            0,
            0
        ),
        0
    );
    let (x, y) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    let (mut x, mut y) = (UnixStream::from(x), UnixStream::from(y));
    x.write_all(b"ab").unwrap();
    x.write_all(b"cd").unwrap();
    assert_eq!(y.read(&mut buf).unwrap(), 2, "one message per read");

    // SO_PEERCRED: the peer of a socketpair is this process.
    let mut cred = [0u32; 3];
    let mut len = 12u32;
    let r = syscall6(
        55,
        x.as_raw_fd() as usize,
        1,
        17,
        cred.as_mut_ptr() as usize,
        &raw mut len as usize,
        0,
    );
    assert_eq!((r, cred[0]), (0, std::process::id()), "SO_PEERCRED");

    // SCM_RIGHTS: send a pipe's read end, close it here, read the pipe through the copy.
    let (s1, s2) = UnixStream::pair().unwrap();
    let (r, mut w) = std::io::pipe().unwrap();
    let mut cmsg = [0u64; 3]; // cmsghdr (len, level, type) + one fd
    cmsg[0] = 20;
    cmsg[1] = 1 | 1 << 32; // SOL_SOCKET, SCM_RIGHTS
    cmsg[2] = r.as_raw_fd() as u64;
    let data = *b"f";
    let iov = [data.as_ptr() as usize, 1];
    let mut msg = [0usize; 7]; // struct msghdr
    (msg[2], msg[3], msg[4], msg[5]) = (iov.as_ptr() as usize, 1, cmsg.as_ptr() as usize, 24);
    assert_eq!(
        syscall3(46, s1.as_raw_fd() as usize, msg.as_ptr() as usize, 0),
        1,
        "sendmsg"
    );
    drop(r);
    let mut byte = [0u8; 1];
    let mut cmsg = [0u64; 3];
    let iov = [byte.as_mut_ptr() as usize, 1];
    let mut msg = [0usize; 7];
    (msg[2], msg[3], msg[4], msg[5]) = (iov.as_ptr() as usize, 1, cmsg.as_mut_ptr() as usize, 24);
    assert_eq!(
        syscall3(47, s2.as_raw_fd() as usize, msg.as_mut_ptr() as usize, 0),
        1,
        "recvmsg"
    );
    assert_eq!((byte[0], cmsg[0], cmsg[1]), (b'f', 20, 1 | 1 << 32));
    let mut passed = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(cmsg[2] as i32) });
    w.write_all(b"through").unwrap();
    drop(w);
    let mut s = String::new();
    passed.read_to_string(&mut s).unwrap();
    assert_eq!(s, "through");
    println!("hello: unix sockets: stream, datagram, seqpacket, peer credentials, fd passing");
}

/// TCP and UDP over IPv4 and IPv6 loopback: an echo, many clients at once, a refused
/// connection, non-blocking accept, datagram addresses.
fn inet_sockets() {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
    for host in ["127.0.0.1", "::1"] {
        let listener = TcpListener::bind((host, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        listener.set_nonblocking(false).unwrap();

        // 1 MiB each way through one connection.
        let data: Vec<u8> = (0..1u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let sent = data.clone();
        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_nodelay(true).unwrap();
            let mut r = s.try_clone().unwrap();
            let echo = thread::spawn(move || {
                let mut back = Vec::new();
                r.read_to_end(&mut back).unwrap();
                back
            });
            s.write_all(&sent).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            echo.join().unwrap()
        });
        let (mut conn, peer) = listener.accept().unwrap();
        assert_eq!(peer.ip(), addr.ip());
        let mut buf = vec![0; 64 * 1024];
        loop {
            let n = conn.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            conn.write_all(&buf[..n]).unwrap();
        }
        drop(conn);
        assert!(client.join().unwrap() == data, "echo over {host}");

        // Many clients connecting at once.
        let clients: Vec<_> = (0..16u8)
            .map(|k| {
                thread::spawn(move || TcpStream::connect(addr).unwrap().write_all(&[k]).unwrap())
            })
            .collect();
        let mut seen = BTreeSet::new();
        for _ in 0..16 {
            let (mut c, _) = listener.accept().unwrap();
            let mut b = [0u8];
            c.read_exact(&mut b).unwrap();
            seen.insert(b[0]);
        }
        clients.into_iter().for_each(|c| c.join().unwrap());
        assert_eq!(seen.len(), 16);
        drop(listener);
        let refused = TcpStream::connect(addr).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);

        let a = UdpSocket::bind((host, 0)).unwrap();
        let b = UdpSocket::bind((host, 0)).unwrap();
        a.send_to(b"datagram", b.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = b.recv_from(&mut buf).unwrap();
        assert_eq!(
            (&buf[..n], from),
            (&b"datagram"[..], a.local_addr().unwrap())
        );
        b.connect(a.local_addr().unwrap()).unwrap();
        b.send(b"reply").unwrap();
        assert_eq!(a.recv(&mut buf).unwrap(), 5);
    }
    println!(
        "hello: tcp and udp over 127.0.0.1 and ::1: echo, 16 clients at once, refusal, datagrams"
    );
}

/// The C library's getifaddrs, which asks the kernel over a netlink socket: lo is up
/// with 127.0.0.1 and ::1.
fn interfaces() {
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    #[repr(C)]
    struct IfAddrs {
        next: *mut IfAddrs,
        name: *const c_char,
        flags: c_uint,
        addr: *const u8, // struct sockaddr
        netmask: *const u8,
        broadcast: *const u8,
        data: *mut c_void,
    }
    unsafe extern "C" {
        fn getifaddrs(list: *mut *mut IfAddrs) -> c_int;
        fn freeifaddrs(list: *mut IfAddrs);
    }
    const IFF_UP: c_uint = 1;
    const IFF_LOOPBACK: c_uint = 8;
    let mut list = std::ptr::null_mut();
    assert_eq!(unsafe { getifaddrs(&mut list) }, 0, "getifaddrs");
    let mut found = BTreeSet::new();
    let mut at = list;
    while let Some(i) = unsafe { at.as_ref() } {
        let name = unsafe { CStr::from_ptr(i.name) }.to_str().unwrap();
        if name == "lo" && !i.addr.is_null() {
            assert_eq!(i.flags & (IFF_UP | IFF_LOOPBACK), IFF_UP | IFF_LOOPBACK);
            // sa_family, then sockaddr_in's address at 4 or sockaddr_in6's at 8.
            let a =
                |at: usize, len: usize| unsafe { std::slice::from_raw_parts(i.addr.add(at), len) };
            match u16::from_ne_bytes(a(0, 2).try_into().unwrap()) {
                2 => found.insert(std::net::IpAddr::from(
                    <[u8; 4]>::try_from(a(4, 4)).unwrap(),
                )),
                10 => found.insert(std::net::IpAddr::from(
                    <[u8; 16]>::try_from(a(8, 16)).unwrap(),
                )),
                _ => false,
            };
        }
        at = i.next;
    }
    unsafe { freeifaddrs(list) };
    let want = ["127.0.0.1", "::1"].map(|a| a.parse().unwrap());
    assert!(want.iter().all(|a| found.contains(a)), "lo has {found:?}");
    println!("hello: getifaddrs lists lo with 127.0.0.1 and ::1");
}

/// `hello netlink-events`: prints the kind and family of each network change the kernel
/// reports over netlink, for the init script to check what it changed.
fn netlink_events() {
    use std::ffi::{c_int, c_void};
    unsafe extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn bind(fd: c_int, addr: *const u8, len: u32) -> c_int;
        fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    }
    let fd = unsafe { socket(16, 3, 0) }; // AF_NETLINK, SOCK_RAW, NETLINK_ROUTE
    assert!(fd >= 0, "netlink socket");
    // struct sockaddr_nl joining the link, IPv4 and IPv6 address and route groups.
    let mut addr = [0u8; 12];
    addr[..2].copy_from_slice(&16u16.to_ne_bytes());
    addr[8..].copy_from_slice(&(0x1u32 | 0x10 | 0x40 | 0x100 | 0x400).to_ne_bytes());
    assert_eq!(unsafe { bind(fd, addr.as_ptr(), 12) }, 0, "netlink bind");
    println!("hello: listening");
    let mut buf = vec![0u8; 16384];
    loop {
        let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "netlink recv");
        let mut m = &buf[..n as usize];
        while m.len() > 16 {
            let len = u32::from_ne_bytes(m[..4].try_into().unwrap()) as usize;
            let kind = match u16::from_ne_bytes([m[4], m[5]]) {
                16 => "NEWLINK",
                20 => "NEWADDR",
                21 => "DELADDR",
                24 => "NEWROUTE",
                25 => "DELROUTE",
                _ => "OTHER",
            };
            println!("{kind} family {}", m[16]);
            m = &m[len.next_multiple_of(4).clamp(16, m.len())..];
        }
    }
}

fn cpu() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let mut cpu = 0u32;
        assert_eq!(syscall3(309, &raw mut cpu as usize, 0, 0), 0, "getcpu");
        cpu as usize
    }
    #[cfg(not(target_arch = "x86_64"))]
    0
}

/// Memory is spent on first touch only, fork shares it copy-on-write (or for real with
/// MAP_SHARED), and the main stack grows well past its first pages.
#[cfg(target_arch = "x86_64")]
fn memory() {
    const PAGE: usize = 4096;
    const RW: usize = 3;
    const MAP_SHARED: usize = 0x01;
    const MAP_PRIVATE: usize = 0x02;
    const MAP_ANONYMOUS: usize = 0x20;
    let mmap = |len, prot, flags| syscall6(9, 0, len, prot, flags, usize::MAX, 0);

    // A 1 GiB reservation with a few pages made usable and touched.
    let base = mmap(1 << 30, 0, MAP_PRIVATE | MAP_ANONYMOUS);
    assert!(base > 0, "reserve 1 GiB: {base}");
    let base = base as usize;
    assert_eq!(syscall3(10, base, 16 * PAGE, RW), 0, "mprotect");
    for i in 0..16 {
        unsafe { ((base + i * PAGE) as *mut u8).write_volatile(1) };
    }
    let (size, rss) = (status_kb("VmSize"), status_kb("VmRSS"));
    assert!(size >= 1 << 20, "VmSize {size} kB");
    assert!(
        rss < 64 << 10,
        "VmRSS {rss} kB after touching 16 pages of 1 GiB"
    );

    // fork: the child's writes reach the parent only through the shared mapping.
    let shared = mmap(PAGE, RW, MAP_SHARED | MAP_ANONYMOUS);
    assert!(shared > 0, "shared mmap: {shared}");
    let shared = shared as *mut u64;
    let private = Box::new(1u64);
    let pid = syscall3(57, 0, 0, 0);
    if pid == 0 {
        unsafe { shared.write_volatile(42) };
        unsafe { (&*private as *const u64 as *mut u64).write_volatile(2) };
        syscall3(231, (*private == 2) as usize ^ 1, 0, 0); // exit_group
    }
    assert!(pid > 0, "fork: {pid}");
    let mut wstatus = 0i32;
    assert_eq!(
        syscall6(61, pid as usize, &raw mut wstatus as usize, 0, 0, 0, 0),
        pid
    );
    assert_eq!(wstatus, 0, "child status");
    assert_eq!(
        **black_box(&private),
        1,
        "child write leaked into the parent"
    );
    assert_eq!(
        unsafe { shared.read_volatile() },
        42,
        "shared page not shared"
    );

    // About 2 MiB of stack, far beyond what is mapped at start.
    assert_eq!(deep(2048), 8 * (0..256).sum::<usize>());
    println!("hello: 1 GiB mapped, {rss} kB resident; fork copy-on-write and shared; deep stack");
}

/// Recursion with 1 KiB frames; returns the sum of `k % 256` for k in 0..=n.
#[inline(never)]
fn deep(n: usize) -> usize {
    let buf = black_box([n as u8; 1024]);
    let below = if n == 0 { 0 } else { black_box(deep(n - 1)) };
    below + black_box(&buf)[1023] as usize
}

/// A `kB` field of /proc/self/status.
fn status_kb(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// One thread serves many TCP clients at once: non-blocking sockets and epoll.
#[cfg(target_arch = "x86_64")]
fn epoll_server() {
    use std::collections::BTreeMap;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    const EPOLLIN: u32 = 1;
    const EPOLLRDHUP: u32 = 0x2000;
    const CLIENTS: usize = 64;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let ep = syscall3(291, 0o2000000, 0, 0);
    assert!(ep >= 0, "epoll_create1: {ep}");
    let ep = ep as usize;
    let ctl = |op: usize, fd: i32, data: u64| {
        let ev = EpollEvent {
            events: EPOLLIN | EPOLLRDHUP,
            data,
        };
        let r = syscall6(233, ep, op, fd as usize, &raw const ev as usize, 0, 0);
        assert_eq!(r, 0, "epoll_ctl {op}");
    };
    const LISTENER: u64 = u64::MAX;
    ctl(1, listener.as_raw_fd(), LISTENER);

    let clients: Vec<_> = (0..CLIENTS)
        .map(|k| {
            thread::spawn(move || {
                let msg: Vec<u8> = (0..1000).map(|i| (i + k) as u8).collect();
                let mut s = TcpStream::connect(addr).unwrap();
                s.write_all(&msg).unwrap();
                s.shutdown(Shutdown::Write).unwrap();
                let mut back = Vec::new();
                s.read_to_end(&mut back).unwrap();
                assert!(back == msg, "echo to client {k}");
            })
        })
        .collect();
    let mut conns = BTreeMap::new();
    let (mut next, mut served) = (0u64, 0);
    let mut evs = [EpollEvent { events: 0, data: 0 }; 16];
    let mut buf = [0u8; 4096];
    while served < CLIENTS {
        let n = syscall6(232, ep, evs.as_mut_ptr() as usize, evs.len(), 5000, 0, 0);
        assert!(n > 0, "epoll_wait: {n}");
        for e in &evs[..n as usize] {
            let key = e.data;
            if key == LISTENER {
                loop {
                    match listener.accept() {
                        Ok((c, _)) => {
                            c.set_nonblocking(true).unwrap();
                            ctl(1, c.as_raw_fd(), next);
                            conns.insert(next, c);
                            next += 1;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => panic!("accept: {e}"),
                    }
                }
                continue;
            }
            let c: &mut TcpStream = conns.get_mut(&key).unwrap();
            let finished = loop {
                match c.read(&mut buf) {
                    Ok(0) => break true,
                    // Small replies: the send buffer always has room.
                    Ok(n) => c.write_all(&buf[..n]).unwrap(),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break false,
                    Err(e) => panic!("read: {e}"),
                }
            };
            if finished {
                ctl(2, c.as_raw_fd(), 0);
                conns.remove(&key);
                served += 1;
            }
        }
    }
    clients.into_iter().for_each(|c| c.join().unwrap());
    println!("hello: one thread served {CLIENTS} tcp clients at once with epoll");
}

#[cfg(target_arch = "x86_64")]
fn syscall6(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize, f: usize) -> isize {
    let ret: isize;
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b,
            in("rdx") c, in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    ret
}

#[cfg(target_arch = "x86_64")]
fn syscall3(n: usize, a: usize, b: usize, c: usize) -> isize {
    let ret: isize;
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b, in("rdx") c,
            lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    ret
}
