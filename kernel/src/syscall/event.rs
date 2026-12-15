//! Waiting on many files at once (poll, select, epoll), and files that are events:
//! eventfd, timerfd and signalfd.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use super::errno::{EBADF, EEXIST, EINTR, EINVAL, ENOENT, ERESTARTNOHAND, ERESTARTSYS};
use super::{Result, copy_out, current, realtime_us, user_bytes};
use crate::file::{
    Fd, O_NONBLOCK, OpenFile, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, POLLRDNORM,
    POLLWRNORM, Stream, Target,
};
use crate::process::MAX_FDS;
use crate::signal;
use crate::sync::IrqMutex;
use crate::sync::Lock;
use crate::wait::{self, Stop, WaitQueue};
use crate::{arch, process, sched};

const O_CLOEXEC: usize = 0o2000000;
const O_RDWR: u32 = 2;

/// Puts a new event file in the fd table.
pub(super) fn install(stream: Arc<dyn Stream>, flags: usize) -> Result {
    let file = OpenFile::new(
        Target::Stream(stream),
        String::new(),
        O_RDWR | flags as u32 & O_NONBLOCK,
    );
    let cloexec = flags & O_CLOEXEC != 0;
    current()?.lock().add_fd(Fd { file, cloexec }, 0)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// A user timespec as microseconds.
fn timespec_us(ptr: usize) -> core::result::Result<u64, usize> {
    let t = user_bytes(ptr, 16)?;
    let (s, ns) = (u64_at(&t, 0) as i64, u64_at(&t, 8) as i64);
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    Ok((s as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ns as u64 / 1000))
}

/// Deadline for a relative timespec at `ptr` (0: wait forever).
pub fn timespec_deadline(ptr: usize) -> core::result::Result<Option<u64>, usize> {
    match ptr {
        0 => Ok(None),
        _ => Ok(Some(arch::now_us().saturating_add(timespec_us(ptr)?))),
    }
}

/// Deadline for a timeout in milliseconds (negative: wait forever).
pub fn ms_deadline(ms: usize) -> Option<u64> {
    let ms = ms as i32;
    (ms >= 0).then(|| arch::now_us() + ms as u64 * 1000)
}

/// Sleeps until `check` finds something, woken by any of `files`. `Ok(None)` when the
/// deadline passes; a signal ends it with ERESTARTNOHAND.
fn wait_files<T>(
    files: &[Arc<OpenFile>],
    deadline: Option<u64>,
    mut check: impl FnMut() -> Option<T>,
) -> core::result::Result<Option<T>, usize> {
    let queues: Vec<&WaitQueue> = files.iter().filter_map(|f| f.queue()).collect();
    loop {
        let now = arch::now_us();
        let timer = files
            .iter()
            .filter_map(|f| f.wake_at())
            .filter(|&t| t > now)
            .min();
        let until = match (deadline, timer) {
            (Some(d), Some(t)) => Some(d.min(t)),
            (d, t) => d.or(t),
        };
        match wait::wait(&queues, until, true, &mut check) {
            Ok(v) => return Ok(Some(v)),
            Err(Stop::Interrupted) => return Err(ERESTARTNOHAND),
            Err(Stop::TimedOut) if deadline.is_some_and(|d| arch::now_us() >= d) => {
                return Ok(None);
            }
            Err(Stop::TimedOut) => {} // a timerfd expired: look again
        }
    }
}

/// Runs a wait with signal mask `mask` (ppoll, pselect, epoll_pwait). An interrupting
/// signal's handler runs with the mask still in place, as in Linux; otherwise it goes back now.
fn with_mask<T>(mask: Option<u64>, f: impl FnOnce() -> T) -> T {
    if let Some(m) = mask {
        signal::set_wait_mask(m);
    }
    let r = f();
    if mask.is_some() {
        signal::end_wait_mask();
    }
    r
}

/// The sigset argument of ppoll and epoll_pwait.
pub fn sigmask(ptr: usize, size: usize) -> core::result::Result<Option<u64>, usize> {
    if ptr == 0 {
        return Ok(None);
    }
    if size != 8 {
        return Err(EINVAL);
    }
    Ok(Some(u64_at(&user_bytes(ptr, 8)?, 0)))
}

// --- poll and select ---

/// poll and ppoll.
pub fn poll(ptr: usize, n: usize, deadline: Option<u64>, mask: Option<u64>) -> Result {
    if n > MAX_FDS {
        return Err(EINVAL);
    }
    let mut pfds = user_bytes(ptr, n * 8)?;
    // struct pollfd: fd (i32), events (i16), revents (i16).
    let wanted: Vec<(i32, u32)> = pfds
        .as_chunks::<8>()
        .0
        .iter()
        .map(|p| {
            (
                i32::from_le_bytes(p[..4].try_into().unwrap()),
                u16::from_le_bytes([p[4], p[5]]) as u32,
            )
        })
        .collect();
    let files: Vec<Option<Arc<OpenFile>>> = {
        let p = current()?;
        let p = p.lock();
        wanted
            .iter()
            .map(|&(fd, _)| usize::try_from(fd).ok().and_then(|fd| p.file(fd).ok()))
            .collect()
    };
    let live: Vec<Arc<OpenFile>> = files.iter().flatten().cloned().collect();
    let check = || {
        let revents: Vec<u32> = wanted
            .iter()
            .zip(&files)
            .map(|(&(fd, events), f)| match f {
                _ if fd < 0 => 0,
                None => POLLNVAL,
                Some(f) => f.poll() & (events | POLLERR | POLLHUP),
            })
            .collect();
        revents.iter().any(|&r| r != 0).then_some(revents)
    };
    let revents = with_mask(mask, || wait_files(&live, deadline, check))?.unwrap_or(vec![0; n]);
    for (p, r) in pfds.as_chunks_mut::<8>().0.iter_mut().zip(&revents) {
        p[6..].copy_from_slice(&(*r as u16).to_le_bytes());
    }
    copy_out(ptr, &pfds)?;
    Ok(revents.iter().filter(|&&r| r != 0).count())
}

/// select and pselect6: the three fd sets are bitmaps of `n` bits.
pub fn select(n: usize, sets: [usize; 3], deadline: Option<u64>, mask: Option<u64>) -> Result {
    if n > MAX_FDS {
        return Err(EINVAL);
    }
    let words = n.div_ceil(64);
    let mut input = [vec![0u64; words], vec![0u64; words], vec![0u64; words]];
    for (set, &ptr) in input.iter_mut().zip(&sets) {
        if ptr != 0 {
            let b = user_bytes(ptr, words * 8)?;
            for (w, c) in set.iter_mut().zip(b.as_chunks::<8>().0) {
                *w = u64::from_le_bytes(*c);
            }
        }
    }
    let has = |set: &[u64], fd: usize| set[fd / 64] & 1 << (fd % 64) != 0;
    let mut files = Vec::new();
    {
        let p = current()?;
        let p = p.lock();
        for fd in (0..n).filter(|&fd| input.iter().any(|s| has(s, fd))) {
            files.push((fd, p.file(fd).map_err(|_| EBADF)?));
        }
    }
    let live: Vec<Arc<OpenFile>> = files.iter().map(|f| f.1.clone()).collect();
    let kinds = [
        POLLIN | POLLRDNORM | POLLHUP | POLLERR,
        POLLOUT | POLLWRNORM | POLLERR,
        POLLPRI,
    ];
    let check = || {
        let mut out = [vec![0u64; words], vec![0u64; words], vec![0u64; words]];
        let mut count = 0;
        for (fd, f) in &files {
            let ev = f.poll();
            for k in 0..3 {
                if has(&input[k], *fd) && ev & kinds[k] != 0 {
                    out[k][fd / 64] |= 1 << (fd % 64);
                    count += 1;
                }
            }
        }
        (count > 0).then_some((out, count))
    };
    let (out, count) = with_mask(mask, || wait_files(&live, deadline, check))?
        .unwrap_or(([vec![0; words], vec![0; words], vec![0; words]], 0));
    for (set, &ptr) in out.iter().zip(&sets) {
        if ptr != 0 {
            let bytes: Vec<u8> = set.iter().flat_map(|w| w.to_le_bytes()).collect();
            copy_out(ptr, &bytes)?;
        }
    }
    Ok(count)
}

// shortcut: ppoll, select and pselect6 don't write back the time left; only Linux-specific
// programs rely on it, upgrade if one does.
pub fn ppoll(fds: usize, n: usize, timeout: usize, mask: usize, size: usize) -> Result {
    poll(fds, n, timespec_deadline(timeout)?, sigmask(mask, size)?)
}

pub fn select_timeval(n: usize, sets: [usize; 3], timeout: usize) -> Result {
    let deadline = match timeout {
        0 => None,
        _ => {
            let t = user_bytes(timeout, 16)?;
            let (s, us) = (u64_at(&t, 0) as i64, u64_at(&t, 8) as i64);
            if s < 0 || !(0..1_000_000).contains(&us) {
                return Err(EINVAL);
            }
            Some(arch::now_us().saturating_add((s as u64).saturating_mul(1_000_000) + us as u64))
        }
    };
    select(n, sets, deadline, None)
}

/// pselect6: the last argument points at {sigset pointer, sigset size}.
pub fn pselect6(n: usize, sets: [usize; 3], timeout: usize, sig: usize) -> Result {
    let mask = match sig {
        0 => None,
        _ => {
            let b = user_bytes(sig, 16)?;
            sigmask(u64_at(&b, 0) as usize, u64_at(&b, 8) as usize)?
        }
    };
    select(n, sets, timespec_deadline(timeout)?, mask)
}

// --- epoll ---

const EPOLLONESHOT: u32 = 1 << 30;
const EPOLL_CTL_ADD: usize = 1;
const EPOLL_CTL_DEL: usize = 2;
const EPOLL_CTL_MOD: usize = 3;

struct Interest {
    file: Weak<OpenFile>,
    events: u32,
    data: u64,
}

/// An epoll instance: the files it watches, by fd.
// shortcut: level-triggered only (EPOLLET is treated as level-triggered, which programs
// written for edge triggering also handle); an epoll inside another isn't woken.
pub struct Epoll {
    interest: IrqMutex<BTreeMap<i32, Interest>>,
    /// Bumped by epoll_ctl, so waiters pick up the new set of files to wait on.
    changes: AtomicU64,
    wq: WaitQueue,
}

impl Epoll {
    fn files(&self) -> Vec<Arc<OpenFile>> {
        self.interest
            .lock()
            .values()
            .filter_map(|i| i.file.upgrade())
            .collect()
    }

    /// Up to `max` ready (events, data) pairs.
    fn ready(&self, max: usize) -> Vec<(u32, u64)> {
        let watched: Vec<(i32, Weak<OpenFile>, u32, u64)> = self
            .interest
            .lock()
            .iter()
            .map(|(&fd, i)| (fd, i.file.clone(), i.events, i.data))
            .collect();
        let mut out = Vec::new();
        for (fd, file, events, data) in watched {
            if out.len() >= max {
                break;
            }
            let Some(file) = file.upgrade() else {
                self.interest.lock().remove(&fd); // closed: Linux drops it too
                continue;
            };
            let ev = file.poll() & (events | POLLERR | POLLHUP);
            if ev != 0 && events & !EPOLLONESHOT != 0 {
                out.push((ev, data));
                if events & EPOLLONESHOT != 0
                    && let Some(i) = self.interest.lock().get_mut(&fd)
                {
                    i.events = 0; // disabled until EPOLL_CTL_MOD
                }
            }
        }
        out
    }
}

impl Stream for Epoll {
    fn read(&self, _: &mut [u8], _: bool) -> Result {
        Err(EINVAL)
    }

    fn write(&self, _: &[u8], _: bool) -> Result {
        Err(EINVAL)
    }

    fn poll(&self) -> u32 {
        if self.ready(1).is_empty() {
            0
        } else {
            POLLIN | POLLRDNORM
        }
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn describe(&self) -> String {
        "anon_inode:[eventpoll]".into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub fn epoll_create(flags: usize) -> Result {
    if flags & !O_CLOEXEC != 0 {
        return Err(EINVAL);
    }
    let ep = Epoll {
        interest: IrqMutex::new(BTreeMap::new()),
        changes: AtomicU64::new(0),
        wq: WaitQueue::new(),
    };
    install(Arc::new(ep), flags)
}

fn epoll_of(file: &Arc<OpenFile>) -> core::result::Result<&Epoll, usize> {
    file.stream()
        .and_then(|s| s.as_any().downcast_ref::<Epoll>())
        .ok_or(EINVAL)
}

pub fn epoll_ctl(epfd: usize, op: usize, fd: usize, event: usize) -> Result {
    let (ep_file, file) = {
        let p = current()?;
        let p = p.lock();
        (p.file(epfd)?, p.file(fd)?)
    };
    let ep = epoll_of(&ep_file)?;
    if Arc::ptr_eq(&ep_file, &file) {
        return Err(EINVAL);
    }
    let ev = match op {
        EPOLL_CTL_DEL => None,
        _ => {
            // struct epoll_event is packed on x86_64: events (u32), data (u64).
            let b = user_bytes(event, 12)?;
            Some((
                u32::from_le_bytes(b[..4].try_into().unwrap()),
                u64_at(&b, 4),
            ))
        }
    };
    let mut interest = ep.interest.lock();
    let key = fd as i32;
    match (op, ev) {
        (EPOLL_CTL_ADD, Some((events, data))) => {
            if interest.contains_key(&key) {
                return Err(EEXIST);
            }
            let file = Arc::downgrade(&file);
            interest.insert(key, Interest { file, events, data });
        }
        (EPOLL_CTL_MOD, Some((events, data))) => {
            let i = interest.get_mut(&key).ok_or(ENOENT)?;
            (i.events, i.data) = (events, data);
        }
        (EPOLL_CTL_DEL, _) => {
            interest.remove(&key).ok_or(ENOENT)?;
        }
        _ => return Err(EINVAL),
    }
    drop(interest);
    ep.changes.fetch_add(1, SeqCst);
    ep.wq.wake_all();
    Ok(0)
}

/// epoll_wait, epoll_pwait and epoll_pwait2.
pub fn epoll_wait(
    epfd: usize,
    events: usize,
    max: usize,
    deadline: Option<u64>,
    mask: Option<u64>,
) -> Result {
    let max = max as i32;
    if max <= 0 {
        return Err(EINVAL);
    }
    let file = current()?.lock().file(epfd)?;
    let ep = epoll_of(&file)?;
    let ready = with_mask(mask, || {
        loop {
            let seen = ep.changes.load(SeqCst);
            let mut files = ep.files();
            files.push(file.clone()); // epoll_ctl wakes the epoll's own queue
            let found = wait_files(&files, deadline, || {
                let r = ep.ready(max as usize);
                (!r.is_empty() || ep.changes.load(SeqCst) != seen).then_some(r)
            })?;
            match found {
                Some(r) if r.is_empty() => {} // the interest list changed: wait on the new one
                r => return Ok(r.unwrap_or_default()),
            }
        }
    })
    .map_err(|_: usize| EINTR)?;
    let mut out = Vec::with_capacity(ready.len() * 12);
    for (ev, data) in &ready {
        out.extend_from_slice(&ev.to_le_bytes());
        out.extend_from_slice(&data.to_le_bytes());
    }
    copy_out(events, &out)?;
    Ok(ready.len())
}

pub fn epoll_pwait2(
    epfd: usize,
    events: usize,
    max: usize,
    timeout: usize,
    mask: usize,
    size: usize,
) -> Result {
    epoll_wait(
        epfd,
        events,
        max,
        timespec_deadline(timeout)?,
        sigmask(mask, size)?,
    )
}

// --- eventfd ---

struct EventFd {
    count: IrqMutex<u64>,
    semaphore: bool,
    wq: WaitQueue,
}

impl Stream for EventFd {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let take = || {
            let mut c = self.count.lock();
            if *c == 0 {
                return None;
            }
            let v = if self.semaphore { 1 } else { *c };
            *c -= v;
            Some(v)
        };
        let v = block(&self.wq, nonblock, take)?;
        self.wq.wake_all();
        buf[..8].copy_from_slice(&v.to_le_bytes());
        Ok(8)
    }

    fn write(&self, data: &[u8], nonblock: bool) -> Result {
        if data.len() < 8 {
            return Err(EINVAL);
        }
        let v = u64_at(data, 0);
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let add = || {
            let mut c = self.count.lock();
            (*c <= u64::MAX - 1 - v).then(|| *c += v)
        };
        block(&self.wq, nonblock, add)?;
        self.wq.wake_all();
        Ok(8)
    }

    fn poll(&self) -> u32 {
        let c = *self.count.lock();
        let read = if c > 0 { POLLIN | POLLRDNORM } else { 0 };
        read | if c < u64::MAX - 1 {
            POLLOUT | POLLWRNORM
        } else {
            0
        }
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn describe(&self) -> String {
        "anon_inode:[eventfd]".into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Runs `f` once if `nonblock` (EAGAIN if it can't), else sleeps on `wq` until it can.
fn block<T>(
    wq: &WaitQueue,
    nonblock: bool,
    f: impl FnMut() -> Option<T>,
) -> core::result::Result<T, usize> {
    let mut f = f;
    if nonblock {
        return f().ok_or(super::errno::EAGAIN);
    }
    wait::wait(&[wq], None, true, f).map_err(|_| ERESTARTSYS)
}

pub fn eventfd(initval: usize, flags: usize) -> Result {
    const EFD_SEMAPHORE: usize = 1;
    if flags & !(EFD_SEMAPHORE | O_NONBLOCK as usize | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let e = EventFd {
        count: IrqMutex::new(initval as u32 as u64),
        semaphore: flags & EFD_SEMAPHORE != 0,
        wq: WaitQueue::new(),
    };
    install(Arc::new(e), flags)
}

// --- timerfd ---

struct Timer {
    /// Next expiry (`arch::now_us` time), if armed.
    next: Option<u64>,
    interval: u64,
    /// Expirations not yet read.
    ticks: u64,
}

struct TimerFd {
    timer: IrqMutex<Timer>,
    realtime: bool,
    wq: WaitQueue,
}

impl Timer {
    fn expire(&mut self) {
        let now = arch::now_us();
        let Some(next) = self.next.filter(|&n| now >= n) else {
            return;
        };
        match (now - next).checked_div(self.interval) {
            Some(passed) => {
                self.ticks += passed + 1;
                self.next = Some(next + (passed + 1) * self.interval);
            }
            None => {
                self.ticks += 1;
                self.next = None;
            }
        }
    }
}

impl Stream for TimerFd {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let take = || {
            let mut t = self.timer.lock();
            t.expire();
            (t.ticks > 0).then(|| core::mem::take(&mut t.ticks))
        };
        let v = loop {
            if nonblock {
                break take().ok_or(super::errno::EAGAIN)?;
            }
            let next = self.timer.lock().next;
            match wait::wait(&[&self.wq], next, true, take) {
                Ok(v) => break v,
                Err(Stop::Interrupted) => return Err(ERESTARTSYS),
                Err(Stop::TimedOut) => {}
            }
        };
        buf[..8].copy_from_slice(&v.to_le_bytes());
        Ok(8)
    }

    fn write(&self, _: &[u8], _: bool) -> Result {
        Err(EINVAL)
    }

    fn poll(&self) -> u32 {
        let mut t = self.timer.lock();
        t.expire();
        if t.ticks > 0 { POLLIN | POLLRDNORM } else { 0 }
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn wake_at(&self) -> Option<u64> {
        self.timer.lock().next
    }

    fn describe(&self) -> String {
        "anon_inode:[timerfd]".into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub fn timerfd_create(clock: usize, flags: usize) -> Result {
    const CLOCK_REALTIME: usize = 0;
    const CLOCK_MONOTONIC: usize = 1;
    const CLOCK_BOOTTIME: usize = 7;
    if ![CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME].contains(&clock)
        || flags & !(O_NONBLOCK as usize | O_CLOEXEC) != 0
    {
        return Err(EINVAL);
    }
    let t = TimerFd {
        timer: IrqMutex::new(Timer {
            next: None,
            interval: 0,
            ticks: 0,
        }),
        realtime: clock == CLOCK_REALTIME,
        wq: WaitQueue::new(),
    };
    install(Arc::new(t), flags)
}

fn timerfd_of(fd: usize) -> core::result::Result<Arc<OpenFile>, usize> {
    let file = current()?.lock().file(fd)?;
    file.stream()
        .and_then(|s| s.as_any().downcast_ref::<TimerFd>())
        .ok_or(EINVAL)?;
    Ok(file)
}

/// The struct itimerspec of `t`: interval, then time left.
fn itimerspec(t: &Timer) -> [u8; 32] {
    let left = t
        .next
        .map_or(0, |n| n.saturating_sub(arch::now_us()).max(1));
    let mut out = [0u8; 32];
    for (i, us) in [t.interval, left].into_iter().enumerate() {
        out[16 * i..16 * i + 8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        out[16 * i + 8..16 * i + 16].copy_from_slice(&(us % 1_000_000 * 1000).to_le_bytes());
    }
    out
}

pub fn timerfd_settime(fd: usize, flags: usize, new: usize, old: usize) -> Result {
    const TFD_TIMER_ABSTIME: usize = 1;
    let file = timerfd_of(fd)?;
    let tfd = file
        .stream()
        .unwrap()
        .as_any()
        .downcast_ref::<TimerFd>()
        .unwrap();
    let interval = timespec_us(new)?;
    let value = timespec_us(new + 16)?;
    let prev = {
        let mut t = tfd.timer.lock();
        let prev = itimerspec(&t);
        t.interval = interval;
        t.ticks = 0;
        t.next = match value {
            0 => None,
            v if flags & TFD_TIMER_ABSTIME != 0 && tfd.realtime => {
                // The real-time clock runs at a fixed offset from the monotonic one.
                Some(v.saturating_sub(realtime_us() - arch::now_us()).max(1))
            }
            v if flags & TFD_TIMER_ABSTIME != 0 => Some(v.max(1)),
            v => Some(arch::now_us() + v),
        };
        prev
    };
    tfd.wq.wake_all();
    if old != 0 {
        copy_out(old, &prev)?;
    }
    Ok(0)
}

pub fn timerfd_gettime(fd: usize, out: usize) -> Result {
    let file = timerfd_of(fd)?;
    let tfd = file
        .stream()
        .unwrap()
        .as_any()
        .downcast_ref::<TimerFd>()
        .unwrap();
    let spec = {
        let mut t = tfd.timer.lock();
        t.expire();
        itimerspec(&t)
    };
    copy_out(out, &spec)
}

// --- signalfd ---

struct SignalFd {
    mask: AtomicU64,
    wq: WaitQueue,
}

impl Stream for SignalFd {
    fn read(&self, buf: &mut [u8], nonblock: bool) -> Result {
        if buf.len() < 128 {
            return Err(EINVAL);
        }
        // Senders wake the target's threads by id, which ends this wait too.
        let sig = block(&self.wq, nonblock, || {
            signal::dequeue(self.mask.load(SeqCst))
        })?;
        buf[..128].fill(0); // struct signalfd_siginfo: ssi_signo first
        buf[..4].copy_from_slice(&(sig as u32).to_le_bytes());
        Ok(128)
    }

    fn write(&self, _: &[u8], _: bool) -> Result {
        Err(EINVAL)
    }

    fn poll(&self) -> u32 {
        if signal::pending() & self.mask.load(SeqCst) != 0 {
            POLLIN | POLLRDNORM
        } else {
            0
        }
    }

    fn queue(&self) -> &WaitQueue {
        &self.wq
    }

    fn describe(&self) -> String {
        "anon_inode:[signalfd]".into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// signalfd4: a new signalfd (fd -1) or a new mask for an existing one.
pub fn signalfd(fd: usize, mask: usize, size: usize, flags: usize) -> Result {
    if flags & !(O_NONBLOCK as usize | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let mask = sigmask(mask, size)?.ok_or(super::errno::EFAULT)?;
    if fd as i32 == -1 {
        let s = SignalFd {
            mask: AtomicU64::new(mask),
            wq: WaitQueue::new(),
        };
        return install(Arc::new(s), flags);
    }
    let file = current()?.lock().file(fd)?;
    let s = file
        .stream()
        .and_then(|s| s.as_any().downcast_ref::<SignalFd>())
        .ok_or(EINVAL)?;
    s.mask.store(mask, SeqCst);
    Ok(fd)
}

/// Each process's real-time timer (alarm, setitimer ITIMER_REAL): pid → (when it next
/// fires, then every how many µs; 0: once).
static ALARMS: Lock<BTreeMap<u64, (u64, u64)>> = Lock::new(BTreeMap::new());
/// Wakes the thread that fires them, when they change.
static ALARMS_CHANGED: WaitQueue = WaitQueue::new();
static ALARM_KICK: AtomicBool = AtomicBool::new(false);
static ALARM_THREAD: AtomicBool = AtomicBool::new(false);
const SIGALRM: usize = 14;

/// Sets the caller's real-time timer to fire in `value` µs (0: never), then every
/// `interval` µs. Returns the old setting as (µs left, interval).
fn set_alarm(value: u64, interval: u64) -> (u64, u64) {
    if !ALARM_THREAD.swap(true, SeqCst) {
        sched::spawn(fire_alarms);
    }
    let (pid, now) = (process::current_pid(), arch::now_us());
    let mut alarms = ALARMS.lock();
    let old = alarms.get(&pid).map_or((0, 0), |&(at, every)| {
        (at.saturating_sub(now).max(1), every)
    });
    match value {
        0 => alarms.remove(&pid),
        _ => alarms.insert(pid, (now + value, interval)),
    };
    drop(alarms);
    ALARM_KICK.store(true, SeqCst);
    ALARMS_CHANGED.wake_all();
    old
}

fn fire_alarms() {
    loop {
        let next = ALARMS.lock().values().map(|a| a.0).min();
        let kicked = || ALARM_KICK.swap(false, SeqCst).then_some(());
        let _ = wait::wait(&[&ALARMS_CHANGED], next, false, kicked);
        let now = arch::now_us();
        let mut due = Vec::new();
        ALARMS.lock().retain(|&pid, (at, every)| {
            if *at > now {
                return true;
            }
            due.push(pid);
            *at = now + *every;
            *every != 0
        });
        for pid in due {
            if process::kill(0, pid as isize, SIGALRM).is_err() {
                ALARMS.lock().remove(&pid); // it exited
            }
        }
    }
}

pub fn alarm(secs: usize) -> Result {
    let (left, _) = set_alarm(secs as u64 * 1_000_000, 0);
    Ok(left.div_ceil(1_000_000) as usize)
}

/// struct itimerval: interval, then value, each a timeval.
fn itimerval(interval: u64, value: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, us) in [interval, value].into_iter().enumerate() {
        b[16 * i..16 * i + 8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[16 * i + 8..16 * i + 16].copy_from_slice(&(us % 1_000_000).to_le_bytes());
    }
    b
}

const ITIMER_REAL: usize = 0;

// shortcut: ITIMER_REAL only; the CPU-time timers (VIRTUAL, PROF) need per-process CPU
// accounting.
pub fn setitimer(which: usize, new: usize, old: usize) -> Result {
    if which != ITIMER_REAL {
        return Err(EINVAL);
    }
    let (interval, value) = match new {
        0 => (0, 0), // as Linux: no new value disarms
        _ => {
            let b = user_bytes(new, 32)?;
            let us = |at: usize| -> core::result::Result<u64, usize> {
                let (s, u) = (u64_at(&b, at), u64_at(&b, at + 8));
                if s as i64 >= 0 && u < 1_000_000 {
                    Ok(s.saturating_mul(1_000_000).saturating_add(u))
                } else {
                    Err(EINVAL)
                }
            };
            (us(0)?, us(16)?)
        }
    };
    let (left, every) = set_alarm(value, interval);
    if old != 0 {
        copy_out(old, &itimerval(every, left))?;
    }
    Ok(0)
}

pub fn getitimer(which: usize, out: usize) -> Result {
    if which != ITIMER_REAL {
        return Err(EINVAL);
    }
    let now = arch::now_us();
    let setting = ALARMS.lock().get(&process::current_pid()).copied();
    let (left, every) =
        setting.map_or((0, 0), |(at, every)| (at.saturating_sub(now).max(1), every));
    copy_out(out, &itimerval(every, left))?;
    Ok(0)
}
