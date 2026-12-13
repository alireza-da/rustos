//! futex(2): sleeping until a 32-bit word in user memory changes, and waking such sleepers.
//! What pthread mutexes, condition variables and joins are built on.
//!
//! A futex is named by its address space and user address, so only threads sharing memory
//! (one process) can use it; processes share no memory here yet.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use crate::sync::IrqMutex;
use crate::syscall::errno::{EAGAIN, EINTR, EINVAL, ENOSYS, ERESTARTSYS, ETIMEDOUT};
use crate::syscall::user_bytes;
use crate::{arch, sched, signal, wait};

struct Waiter {
    root: u64,
    /// The futex it waits on (changed by a requeue).
    addr: AtomicUsize,
    bitset: u32,
    woken: AtomicBool,
    /// The waiting thread.
    tid: u64,
}

/// Every waiting thread, oldest first.
static WAITERS: IrqMutex<Vec<Arc<Waiter>>> = IrqMutex::new(Vec::new());

type Result = core::result::Result<usize, usize>;

/// The futex system call. `timeout` doubles as the requeue count, as in Linux.
pub fn futex(
    addr: usize,
    op: usize,
    val: usize,
    timeout: usize,
    addr2: usize,
    val3: usize,
) -> Result {
    const WAIT: usize = 0;
    const WAKE: usize = 1;
    const REQUEUE: usize = 3;
    const CMP_REQUEUE: usize = 4;
    const WAIT_BITSET: usize = 9;
    const WAKE_BITSET: usize = 10;
    const PRIVATE: usize = 128;
    const CLOCK_REALTIME: usize = 256;
    if !addr.is_multiple_of(4) {
        return Err(EINVAL);
    }
    let root = arch::current_root();
    let (val, val3) = (val as u32, val3 as u32);
    let count = |n: u32| (n as i32).max(0) as usize; // counts are ints; INT_MAX means all
    match op & !(PRIVATE | CLOCK_REALTIME) {
        WAIT => wait(root, addr, val, deadline(timeout, false, false)?, u32::MAX),
        WAIT_BITSET => {
            let realtime = op & CLOCK_REALTIME != 0;
            wait(root, addr, val, deadline(timeout, true, realtime)?, val3)
        }
        WAKE => Ok(wake(root, addr, count(val), u32::MAX)),
        WAKE_BITSET if val3 == 0 => Err(EINVAL),
        WAKE_BITSET => Ok(wake(root, addr, count(val), val3)),
        REQUEUE => requeue(root, addr, count(val), count(timeout as u32), addr2, None),
        CMP_REQUEUE => requeue(
            root,
            addr,
            count(val),
            count(timeout as u32),
            addr2,
            Some(val3),
        ),
        // shortcut: no FUTEX_WAKE_OP or priority-inheritance futexes; modern libcs don't
        // need them for ordinary mutexes and condition variables.
        _ => Err(ENOSYS),
    }
}

/// When a wait with timeout `ts` (a user timespec; 0: none) ends, in `arch::now_us` time.
/// Relative to now, or else absolute on the monotonic or (`realtime`) the real-time clock.
fn deadline(ts: usize, absolute: bool, realtime: bool) -> core::result::Result<Option<u64>, usize> {
    if ts == 0 {
        return Ok(None);
    }
    let t = user_bytes(ts, 16)?;
    let secs = i64::from_le_bytes(t[..8].try_into().unwrap());
    let nsecs = i64::from_le_bytes(t[8..].try_into().unwrap());
    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
        return Err(EINVAL);
    }
    let us = (secs as u64)
        .saturating_mul(1_000_000)
        .saturating_add(nsecs as u64 / 1000);
    let now = arch::now_us();
    Ok(Some(match (absolute, realtime) {
        (false, _) => now.saturating_add(us),
        (true, false) => us,
        // The real-time clock is the monotonic one plus a fixed offset.
        (true, true) => us.saturating_sub(crate::syscall::realtime_us() - now),
    }))
}

fn read_word(addr: usize) -> core::result::Result<u32, usize> {
    Ok(u32::from_le_bytes(user_bytes(addr, 4)?.try_into().unwrap()))
}

/// Sleeps while the word at `addr` holds `val`, until woken (for a wake matching `bitset`),
/// the deadline passes or a signal arrives.
fn wait(root: u64, addr: usize, val: u32, deadline: Option<u64>, bitset: u32) -> Result {
    if bitset == 0 {
        return Err(EINVAL);
    }
    let me = Arc::new(Waiter {
        root,
        addr: AtomicUsize::new(addr),
        bitset,
        woken: AtomicBool::new(false),
        tid: sched::current_id(),
    });
    loop {
        {
            // Checked and queued under the lock: a waker that changed the word first is seen
            // here; one that changes it later finds us queued.
            let mut waiters = WAITERS.lock();
            match read_word(addr) {
                Ok(v) if v != val => return Err(EAGAIN),
                Ok(_) => {
                    waiters.push(me.clone());
                    break;
                }
                Err(_) => {} // not present yet: faults aren't served with the lock held
            }
        }
        read_word(addr)?; // faults the page in, or fails for good
    }
    loop {
        if me.woken.load(SeqCst) {
            return Ok(0);
        }
        let timed_out = deadline.is_some_and(|d| arch::now_us() >= d);
        if timed_out || signal::interrupted() {
            let mut waiters = WAITERS.lock();
            let Some(i) = waiters.iter().position(|w| Arc::ptr_eq(w, &me)) else {
                return Ok(0); // a wake got there first
            };
            waiters.remove(i);
            return Err(match (timed_out, deadline) {
                (true, _) => ETIMEDOUT,
                // shortcut: a timed wait isn't restarted after a handler; it fails with EINTR.
                (false, Some(_)) => EINTR,
                (false, None) => ERESTARTSYS,
            });
        }
        let _ = wait::until(deadline, true, || me.woken.load(SeqCst));
    }
}

/// Wakes up to `n` waiters on `addr` whose bitset shares a bit with `bitset`; returns how
/// many.
pub fn wake(root: u64, addr: usize, n: usize, bitset: u32) -> usize {
    let mut woken = 0;
    WAITERS.lock().retain(|w| {
        let hit =
            woken < n && w.root == root && w.addr.load(SeqCst) == addr && w.bitset & bitset != 0;
        if hit {
            w.woken.store(true, SeqCst);
            sched::wake(w.tid);
            woken += 1;
        }
        !hit
    });
    woken
}

/// Wakes up to `n` waiters on `addr` and moves up to `n2` more to wait on `addr2`, if the
/// word at `addr` still holds `expect` (when given).
fn requeue(
    root: u64,
    addr: usize,
    n: usize,
    n2: usize,
    addr2: usize,
    expect: Option<u32>,
) -> Result {
    if !addr2.is_multiple_of(4) {
        return Err(EINVAL);
    }
    let mut waiters = loop {
        let waiters = WAITERS.lock();
        match expect.map(|v| read_word(addr).map(|w| w == v)) {
            None | Some(Ok(true)) => break waiters,
            Some(Ok(false)) => return Err(EAGAIN),
            Some(Err(_)) => {
                drop(waiters);
                read_word(addr)?; // see `wait`
            }
        }
    };
    let (mut woken, mut moved) = (0, 0);
    waiters.retain(|w| {
        if w.root != root || w.addr.load(SeqCst) != addr {
            return true;
        }
        if woken < n {
            w.woken.store(true, SeqCst);
            woken += 1;
            return false;
        }
        if moved < n2 {
            w.addr.store(addr2, SeqCst);
            moved += 1;
        }
        true
    });
    Ok(woken + moved) // as Linux counts it, for both requeue operations
}
