//! The console terminal: a Linux-style line discipline over the serial port, with termios,
//! canonical line editing, echo, job-control signals and a foreground process group.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::process;
use crate::signal::{SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};
use crate::sync::IrqMutex;
use crate::syscall::errno::{EAGAIN, EINVAL, ENOTTY, ERESTARTSYS};
use crate::wait::{self, WaitQueue};

// termios flags (include/uapi/asm-generic/termbits.h).
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const INLCR: u32 = 0o100;
const OPOST: u32 = 0o1;
const ONLCR: u32 = 0o4;
const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const IEXTEN: u32 = 0o100000;
// c_cc indices.
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VMIN: usize = 6;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VEOL2: usize = 16;
const NCCS: usize = 19;
/// `struct termios` as TCGETS/TCSETS pass it: four flag words, line discipline, c_cc.
pub const TERMIOS_SIZE: usize = 16 + 1 + NCCS;
const MAX_LINE: usize = 4095;

pub struct Tty {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    cc: [u8; NCCS],
    /// Canonical mode: the line being edited, and finished lines waiting for read();
    /// an empty finished line is end-of-file (^D on an empty line).
    line: Vec<u8>,
    lines: VecDeque<Vec<u8>>,
    /// Non-canonical mode input.
    raw: VecDeque<u8>,
    /// Foreground process group and session (init's until changed).
    pub pgrp: u64,
    pub sid: u64,
    /// rows, columns, pixel width, pixel height.
    pub winsize: [u16; 4],
}

pub static TTY: IrqMutex<Tty> = IrqMutex::new(Tty {
    // Linux defaults: ICRNL|IXON, OPOST|ONLCR, B38400|CS8|CREAD|HUPCL,
    // ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN.
    iflag: 0o2400,
    oflag: 0o5,
    cflag: 0o2277,
    lflag: 0o105073,
    cc: [
        3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0,
    ],
    line: Vec::new(),
    lines: VecDeque::new(),
    raw: VecDeque::new(),
    pgrp: 1,
    sid: 1,
    winsize: [24, 80, 0, 0],
});

/// Called on every timer tick: moves bytes typed on the serial console into the tty.
// shortcut: polls the UART at 1000 Hz instead of taking its interrupt (no IOAPIC driver
// yet); the 16-byte FIFO covers 115200 baud, and QEMU holds input back while it is full.
pub fn poll_input() {
    for _ in 0..16 {
        match crate::arch::getc() {
            Some(b) => TTY.lock().input(b),
            None => break,
        }
    }
    if TTY.lock().readable() {
        INPUT.wake_all();
    }
}

/// Whether the console has input a read would return now.
pub fn readable() -> bool {
    TTY.lock().readable()
}

/// Readers waiting for input.
pub static INPUT: WaitQueue = WaitQueue::new();

impl Tty {
    fn canonical(&self) -> bool {
        self.lflag & ICANON != 0
    }

    fn input(&mut self, mut c: u8) {
        if c == b'\r' {
            if self.iflag & IGNCR != 0 {
                return;
            }
            if self.iflag & ICRNL != 0 {
                c = b'\n';
            }
        } else if c == b'\n' && self.iflag & INLCR != 0 {
            c = b'\r';
        }
        if self.lflag & ISIG != 0 {
            let sig = match c {
                _ if c == self.cc[VINTR] && c != 0 => Some(SIGINT),
                _ if c == self.cc[VQUIT] && c != 0 => Some(SIGQUIT),
                _ if c == self.cc[VSUSP] && c != 0 => Some(SIGTSTP),
                _ => None,
            };
            if let Some(sig) = sig {
                if self.lflag & NOFLSH == 0 {
                    self.flush_input();
                }
                self.echo(c);
                process::kill_group(self.pgrp, sig);
                return;
            }
        }
        if !self.canonical() {
            self.raw.push_back(c);
            self.echo(c);
            return;
        }
        let erase = |tty: &mut Tty| {
            if tty.line.pop().is_some() && tty.lflag & ECHO != 0 && tty.lflag & ECHOE != 0 {
                tty.output(b"\x08 \x08");
            }
        };
        match c {
            _ if c == self.cc[VERASE] || c == 0x08 => erase(self),
            _ if c == self.cc[VWERASE] && self.lflag & IEXTEN != 0 => {
                while self.line.last() == Some(&b' ') {
                    erase(self);
                }
                while self.line.last().is_some_and(|&b| b != b' ') {
                    erase(self);
                }
            }
            _ if c == self.cc[VKILL] => {
                if self.lflag & (ECHOK | ECHOKE) == ECHOK | ECHOKE {
                    while !self.line.is_empty() {
                        erase(self);
                    }
                }
                self.line.clear();
            }
            _ if c == self.cc[VEOF] => {
                let line = core::mem::take(&mut self.line);
                self.lines.push_back(line);
            }
            _ if c == b'\n' || (c != 0 && (c == self.cc[VEOL] || c == self.cc[VEOL2])) => {
                self.line.push(c);
                let line = core::mem::take(&mut self.line);
                self.lines.push_back(line);
                if self.lflag & ECHO != 0 || (c == b'\n' && self.lflag & ECHONL != 0) {
                    self.output(&[c]);
                }
            }
            _ if self.line.len() < MAX_LINE => {
                self.line.push(c);
                self.echo(c);
            }
            _ => {} // line full: dropped, as Linux does
        }
    }

    fn echo(&self, c: u8) {
        if self.lflag & ECHO == 0 {
            return;
        }
        let control = (c < 0x20 && c != b'\n' && c != b'\t') || c == 0x7f;
        if control && self.lflag & ECHOCTL != 0 {
            self.output(&[b'^', c ^ 0x40]);
        } else {
            self.output(&[c]);
        }
    }

    /// Writes to the console, turning "\n" into "\r\n" when OPOST|ONLCR is set.
    pub fn output(&self, bytes: &[u8]) {
        let crlf = self.oflag & (OPOST | ONLCR) == OPOST | ONLCR;
        crate::console_write(bytes, crlf);
    }

    fn flush_input(&mut self) {
        self.line.clear();
        self.lines.clear();
        self.raw.clear();
    }

    fn available(&self) -> usize {
        if self.canonical() {
            self.lines.iter().map(Vec::len).sum()
        } else {
            self.raw.len()
        }
    }

    /// Whether a read would return now.
    pub fn readable(&self) -> bool {
        match self.canonical() {
            true => !self.lines.is_empty(),
            false => !self.raw.is_empty() || self.cc[VMIN] == 0,
        }
    }

    /// Non-blocking read: Some(n) if read() can return now.
    fn try_read(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.canonical() {
            // One line per read(); what doesn't fit stays for the next one.
            let mut line = self.lines.pop_front()?;
            let n = line.len().min(buf.len());
            buf[..n].copy_from_slice(&line[..n]);
            if n < line.len() {
                line.drain(..n);
                self.lines.push_front(line);
            }
            return Some(n);
        }
        // shortcut: VMIN > 1 and VTIME are treated as "return once anything arrived".
        if self.raw.is_empty() && self.cc[VMIN] > 0 {
            return None;
        }
        let n = self.raw.len().min(buf.len());
        for (dst, src) in buf.iter_mut().zip(self.raw.drain(..n)) {
            *dst = src;
        }
        Some(n)
    }

    pub fn termios(&self) -> [u8; TERMIOS_SIZE] {
        let mut t = [0u8; TERMIOS_SIZE];
        for (i, f) in [self.iflag, self.oflag, self.cflag, self.lflag]
            .into_iter()
            .enumerate()
        {
            t[i * 4..i * 4 + 4].copy_from_slice(&f.to_le_bytes());
        }
        t[17..].copy_from_slice(&self.cc);
        t
    }

    pub fn set_termios(&mut self, t: &[u8], flush: bool) {
        let word = |i: usize| u32::from_le_bytes(t[i * 4..i * 4 + 4].try_into().unwrap());
        let was_canonical = self.canonical();
        (self.iflag, self.oflag, self.cflag, self.lflag) = (word(0), word(1), word(2), word(3));
        self.cc.copy_from_slice(&t[17..]);
        if flush {
            self.flush_input();
        }
        // Pending input carries over to the new mode.
        if was_canonical && !self.canonical() {
            let pending: Vec<u8> = self.lines.drain(..).flatten().collect();
            self.raw.extend(pending);
            self.raw.extend(self.line.drain(..));
        } else if !was_canonical && self.canonical() {
            for c in core::mem::take(&mut self.raw) {
                self.line.push(c);
                if c == b'\n' {
                    let line = core::mem::take(&mut self.line);
                    self.lines.push_back(line);
                }
            }
        }
    }
}

/// read() on the console: blocks until input is ready, a signal arrives, or (with
/// `nonblock`) fails with EAGAIN.
// shortcut: background process groups read too instead of getting SIGTTIN.
pub fn read(buf: &mut [u8], nonblock: bool) -> Result<usize, usize> {
    if nonblock {
        return TTY.lock().try_read(buf).ok_or(EAGAIN);
    }
    wait::wait(&[&INPUT], None, true, || TTY.lock().try_read(buf)).map_err(|_| ERESTARTSYS)
}

pub fn write(data: &[u8]) -> usize {
    TTY.lock().output(data);
    data.len()
}

/// Terminal ioctls; `inp` reads `len` bytes of the argument, `out` writes the result.
pub fn ioctl(
    cmd: usize,
    arg: usize,
    inp: impl Fn(usize) -> Result<Vec<u8>, usize>,
    out: impl Fn(&[u8]) -> Result<usize, usize>,
) -> Result<usize, usize> {
    const TCGETS: usize = 0x5401;
    const TCSETS: usize = 0x5402;
    const TCSETSW: usize = 0x5403;
    const TCSETSF: usize = 0x5404;
    const TCSBRK: usize = 0x5409;
    const TCXONC: usize = 0x540A;
    const TCFLSH: usize = 0x540B;
    const TIOCSCTTY: usize = 0x540E;
    const TIOCGPGRP: usize = 0x540F;
    const TIOCSPGRP: usize = 0x5410;
    const TIOCGWINSZ: usize = 0x5413;
    const TIOCSWINSZ: usize = 0x5414;
    const FIONREAD: usize = 0x541B;
    const TIOCNOTTY: usize = 0x5422;
    const TIOCGSID: usize = 0x5429;
    let int = |v: u64| out(&(v as i32).to_le_bytes());
    // Values are read into locals first: user copies must not run under the TTY lock, which
    // masks interrupts and so keeps page faults from being served.
    match cmd {
        TCGETS => {
            let t = TTY.lock().termios();
            out(&t)
        }
        TCSETS | TCSETSW | TCSETSF => {
            let t = inp(TERMIOS_SIZE)?;
            TTY.lock().set_termios(&t, cmd == TCSETSF);
            Ok(0)
        }
        TCSBRK | TCXONC => Ok(0), // output is never held back
        TCFLSH => {
            if arg != 1 {
                TTY.lock().flush_input(); // 0: input, 2: both; output is never queued
            }
            Ok(0)
        }
        TIOCGPGRP => {
            let pgrp = TTY.lock().pgrp;
            int(pgrp)
        }
        TIOCSPGRP => {
            let pgrp = i32::from_le_bytes(inp(4)?.try_into().unwrap());
            if pgrp <= 0 {
                return Err(EINVAL);
            }
            TTY.lock().pgrp = pgrp as u64;
            Ok(0)
        }
        TIOCGSID => {
            let sid = TTY.lock().sid;
            int(sid)
        }
        TIOCSCTTY => {
            let (pgrp, sid) = process::group(process::current_pid())?;
            let mut tty = TTY.lock();
            (tty.pgrp, tty.sid) = (pgrp, sid);
            Ok(0)
        }
        TIOCNOTTY => Ok(0),
        TIOCGWINSZ => {
            let w = TTY.lock().winsize;
            out(&w.map(u16::to_le_bytes).concat())
        }
        TIOCSWINSZ => {
            let b = inp(8)?;
            let pgrp = {
                let mut tty = TTY.lock();
                for (i, v) in tty.winsize.iter_mut().enumerate() {
                    *v = u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
                }
                tty.pgrp
            };
            process::kill_group(pgrp, SIGWINCH);
            Ok(0)
        }
        FIONREAD => {
            let n = TTY.lock().available();
            int(n as u64)
        }
        _ => Err(ENOTTY),
    }
}
