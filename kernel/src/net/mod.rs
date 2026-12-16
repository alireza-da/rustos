//! Sockets: the interface every address family implements, used by the socket system calls.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::file::{OpenFile, Stream};

pub mod ifreq;
pub mod inet;
pub mod netlink;
pub mod proc;
pub mod stack;
pub mod unix;

// send/recv flags.
pub const MSG_PEEK: u32 = 0x2;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

pub const SOL_SOCKET: usize = 1;

/// What a receive got.
#[derive(Default)]
pub struct Received {
    /// Bytes copied into the buffer.
    pub len: usize,
    /// Length of the whole message (larger than `len` if it was truncated).
    pub full: usize,
    /// Sender's address (unconnected datagram sockets).
    pub from: Option<Vec<u8>>,
    /// Files passed along with the data (SCM_RIGHTS).
    pub fds: Vec<Arc<OpenFile>>,
    /// Other control messages: (level, type, data).
    pub cmsgs: Vec<(i32, i32, Vec<u8>)>,
}

/// A socket of any family. Addresses are the raw sockaddr bytes. Blocking calls block
/// unless `nonblock`; an interrupted wait gives ERESTARTSYS.
pub trait Socket: Send + Sync {
    fn bind(&self, addr: &[u8]) -> Result<(), usize>;
    fn connect(&self, addr: &[u8], nonblock: bool) -> Result<(), usize>;
    fn listen(&self, backlog: usize) -> Result<(), usize>;
    /// A new connection and its peer's address.
    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn Stream>, Vec<u8>), usize>;
    fn send(
        &self,
        data: &[u8],
        fds: Vec<Arc<OpenFile>>,
        to: Option<&[u8]>,
        flags: u32,
        nonblock: bool,
    ) -> Result<usize, usize>;
    fn recv(&self, buf: &mut [u8], flags: u32, nonblock: bool) -> Result<Received, usize>;
    fn shutdown(&self, how: usize) -> Result<(), usize>;
    fn name(&self) -> Vec<u8>;
    fn peer_name(&self) -> Result<Vec<u8>, usize>;
    fn getsockopt(&self, level: usize, opt: usize) -> Result<Vec<u8>, usize>;
    fn setsockopt(&self, level: usize, opt: usize, val: &[u8]) -> Result<(), usize>;
}
