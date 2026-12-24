//! The socket layer: the [`Sockets`] trait the core drives, and [`StdSockets`] over `std::net`.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::Duration;

use crate::limits;

/// Names one socket or resolution in a [`Sockets`].
pub type SocketId = u64;

/// Where a TCP connect stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpStatus {
    /// Still connecting.
    Pending,
    /// Connected.
    Connected,
    /// Failed, or the id is unknown.
    Failed,
}

/// The result of one non-blocking read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStatus {
    /// This many bytes were read (a datagram may be empty).
    Data(usize),
    /// Nothing now.
    Idle,
    /// The stream ended.
    Eof,
    /// The socket failed.
    Error,
}

/// Where a name resolution stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveStatus {
    /// Still running.
    Pending,
    /// The IPv4 addresses (possibly none).
    Done(Vec<Ipv4Addr>),
    /// Failed.
    Failed,
}

/// What the NAT needs from the host. No method blocks. Destination policy is the core's job: an implementation is
/// only asked to open what the core already judged.
pub trait Sockets {
    /// Starts a TCP connection; `None` when the host has no room for one more.
    fn tcp_connect(&mut self, to: SocketAddrV4) -> Option<SocketId>;
    /// Where the connect stands.
    fn tcp_status(&mut self, id: SocketId) -> TcpStatus;
    /// Reads from a connected stream.
    fn tcp_read(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus;
    /// Writes to a connected stream: how many bytes were taken (0 when it would block), or `None` if it is broken.
    fn tcp_write(&mut self, id: SocketId, data: &[u8]) -> Option<usize>;
    /// Closes the sending direction.
    fn tcp_shutdown_write(&mut self, id: SocketId);
    /// Opens a UDP socket connected to `to`.
    fn udp_open(&mut self, to: SocketAddrV4) -> Option<SocketId>;
    /// Sends one datagram; `false` if it was not sent.
    fn udp_send(&mut self, id: SocketId, data: &[u8]) -> bool;
    /// Receives one datagram.
    fn udp_recv(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus;
    /// Starts resolving `name` to IPv4 addresses; `None` when too many are running.
    fn resolve(&mut self, name: &str) -> Option<SocketId>;
    /// Where the resolution stands.
    fn resolve_status(&mut self, id: SocketId) -> ResolveStatus;
    /// Whether the host itself holds `ip`.
    fn is_host_address(&mut self, ip: Ipv4Addr) -> bool;
    /// Forgets a socket or resolution.
    fn close(&mut self, id: SocketId);
}

enum Entry {
    Connecting(Receiver<Option<TcpStream>>),
    Tcp(TcpStream),
    Udp(UdpSocket),
    Resolving(Receiver<Option<Vec<Ipv4Addr>>>),
    Failed,
}

/// [`Sockets`] over `std::net`.
#[derive(Default)]
pub struct StdSockets {
    entries: HashMap<SocketId, Entry>,
    next: SocketId,
    connects: Arc<AtomicUsize>,
    resolves: Arc<AtomicUsize>,
}

impl std::fmt::Debug for StdSockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdSockets")
            .field("open", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Runs `work` on a thread that counts against `running`, if fewer than `max` are there.
fn spawn<T: Send + 'static>(
    running: &Arc<AtomicUsize>,
    max: usize,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<Receiver<T>> {
    if running.load(Ordering::Acquire) >= max {
        return None;
    }
    running.fetch_add(1, Ordering::AcqRel);
    let (tx, rx) = channel();
    let count = Arc::clone(running);
    let started = thread::Builder::new().name("netnat".into()).spawn(move || {
        let result = work();
        count.fetch_sub(1, Ordering::AcqRel);
        // The receiver is gone when the flow was closed meanwhile; the result is then dropped.
        let _ = tx.send(result);
    });
    if started.is_err() {
        running.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(rx)
}

impl StdSockets {
    /// No sockets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn add(&mut self, entry: Entry) -> SocketId {
        self.next += 1;
        self.entries.insert(self.next, entry);
        self.next
    }
}

impl Sockets for StdSockets {
    fn tcp_connect(&mut self, to: SocketAddrV4) -> Option<SocketId> {
        let timeout = Duration::from_millis(limits::CONNECT_TIMEOUT_MS);
        let rx = spawn(&self.connects, limits::CONNECT_THREADS, move || {
            let s = TcpStream::connect_timeout(&SocketAddr::V4(to), timeout).ok()?;
            s.set_nonblocking(true).ok()?;
            let _ = s.set_nodelay(true);
            Some(s)
        })?;
        Some(self.add(Entry::Connecting(rx)))
    }

    fn tcp_status(&mut self, id: SocketId) -> TcpStatus {
        let Some(entry) = self.entries.get_mut(&id) else {
            return TcpStatus::Failed;
        };
        match entry {
            Entry::Tcp(_) => TcpStatus::Connected,
            Entry::Connecting(rx) => match rx.try_recv() {
                Ok(Some(s)) => {
                    *entry = Entry::Tcp(s);
                    TcpStatus::Connected
                }
                Err(TryRecvError::Empty) => TcpStatus::Pending,
                Ok(None) | Err(TryRecvError::Disconnected) => {
                    *entry = Entry::Failed;
                    TcpStatus::Failed
                }
            },
            _ => TcpStatus::Failed,
        }
    }

    fn tcp_read(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus {
        let Some(Entry::Tcp(s)) = self.entries.get_mut(&id) else {
            return ReadStatus::Error;
        };
        match s.read(buf) {
            Ok(0) => ReadStatus::Eof,
            Ok(n) => ReadStatus::Data(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                ReadStatus::Idle
            }
            Err(_) => ReadStatus::Error,
        }
    }

    fn tcp_write(&mut self, id: SocketId, data: &[u8]) -> Option<usize> {
        let Some(Entry::Tcp(s)) = self.entries.get_mut(&id) else {
            return None;
        };
        match s.write(data) {
            Ok(n) => Some(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Some(0),
            Err(_) => None,
        }
    }

    fn tcp_shutdown_write(&mut self, id: SocketId) {
        if let Some(Entry::Tcp(s)) = self.entries.get_mut(&id) {
            let _ = s.shutdown(Shutdown::Write);
        }
    }

    fn udp_open(&mut self, to: SocketAddrV4) -> Option<SocketId> {
        // A loopback peer gets a loopback socket, so that nothing is bound on an outside interface for it.
        let local = if to.ip().is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let s = UdpSocket::bind((local, 0)).ok()?;
        s.connect(to).ok()?;
        s.set_nonblocking(true).ok()?;
        Some(self.add(Entry::Udp(s)))
    }

    fn udp_send(&mut self, id: SocketId, data: &[u8]) -> bool {
        matches!(self.entries.get(&id), Some(Entry::Udp(s)) if s.send(data).is_ok())
    }

    fn udp_recv(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus {
        let Some(Entry::Udp(s)) = self.entries.get_mut(&id) else {
            return ReadStatus::Error;
        };
        match s.recv(buf) {
            Ok(n) => ReadStatus::Data(n),
            // A port-unreachable answer to an earlier send shows up as a reset on some hosts, and an oversized
            // datagram as another error: neither ends the flow.
            Err(_) => ReadStatus::Idle,
        }
    }

    fn resolve(&mut self, name: &str) -> Option<SocketId> {
        let name = name.to_owned();
        let rx = spawn(&self.resolves, limits::RESOLVE_THREADS, move || {
            let found = (name.as_str(), 0u16).to_socket_addrs().ok()?;
            Some(
                found
                    .filter_map(|a| match a {
                        SocketAddr::V4(v4) => Some(*v4.ip()),
                        SocketAddr::V6(_) => None,
                    })
                    .collect(),
            )
        })?;
        Some(self.add(Entry::Resolving(rx)))
    }

    fn resolve_status(&mut self, id: SocketId) -> ResolveStatus {
        let Some(Entry::Resolving(rx)) = self.entries.get_mut(&id) else {
            return ResolveStatus::Failed;
        };
        match rx.try_recv() {
            Ok(Some(found)) => ResolveStatus::Done(found),
            Err(TryRecvError::Empty) => ResolveStatus::Pending,
            Ok(None) | Err(TryRecvError::Disconnected) => ResolveStatus::Failed,
        }
    }

    fn is_host_address(&mut self, ip: Ipv4Addr) -> bool {
        // Connecting a UDP socket sends nothing; it makes the host pick the source address for `ip`, which is `ip`
        // itself when the host holds it. An error counts as "yes": refuse what cannot be judged.
        let probe = || -> std::io::Result<bool> {
            let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            s.connect((ip, 9))?;
            Ok(s.local_addr()?.ip() == ip)
        };
        probe().unwrap_or(true)
    }

    fn close(&mut self, id: SocketId) {
        self.entries.remove(&id);
    }
}
