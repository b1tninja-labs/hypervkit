//! [`HvSockRelay`]: a loopback TCP listener in front of a [`GuestLink`], the shape [`crate::LinkHandle::serve_loopback`]
//! has for the virtio-vsock link, built for the Hyper-V socket link ([`crate::HvSockLink`]) of rung R7 of
//! `docs/windows-guest-services-plan.md`.
//!
//! Each accepted local connection is mapped to one channel opened with [`GuestLink::open`] on the configured
//! port, so the link's own rules apply first: an [`crate::HvSockLink`] whose allow-list is empty (the default)
//! refuses every open with `PermissionDenied` and the local socket is closed at once. Nothing is reachable until
//! a caller allows a port. The relay is generic over [`GuestLink`] and does not look at the bytes.
//!
//! Unlike the vsock relay the channels have no waker and no monitor thread to pump them: one thread per
//! connection moves bytes in both directions, on a non-blocking socket, and sleeps a millisecond when neither
//! direction progressed. Memory per connection is two chunks ([`CHUNK`]) here plus whatever the link's
//! [`crate::hvsock::HvConfig`] budgets hold; a direction that cannot make progress stops reading its source, so a
//! slow local reader backs up into the link's receive budget and a flooding local writer backs up into the kernel's
//! TCP window. Nothing is dropped silently. A local FIN is a half close of the channel
//! ([`crate::GuestChannel::shutdown`]); the channel's end of stream is a FIN to the local client.
//!
//! The listener binds `127.0.0.1` and refuses any other address ([`HvSockRelay::serve_on`]); like the vsock relay it
//! has **no access control** (see the `# Security` section of [`HvSockRelay`]). The accept thread is stopped through `Listener::stop`, bounded in time, and the
//! connection threads are joined within a deadline and detached after it (they exit by themselves within a poll).

use std::io::{self, Error, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::channel::{ChannelState, GuestChannel, GuestLink};
use crate::clock::{self, Clock};
use crate::hvsock_link::MAX_HVSOCK_CONNECTIONS;
use crate::pipe::lock;
use crate::relay::Listener;

/// Largest piece moved at once in either direction.
const CHUNK: usize = 16 * 1024;
/// Shortest pause when neither direction of a connection progressed; it doubles per idle turn up to [`IDLE_MAX`]
/// and returns here on the first turn that moved a byte or changed a state.
const IDLE: Duration = Duration::from_millis(1);
/// Longest pause of an idle connection: the worst latency an idle connection adds to its next byte.
const IDLE_MAX: Duration = Duration::from_millis(10);
/// Bytes of one connection held by the relay itself: the read buffer and the two direction buffers.
const RELAY_BYTES_PER_CONNECTION: usize = 3 * CHUNK;
/// Total memory the relay's connections may hold together (the host's choice; the model is the switch's
/// `TOTAL_MEMORY_CAP`): the relay's own buffers plus the link budgets each connection is declared to carry
/// ([`HvSockRelayConfig::link_bytes_per_connection`]). The connection cap is clamped so that
/// `max_connections * (3 * 16 KiB + link_bytes_per_connection)` stays within it (at least one connection).
pub const RELAY_TOTAL_MEMORY_CAP: usize = 64 * 1024 * 1024;
/// The least the relay charges a connection for its link rings, whatever the caller declares and the link reports
/// (the host's choice: the two rings of `HvConfig::default()`, 2 x 64 KiB).
pub const MIN_LINK_BYTES_PER_CONNECTION: usize = 2 * 64 * 1024;
/// Default time a connection may wait for the guest's answer to its connect request (the host's choice).
pub const DEFAULT_HV_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default time a connection may move no byte and change no state before it is cut (the host's choice).
pub const DEFAULT_HV_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// The pause after an idle turn that slept `nap`: doubled, never above [`IDLE_MAX`]; a turn that progressed
/// goes back to [`IDLE`].
fn next_nap(nap: Duration, progress: bool) -> Duration {
    if progress {
        IDLE
    } else {
        (nap * 2).min(IDLE_MAX)
    }
}
/// A connection with bytes pending for a stalled reader is cut after this many idle timeouts instead of one (the
/// host's choice): the idle clock still runs, but the stall of a slow reader is given more patience than the
/// silence of a quiet connection.
const BACKPRESSURE_IDLE_FACTOR: u32 = 4;
/// How long [`HvSockRelay::stop`] waits for the connection threads before it detaches them.
const JOIN_DEADLINE: Duration = Duration::from_secs(3);
/// Default cap on local connections (the host's choice).
pub const DEFAULT_RELAY_CONNECTIONS: usize = 16;

/// Limits of an [`HvSockRelay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvSockRelayConfig {
    /// Most live local connections, clamped to `1..=`[`MAX_HVSOCK_CONNECTIONS`] and then to what
    /// [`RELAY_TOTAL_MEMORY_CAP`] allows at [`Self::link_bytes_per_connection`] per connection. A connection over
    /// the cap is closed at once and counted.
    pub max_connections: usize,
    /// How long a connection may wait for the guest's answer to its connect request. When it passes, the channel
    /// is dropped (the link cancels the connection and gives its slot back), the local client is closed and
    /// [`HvSockRelayStats::connect_timed_out`] is counted. Default [`DEFAULT_HV_CONNECT_TIMEOUT`].
    pub connect_timeout: Duration,
    /// How long a connection may move no byte and change no state (a silent guest, an idle local client, a half
    /// close the other side never answers) before it is cut and [`HvSockRelayStats::idle_timed_out`] is counted;
    /// `None` never cuts one. A connection with bytes pending for a reader that is not draining (the local client's
    /// socket or the guest's receive budget full) is cut after four times this, not once (the stall is the
    /// reader's). Default `Some(`[`DEFAULT_HV_IDLE_TIMEOUT`]`)`: a session that is quiet for longer is
    /// ended, so a caller with a long-lived quiet service sets a larger value.
    pub idle_timeout: Option<Duration>,
    /// The longest a connection may live from accept, however much it moves: when it passes, the connection is
    /// cut and [`HvSockRelayStats::lifetime_timed_out`] is counted. `None` (the default) sets no limit. The idle
    /// clock is renewed by any single byte, so a peer that sends one byte per idle window holds its slot for
    /// ever; a caller that cannot trust its peers sets this too. The channel is cut mid-stream, so it must be
    /// longer than the longest session the service legitimately has.
    pub max_lifetime: Option<Duration>,
    /// What the link under this relay budgets for one connection (its two rings), counted against
    /// [`RELAY_TOTAL_MEMORY_CAP`]. Default: the two rings of `HvConfig::default()`. The relay does not trust a
    /// small number here: it charges the largest of this, what the link reports
    /// ([`GuestLink::bytes_per_connection`]; an [`crate::HvSockLink`] reports its real rings) and
    /// [`MIN_LINK_BYTES_PER_CONNECTION`]. A larger declaration is honoured (it only lowers the cap).
    pub link_bytes_per_connection: usize,
}

impl Default for HvSockRelayConfig {
    fn default() -> Self {
        let link = crate::hvsock::HvConfig::default();
        Self {
            max_connections: DEFAULT_RELAY_CONNECTIONS,
            connect_timeout: DEFAULT_HV_CONNECT_TIMEOUT,
            idle_timeout: Some(DEFAULT_HV_IDLE_TIMEOUT),
            max_lifetime: None,
            link_bytes_per_connection: link.tx_ring.saturating_add(link.rx_ring),
        }
    }
}

impl HvSockRelayConfig {
    /// The connection cap this configuration yields when the link does not report its own budget: `max_connections`
    /// clamped to `1..=`[`MAX_HVSOCK_CONNECTIONS`] and to the [`RELAY_TOTAL_MEMORY_CAP`] share (at least one). The
    /// declared [`Self::link_bytes_per_connection`] is raised to [`MIN_LINK_BYTES_PER_CONNECTION`] first, so a
    /// declaration of 0 cannot switch the memory clamp off.
    #[must_use]
    pub fn effective_max_connections(&self) -> usize {
        self.effective_max_connections_for(None)
    }

    /// [`Self::effective_max_connections`] with what the link itself reports ([`GuestLink::bytes_per_connection`]):
    /// the per-connection link cost is the larger of the declaration, the report and
    /// [`MIN_LINK_BYTES_PER_CONNECTION`], so a caller can declare more than the link holds but never less
    /// (F21 of `docs/security-review-2-2026-12-20.md`).
    #[must_use]
    pub fn effective_max_connections_for(&self, reported: Option<usize>) -> usize {
        let link_bytes = self
            .link_bytes_per_connection
            .max(reported.unwrap_or(0))
            .max(MIN_LINK_BYTES_PER_CONNECTION);
        let cost = RELAY_BYTES_PER_CONNECTION.saturating_add(link_bytes);
        let by_memory = (RELAY_TOTAL_MEMORY_CAP / cost).max(1);
        self.max_connections
            .clamp(1, MAX_HVSOCK_CONNECTIONS)
            .min(by_memory)
    }
}

/// Counters of the relay; every refusal is counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvSockRelayStats {
    /// Local connections that got a channel.
    pub accepted: u64,
    /// Local connections closed because the relay was at its cap.
    pub refused_at_cap: u64,
    /// Local connections closed because the link refused the open (not allowed, link at its cap, queue full).
    pub refused_by_link: u64,
    /// Local connections closed because a socket or thread could not be set up.
    pub setup_failed: u64,
    /// Connections that ended with both sides finished.
    pub completed: u64,
    /// Connections cut short: the channel failed, the local socket failed, or the relay stopped.
    pub aborted: u64,
    /// Connections cut because the guest did not answer the connect request within the connect timeout (not in
    /// `aborted`).
    pub connect_timed_out: u64,
    /// Connections cut because they moved no byte for the idle timeout (not in `aborted`).
    pub idle_timed_out: u64,
    /// Connections cut because they outlived [`HvSockRelayConfig::max_lifetime`] (not in `aborted`).
    pub lifetime_timed_out: u64,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    refused_at_cap: AtomicU64,
    refused_by_link: AtomicU64,
    setup_failed: AtomicU64,
    completed: AtomicU64,
    aborted: AtomicU64,
    connect_timed_out: AtomicU64,
    idle_timed_out: AtomicU64,
    lifetime_timed_out: AtomicU64,
}

struct Inner {
    link: Arc<dyn GuestLink>,
    port: u32,
    max: usize,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    max_lifetime: Option<Duration>,
    clock: Clock,
    stop: AtomicBool,
    live: AtomicUsize,
    conns: Mutex<Vec<JoinHandle<()>>>,
    counters: Counters,
}

/// Releases a connection slot when its thread ends, even by a panic.
struct Slot(Arc<Inner>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A loopback listener relaying each local client to one channel of a [`GuestLink`] port.
///
/// # Security
///
/// The listener has **no access control**: any process of any user on this host can connect to the loopback port
/// and then speaks to the guest service behind it with the operator's authority. Binding loopback only keeps the
/// network out; it does not keep other local principals out. With the link's default empty allow-list nothing is
/// reachable, so **nothing should allow a port on the link before an access control exists** (a per-listener
/// token or a named pipe with an ACL: an open owner decision, `docs/security-review-2026-12-20.md` F2). Keep
/// `bind_port` 0 and tell the port to the operator only. Connection slots are bounded in number, memory
/// ([`RELAY_TOTAL_MEMORY_CAP`]) and time ([`HvSockRelayConfig::connect_timeout`] and
/// [`HvSockRelayConfig::idle_timeout`]), which limits what a silent peer can hold, not who may connect.
pub struct HvSockRelay {
    inner: Arc<Inner>,
    listener: Option<Listener>,
    addr: SocketAddr,
}

impl HvSockRelay {
    /// Listen on `127.0.0.1:bind_port` (0 picks a free port) and relay each local client to `port` of `link`.
    ///
    /// # Errors
    /// The bind or thread error.
    pub fn serve(
        link: Arc<dyn GuestLink>,
        bind_port: u16,
        port: u32,
        cfg: HvSockRelayConfig,
    ) -> io::Result<Self> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        Self::serve_on(link, addr, port, cfg)
    }

    /// [`Self::serve`] with the connect, idle and lifetime limits measured by `clock`.
    ///
    /// # Errors
    /// The bind or thread error.
    pub fn serve_with_clock(
        link: Arc<dyn GuestLink>,
        bind_port: u16,
        port: u32,
        cfg: HvSockRelayConfig,
        clock: Clock,
    ) -> io::Result<Self> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        Self::start(link, addr, port, cfg, clock)
    }

    /// [`Self::serve`] on an explicit address, which must be a loopback address: anything else, the unspecified
    /// addresses included, is refused before a socket is created.
    ///
    /// # Errors
    /// `InvalidInput` for a non-loopback address, else the bind or thread error.
    pub fn serve_on(
        link: Arc<dyn GuestLink>,
        addr: SocketAddr,
        port: u32,
        cfg: HvSockRelayConfig,
    ) -> io::Result<Self> {
        Self::start(link, addr, port, cfg, clock::system())
    }

    fn start(
        link: Arc<dyn GuestLink>,
        addr: SocketAddr,
        port: u32,
        cfg: HvSockRelayConfig,
        clock: Clock,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the relay binds loopback addresses only",
            ));
        }
        let tcp = TcpListener::bind(addr)?;
        let bound = tcp.local_addr()?;
        let max = cfg.effective_max_connections_for(link.bytes_per_connection());
        let inner = Arc::new(Inner {
            link,
            port,
            max,
            connect_timeout: cfg.connect_timeout,
            idle_timeout: cfg.idle_timeout,
            max_lifetime: cfg.max_lifetime,
            clock,
            stop: AtomicBool::new(false),
            live: AtomicUsize::new(0),
            conns: Mutex::new(Vec::new()),
            counters: Counters::default(),
        });
        let shared = inner.clone();
        let listener = Listener::spawn(tcp, "guestlink-hv-accept", move |l, stop| {
            accept_loop(l, &shared, stop);
        })?;
        Ok(Self {
            inner,
            listener: Some(listener),
            addr: bound,
        })
    }

    /// The bound address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The connection cap in force (the configured one after the clamps of [`HvSockRelayConfig`]).
    #[must_use]
    pub fn max_connections(&self) -> usize {
        self.inner.max
    }

    /// Live local connections.
    #[must_use]
    pub fn live_connections(&self) -> usize {
        self.inner.live.load(Ordering::Acquire)
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> HvSockRelayStats {
        let c = &self.inner.counters;
        HvSockRelayStats {
            accepted: c.accepted.load(Ordering::Acquire),
            refused_at_cap: c.refused_at_cap.load(Ordering::Acquire),
            refused_by_link: c.refused_by_link.load(Ordering::Acquire),
            setup_failed: c.setup_failed.load(Ordering::Acquire),
            completed: c.completed.load(Ordering::Acquire),
            aborted: c.aborted.load(Ordering::Acquire),
            connect_timed_out: c.connect_timed_out.load(Ordering::Acquire),
            idle_timed_out: c.idle_timed_out.load(Ordering::Acquire),
            lifetime_timed_out: c.lifetime_timed_out.load(Ordering::Acquire),
        }
    }

    /// Stop accepting, end every connection (their channels are dropped, which cancels them, and their sockets
    /// closed) and join the threads. Bounded: the accept thread gets two seconds and the
    /// connection threads three, and a thread that has not finished by then is detached. Idempotent.
    pub fn stop(&mut self) {
        self.inner.stop.store(true, Ordering::Release);
        if let Some(mut l) = self.listener.take() {
            l.stop();
        }
        let end = Instant::now() + JOIN_DEADLINE;
        loop {
            let mut conns = lock(&self.inner.conns);
            conns.retain(|t| !t.is_finished());
            if conns.is_empty() || Instant::now() >= end {
                // Dropping the handles detaches what is left.
                conns.clear();
                return;
            }
            drop(conns);
            thread::sleep(IDLE);
        }
    }
}

impl Drop for HvSockRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: &TcpListener, inner: &Arc<Inner>, stop: &AtomicBool) {
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::Acquire) {
            return;
        }
        match accepted {
            Ok((stream, peer)) => {
                if peer.ip().is_loopback() {
                    serve_client(inner, stream);
                }
            }
            Err(e)
                if e.kind() == ErrorKind::ConnectionAborted
                    || e.kind() == ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// One local client: reserve a slot, open the channel, start its thread. Any failure closes the client (the
/// stream is dropped) and is counted.
fn serve_client(inner: &Arc<Inner>, stream: TcpStream) {
    let c = &inner.counters;
    if inner.live.fetch_add(1, Ordering::AcqRel) >= inner.max {
        inner.live.fetch_sub(1, Ordering::AcqRel);
        c.refused_at_cap.fetch_add(1, Ordering::AcqRel);
        return;
    }
    let slot = Slot(inner.clone());
    let Ok(channel) = inner.link.open(inner.port) else {
        c.refused_by_link.fetch_add(1, Ordering::AcqRel);
        return;
    };
    if stream.set_nonblocking(true).is_err() {
        c.setup_failed.fetch_add(1, Ordering::AcqRel);
        return;
    }
    let _ = stream.set_nodelay(true);
    let me = inner.clone();
    // The limits count from the accept, not from when the thread is first scheduled.
    let started = (inner.clock)();
    let spawned = thread::Builder::new()
        .name("guestlink-hv-conn".into())
        .spawn(move || {
            let _slot = slot;
            let limits = Limits {
                connect: me.connect_timeout,
                idle: me.idle_timeout,
                lifetime: me.max_lifetime,
            };
            let counter = match pump(&me.stop, &me.clock, started, limits, stream, channel) {
                End::Completed => &me.counters.completed,
                End::Aborted => &me.counters.aborted,
                End::ConnectTimeout => &me.counters.connect_timed_out,
                End::IdleTimeout => &me.counters.idle_timed_out,
                End::LifetimeTimeout => &me.counters.lifetime_timed_out,
            };
            counter.fetch_add(1, Ordering::AcqRel);
        });
    match spawned {
        Ok(t) => {
            c.accepted.fetch_add(1, Ordering::AcqRel);
            let mut conns = lock(&inner.conns);
            conns.retain(|t| !t.is_finished());
            conns.push(t);
        }
        Err(_) => {
            // The closure, with the slot, stream and channel in it, was dropped by the failed spawn.
            c.setup_failed.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// The time limits of one connection.
#[derive(Clone, Copy)]
struct Limits {
    connect: Duration,
    idle: Option<Duration>,
    lifetime: Option<Duration>,
}

/// How a connection thread ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Completed,
    Aborted,
    ConnectTimeout,
    IdleTimeout,
    LifetimeTimeout,
}

/// Move bytes between `s` and `ch` until both sides are finished ([`End::Completed`]) or something failed, `stop`
/// was raised or a limit passed. Both are closed on return: the stream by drop, the channel by drop (a cancel if it
/// is live, which gives the link's slot back).
#[allow(clippy::too_many_lines)]
fn pump(
    stop: &AtomicBool,
    clock: &Clock,
    started: Instant,
    limits: Limits,
    mut s: TcpStream,
    mut ch: Box<dyn GuestChannel>,
) -> End {
    let mut last_progress = started;
    let mut nap = IDLE;
    // Local to channel: bytes read from the socket and not yet taken by the channel.
    let mut up: Vec<u8> = Vec::new();
    let mut up_off = 0;
    // Channel to local: bytes read from the channel and not yet taken by the socket.
    let mut down: Vec<u8> = Vec::new();
    let mut down_off = 0;
    let mut buf = vec![0u8; CHUNK];
    let (mut local_eof, mut shut_sent) = (false, false);
    let (mut chan_eof, mut fin_sent) = (false, false);
    let mut write_dead = false;
    let end = loop {
        if stop.load(Ordering::Acquire) {
            break End::Aborted;
        }
        let mut progress = false;

        // Local to channel.
        if up_off == up.len() && !local_eof && !write_dead {
            match s.read(&mut buf) {
                Ok(0) => {
                    local_eof = true;
                    progress = true;
                }
                Ok(n) => {
                    up.clear();
                    up.extend_from_slice(&buf[..n]);
                    up_off = 0;
                    progress = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => progress = true,
                Err(_) => break End::Aborted,
            }
        }
        if up_off < up.len() {
            match ch.write(&up[up_off..]) {
                Ok(0) => {}
                Ok(n) => {
                    up_off += n;
                    progress = true;
                }
                Err(_) => {
                    // The guest takes no more (it shut its receive side, or the connection ended); what the
                    // channel can still deliver is read below.
                    write_dead = true;
                    up.clear();
                    up_off = 0;
                    let _ = s.shutdown(Shutdown::Read);
                    progress = true;
                }
            }
        }
        if local_eof && up_off == up.len() && !shut_sent {
            let _ = ch.shutdown();
            shut_sent = true;
            progress = true;
        }

        // Channel to local.
        if down_off == down.len() && !chan_eof {
            match ch.read(CHUNK) {
                Ok(Some(v)) if v.is_empty() => {}
                Ok(Some(v)) => {
                    down = v;
                    down_off = 0;
                    progress = true;
                }
                Ok(None) => {
                    chan_eof = true;
                    progress = true;
                }
                Err(_) => break End::Aborted,
            }
        }
        if down_off < down.len() {
            match s.write(&down[down_off..]) {
                Ok(0) => break End::Aborted,
                Ok(n) => {
                    down_off += n;
                    progress = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => progress = true,
                Err(_) => break End::Aborted,
            }
        }
        if chan_eof && down_off == down.len() && !fin_sent {
            let _ = s.shutdown(Shutdown::Write);
            fin_sent = true;
            progress = true;
        }

        let state = ch.state();
        let channel_over = matches!(state, ChannelState::Closed(_));
        if fin_sent && ((local_eof && shut_sent) || write_dead || channel_over) {
            break End::Completed;
        }
        let now = clock();
        if progress {
            last_progress = now;
        }
        if state == ChannelState::Connecting && now.duration_since(started) >= limits.connect {
            break End::ConnectTimeout;
        }
        if let Some(life) = limits.lifetime {
            if now.duration_since(started) >= life {
                break End::LifetimeTimeout;
            }
        }
        if let Some(idle) = limits.idle {
            // Bytes waiting for a reader that applies backpressure (a local client that does not drain its
            // socket, a guest whose receive budget is full) are not a quiet connection: the stall is the
            // reader's, and a connection with nothing pending is held to `idle` alone. The grace is bounded
            // (`BACKPRESSURE_IDLE_FACTOR` times), so a reader that never drains still gives its slot back.
            let pending = up_off < up.len() || down_off < down.len();
            let allowed = if pending {
                idle.saturating_mul(BACKPRESSURE_IDLE_FACTOR)
            } else {
                idle
            };
            if now.duration_since(last_progress) >= allowed {
                break End::IdleTimeout;
            }
        }
        if !progress {
            thread::sleep(nap);
        }
        nap = next_nap(nap, progress);
    };
    let _ = s.shutdown(Shutdown::Both);
    end
}

#[cfg(test)]
mod tests;
