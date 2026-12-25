use std::io::{self, Error, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypervkit_virtio::vsock::{CloseReason, ConnId, ConnInfo, ConnState, VsockBackend, VsockError};

use crate::channel::{CarrierEnd, ChannelState, CloseCause, GuestChannel, GuestLink};
use crate::clock::{self, Clock};
use crate::pipe::{CHUNK, Job, Phase, Pipe, Shared, SocketSlot, lock};
use crate::waker::Waker;

/// Connections a relay admits unless [`RelayConfig::max_connections`] says otherwise.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// The most connections a relay can be configured for: a quarter of the backend's table
/// (`hypervkit_virtio::vsock::MAX_CONNECTIONS`, 1024), so other users of the backend keep room.
pub const MAX_RELAY_CONNECTIONS: usize = 256;
/// Bytes buffered per connection and direction unless [`RelayConfig::conn_buffer`] says otherwise.
pub const DEFAULT_CONN_BUFFER: usize = 256 * 1024;
/// Smallest per-direction buffer.
pub const MIN_CONN_BUFFER: usize = 4 * 1024;
/// Largest per-direction buffer.
pub const MAX_CONN_BUFFER: usize = 4 * 1024 * 1024;
/// Default total the relay's per-connection buffers may add up to (the host's choice; the model is the switch's
/// `TOTAL_MEMORY_CAP`): `max_connections * 2 * conn_buffer` stays within [`RelayConfig::total_memory_cap`], which
/// defaults to this. The default 128 MiB is exactly 256 connections at the default [`DEFAULT_CONN_BUFFER`]; the worst
/// case of the two maxima, 256 x 2 x [`MAX_CONN_BUFFER`], would be 2 GiB, and is clamped to 16 connections.
pub const RELAY_TOTAL_BUFFER_CAP: usize = 128 * 1024 * 1024;
/// Seconds a connection may wait for the guest's answer to REQUEST unless [`RelayConfig::connect_timeout`] says
/// otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Smallest connect timeout; a smaller value is raised to it.
pub const MIN_CONNECT_TIMEOUT: Duration = Duration::from_millis(1);
/// Largest connect timeout; a larger value is lowered to it.
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(600);

/// Limits of a relay. Out-of-range values are clamped by [`Relay::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayConfig {
    /// Most live relay connections (local clients plus in-process channels), 1 to [`MAX_RELAY_CONNECTIONS`].
    /// A client over the cap is closed at once. The same number bounds local clients whose threads have not
    /// returned, which an ended connection's can do until its client reads or closes.
    pub max_connections: usize,
    /// Most bytes held per connection in each direction, [`MIN_CONN_BUFFER`] to [`MAX_CONN_BUFFER`]. Besides
    /// this, one socket chunk (16 KiB) can be in a thread's hands, the backend holds its own inbox (credit
    /// window) and outbox, and the kernel holds the socket buffers.
    pub conn_buffer: usize,
    /// How long the guest may leave a connection open once the local side is finished, before the relay sends
    /// RST and ends the connection with [`CloseCause::Timeout`].
    ///
    /// The local side is finished when the client sent FIN (a half close, which cannot be told from a full
    /// close without a write), the channel was shut down (also when it was then dropped), or the guest said it
    /// receives no more. From then on the guest must end its side too; the clock is an *idle* clock: it
    /// restarts whenever bytes move (guest to a local side that still reads, local to guest, or the backend's
    /// outbox drains), so a guest that is slowly answering is not cut off, while one that stays silent is.
    /// A connection whose local side is still open (a live client, no FIN) is never timed by this.
    ///
    /// Once the relay has sent its clean disconnect (SHUTDOWN with both flags, which waits for the outbox to
    /// drain) the same time bounds the wait for the guest's RST; that clock starts only when the outbox is
    /// empty, so a slow credit window does not eat into it.
    pub shutdown_timeout: Duration,
    /// How long the guest may leave the REQUEST unanswered before the relay sends RST and ends the connection
    /// with [`CloseCause::Timeout`]. Clamped to [`MIN_CONNECT_TIMEOUT`] to [`MAX_CONNECT_TIMEOUT`]. Without it a
    /// guest that never answers would hold a connection slot for ever.
    pub connect_timeout: Duration,
    /// The most bytes all connections' buffers may be sized for together (two directions of
    /// [`Self::conn_buffer`] per connection). [`Relay::new`] lowers `max_connections` to
    /// `total_memory_cap / (2 * conn_buffer)` (never below 1) when the product would exceed it
    /// ([`Self::effective_max_connections`]); the buffer size is left alone. Default [`RELAY_TOTAL_BUFFER_CAP`].
    pub total_memory_cap: usize,
}

impl RelayConfig {
    /// The connection cap this configuration yields: `max_connections` clamped to `1..=`[`MAX_RELAY_CONNECTIONS`],
    /// then to `total_memory_cap / (2 * conn_buffer)` with `conn_buffer` clamped to
    /// [`MIN_CONN_BUFFER`]..=[`MAX_CONN_BUFFER`] first (integer division, at least one). Every step is checked: a
    /// product that overflows `usize` leaves one connection.
    #[must_use]
    pub fn effective_max_connections(&self) -> usize {
        let buf = self.conn_buffer.clamp(MIN_CONN_BUFFER, MAX_CONN_BUFFER);
        let by_memory = match buf.checked_mul(2) {
            Some(per) => (self.total_memory_cap / per).max(1),
            None => 1,
        };
        self.max_connections
            .clamp(1, MAX_RELAY_CONNECTIONS)
            .min(by_memory)
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            conn_buffer: DEFAULT_CONN_BUFFER,
            shutdown_timeout: Duration::from_secs(30),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_memory_cap: RELAY_TOTAL_BUFFER_CAP,
        }
    }
}

/// What one [`Relay::pump`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PumpReport {
    /// Bytes handed to `VsockBackend::send`.
    pub to_guest: usize,
    /// Bytes taken with `VsockBackend::recv_up_to`.
    pub from_guest: usize,
    /// True when the backend changed (bytes moved, a connection opened, closed or shut down): the monitor must
    /// pump the virtio transport so the replies reach the `rx` queue.
    pub backend_changed: bool,
    /// Connections that could not take everything they wanted this pass (a full backend outbox, or a connection
    /// still connecting). Retry on the monitor's timer; more input from the guest also leads to a wake.
    pub stalled: usize,
    /// Relay connections now bound to the backend.
    pub connections: usize,
}

/// Buffer occupancy, for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Connections bound to the backend.
    pub connections: usize,
    /// Bytes waiting for the backend, summed.
    pub buffered_to_guest: usize,
    /// Bytes waiting for the local side, summed.
    pub buffered_from_guest: usize,
    /// The most bytes any one connection ever held in one direction (finished connections included).
    pub peak_per_direction: usize,
}

struct Binding {
    id: ConnId,
    pipe: Arc<Pipe>,
    /// The send-only SHUTDOWN was issued after the local side's FIN; the guest's side is still open.
    half_closed: bool,
    /// The full clean disconnect was issued and its outbox has drained; the timeout runs from here.
    shutdown_at: Option<Instant>,
    /// The relay asked the backend for the clean disconnect (SHUTDOWN with both flags).
    shutdown_called: bool,
    /// When the REQUEST went out.
    opened_at: Instant,
    /// The local side is finished and nothing has moved since this instant (the idle clock).
    local_done_at: Option<Instant>,
    /// The backend's unsent bytes at the last pass, to see the outbox drain.
    last_unsent: usize,
}

/// The monitor's end: owns the bindings between pipes and backend connections. Not `Sync`; keep it with the
/// backend.
pub struct Relay {
    clock: Clock,
    shared: Arc<Shared>,
    cfg: RelayConfig,
    bindings: Vec<Binding>,
    peak: usize,
}

/// A cloneable handle for threads other than the monitor: opens channels, runs the loopback listener, shuts the
/// relay down. Every action that leaves work for the monitor wakes it through the [`Waker`].
#[derive(Clone)]
pub struct LinkHandle {
    shared: Arc<Shared>,
}

impl Relay {
    /// A relay and its handle. `waker` is called (coalesced) when a thread leaves work for [`Self::pump`].
    #[must_use]
    pub fn new(cfg: RelayConfig, waker: Arc<dyn Waker>) -> (Self, LinkHandle) {
        Self::with_clock(cfg, waker, clock::system())
    }

    /// [`Self::new`] with the connect and shutdown timeouts measured by `clock`.
    #[must_use]
    pub fn with_clock(cfg: RelayConfig, waker: Arc<dyn Waker>, clock: Clock) -> (Self, LinkHandle) {
        let cfg = RelayConfig {
            max_connections: cfg.effective_max_connections(),
            conn_buffer: cfg.conn_buffer.clamp(MIN_CONN_BUFFER, MAX_CONN_BUFFER),
            connect_timeout: cfg
                .connect_timeout
                .clamp(MIN_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT),
            ..cfg
        };
        let shared = Arc::new(Shared::new(waker, cfg.max_connections, cfg.conn_buffer));
        (
            Self {
                shared: shared.clone(),
                cfg,
                clock,
                bindings: Vec::new(),
                peak: 0,
            },
            LinkHandle { shared },
        )
    }

    /// The limits in force after clamping.
    #[must_use]
    pub fn config(&self) -> RelayConfig {
        self.cfg
    }

    /// Buffer occupancy right now.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        let mut s = RelayStats {
            connections: self.bindings.len(),
            peak_per_direction: self.peak,
            ..RelayStats::default()
        };
        for b in &self.bindings {
            let st = b.pipe.lock();
            s.buffered_to_guest += st.to_guest.len();
            s.buffered_from_guest += st.from_guest.len();
            s.peak_per_direction = s.peak_per_direction.max(st.peak_to).max(st.peak_from);
        }
        s
    }

    /// Move bytes between the buffers and `backend`: open connections requested since the last call, send what
    /// local clients wrote, take what the guest sent (only as much as the local side has room for, so a slow
    /// reader stops `fwd_cnt` and with it the guest's credit), shut down or reset what ended. Call it from the
    /// monitor thread after a wake, after the guest kicked a queue, and on the monitor's timer. It takes only
    /// short locks and does no socket I/O, so it never blocks. When [`PumpReport::backend_changed`] is set the
    /// caller must pump the virtio transport afterwards.
    pub fn pump(&mut self, backend: &mut VsockBackend) -> PumpReport {
        self.shared.clear_wake();
        let mut rep = PumpReport::default();
        let shutting = self.shared.shutdown.load(Ordering::Acquire);
        let opens: Vec<Arc<Pipe>> = lock(&self.shared.opens).drain(..).collect();
        for pipe in opens {
            let mut st = pipe.lock();
            if shutting || st.must_abort() {
                let cause = if shutting {
                    CloseCause::Shutdown
                } else {
                    CloseCause::Local
                };
                pipe.finish(&mut st, cause);
                continue;
            }
            match backend.connect(backend.guest_cid(), pipe.guest_port) {
                Ok(id) => {
                    rep.backend_changed = true;
                    drop(st);
                    self.bindings.push(Binding {
                        id,
                        pipe,
                        half_closed: false,
                        shutdown_at: None,
                        shutdown_called: false,
                        opened_at: (self.clock)(),
                        local_done_at: None,
                        last_unsent: 0,
                    });
                }
                Err(e) => pipe.finish(&mut st, CloseCause::Connect(e)),
            }
        }
        let cfg = self.cfg;
        let now = (self.clock)();
        let mut peak = self.peak;
        self.bindings.retain_mut(|b| {
            let done = service(b, backend, &cfg, now, shutting, &mut rep);
            if done {
                let st = b.pipe.lock();
                peak = peak.max(st.peak_to).max(st.peak_from);
            }
            !done
        });
        self.peak = peak;
        rep.connections = self.bindings.len();
        rep
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        // Without the backend the relay cannot send RST; it can only stop its threads. The flag goes first, so an
        // `open` that races with the drain below either is drained or sees it and refuses; the listener goes
        // too, or its accept thread (which holds `Shared`) would keep the port bound and park every client.
        self.shared.shutdown.store(true, Ordering::Release);
        let listener = lock(&self.shared.listener).take();
        if let Some(mut l) = listener {
            l.stop();
        }
        let opens: Vec<Arc<Pipe>> = lock(&self.shared.opens).drain(..).collect();
        for pipe in opens.iter().chain(self.bindings.iter().map(|b| &b.pipe)) {
            let mut st = pipe.lock();
            st.abort = true;
            pipe.finish(&mut st, CloseCause::Shutdown);
        }
    }
}

impl Binding {
    /// Advance the two timeout clocks after a pass. `active`: bytes moved on a side someone still serves.
    fn tick_clocks(&mut self, st: &crate::pipe::St, info: &ConnInfo, active: bool, now: Instant) {
        // The shutdown clock starts when the outbox is empty, not when SHUTDOWN was requested: the bytes queued
        // before it are held back by the guest's credit, not by a silent guest.
        if self.shutdown_called
            && info.state == ConnState::Closing
            && info.unsent == 0
            && self.shutdown_at.is_none()
        {
            self.shutdown_at = Some(now);
        }
        // The idle clock of a finished local side: it restarts whenever the outbox drains or bytes move.
        let local_finished = st.local_eof || st.no_more_to_guest || info.peer_receive_shutdown;
        let active = active || info.unsent < self.last_unsent;
        self.last_unsent = info.unsent;
        if !local_finished {
            self.local_done_at = None;
        } else if active || self.local_done_at.is_none() {
            self.local_done_at = Some(now);
        }
    }
}

/// One pass over one connection. True when the binding is finished.
fn service(
    b: &mut Binding,
    backend: &mut VsockBackend,
    cfg: &RelayConfig,
    now: Instant,
    shutting: bool,
    rep: &mut PumpReport,
) -> bool {
    let pipe = b.pipe.clone();
    let mut st = pipe.lock();
    if shutting {
        st.abort = true;
    }
    if st.must_abort() {
        let cause = if st.abort {
            CloseCause::Shutdown
        } else {
            CloseCause::Local
        };
        let _ = backend.close(b.id);
        rep.backend_changed = true;
        pipe.finish(&mut st, cause);
        return true;
    }
    let Some(info) = backend.info(b.id) else {
        pipe.finish(&mut st, CloseCause::Guest(CloseReason::TransportReset));
        return true;
    };
    match info.state {
        ConnState::Connecting => {
            if now.saturating_duration_since(b.opened_at) >= cfg.connect_timeout {
                let _ = backend.close(b.id);
                rep.backend_changed = true;
                pipe.finish(&mut st, CloseCause::Timeout);
                return true;
            }
            rep.stalled += usize::from(!st.to_guest.is_empty());
            false
        }
        ConnState::Closed => {
            let reason = info.reason.unwrap_or(CloseReason::Reset);
            if reason == CloseReason::Shutdown {
                // Clean: deliver what the guest sent before the end, then end the stream.
                rep.from_guest += pull(&mut st, backend, b.id, pipe.cap);
                if !backend.eof(b.id) {
                    pipe.notify_all();
                    return false;
                }
            }
            let _ = backend.close(b.id);
            rep.backend_changed = true;
            pipe.finish(&mut st, CloseCause::Guest(reason));
            true
        }
        ConnState::Established | ConnState::Closing => {
            if st.phase == Phase::Connecting {
                st.phase = Phase::Established;
            }
            let moved_before = rep.to_guest;
            let pulled = pull(&mut st, backend, b.id, pipe.cap);
            rep.from_guest += pulled;
            rep.backend_changed |= pulled > 0;
            if backend.eof(b.id) && !st.guest_eof {
                st.guest_eof = true;
            }
            if pulled > 0 || st.guest_eof {
                pipe.notify_all();
            }
            if info.state == ConnState::Established {
                push(&mut st, backend, &pipe, b, rep);
                if st.must_abort() {
                    return false;
                }
                // A local FIN is a half close: the request drains, the guest is told we will send no more, and
                // its reply keeps flowing to the client until the guest ends its side.
                if st.local_eof && st.to_guest.is_empty() && !b.half_closed {
                    let _ = backend.shutdown_send(b.id);
                    b.half_closed = true;
                    rep.backend_changed = true;
                }
                // The guest has sent everything and said so: complete the clean disconnect (SHUTDOWN with both
                // flags, then the guest's RST). The timeout bounds this last step only.
                if b.half_closed && backend.eof(b.id) && !b.shutdown_called {
                    let _ = backend.shutdown(b.id);
                    b.shutdown_called = true;
                    rep.backend_changed = true;
                }
            }
            let info = backend.info(b.id).unwrap_or(info);
            let active = (pulled > 0 && !st.reader_gone)
                || rep.to_guest > moved_before
                || (!st.from_guest.is_empty() && !st.reader_gone);
            b.tick_clocks(&st, &info, active, now);
            let expired = |t: Instant| now.saturating_duration_since(t) >= cfg.shutdown_timeout;
            if b.shutdown_at.is_some_and(expired) || b.local_done_at.is_some_and(expired) {
                let _ = backend.close(b.id);
                rep.backend_changed = true;
                pipe.finish(&mut st, CloseCause::Timeout);
                return true;
            }
            false
        }
    }
}

/// Guest to local: take at most the room the local side has.
fn pull(st: &mut crate::pipe::St, backend: &mut VsockBackend, id: ConnId, cap: usize) -> usize {
    let room = cap.saturating_sub(st.from_guest.len());
    if room == 0 {
        return 0;
    }
    let data = backend.recv_up_to(id, room).unwrap_or_default();
    if !st.reader_gone {
        st.from_guest.extend(&data);
    }
    st.note_peaks();
    data.len()
}

/// Local to guest: give the backend what it takes.
fn push(
    st: &mut crate::pipe::St,
    backend: &mut VsockBackend,
    pipe: &Pipe,
    b: &Binding,
    rep: &mut PumpReport,
) {
    if st.to_guest.is_empty() || st.no_more_to_guest {
        return;
    }
    let result = backend.send(b.id, st.to_guest.as_slices().0);
    match result {
        Ok(0) => rep.stalled += 1,
        Ok(n) => {
            st.to_guest.drain(..n);
            rep.to_guest += n;
            rep.backend_changed = true;
            if !st.to_guest.is_empty() {
                rep.stalled += 1;
            }
            pipe.notify_all();
        }
        Err(VsockError::Shutdown) => {
            st.to_guest.clear();
            st.no_more_to_guest = true;
            pipe.notify_all();
        }
        Err(_) => {
            st.local_gone = true;
            pipe.notify_all();
        }
    }
}

impl LinkHandle {
    /// Wake the monitor; useful after changing nothing else.
    pub fn wake(&self) {
        self.shared.wake();
    }

    /// Relay connections admitted and not yet finished (pending opens included).
    #[must_use]
    pub fn live_connections(&self) -> usize {
        self.shared.live()
    }

    /// Listen on `127.0.0.1:bind_port` (0 picks a free port) and relay each local client to `guest_port` on the
    /// guest. Returns the bound address. One listener per relay.
    ///
    /// The listener is bound to the loopback address only and has no access control: any local process can
    /// connect (crate documentation, "Security boundary").
    ///
    /// # Errors
    /// `AddrInUse` if the relay already serves a listener or the port is taken, `BrokenPipe` after
    /// [`Self::shutdown`], or the bind error.
    pub fn serve_loopback(&self, bind_port: u16, guest_port: u32) -> io::Result<SocketAddr> {
        if self.shared.shutdown.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::BrokenPipe, "relay shut down"));
        }
        let mut slot = lock(&self.shared.listener);
        // Checked again under the lock: `shutdown` sets the flag before it takes this lock to stop the
        // listener, so a listener installed below is either seen by that stop or never installed.
        if self.shared.shutdown.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::BrokenPipe, "relay shut down"));
        }
        if slot.is_some() {
            return Err(Error::new(ErrorKind::AddrInUse, "listener already running"));
        }
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port))?;
        let addr = listener.local_addr()?;
        let shared = self.shared.clone();
        *slot = Some(Listener::spawn(
            listener,
            "guestlink-accept",
            move |l, stop| accept_loop(l, &shared, stop, guest_port),
        )?);
        Ok(addr)
    }

    /// Stop accepting. Connections already accepted keep running. Returns once the listening socket is closed.
    pub fn stop_listener(&self) {
        let l = lock(&self.shared.listener).take();
        if let Some(mut l) = l {
            l.stop();
        }
    }

    /// Stop the listener and end every connection: the next [`Relay::pump`] sends RST for each and closes the
    /// local sockets. New opens fail with `BrokenPipe`.
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.stop_listener();
        self.shared.wake();
    }
}

impl GuestLink for LinkHandle {
    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>> {
        let pipe = self.shared.open_pipe(port)?;
        Ok(Box::new(PipeChannel { pipe, shut: false }))
    }
}

/// The in-process [`GuestChannel`] over a pipe.
struct PipeChannel {
    pipe: Arc<Pipe>,
    shut: bool,
}

fn end_error(c: CloseCause) -> Error {
    let kind = match c {
        CloseCause::Guest(CloseReason::Refused)
        | CloseCause::Connect(_)
        | CloseCause::Carrier(CarrierEnd::Refused) => ErrorKind::ConnectionRefused,
        CloseCause::Guest(CloseReason::Shutdown)
        | CloseCause::Carrier(CarrierEnd::Clean)
        | CloseCause::Local
        | CloseCause::Shutdown => ErrorKind::BrokenPipe,
        CloseCause::Guest(_) | CloseCause::Carrier(_) => ErrorKind::ConnectionReset,
        CloseCause::Timeout => ErrorKind::TimedOut,
    };
    Error::new(kind, format!("{c:?}"))
}

impl GuestChannel for PipeChannel {
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut st = self.pipe.lock();
        if !st.from_guest.is_empty() {
            let n = max.min(st.from_guest.len());
            let v: Vec<u8> = st.from_guest.drain(..n).collect();
            drop(st);
            self.pipe.shared.wake();
            return Ok(Some(v));
        }
        match st.end {
            Some(c) if !c.is_clean() => Err(end_error(c)),
            Some(_) => Ok(None),
            None if st.guest_eof => Ok(None),
            None => Ok(Some(Vec::new())),
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        {
            let st = self.pipe.lock();
            if self.shut || st.local_eof || st.no_more_to_guest {
                return Err(Error::new(ErrorKind::BrokenPipe, "write side shut down"));
            }
            if let Some(c) = st.end {
                return Err(end_error(c));
            }
        }
        Ok(self.pipe.push_to_guest(data))
    }

    fn shutdown(&mut self) -> io::Result<()> {
        self.shut = true;
        self.pipe.local_eof();
        Ok(())
    }

    fn state(&self) -> ChannelState {
        let st = self.pipe.lock();
        match (st.end, st.phase) {
            (Some(c), _) => ChannelState::Closed(c),
            (None, Phase::Connecting) => ChannelState::Connecting,
            (None, Phase::Established) => ChannelState::Established,
        }
    }
}

impl Drop for PipeChannel {
    fn drop(&mut self) {
        if self.shut {
            // Nobody will read the guest's remaining bytes: the relay discards them instead of holding the slot
            // for a reader that is gone. The guest still gets `shutdown_timeout` to end its side.
            self.pipe.reader_gone();
        } else {
            self.pipe.local_gone();
        }
    }
}

/// The accept thread's handle, kept in [`Shared`].
pub(crate) struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Longest [`Listener::stop`] waits for the accept thread before it detaches it.
const STOP_DEADLINE: Duration = Duration::from_secs(2);
/// Timeout of one self-connect in [`Listener::stop`]; the connect is retried until the deadline.
const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
/// Pause between two looks at the accept thread.
const STOP_POLL: Duration = Duration::from_millis(2);

/// Accept threads that have not yet returned, detached ones included (what a test counts to see growth).
static ACCEPT_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Held by every unit test that reads [`accept_threads`], in this module and in the Hyper-V socket relay's.
#[cfg(test)]
pub(crate) static ACCEPT_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Accept threads alive now, detached ones included.
#[cfg(test)]
pub(crate) fn accept_threads() -> usize {
    ACCEPT_THREADS.load(Ordering::Acquire)
}

/// Counts one accept thread for as long as it lives, even if it panics.
struct AcceptGuard;

impl AcceptGuard {
    fn new() -> Self {
        ACCEPT_THREADS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for AcceptGuard {
    fn drop(&mut self) {
        ACCEPT_THREADS.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Listener {
    /// Start an accept thread named `name` over `listener`, counted in [`accept_threads`] for as long as it
    /// lives. `body` runs on the thread and must return soon after the flag it is given is raised. Shared with the
    /// Hyper-V socket loopback relay, so both stop through [`Self::stop`].
    pub(crate) fn spawn(
        listener: TcpListener,
        name: &str,
        body: impl FnOnce(&TcpListener, &AtomicBool) + Send + 'static,
    ) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let guard = AcceptGuard::new();
        let flag = stop.clone();
        let thread = thread::Builder::new().name(name.into()).spawn(move || {
            let _guard = guard;
            body(&listener, &flag);
        })?;
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    /// Raise the flag and wake the accept thread; returns `true` when the thread was joined and `false` when it
    /// did not finish within [`STOP_DEADLINE`] and was detached (it exits by itself the next time `accept`
    /// returns). Never blocks longer than the deadline plus one connect timeout, so `Drop` cannot hang on it.
    /// Calling it again is a no-op that returns `true`.
    pub(crate) fn stop(&mut self) -> bool {
        let addr = self.addr;
        self.stop_within(STOP_DEADLINE, &mut || {
            // The accept call blocks; a connection to ourselves wakes it so it sees the flag. A single attempt
            // can be lost (full backlog, a filter delaying loopback), so the caller repeats it.
            let _ = TcpStream::connect_timeout(&addr, WAKE_CONNECT_TIMEOUT);
        })
    }

    /// [`Self::stop`] with the deadline and the wake-up as parameters (the seam the tests use).
    fn stop_within(&mut self, deadline: Duration, wake: &mut dyn FnMut()) -> bool {
        self.stop.store(true, Ordering::Release);
        let Some(t) = self.thread.take() else {
            return true;
        };
        let end = Instant::now() + deadline;
        loop {
            if t.is_finished() {
                let _ = t.join();
                return true;
            }
            if Instant::now() >= end {
                // Dropping the handle detaches the thread; it holds only `Shared` and the socket.
                return false;
            }
            wake();
            thread::sleep(STOP_POLL);
        }
    }
}

fn accept_loop(listener: &TcpListener, shared: &Arc<Shared>, stop: &AtomicBool, guest_port: u32) {
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::Acquire) {
            return;
        }
        match accepted {
            Ok((stream, peer)) => {
                if peer.ip().is_loopback() {
                    serve_client(shared, stream, guest_port);
                }
            }
            Err(e)
                if e.kind() == ErrorKind::ConnectionAborted
                    || e.kind() == ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// One local client: reserve a slot, start the two socket threads.
fn serve_client(shared: &Arc<Shared>, stream: TcpStream, guest_port: u32) {
    // Both threads hold this; an early return below drops it with the client.
    let Some(slot) = SocketSlot::reserve(shared) else {
        return;
    };
    let slot = Arc::new(slot);
    let Ok(pipe) = shared.open_pipe(guest_port) else {
        return; // over the cap: dropping the stream closes it
    };
    let _ = stream.set_nodelay(true);
    let (Ok(wr), Ok(kill)) = (stream.try_clone(), stream.try_clone()) else {
        pipe.local_gone();
        return;
    };
    pipe.add_socket(kill);
    let (p, held) = (pipe.clone(), slot.clone());
    if thread::Builder::new()
        .name("guestlink-read".into())
        .spawn(move || {
            reader(&p, stream);
            drop(held);
        })
        .is_err()
    {
        pipe.local_gone();
        return;
    }
    let p = pipe.clone();
    if thread::Builder::new()
        .name("guestlink-write".into())
        .spawn(move || {
            writer(&p, wr);
            drop(slot);
        })
        .is_err()
    {
        pipe.local_gone();
    }
}

/// Local socket to buffer. Reads only as far as the buffer has room, so a stalled guest pushes back on the
/// client through the kernel's TCP window.
fn reader(pipe: &Pipe, mut s: TcpStream) {
    let mut buf = vec![0u8; CHUNK];
    while let Some(room) = pipe.wait_room() {
        let n = room.min(CHUNK);
        match s.read(&mut buf[..n]) {
            Ok(0) => {
                pipe.local_eof();
                break;
            }
            Ok(n) => {
                pipe.push_to_guest(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                pipe.local_gone();
                break;
            }
        }
    }
    // Nothing more will be read: tell a client that still writes.
    let _ = s.shutdown(Shutdown::Read);
}

/// Buffer to local socket. Blocks on the client's pace, never on the monitor's.
fn writer(pipe: &Pipe, mut s: TcpStream) {
    loop {
        match pipe.next_job() {
            Job::Data(v) => {
                if s.write_all(&v).is_err() {
                    pipe.local_gone();
                    break;
                }
                pipe.wrote(v.len());
            }
            Job::Fin => {
                let _ = s.shutdown(Shutdown::Write);
                break;
            }
            Job::Stop => break,
        }
    }
}

#[cfg(test)]
mod tests;
