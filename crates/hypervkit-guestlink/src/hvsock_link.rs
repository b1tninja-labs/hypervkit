//! [`HvSockLink`]: a [`GuestLink`] whose channels are Hyper-V socket connections ([`crate::hvsock::HvConn`]), with an
//! in-process stand-in for the `VMBus` side ([`HvSockPeer`]).
//!
//! This is rung R7 of `docs/windows-guest-services-plan.md` without a partition. The link opens a connection by
//! offering a channel and issuing a connect request (events [`Event::Offer`] and [`Event::ConnectRequest`]); the
//! connect request and result message layouts belong to the `VMBus` side (another agent, `hypervkit-vmbus`) and are
//! not implemented here `[unc]`. A [`HvSockPeer`] is whatever answers: today a test double, later the `VMBus` glue.
//! The link carries whatever bytes the caller writes; hyperward's frame layer (`hypervkit-agent-protocol`) sits above it.
//!
//! Differences from the relay behind [`crate::LinkHandle`]: there is no `VsockBackend` and no socket thread, so
//! nothing here needs a [`crate::Waker`]; the peer is polled by whoever owns it. `LinkHandle::serve_loopback` is a
//! method of the relay's handle and is not reused: [`crate::HvSockRelay`] is the loopback listener for this link.
//!
//! The service-id allow-list is empty by default: [`GuestLink::open`] on a port nobody allowed is refused with
//! `PermissionDenied` and counted. [`HvSockLink::allow`] takes the id as the caller supplies it (a Windows service
//! id is any 16-byte id, `docs/ghidra-hvsocket-findings.md` section 5); [`HvSockLink::allow_template`] uses the
//! optional port template, which is unconfirmed for Windows guests.
//!
//! Causes map onto [`CloseCause`] as follows: a clean close is `Carrier(Clean)`, an abrupt close `Carrier(Reset)`, a
//! peer protocol violation `Carrier(Violation)`, a refusal `Carrier(Refused)`, a local cancel `Local` and a connect
//! timeout `Timeout`. None of them is a virtio-vsock [`CloseReason`] in disguise.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{self, Error, ErrorKind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hypervkit_virtio::vsock::CloseReason;

use crate::channel::{CarrierEnd, ChannelState, CloseCause, GuestChannel, GuestLink};
use crate::hvsock::{
    Cause, Event, Half, HvConfig, HvConn, HvError, ServiceId, State, port_to_service_id,
};

/// Default cap on live connections (the host's choice).
pub const DEFAULT_HVSOCK_CONNECTIONS: usize = 16;
/// Largest cap a link accepts (the host's choice).
pub const MAX_HVSOCK_CONNECTIONS: usize = 256;
/// Default total memory the link's connections may be budgeted together (the host's choice; the model is the
/// switch's `TOTAL_MEMORY_CAP`). Each connection is budgeted `tx_ring + rx_ring` bytes ([`HvConfig`]), so the
/// connection cap is clamped to `total / (tx_ring + rx_ring)`, never below one ([`HvSockLink::effective_max_connections`]).
/// With the default rings (2 x 64 KiB) the whole 256-connection maximum is 32 MiB and nothing is clamped; at two
/// 16 MiB rings the cap leaves 2 connections instead of the 8 GiB that 256 would be.
pub const HVSOCK_TOTAL_MEMORY_CAP: usize = 64 * 1024 * 1024;

/// A connection's number, chosen by the link and told to the peer in [`PeerEvent::ConnectRequest`].
pub type ConnId = u64;

/// What the link tells the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerEvent {
    /// A client opened a channel: offer and connect request for `service`.
    ConnectRequest {
        /// The connection.
        id: ConnId,
        /// The guest port the client asked for.
        port: u32,
        /// The service id the allow-list maps it to.
        service: ServiceId,
    },
    /// The host released the connection (its channel was dropped); the cause is its final state.
    Closed {
        /// The connection.
        id: ConnId,
        /// Why it ended.
        cause: Cause,
    },
}

/// A peer call that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvSockError {
    /// No such live connection (never opened, or its channel was dropped).
    UnknownConn(ConnId),
    /// The state machine refused the event or call. A violation has reset the connection.
    Conn(HvError),
}

impl fmt::Display for HvSockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownConn(id) => write!(f, "no connection {id}"),
            Self::Conn(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for HvSockError {}

/// Counters of the link; every refusal and drop is counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvSockStats {
    /// Channels opened.
    pub opened: u64,
    /// Opens refused because the port is not on the allow-list.
    pub refused_not_allowed: u64,
    /// Opens refused because the connection cap was reached.
    pub refused_at_cap: u64,
    /// Opens refused because the peer's event queue was full.
    pub refused_queue_full: u64,
    /// Opens refused because the overflow set already held its cap of unreported closes (the peer is not draining
    /// them); the refusal is what keeps the set bounded without ever evicting a close.
    pub refused_close_backlog: u64,
    /// [`PeerEvent::Closed`] events that did not fit the event queue. They are not lost: each went to the overflow
    /// set ([`HvSockPeer::next_redelivered`]) and is delivered once.
    pub events_dropped: u64,
    /// Always 0 since the overflow set stopped evicting (F6 of `docs/security-review-2026-12-20.md`, closed in
    /// `docs/security-leftovers-2026-12-20.md`): no [`PeerEvent::Closed`] is lost. The field stays so the struct's
    /// layout and the tests that read it keep working.
    pub closed_evicted: u64,
    /// Peer protocol violations (each reset a connection).
    pub violations: u64,
    /// Connections ended by [`HvSockLink::time_out_connecting`].
    pub timed_out: u64,
}

struct Entry {
    conn: HvConn,
    shut_pending: bool,
}

struct Inner {
    cfg: HvConfig,
    /// What the caller asked for, before the memory clamp.
    requested_connections: usize,
    /// The connection cap in force: `requested_connections` after both clamps.
    max_connections: usize,
    total_memory_cap: usize,
    /// `Closed` events that did not fit `events`, oldest first, bounded by [`Inner::overflow_cap`].
    overflow: VecDeque<PeerEvent>,
    overflow_cap_override: Option<usize>,
    allow: BTreeMap<u32, ServiceId>,
    conns: BTreeMap<ConnId, Entry>,
    next_id: ConnId,
    events: VecDeque<PeerEvent>,
    stats: HvSockStats,
}

impl Inner {
    fn max_events(&self) -> usize {
        self.max_connections * 4
    }

    fn overflow_cap(&self) -> usize {
        self.overflow_cap_override.unwrap_or(self.max_events())
    }

    /// Queue the release of `id` for the peer. It is never dropped: a `Closed` that does not fit `events` waits in
    /// `overflow`, which [`Inner::close_backlog_full`] keeps from growing past its cap plus the connections that were
    /// live when it filled (a new open is refused meanwhile), so memory stays bounded without evicting a close.
    fn push_closed(&mut self, id: ConnId, cause: Cause) {
        let ev = PeerEvent::Closed { id, cause };
        if self.events.len() >= self.max_events() {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
            self.overflow.push_back(ev);
        } else {
            self.events.push_back(ev);
        }
    }

    /// True when the overflow set holds as many unreported closes as its cap (a cap of zero: any). A new open is
    /// refused until the peer has drained some, so every close already owed can still be kept.
    fn close_backlog_full(&self) -> bool {
        !self.overflow.is_empty() && self.overflow.len() >= self.overflow_cap()
    }

    fn peer_event(&mut self, id: ConnId, ev: Event<'_>) -> Result<(), HvSockError> {
        let entry = self
            .conns
            .get_mut(&id)
            .ok_or(HvSockError::UnknownConn(id))?;
        let accepted = matches!(ev, Event::ConnectResult { accepted: true });
        if let Err(e) = entry.conn.on_event(ev) {
            if e.is_violation() {
                self.stats.violations += 1;
            }
            return Err(HvSockError::Conn(e));
        }
        if accepted && entry.shut_pending {
            entry.shut_pending = false;
            let _ = entry.conn.shutdown();
        }
        Ok(())
    }
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The [`CloseCause`] that stands for a state machine [`Cause`].
#[must_use]
pub fn close_cause(cause: Cause) -> CloseCause {
    match cause {
        Cause::Clean => CloseCause::Carrier(CarrierEnd::Clean),
        Cause::Reset => CloseCause::Carrier(CarrierEnd::Reset),
        Cause::Violation => CloseCause::Carrier(CarrierEnd::Violation),
        Cause::Cancelled => CloseCause::Local,
        Cause::Timeout => CloseCause::Timeout,
    }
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

fn state_end(state: State) -> Option<CloseCause> {
    match state {
        State::Closed(c) => Some(close_cause(c)),
        State::Refused => Some(CloseCause::Carrier(CarrierEnd::Refused)),
        _ => None,
    }
}

/// A [`GuestLink`] over Hyper-V socket connections. Cheap to clone; clones share the connections.
#[derive(Clone)]
pub struct HvSockLink {
    inner: Arc<Mutex<Inner>>,
}

impl HvSockLink {
    /// A link with `cfg` budgets per connection and at most `max_connections` live connections (clamped to
    /// `1..=`[`MAX_HVSOCK_CONNECTIONS`] and to the [`HVSOCK_TOTAL_MEMORY_CAP`] share, see
    /// [`Self::effective_max_connections`]). The allow-list is empty.
    #[must_use]
    pub fn new(cfg: HvConfig, max_connections: usize) -> Self {
        let requested = max_connections.clamp(1, MAX_HVSOCK_CONNECTIONS);
        Self {
            inner: Arc::new(Mutex::new(Inner {
                cfg,
                requested_connections: requested,
                max_connections: Self::effective_max_connections(
                    &cfg,
                    requested,
                    HVSOCK_TOTAL_MEMORY_CAP,
                ),
                total_memory_cap: HVSOCK_TOTAL_MEMORY_CAP,
                overflow: VecDeque::new(),
                overflow_cap_override: None,
                allow: BTreeMap::new(),
                conns: BTreeMap::new(),
                next_id: 1,
                events: VecDeque::new(),
                stats: HvSockStats::default(),
            })),
        }
    }

    /// The connection cap `requested` yields when every connection is budgeted `cfg.tx_ring + cfg.rx_ring` bytes and
    /// all of them together may hold `total_memory_cap`: `requested` clamped to `1..=`[`MAX_HVSOCK_CONNECTIONS`],
    /// then to `total_memory_cap / (tx_ring + rx_ring)` (integer division, at least one). The ring sizes are never
    /// changed, so a single connection may exceed a cap smaller than its own rings. The arithmetic is checked: a
    /// sum that overflows `usize` leaves one connection.
    #[must_use]
    pub fn effective_max_connections(
        cfg: &HvConfig,
        requested: usize,
        total_memory_cap: usize,
    ) -> usize {
        let by_memory = match cfg.tx_ring.checked_add(cfg.rx_ring) {
            Some(per) if per > 0 => (total_memory_cap / per).max(1),
            Some(_) => MAX_HVSOCK_CONNECTIONS,
            None => 1,
        };
        requested.clamp(1, MAX_HVSOCK_CONNECTIONS).min(by_memory)
    }

    /// Replace the total memory the connections may be budgeted together (default [`HVSOCK_TOTAL_MEMORY_CAP`]);
    /// the connection cap is recomputed from the count asked for at construction, by the rule of
    /// [`Self::effective_max_connections`]. Meant to be called before the link is used: connections already live
    /// are not touched.
    #[must_use]
    pub fn with_total_memory_cap(self, total_memory_cap: usize) -> Self {
        {
            let mut g = lock(&self.inner);
            g.total_memory_cap = total_memory_cap;
            g.max_connections =
                Self::effective_max_connections(&g.cfg, g.requested_connections, total_memory_cap);
        }
        self
    }

    /// The number of unreported `Closed` events at which the link refuses new opens (default: the queue's own bound,
    /// four per connection), counted in [`HvSockStats::refused_close_backlog`]. No close is ever evicted: the set
    /// can exceed this by at most the connections that were live when it was reached, so its size is bounded by
    /// `cap + max_connections`. `0` refuses every open while any close is waiting.
    #[must_use]
    pub fn with_overflow_cap(self, cap: usize) -> Self {
        lock(&self.inner).overflow_cap_override = Some(cap);
        self
    }

    /// The connection cap in force.
    #[must_use]
    pub fn max_connections(&self) -> usize {
        lock(&self.inner).max_connections
    }

    /// The total memory cap in force.
    #[must_use]
    pub fn total_memory_cap(&self) -> usize {
        lock(&self.inner).total_memory_cap
    }

    /// Allow `port`, mapped to `service`. The id is the caller's: nothing here knows what a Windows guest
    /// listens on `[unc]`.
    pub fn allow(&self, port: u32, service: ServiceId) {
        lock(&self.inner).allow.insert(port, service);
    }

    /// Allow `port` with the id the optional port template gives it. Unconfirmed for Windows guests.
    pub fn allow_template(&self, port: u32) {
        self.allow(port, port_to_service_id(port));
    }

    /// Remove `port` from the allow-list. Open connections are unaffected.
    pub fn disallow(&self, port: u32) {
        lock(&self.inner).allow.remove(&port);
    }

    /// The service id `port` maps to, if allowed.
    #[must_use]
    pub fn allowed(&self, port: u32) -> Option<ServiceId> {
        lock(&self.inner).allow.get(&port).copied()
    }

    /// The peer's end of this link.
    #[must_use]
    pub fn peer(&self) -> HvSockPeer {
        HvSockPeer {
            inner: self.inner.clone(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> HvSockStats {
        lock(&self.inner).stats
    }

    /// Live connections (channels not yet dropped).
    #[must_use]
    pub fn live_connections(&self) -> usize {
        lock(&self.inner).conns.len()
    }

    /// The caller's connect timer fired: every connection still waiting for a result times out. Returns how many.
    #[must_use]
    pub fn time_out_connecting(&self) -> usize {
        let mut g = lock(&self.inner);
        let ids: Vec<ConnId> = g
            .conns
            .iter()
            .filter(|(_, e)| matches!(e.conn.state(), State::Offered | State::Connecting))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            let _ = g.peer_event(*id, Event::Timeout);
        }
        g.stats.timed_out += ids.len() as u64;
        ids.len()
    }
}

impl GuestLink for HvSockLink {
    fn bytes_per_connection(&self) -> Option<usize> {
        let g = lock(&self.inner);
        Some(g.cfg.tx_ring.saturating_add(g.cfg.rx_ring))
    }

    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>> {
        let mut g = lock(&self.inner);
        let Some(service) = g.allow.get(&port).copied() else {
            g.stats.refused_not_allowed += 1;
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "port is not on the allow-list",
            ));
        };
        if g.conns.len() >= g.max_connections {
            g.stats.refused_at_cap += 1;
            return Err(Error::new(ErrorKind::WouldBlock, "connection cap reached"));
        }
        if g.close_backlog_full() {
            g.stats.refused_close_backlog = g.stats.refused_close_backlog.saturating_add(1);
            return Err(Error::new(
                ErrorKind::WouldBlock,
                "unreported closes are waiting for the peer",
            ));
        }
        if g.events.len() >= g.max_events() {
            g.stats.refused_queue_full += 1;
            return Err(Error::new(ErrorKind::WouldBlock, "peer event queue full"));
        }
        let id = g.next_id;
        g.next_id += 1;
        let mut conn = HvConn::new(g.cfg);
        for ev in [Event::Offer, Event::ConnectRequest] {
            conn.on_event(ev).map_err(|e| Error::other(e.to_string()))?;
        }
        g.conns.insert(
            id,
            Entry {
                conn,
                shut_pending: false,
            },
        );
        g.events
            .push_back(PeerEvent::ConnectRequest { id, port, service });
        g.stats.opened += 1;
        Ok(Box::new(HvChannel {
            inner: self.inner.clone(),
            id,
        }))
    }
}

/// The in-process stand-in for the `VMBus` side of every connection of a link. Cheap to clone.
#[derive(Clone)]
pub struct HvSockPeer {
    inner: Arc<Mutex<Inner>>,
}

impl HvSockPeer {
    /// The oldest event for the peer.
    #[must_use]
    pub fn next_event(&self) -> Option<PeerEvent> {
        lock(&self.inner).events.pop_front()
    }

    /// The oldest [`PeerEvent::Closed`] that did not fit the queue when its channel was dropped (the overflow
    /// set, F6 of `docs/security-review-2026-12-20.md`). A peer that closes the guest end of every connection
    /// calls this whenever [`Self::next_event`] has nothing ([`crate::hvsock_wire::HvSockWire`] does), so each
    /// released connection is announced exactly once.
    #[must_use]
    pub fn next_redelivered(&self) -> Option<PeerEvent> {
        lock(&self.inner).overflow.pop_front()
    }

    /// The connect result: the guest accepted.
    ///
    /// # Errors
    /// [`HvSockError`].
    pub fn accept(&self, id: ConnId) -> Result<(), HvSockError> {
        lock(&self.inner).peer_event(id, Event::ConnectResult { accepted: true })
    }

    /// The connect result: the guest refused.
    ///
    /// # Errors
    /// [`HvSockError`].
    pub fn refuse(&self, id: ConnId) -> Result<(), HvSockError> {
        lock(&self.inner).peer_event(id, Event::ConnectResult { accepted: false })
    }

    /// Take up to `max` bytes the host wrote (the guest drains its ring), freeing the host's send budget.
    ///
    /// # Errors
    /// [`HvSockError::UnknownConn`].
    pub fn recv(&self, id: ConnId, max: usize) -> Result<Vec<u8>, HvSockError> {
        let mut g = lock(&self.inner);
        let e = g.conns.get_mut(&id).ok_or(HvSockError::UnknownConn(id))?;
        Ok(e.conn.take_tx(max))
    }

    /// Bytes the peer may send now without breaking the budget (the host's receive space).
    ///
    /// # Errors
    /// [`HvSockError::UnknownConn`].
    pub fn window(&self, id: ConnId) -> Result<usize, HvSockError> {
        let g = lock(&self.inner);
        let e = g.conns.get(&id).ok_or(HvSockError::UnknownConn(id))?;
        Ok(e.conn.rx_free().min(e.conn.config().max_data))
    }

    /// Send as much of `data` as the budget and the per-event cap allow, one data event. Returns the count; 0 means
    /// the host has not read enough yet. A polite peer uses this.
    ///
    /// # Errors
    /// [`HvSockError`] when the connection is not open for data.
    pub fn send_some(&self, id: ConnId, data: &[u8]) -> Result<usize, HvSockError> {
        let mut g = lock(&self.inner);
        let e = g.conns.get(&id).ok_or(HvSockError::UnknownConn(id))?;
        let n = data
            .len()
            .min(e.conn.rx_free())
            .min(e.conn.config().max_data);
        if n == 0 {
            return Ok(0);
        }
        g.peer_event(id, Event::Data(&data[..n]))?;
        Ok(n)
    }

    /// Send `data` as one data event whatever the budget says. A hostile peer uses this; an oversize or
    /// over-budget event resets the connection.
    ///
    /// # Errors
    /// [`HvSockError`].
    pub fn send_raw(&self, id: ConnId, data: &[u8]) -> Result<(), HvSockError> {
        lock(&self.inner).peer_event(id, Event::Data(data))
    }

    /// The guest closes, gracefully (no more data from it) or abruptly.
    ///
    /// # Errors
    /// [`HvSockError`].
    pub fn close(&self, id: ConnId, graceful: bool) -> Result<(), HvSockError> {
        lock(&self.inner).peer_event(id, Event::Close { graceful })
    }

    /// A raw event, for tests of hostile order.
    ///
    /// # Errors
    /// [`HvSockError`].
    pub fn event(&self, id: ConnId, ev: Event<'_>) -> Result<(), HvSockError> {
        lock(&self.inner).peer_event(id, ev)
    }

    /// The state of a live connection.
    ///
    /// # Errors
    /// [`HvSockError::UnknownConn`].
    pub fn state(&self, id: ConnId) -> Result<State, HvSockError> {
        let g = lock(&self.inner);
        g.conns
            .get(&id)
            .map(|e| e.conn.state())
            .ok_or(HvSockError::UnknownConn(id))
    }
}

/// The client's end of one connection. Dropping it cancels a live connection and releases the slot; unlike the
/// relay it does not wait for the guest to finish a half close.
struct HvChannel {
    inner: Arc<Mutex<Inner>>,
    id: ConnId,
}

impl GuestChannel for HvChannel {
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut g = lock(&self.inner);
        let e = g
            .conns
            .get_mut(&self.id)
            .ok_or_else(|| Error::new(ErrorKind::BrokenPipe, "released"))?;
        let data = e.conn.read(max);
        if !data.is_empty() {
            return Ok(Some(data));
        }
        match e.conn.state() {
            State::Closed(Cause::Clean) | State::HalfClosed(Half::PeerDone) => Ok(None),
            s => match state_end(s) {
                Some(c) => Err(end_error(c)),
                None => Ok(Some(Vec::new())),
            },
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut g = lock(&self.inner);
        let e = g
            .conns
            .get_mut(&self.id)
            .ok_or_else(|| Error::new(ErrorKind::BrokenPipe, "released"))?;
        match e.conn.write(data) {
            Ok(n) => Ok(n),
            Err(HvError::WriteShut) => {
                Err(Error::new(ErrorKind::BrokenPipe, "write side shut down"))
            }
            Err(HvError::AlreadyClosed(_)) => match state_end(e.conn.state()) {
                Some(c) => Err(end_error(c)),
                None => Err(Error::new(ErrorKind::BrokenPipe, "closed")),
            },
            Err(other) => Err(Error::other(other.to_string())),
        }
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let mut g = lock(&self.inner);
        if let Some(e) = g.conns.get_mut(&self.id) {
            if let Err(HvError::NotOpen) = e.conn.shutdown() {
                // Still opening: the half close is applied when the guest accepts.
                e.shut_pending = true;
            }
        }
        Ok(())
    }

    fn state(&self) -> ChannelState {
        let g = lock(&self.inner);
        let Some(e) = g.conns.get(&self.id) else {
            return ChannelState::Closed(CloseCause::Local);
        };
        match e.conn.state() {
            State::New | State::Offered | State::Connecting => ChannelState::Connecting,
            State::Open | State::HalfClosed(_) => ChannelState::Established,
            s => ChannelState::Closed(state_end(s).unwrap_or(CloseCause::Local)),
        }
    }
}

impl Drop for HvChannel {
    fn drop(&mut self) {
        let mut g = lock(&self.inner);
        if let Some(mut e) = g.conns.remove(&self.id) {
            let _ = e.conn.on_event(Event::Cancel);
            let cause = match e.conn.state() {
                State::Closed(c) => c,
                _ => Cause::Reset,
            };
            if e.conn.state() != State::Refused {
                g.push_closed(self.id, cause);
            }
        }
    }
}

#[cfg(test)]
mod tests;
