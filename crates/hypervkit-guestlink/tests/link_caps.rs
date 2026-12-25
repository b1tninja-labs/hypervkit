//! Aggregate memory caps of the two links (`docs/bounds-audit-2026-12-20.md` U3), the overflow set of dropped `Closed`
//! events (`docs/security-review-2026-12-20.md` F6), the idle rule for a stalled reader and the wakeups of an idle
//! connection (F7). Public API only, no partition.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

#[path = "common/manual.rs"]
mod manual;

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hypervkit_guestlink::hvsock::{Cause, HvConfig, MAX_RING, ServiceId};
use hypervkit_guestlink::hvsock_wire::{HvSockWire, Outbound};
use hypervkit_guestlink::{
    ChannelState, GuestChannel, GuestLink, HVSOCK_TOTAL_MEMORY_CAP, HvSockLink, HvSockRelay,
    HvSockRelayConfig, MAX_CONN_BUFFER, MAX_HVSOCK_CONNECTIONS, MAX_RELAY_CONNECTIONS,
    MIN_CONN_BUFFER, NoopWaker, PeerEvent, RELAY_TOTAL_BUFFER_CAP, Relay, RelayConfig,
};
use manual::{CountingLink, ManualClock, Turns};

const PORT: u32 = 0x4857;
const LIMIT: Duration = Duration::from_secs(15);
const MIB: usize = 1024 * 1024;
const V52: u32 = 5 << 16 | 2;

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn small() -> HvConfig {
    HvConfig::new(4096, 4096, 1024).unwrap()
}

fn link_with(cfg: HvConfig, max: usize) -> HvSockLink {
    let l = HvSockLink::new(cfg, max);
    l.allow(PORT, service());
    l
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn rings(tx: usize, rx: usize) -> HvConfig {
    HvConfig {
        tx_ring: tx,
        rx_ring: rx,
        max_data: 1,
    }
}

// --- U3: the hvsock link's aggregate ---

#[test]
fn the_link_connection_cap_follows_the_total_memory_cap_at_its_exact_edges() {
    let cap = HVSOCK_TOTAL_MEMORY_CAP;
    let per = 2 * MIB; // two 1 MiB rings
    let cfg = rings(MIB, MIB);
    let eff = |req: usize, total: usize| HvSockLink::effective_max_connections(&cfg, req, total);
    assert_eq!(cap, 64 * MIB);
    assert_eq!(eff(256, cap), 32, "64 MiB over 2 MiB");
    assert_eq!(eff(256, cap - 1), 31, "one byte short loses a connection");
    assert_eq!(eff(256, cap + per - 1), 32);
    assert_eq!(eff(256, cap + per), 33);
    assert_eq!(eff(32, cap), 32);
    assert_eq!(eff(31, cap), 31, "the request wins when it is smaller");
    assert_eq!(eff(0, cap), 1, "the request is clamped up to one");
    assert_eq!(eff(usize::MAX, usize::MAX), MAX_HVSOCK_CONNECTIONS);
    assert_eq!(eff(256, per), 1);
    assert_eq!(eff(256, per - 1), 1, "never below one connection");
    assert_eq!(eff(256, 0), 1);
    // The product never exceeds the cap unless a single connection already does.
    for total in [per, per + 1, 5 * per, cap - 1, cap, cap + 1] {
        let n = eff(256, total);
        assert!(n * per <= total || n == 1, "{n} connections over {total}");
    }
}

#[test]
fn the_link_cap_arithmetic_is_checked() {
    // The two rings together overflow usize: one connection, no wrap and no panic.
    let huge = rings(usize::MAX, 1);
    assert_eq!(
        HvSockLink::effective_max_connections(&huge, 256, usize::MAX),
        1
    );
    let both = rings(usize::MAX / 2 + 1, usize::MAX / 2 + 1);
    assert_eq!(
        HvSockLink::effective_max_connections(&both, 256, usize::MAX),
        1
    );
    // Exactly usize::MAX is a valid sum.
    let exact = rings(usize::MAX - 1, 1);
    assert_eq!(
        HvSockLink::effective_max_connections(&exact, 256, usize::MAX),
        1
    );
    // A zero budget has no memory to count: only the connection maximum applies.
    let zero = rings(0, 0);
    assert_eq!(
        HvSockLink::effective_max_connections(&zero, 256, 1),
        MAX_HVSOCK_CONNECTIONS
    );
}

#[test]
fn the_defaults_clamp_nothing_and_the_worst_case_is_clamped_at_construction() {
    // Default rings: 256 connections of 128 KiB are 32 MiB, under the cap.
    let d = HvSockLink::new(HvConfig::default(), MAX_HVSOCK_CONNECTIONS);
    assert_eq!(d.max_connections(), MAX_HVSOCK_CONNECTIONS);
    assert_eq!(d.total_memory_cap(), HVSOCK_TOTAL_MEMORY_CAP);
    // Two maximal rings: 256 x 2 x 16 MiB would be 8 GiB; the cap leaves two connections.
    let big = HvConfig::new(MAX_RING, MAX_RING, 16 * 1024).unwrap();
    let l = link_with(big, MAX_HVSOCK_CONNECTIONS);
    assert_eq!(l.max_connections(), 2);
    let _a = l.open(PORT).unwrap();
    let _b = l.open(PORT).unwrap();
    assert!(l.open(PORT).is_err(), "the third is over the clamped cap");
    assert_eq!(l.stats().refused_at_cap, 1);
    assert_eq!(l.live_connections(), 2);
}

#[test]
fn a_replaced_total_cap_recomputes_from_the_request_not_from_the_last_clamp() {
    let cfg = rings(MIB, MIB);
    let l = HvSockLink::new(cfg, 20).with_total_memory_cap(8 * MIB);
    assert_eq!(l.max_connections(), 4);
    assert_eq!(l.total_memory_cap(), 8 * MIB);
    // Raising the cap again gives back the 20 asked for, not the 4.
    let l = l.with_total_memory_cap(usize::MAX);
    assert_eq!(l.max_connections(), 20);
    // The event queue follows the clamped count: four per connection.
    let l = HvSockLink::new(cfg, 256).with_total_memory_cap(2 * 2 * MIB);
    assert_eq!(l.max_connections(), 2);
    l.allow(PORT, service());
    for _ in 0..4 {
        drop(l.open(PORT).unwrap()); // two events each: eight fill the queue
    }
    assert!(l.open(PORT).is_err(), "the queue of 2 x 4 events is full");
    assert_eq!(l.stats().refused_queue_full, 1);
}

// --- U3: the virtio-vsock relay's aggregate ---

fn relay_cap(cfg: RelayConfig) -> usize {
    let (r, _h) = Relay::new(cfg, Arc::new(NoopWaker));
    r.config().max_connections
}

#[test]
fn the_relay_connection_cap_follows_the_buffer_total_at_its_exact_edges() {
    let base = RelayConfig::default();
    assert_eq!(base.total_memory_cap, RELAY_TOTAL_BUFFER_CAP);
    assert_eq!(RELAY_TOTAL_BUFFER_CAP, 128 * MIB);
    // Defaults are untouched: 64 connections of 2 x 256 KiB is 32 MiB.
    assert_eq!(relay_cap(base), 64);
    let wide = RelayConfig {
        max_connections: MAX_RELAY_CONNECTIONS,
        ..base
    };
    let per = 2 * base.conn_buffer;
    // 256 x 512 KiB is exactly 128 MiB: nothing is lost at the boundary, one byte less loses one connection.
    assert_eq!(MAX_RELAY_CONNECTIONS * per, RELAY_TOTAL_BUFFER_CAP);
    assert_eq!(relay_cap(wide), MAX_RELAY_CONNECTIONS);
    assert_eq!(
        relay_cap(RelayConfig {
            total_memory_cap: RELAY_TOTAL_BUFFER_CAP - 1,
            ..wide
        }),
        MAX_RELAY_CONNECTIONS - 1
    );
    assert_eq!(
        relay_cap(RelayConfig {
            total_memory_cap: RELAY_TOTAL_BUFFER_CAP + per,
            ..wide
        }),
        MAX_RELAY_CONNECTIONS,
        "the connection maximum still applies"
    );
    // The two maxima: 256 x 2 x 4 MiB would be 2 GiB; 16 fit. The buffer size is not touched.
    let worst = RelayConfig {
        max_connections: usize::MAX,
        conn_buffer: usize::MAX,
        ..base
    };
    let (r, _h) = Relay::new(worst, Arc::new(NoopWaker));
    assert_eq!(r.config().conn_buffer, MAX_CONN_BUFFER);
    assert_eq!(r.config().max_connections, 16);
    assert_eq!(
        r.config().max_connections * 2 * MAX_CONN_BUFFER,
        RELAY_TOTAL_BUFFER_CAP
    );
    assert_eq!(r.config().total_memory_cap, RELAY_TOTAL_BUFFER_CAP);
}

#[test]
fn the_relay_cap_never_goes_below_one_and_uses_the_clamped_buffer() {
    let wide = RelayConfig {
        max_connections: MAX_RELAY_CONNECTIONS,
        ..RelayConfig::default()
    };
    for total in [0, 1, 2 * MIN_CONN_BUFFER - 1] {
        let cfg = RelayConfig {
            total_memory_cap: total,
            conn_buffer: MIN_CONN_BUFFER,
            ..wide
        };
        assert_eq!(relay_cap(cfg), 1, "total {total}");
        assert_eq!(cfg.effective_max_connections(), 1);
    }
    // A buffer below the minimum is raised to it first: 8 KiB per connection, not 0.
    let tiny = RelayConfig {
        conn_buffer: 0,
        total_memory_cap: 3 * 2 * MIN_CONN_BUFFER,
        ..wide
    };
    assert_eq!(relay_cap(tiny), 3);
    assert_eq!(
        relay_cap(RelayConfig {
            total_memory_cap: 3 * 2 * MIN_CONN_BUFFER - 1,
            ..tiny
        }),
        2
    );
    // The arithmetic is on clamped values, so a huge request cannot overflow it.
    let max = RelayConfig {
        conn_buffer: usize::MAX,
        total_memory_cap: usize::MAX,
        ..wide
    };
    assert_eq!(max.effective_max_connections(), MAX_RELAY_CONNECTIONS);
}

// --- F6: the overflow set ---

/// The sequence that makes the queue of a 2-connection link (8 events) drop two `Closed` events: connections 1
/// and 2 open and close, 3 and 4 open, 3 closes, 5 opens (8 queued), then 4 and 5 close into a full queue.
fn fill_and_drop(l: &HvSockLink) -> Vec<u64> {
    let open = |l: &HvSockLink| l.open(PORT).unwrap();
    let c1 = open(l);
    let c2 = open(l);
    drop(c1);
    drop(c2);
    let c3 = open(l);
    let c4 = open(l);
    drop(c3);
    let c5 = open(l);
    assert_eq!(
        l.stats().events_dropped,
        0,
        "eight queued, none dropped yet"
    );
    drop(c4);
    drop(c5);
    vec![1, 2, 3, 4, 5]
}

fn drain(wire: &mut HvSockWire) -> (Vec<u64>, Vec<u64>) {
    let (mut requests, mut closed) = (Vec::new(), Vec::new());
    while let Some(o) = wire.next_outbound() {
        match o {
            Outbound::Request { id, .. } => requests.push(id),
            Outbound::Closed { id, .. } => closed.push(id),
        }
    }
    (requests, closed)
}

#[test]
fn closes_that_did_not_fit_the_queue_are_delivered_once_each_after_it() {
    let l = link_with(small(), 2);
    let ids = fill_and_drop(&l);
    assert_eq!(ids, [1, 2, 3, 4, 5]);
    let s = l.stats();
    assert_eq!((s.events_dropped, s.closed_evicted), (2, 0));
    let peer = l.peer();
    // The queue itself holds the first eight events and nothing else.
    let mut queued = 0;
    while peer.next_event().is_some() {
        queued += 1;
    }
    assert_eq!(queued, 8);
    // The two that did not fit come out of the overflow set, oldest first, once.
    let mut redelivered = Vec::new();
    while let Some(PeerEvent::Closed { id, cause }) = peer.next_redelivered() {
        assert_eq!(cause, Cause::Cancelled);
        redelivered.push(id);
    }
    assert_eq!(redelivered, [4, 5]);
    assert!(peer.next_redelivered().is_none(), "exactly once");
    assert_eq!(l.live_connections(), 0);
}

#[test]
fn the_wire_adapter_closes_every_connection_exactly_once_whatever_the_queue_dropped() {
    let l = link_with(small(), 2);
    let ids = fill_and_drop(&l);
    let mut wire = HvSockWire::new(l.peer(), V52, ServiceId::ZERO);
    let (requests, closed) = drain(&mut wire);
    assert_eq!(requests, ids);
    let set: BTreeSet<u64> = closed.iter().copied().collect();
    assert_eq!(
        set.len(),
        closed.len(),
        "no connection closed twice: {closed:?}"
    );
    assert_eq!(
        set,
        ids.iter().copied().collect(),
        "every connection closed"
    );
    assert_eq!(wire.pending(), 0, "no stale pending entry");
    assert!(wire.next_outbound().is_none());
}

#[test]
fn a_long_unpolled_run_still_closes_everything_once() {
    // A drain of three events every fifth round is slower than the churn, so the set must outlast the run: the
    // default bound (four per connection) would evict, and the next test shows that counted.
    let l = link_with(small(), 2).with_overflow_cap(128);
    let mut wire = HvSockWire::new(l.peer(), V52, ServiceId::ZERO);
    let (mut opened, mut closed) = (BTreeSet::new(), Vec::new());
    let mut live = Vec::new();
    // Rounds of: open what fits, close the oldest, and every fifth round let the VMBus side drain a little.
    for round in 0..60usize {
        if let Ok(c) = l.open(PORT) {
            live.push(c);
        }
        if (live.len() >= 2 || round % 3 == 0) && !live.is_empty() {
            drop(live.remove(0));
        }
        if round % 5 == 4 {
            for _ in 0..3 {
                match wire.next_outbound() {
                    Some(Outbound::Request { id, .. }) => {
                        opened.insert(id);
                    }
                    Some(Outbound::Closed { id, .. }) => closed.push(id),
                    None => break,
                }
            }
        }
    }
    drop(live);
    loop {
        match wire.next_outbound() {
            Some(Outbound::Request { id, .. }) => {
                opened.insert(id);
            }
            Some(Outbound::Closed { id, .. }) => closed.push(id),
            None => break,
        }
    }
    let s = l.stats();
    assert!(s.events_dropped > 0, "the queue never overflowed: {s:?}");
    assert_eq!(
        s.closed_evicted, 0,
        "the overflow set held everything: {s:?}"
    );
    let set: BTreeSet<u64> = closed.iter().copied().collect();
    assert_eq!(
        set.len(),
        closed.len(),
        "a connection was closed twice: {closed:?}"
    );
    assert_eq!(set, opened, "a connection was never closed");
    assert_eq!(s.opened as usize, opened.len());
}

#[test]
fn a_full_overflow_set_refuses_new_opens_and_evicts_nothing() {
    // F6: with a cap of 1 the second unreported close fills the set; nothing is evicted, every close is announced,
    // and an open is refused (and counted) until the peer drains.
    let l = link_with(small(), 2).with_overflow_cap(1);
    let ids = fill_and_drop(&l);
    let s = l.stats();
    assert_eq!((s.events_dropped, s.closed_evicted), (2, 0));
    assert!(l.open(PORT).is_err(), "an open while the set is full");
    assert_eq!(l.stats().refused_close_backlog, 1);
    let mut wire = HvSockWire::new(l.peer(), V52, ServiceId::ZERO);
    let (requests, closed) = drain(&mut wire);
    assert_eq!(requests, ids);
    let set: BTreeSet<u64> = closed.iter().copied().collect();
    assert_eq!(set, BTreeSet::from([1, 2, 3, 4, 5]));
    assert_eq!(closed.len(), 5, "each exactly once");
    assert!(l.open(PORT).is_ok(), "drained: opens work again");
}

#[test]
fn a_zero_overflow_cap_refuses_opens_while_any_close_waits_and_loses_none() {
    let l = link_with(small(), 2).with_overflow_cap(0);
    fill_and_drop(&l);
    let s = l.stats();
    assert_eq!((s.events_dropped, s.closed_evicted), (2, 0));
    assert!(l.open(PORT).is_err());
    assert_eq!(l.stats().refused_close_backlog, 1);
    let peer = l.peer();
    while peer.next_event().is_some() {}
    let mut n = 0;
    while peer.next_redelivered().is_some() {
        n += 1;
    }
    assert_eq!(n, 2, "both overflowed closes are still there");
    assert_eq!(l.live_connections(), 0);
}

#[test]
fn the_overflow_set_stays_below_its_cap_plus_the_live_connections_under_churn() {
    // An undraining peer: open and drop for a long time. Memory is bounded and no close is evicted.
    let l = link_with(small(), 2).with_overflow_cap(3);
    let (mut opened, mut refused) = (0u64, 0u64);
    let mut live = Vec::new();
    for _ in 0..500 {
        match l.open(PORT) {
            Ok(c) => {
                opened += 1;
                live.push(c);
            }
            Err(_) => refused += 1,
        }
        if live.len() >= 2 {
            drop(live.remove(0));
        }
    }
    drop(live);
    let s = l.stats();
    assert_eq!(s.closed_evicted, 0);
    assert!(refused > 0, "{s:?}");
    assert!(
        s.events_dropped > 0,
        "the overflow set was never used: {s:?}"
    );
    let peer = l.peer();
    let mut events = 0u64;
    while peer.next_event().is_some() {
        events += 1;
    }
    let mut waiting = 0u64;
    while peer.next_redelivered().is_some() {
        waiting += 1;
    }
    assert!(
        waiting <= 3 + 2,
        "overflow {waiting} exceeded cap + connections"
    );
    // Every opened connection has a request and a close somewhere: nothing was lost.
    assert_eq!(events + waiting, 2 * opened);
}

// --- F6 idle fairness and F7 wakeups ---

/// Accepts every connect request it can see, once; returns the ids it accepted.
fn accept_next(peer: &hypervkit_guestlink::HvSockPeer) -> u64 {
    let end = Instant::now() + LIMIT;
    loop {
        if let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() {
            peer.accept(id).unwrap();
            return id;
        }
        assert!(Instant::now() < end, "no connect request");
        thread::sleep(Duration::from_millis(2));
    }
}

fn client(r: &HvSockRelay) -> TcpStream {
    let c = TcpStream::connect(r.local_addr()).unwrap();
    c.set_read_timeout(Some(LIMIT)).unwrap();
    c
}

/// Send from the guest until the local client, which is not reading, takes no more: the link's receive budget is
/// then full and stays full over `channel`'s relay turns, so the relay holds bytes it cannot write. Returns the
/// count sent.
fn flood_until_stalled(
    peer: &hypervkit_guestlink::HvSockPeer,
    id: u64,
    turns: &Turns,
    channel: usize,
) -> usize {
    let chunk = vec![0x5a_u8; 16 * 1024];
    let mut sent = 0usize;
    let end = Instant::now() + LIMIT;
    loop {
        assert!(
            Instant::now() < end && sent < 1 << 30,
            "the reader never stalled"
        );
        match peer.send_some(id, &chunk).unwrap() {
            0 => {
                turns.wait(channel, 20);
                if peer.window(id).unwrap() == 0 {
                    return sent;
                }
            }
            n => sent += n,
        }
    }
}

const STALL_IDLE: Duration = Duration::from_millis(300);

/// A relay with a 300 ms idle timeout on a clock only the test moves.
fn stall_relay(l: &HvSockLink, max: usize) -> (HvSockRelay, ManualClock, Turns) {
    let cfg = HvSockRelayConfig {
        max_connections: max,
        idle_timeout: Some(STALL_IDLE),
        ..HvSockRelayConfig::default()
    };
    let clock = ManualClock::new();
    let (counting, turns) = CountingLink::new(l.clone());
    let r = HvSockRelay::serve_with_clock(Arc::new(counting), 0, PORT, cfg, clock.clock()).unwrap();
    (r, clock, turns)
}

#[test]
fn a_stalled_reader_with_bytes_pending_is_given_more_patience_than_a_quiet_connection() {
    let l = link_with(HvConfig::new(64 * 1024, 64 * 1024, 16 * 1024).unwrap(), 4);
    let peer = l.peer();
    let (r, clock, turns) = stall_relay(&l, 4);
    // The quiet connection: accepted by the guest, nobody says anything.
    let _quiet = client(&r);
    accept_next(&peer);
    // The slow reader: the guest floods it and the local client never reads, so bytes are pending for it.
    let slow = client(&r);
    let id = accept_next(&peer);
    flood_until_stalled(&peer, id, &turns, 1);
    // The quiet one is cut after one idle timeout; the stalled one outlives it, up to four of them.
    clock.advance(STALL_IDLE);
    wait_for("the quiet connection to be cut", || {
        r.stats().idle_timed_out >= 1
    });
    clock.advance(Duration::from_millis(899));
    turns.wait(1, 3);
    let s = r.stats();
    assert_eq!(
        s.idle_timed_out, 1,
        "only the quiet connection was cut: {s:?}"
    );
    assert_eq!(
        r.live_connections(),
        1,
        "the stalled reader still holds its slot"
    );
    // The patience is bounded: a reader that never drains is cut too, and counted.
    clock.advance(Duration::from_millis(1));
    wait_for("the stalled reader to be cut", || {
        r.stats().idle_timed_out == 2
    });
    wait_for("the slots", || r.live_connections() == 0);
    drop(slow);
}

#[test]
fn a_stalled_reader_that_resumes_reading_is_not_cut() {
    let l = link_with(HvConfig::new(64 * 1024, 64 * 1024, 16 * 1024).unwrap(), 2);
    let peer = l.peer();
    let (r, clock, turns) = stall_relay(&l, 2);
    let mut slow = client(&r);
    let id = accept_next(&peer);
    let sent = flood_until_stalled(&peer, id, &turns, 0);
    // Longer than one idle timeout, shorter than four: still there.
    clock.advance(STALL_IDLE + STALL_IDLE / 3);
    turns.wait(0, 3);
    assert_eq!(r.stats().idle_timed_out, 0);
    assert_eq!(r.live_connections(), 1);
    // The reader drains everything the guest sent, and the connection carries on.
    let mut got = vec![0u8; sent];
    slow.read_exact(&mut got).unwrap();
    assert!(sent > 0);
    turns.wait(0, 3);
    assert_eq!(r.stats().idle_timed_out, 0);
    assert_eq!(r.live_connections(), 1);
}

struct RecordingLink {
    inner: HvSockLink,
    turns: Arc<Mutex<Vec<Instant>>>,
}

struct RecordingChannel {
    inner: Box<dyn GuestChannel>,
    turns: Arc<Mutex<Vec<Instant>>>,
}

impl GuestLink for RecordingLink {
    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>> {
        Ok(Box::new(RecordingChannel {
            inner: self.inner.open(port)?,
            turns: self.turns.clone(),
        }))
    }
}

impl GuestChannel for RecordingChannel {
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        self.inner.read(max)
    }
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write(data)
    }
    fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown()
    }
    /// The relay calls this once per loop turn, so it records when the connection's thread woke.
    fn state(&self) -> ChannelState {
        self.turns.lock().unwrap().push(Instant::now());
        self.inner.state()
    }
}

#[test]
fn an_idle_connection_wakes_far_less_than_once_a_millisecond() {
    let l = link_with(small(), 4);
    let peer = l.peer();
    let turns = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let counting = RecordingLink {
        inner: l.clone(),
        turns: turns.clone(),
    };
    let r = HvSockRelay::serve(Arc::new(counting), 0, PORT, HvSockRelayConfig::default()).unwrap();
    let _c = client(&r);
    accept_next(&peer);
    // The naps of an idle connection are 1, 2, 4, 8 and then 10 ms, so from the fifth turn on every turn follows a
    // whole ceiling of sleep. Watch at least twenty such gaps over at least 300 ms, however long a starved thread
    // needs for them.
    wait_for("twenty turns at the ceiling", || {
        let t = turns.lock().unwrap();
        t.len() >= 25 && t[t.len() - 1] - t[4] >= Duration::from_millis(300)
    });
    let shortest = turns.lock().unwrap()[4..]
        .windows(2)
        .map(|w| w[1] - w[0])
        .min()
        .unwrap();
    // A sleep does not end early, so load can lengthen a gap and never shorten one: each gap holds the whole 10 ms
    // nap, and 8 ms leaves 2 ms for timer slack. A 1 ms poll or a spin only has to be scheduled promptly once in all
    // those turns to show a shorter gap, which is why every gap is checked and not their average.
    assert!(
        shortest >= Duration::from_millis(8),
        "woke again after {shortest:?}: the idle back-off is not working"
    );
    assert_eq!(r.stats().idle_timed_out, 0);
}
