//! Hardening of the Hyper-V socket relay and the frame reader (`docs/security-review-2026-12-20.md` F1, F6, F7 and
//! `docs/bounds-audit-2026-12-20.md` U1, U3). Public API only, no partition.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

#[path = "common/manual.rs"]
mod manual;

use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypervkit_agent_protocol::{self as frame, FrameError, FrameReader, MAX_BUFFERED, TYPE_STDIN};
use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::hvsock_wire::{HvSockWire, Outbound};
use hypervkit_guestlink::{
    ChannelState, CloseCause, GuestLink, HvSockLink, HvSockPeer, HvSockRelay, HvSockRelayConfig,
    MAX_HVSOCK_CONNECTIONS, MIN_LINK_BYTES_PER_CONNECTION, PeerEvent, RELAY_TOTAL_MEMORY_CAP,
};
use manual::{CountingLink, ManualClock, Turns};

const PORT: u32 = 0x4857;
const LIMIT: Duration = Duration::from_secs(15);

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn link(max: usize) -> HvSockLink {
    let l = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), max);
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

fn client(r: &HvSockRelay) -> TcpStream {
    let c = TcpStream::connect(r.local_addr()).unwrap();
    c.set_read_timeout(Some(LIMIT)).unwrap();
    c
}

/// A peer that accepts every connect request and then says nothing, ever.
struct AcceptingPeer {
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AcceptingPeer {
    fn spawn(peer: HvSockPeer) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let thread = thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match peer.next_event() {
                    Some(PeerEvent::ConnectRequest { id, .. }) => {
                        if peer.accept(id).is_ok() {
                            count.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    Some(PeerEvent::Closed { .. }) => {}
                    None => thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            accepted,
            stop,
            thread: Some(thread),
        }
    }
}

impl AcceptingPeer {
    /// Wait until the guest end has accepted `n` connections: from then on no connect timeout applies to them.
    fn wait_accepted(&self, n: usize) {
        wait_for("the guest to accept", || {
            self.accepted.load(Ordering::Acquire) == n
        });
    }
}

impl Drop for AcceptingPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn short(max: usize) -> HvSockRelayConfig {
    HvSockRelayConfig {
        max_connections: max,
        connect_timeout: Duration::from_millis(200),
        idle_timeout: Some(Duration::from_millis(400)),
        ..HvSockRelayConfig::default()
    }
}

/// A relay whose limits are measured by a clock only the test moves.
fn timed(l: &HvSockLink, cfg: HvSockRelayConfig) -> (HvSockRelay, ManualClock, Turns) {
    let clock = ManualClock::new();
    let (counting, turns) = CountingLink::new(l.clone());
    let r = HvSockRelay::serve_with_clock(Arc::new(counting), 0, PORT, cfg, clock.clock()).unwrap();
    (r, clock, turns)
}

// --- F1: connect timeout ---

#[test]
fn a_guest_that_never_answers_gives_every_slot_back_and_the_next_client_is_served() {
    // Nobody drives the peer end: every connect request stays unanswered.
    let l = link(16);
    let (r, clock, _) = timed(&l, short(4));
    let mut held: Vec<TcpStream> = (0..4).map(|_| client(&r)).collect();
    wait_for("the cap to fill", || r.live_connections() == 4);
    // The cap is full: a fifth client is closed at once.
    let mut over = client(&r);
    let mut b = [0u8; 1];
    assert_eq!(over.read(&mut b).unwrap_or(0), 0);
    assert_eq!(r.stats().refused_at_cap, 1);
    clock.advance(Duration::from_millis(200));
    // After the connect timeout every slot is free, the link's too, and each client was closed.
    wait_for("the slots to be released", || r.live_connections() == 0);
    assert_eq!(l.live_connections(), 0);
    assert_eq!(r.stats().connect_timed_out, 4);
    for c in &mut held {
        assert_eq!(c.read(&mut b).unwrap_or(0), 0, "the client was not closed");
    }
    let again = client(&r);
    wait_for("the next client to get a slot", || r.stats().accepted == 5);
    drop(again);
}

// --- F1: idle and half-close timeout ---

#[test]
fn a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout() {
    let l = link(16);
    let agent = AcceptingPeer::spawn(l.peer());
    let (r, clock, _) = timed(&l, short(2));
    let c = client(&r);
    agent.wait_accepted(1);
    c.shutdown(std::net::Shutdown::Write).unwrap();
    // Repeatedly: the relay renews the idle clock when it reads the FIN, whenever that is.
    wait_for("the idle cut", || {
        clock.advance(Duration::from_millis(400));
        r.live_connections() == 0
    });
    assert_eq!(r.stats().idle_timed_out, 1);
    assert_eq!(r.stats().aborted, 0);
    assert_eq!(l.live_connections(), 0);
}

#[test]
fn an_idle_local_client_is_cut_and_its_slot_reusable() {
    let l = link(16);
    let agent = AcceptingPeer::spawn(l.peer());
    let (r, clock, turns) = timed(&l, short(1));
    let _idle = client(&r);
    agent.wait_accepted(1);
    clock.advance(Duration::from_millis(399));
    turns.wait(0, 3);
    assert_eq!(r.stats().idle_timed_out, 0);
    clock.advance(Duration::from_millis(1));
    wait_for("the idle cut", || r.stats().idle_timed_out == 1);
    wait_for("the slot", || r.live_connections() == 0);
    let _next = client(&r);
    wait_for("the next client to be served", || r.stats().accepted == 2);
}

#[test]
fn idle_for_less_than_the_timeout_is_kept() {
    let l = link(16);
    let agent = AcceptingPeer::spawn(l.peer());
    let cfg = HvSockRelayConfig {
        idle_timeout: Some(Duration::from_secs(30)),
        ..short(1)
    };
    let (r, clock, turns) = timed(&l, cfg);
    let _c = client(&r);
    agent.wait_accepted(1);
    clock.advance(Duration::from_secs(29));
    turns.wait(0, 3);
    assert_eq!(r.live_connections(), 1);
    assert_eq!(r.stats().idle_timed_out, 0);
}

#[test]
fn no_idle_timeout_never_cuts_a_quiet_connection() {
    let l = link(16);
    let agent = AcceptingPeer::spawn(l.peer());
    let cfg = HvSockRelayConfig {
        idle_timeout: None,
        ..short(1)
    };
    let (r, clock, turns) = timed(&l, cfg);
    let _c = client(&r);
    agent.wait_accepted(1);
    clock.advance(Duration::from_secs(86_400));
    turns.wait(0, 3);
    assert_eq!(r.live_connections(), 1);
}

#[test]
fn the_defaults_are_conservative() {
    let d = HvSockRelayConfig::default();
    assert_eq!(d.connect_timeout, Duration::from_secs(10));
    assert_eq!(d.idle_timeout, Some(Duration::from_secs(120)));
}

// --- F6: a pruned wire entry or a dropped Closed event strands nothing ---

#[test]
fn a_pruned_pending_entry_times_its_connection_out() {
    let l = link(16);
    let mut wire = HvSockWire::new(l.peer(), 5 << 16 | 2, ServiceId::ZERO).with_pending_cap(1);
    let first = l.open(PORT).unwrap();
    let second = l.open(PORT).unwrap();
    assert!(matches!(
        wire.next_outbound(),
        Some(Outbound::Request { .. })
    ));
    assert_eq!(first.state(), ChannelState::Connecting);
    // The second request prunes the first (cap 1): its result could never match, so it is ended now.
    assert!(matches!(
        wire.next_outbound(),
        Some(Outbound::Request { .. })
    ));
    assert_eq!(wire.stats().pruned, 1);
    assert_eq!(first.state(), ChannelState::Closed(CloseCause::Timeout));
    assert_eq!(second.state(), ChannelState::Connecting);
}

#[test]
fn a_dropped_closed_event_still_gives_the_link_slot_back() {
    // Never drain the event queue: sooner or later a Closed event does not fit.
    let l = link(2);
    let mut open = std::collections::VecDeque::new();
    let mut guard = 0;
    while l.stats().events_dropped == 0 {
        guard += 1;
        assert!(guard < 100, "no Closed event was ever dropped");
        while open.len() < 2 {
            match l.open(PORT) {
                Ok(c) => open.push_back(c),
                Err(_) => break,
            }
        }
        open.pop_front();
    }
    drop(open);
    assert_eq!(l.live_connections(), 0, "a slot was stranded");
}

// --- U3: aggregate memory ---

#[test]
fn the_connection_cap_is_clamped_to_the_total_memory_cap() {
    let big = HvSockRelayConfig {
        max_connections: MAX_HVSOCK_CONNECTIONS,
        link_bytes_per_connection: 2 * 16 * 1024 * 1024,
        ..HvSockRelayConfig::default()
    };
    // 32 MiB of link budget per connection: only one fits in 64 MiB.
    assert_eq!(RELAY_TOTAL_MEMORY_CAP, 64 * 1024 * 1024);
    assert_eq!(big.effective_max_connections(), 1);
    let r = HvSockRelay::serve(Arc::new(link(16)), 0, PORT, big).unwrap();
    assert_eq!(r.max_connections(), 1);
    // The default at the maximum count fits: 256 * (48 KiB + 128 KiB) is below the cap.
    let ok = HvSockRelayConfig {
        max_connections: MAX_HVSOCK_CONNECTIONS,
        ..HvSockRelayConfig::default()
    };
    assert_eq!(ok.effective_max_connections(), MAX_HVSOCK_CONNECTIONS);
    // A huge declared budget never overflows and still leaves one connection.
    let huge = HvSockRelayConfig {
        link_bytes_per_connection: usize::MAX,
        ..HvSockRelayConfig::default()
    };
    assert_eq!(huge.effective_max_connections(), 1);
}

#[test]
fn a_clamped_relay_refuses_the_second_client_and_counts_it() {
    let l = link(16);
    let _agent = AcceptingPeer::spawn(l.peer());
    let cfg = HvSockRelayConfig {
        max_connections: 8,
        link_bytes_per_connection: 40 * 1024 * 1024,
        idle_timeout: None,
        ..HvSockRelayConfig::default()
    };
    let r = HvSockRelay::serve(Arc::new(l), 0, PORT, cfg).unwrap();
    assert_eq!(r.max_connections(), 1);
    let _a = client(&r);
    wait_for("the first connection", || r.stats().accepted == 1);
    let mut b = client(&r);
    let mut x = [0u8; 1];
    assert_eq!(b.read(&mut x).unwrap_or(0), 0);
    assert_eq!(r.stats().refused_at_cap, 1);
}

// --- U1: the frame reader ---

#[test]
fn four_mebibytes_of_nine_byte_frames_drain_and_are_all_counted() {
    let one = frame::encode(TYPE_STDIN, 1, b"").unwrap();
    assert_eq!(one.len(), 9);
    let n = (4 << 20) / 9;
    let stream: Vec<u8> = (0..n).flat_map(|_| one.iter().copied()).collect();
    let mut r = FrameReader::new();
    let mut frames = 0usize;
    for piece in stream.chunks(64 * 1024) {
        r.push(piece).unwrap();
        while r.next_frame().unwrap().is_some() {
            frames += 1;
        }
    }
    assert_eq!(frames, n);
    assert_eq!(r.pending(), 0);
}

#[test]
fn many_frames_in_one_push_drain_in_order() {
    let mut r = FrameReader::new();
    let mut wire = Vec::new();
    for i in 0..1000u32 {
        wire.extend(frame::encode(TYPE_STDIN, i, &[i as u8]).unwrap());
    }
    r.push(&wire).unwrap();
    for i in 0..1000u32 {
        let f = r.next_frame().unwrap().unwrap();
        assert_eq!((f.channel, f.payload), (i, vec![i as u8]));
    }
    assert_eq!(r.next_frame().unwrap(), None);
}

#[test]
fn the_buffer_cap_is_refused_at_exactly_one_byte_over() {
    // Exactly the cap is accepted (a partial frame: a length field of the maximum, then zeros).
    let mut at = FrameReader::new();
    let mut head = vec![0u8; MAX_BUFFERED];
    head[..4].copy_from_slice(&u32::try_from(5 + frame::MAX_PAYLOAD).unwrap().to_le_bytes());
    at.push(&head).unwrap();
    assert_eq!(at.pending(), MAX_BUFFERED);
    assert_eq!(
        at.next_frame().unwrap().map(|f| f.payload.len()),
        Some(frame::MAX_PAYLOAD)
    );
    // One more byte than the cap fails, repeats, and drops the buffer.
    let mut over = FrameReader::new();
    over.push(&head[..MAX_BUFFERED - 1]).unwrap();
    over.push(&[0]).unwrap();
    assert_eq!(
        over.push(&[0]),
        Err(FrameError::BufferFull(MAX_BUFFERED + 1))
    );
    assert_eq!(
        over.push(&[]),
        Err(FrameError::BufferFull(MAX_BUFFERED + 1))
    );
    assert_eq!(
        over.next_frame(),
        Err(FrameError::BufferFull(MAX_BUFFERED + 1))
    );
    assert_eq!(over.pending(), 0);
}

#[test]
fn a_partial_frame_counts_against_the_cap_after_a_drain() {
    let mut r = FrameReader::new();
    let f = frame::encode(TYPE_STDIN, 1, &[7u8; 100]).unwrap();
    r.push(&f).unwrap();
    r.push(&f[..50]).unwrap();
    assert!(r.next_frame().unwrap().is_some());
    assert_eq!(r.pending(), 50);
    // The consumed frame no longer counts: the cap is still reachable from 50 held bytes.
    r.push(&vec![0u8; MAX_BUFFERED - 50]).unwrap();
    assert_eq!(r.push(&[0]), Err(FrameError::BufferFull(MAX_BUFFERED + 1)));
}

// --- F21: the cap does not trust a small declaration ---

#[test]
fn a_declared_link_budget_below_the_links_real_rings_does_not_raise_the_cap() {
    // A link with two 16 MiB rings, declared as 0 bytes: the link reports 32 MiB, so one connection fits 64 MiB.
    let big = HvSockLink::new(HvConfig::new(16 << 20, 16 << 20, 1024).unwrap(), 16);
    big.allow(PORT, service());
    assert_eq!(big.bytes_per_connection(), Some(32 << 20));
    let lying = HvSockRelayConfig {
        max_connections: MAX_HVSOCK_CONNECTIONS,
        link_bytes_per_connection: 0,
        ..HvSockRelayConfig::default()
    };
    let r = HvSockRelay::serve(Arc::new(big), 0, PORT, lying).unwrap();
    assert_eq!(r.max_connections(), 1);
    // Without a report the declaration is floored at the default rings, not trusted down to zero.
    assert_eq!(
        lying.effective_max_connections(),
        (RELAY_TOTAL_MEMORY_CAP / (3 * 16 * 1024 + MIN_LINK_BYTES_PER_CONNECTION))
            .min(MAX_HVSOCK_CONNECTIONS)
    );
    // A larger declaration still wins over a smaller report.
    let more = HvSockRelayConfig {
        max_connections: MAX_HVSOCK_CONNECTIONS,
        link_bytes_per_connection: 40 << 20,
        ..HvSockRelayConfig::default()
    };
    assert_eq!(more.effective_max_connections_for(Some(1)), 1);
}
