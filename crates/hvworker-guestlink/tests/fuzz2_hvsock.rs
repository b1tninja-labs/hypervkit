//! Seeded, deterministic, dependency-free fuzz of the Hyper-V socket link and its wire adapter
//! (`HvSockLink`, `HvSockPeer`, `HvSockWire`), through the public API only.
//!
//! Three tests:
//!
//! 1. **Caps.** 20,000 random `HvConfig` / requested-count / total-memory-cap triples: `max_connections()` equals a
//!    naive restatement of `effective_max_connections` (clamp to `1..=256`, then to `total / (tx + rx)` and at least
//!    one; a ring sum that overflows leaves one), `with_total_memory_cap` recomputes it from the count asked for at
//!    construction, and `with_overflow_cap` changes neither.
//! 2. **Hostile sessions against a model.** 20,000 operations in sessions of 200 over a small link: opens (allowed,
//!    refused, at the cap, with a full queue), channel drops (which fill the event queue and then the overflow set),
//!    every peer call on live and unknown ids, wire `next_outbound`, `on_message` with matching, unmatched,
//!    truncated, oversize, mistyped and random messages, the connect timer, and channel reads and writes. A model of
//!    the event queue and the overflow set (`closed events that did not fit` go to the set, the oldest is evicted
//!    when it is full, a capacity of zero keeps none) predicts every refusal counter and the order of everything
//!    the wire hands out. After every operation the stats are monotone, the caps hold and a terminal connection
//!    never changes. At the end of a session everything is drained: every released connection was announced exactly
//!    once or counted in `closed_evicted`.
//! 3. **Wire messages.** 20,000 random byte strings and mutated encodings: `decode_connect_result` and
//!    `decode_connect_request` never panic, an encoding round-trips, and `on_message` returns the decoder's error
//!    and counts it as malformed.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use std::collections::{BTreeMap, VecDeque};

use hvworker_guestlink::hvsock::{Cause, Event, HvConfig, ServiceId, State};
use hvworker_guestlink::hvsock_wire::{
    HvSockWire, MAX_WIRE_MESSAGE, Outbound, WireError, WireIds, decode_connect_request,
    decode_connect_result, encode_connect_request, encode_connect_result,
};
use hvworker_guestlink::{
    ConnId, GuestChannel, GuestLink, HVSOCK_TOTAL_MEMORY_CAP, HvSockError, HvSockLink, HvSockPeer,
    HvSockStats, MAX_HVSOCK_CONNECTIONS,
};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

fn sid(n: u8) -> ServiceId {
    let mut b = [0u8; 16];
    b[0] = n;
    b[15] = n.wrapping_mul(7);
    ServiceId::from_wire(b)
}

// ---- 1: the caps ----

/// The rule of `HvSockLink::effective_max_connections`, restated.
fn naive_effective(tx: usize, rx: usize, requested: usize, total: usize) -> usize {
    let requested = requested.clamp(1, MAX_HVSOCK_CONNECTIONS);
    let by_memory = match tx.checked_add(rx) {
        None => 1,
        Some(0) => MAX_HVSOCK_CONNECTIONS,
        Some(per) => (total / per).max(1),
    };
    requested.min(by_memory)
}

#[test]
fn connection_caps_equal_the_naive_rule_for_random_rings_counts_and_memory_caps() {
    let mut rng = Rng::new(0x4A51_0001);
    let sizes = [
        1usize,
        2,
        4096,
        65_536,
        1 << 20,
        4 << 20,
        16 << 20,
        usize::MAX / 2,
        usize::MAX,
    ];
    let totals = [
        0usize,
        1,
        4096,
        1 << 20,
        64 << 20,
        HVSOCK_TOTAL_MEMORY_CAP,
        1 << 40,
        usize::MAX,
    ];
    let counts = [
        0usize,
        1,
        2,
        3,
        15,
        16,
        17,
        255,
        256,
        257,
        10_000,
        usize::MAX,
    ];
    let mut small = 0u32;
    for i in 0..20_000u32 {
        let tx = if rng.below(2) == 0 {
            rng.pick(&sizes)
        } else {
            1 + rng.below(16 << 20) as usize
        };
        let rx = if rng.below(2) == 0 {
            rng.pick(&sizes)
        } else {
            1 + rng.below(16 << 20) as usize
        };
        let requested = rng.pick(&counts);
        let total = if rng.below(3) == 0 {
            rng.below(1 << 30) as usize
        } else {
            rng.pick(&totals)
        };
        let cap = rng.pick(&[0usize, 1, 3, 100, usize::MAX]);
        // HvConfig refuses rings outside 1..=MAX_RING; the helper is also public with any config value.
        let Ok(cfg) = HvConfig::new(
            tx.min(16 << 20),
            rx.min(16 << 20),
            1.max(rx.min(16 << 20).min(1024)),
        ) else {
            panic!("{i}: a valid configuration was refused");
        };
        let (tx, rx) = (cfg.tx_ring, cfg.rx_ring);
        let link = HvSockLink::new(cfg, requested);
        assert_eq!(
            link.max_connections(),
            naive_effective(tx, rx, requested, HVSOCK_TOTAL_MEMORY_CAP),
            "{i}: default memory cap, tx {tx} rx {rx} requested {requested}"
        );
        assert_eq!(link.total_memory_cap(), HVSOCK_TOTAL_MEMORY_CAP);
        assert_eq!(
            HvSockLink::effective_max_connections(&cfg, requested, total),
            naive_effective(tx, rx, requested, total),
            "{i}"
        );
        // The memory cap recomputes from the count asked for, not from the earlier clamp.
        let link = link.with_overflow_cap(cap).with_total_memory_cap(total);
        let want = naive_effective(tx, rx, requested, total);
        assert_eq!(link.max_connections(), want, "{i}: total {total}");
        assert_eq!(link.total_memory_cap(), total);
        assert!((1..=MAX_HVSOCK_CONNECTIONS).contains(&want));
        if want < requested.clamp(1, MAX_HVSOCK_CONNECTIONS) {
            small += 1;
        }
        // Raising the cap again restores the count asked for.
        let link = link.with_total_memory_cap(usize::MAX);
        assert_eq!(
            link.max_connections(),
            naive_effective(tx, rx, requested, usize::MAX)
        );
        assert_eq!(link.live_connections(), 0);
        assert_eq!(link.stats(), HvSockStats::default());
    }
    assert!(small > 3_000, "{small} clamps by memory");
}

// ---- 2: sessions against a model ----

const PORTS: [u32; 5] = [1, 2, 3, 4, 5];
const ALLOWED: [u32; 3] = [1, 2, 3];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ev {
    Request(ConnId),
    Closed(ConnId),
}

struct Session {
    rng: Rng,
    link: HvSockLink,
    peer: HvSockPeer,
    wire: HvSockWire,
    wire_cap: usize,
    version: u32,
    endpoint: ServiceId,
    max_conn: usize,
    overflow_cap: usize,
    /// The model of the event queue and the overflow set.
    queue: VecDeque<Ev>,
    overflow: VecDeque<ConnId>,
    chans: BTreeMap<ConnId, Box<dyn GuestChannel>>,
    /// The service id of each connection, from the allow-list.
    service_of: BTreeMap<ConnId, ServiceId>,
    /// Connections whose request the wire handed out and whose result has not come (or been pruned).
    outstanding: BTreeMap<ConnId, (ServiceId, ServiceId)>,
    next_id: ConnId,
    /// Models of the counters.
    m: HvSockStats,
    dropped_not_refused: u64,
    delivered_closed: u64,
    delivered_requests: u64,
    last_stats: HvSockStats,
    last_wire: [u64; 7],
    last_state: BTreeMap<ConnId, State>,
    ops: u64,
    flood: bool,
}

fn wire_counters(w: &HvSockWire) -> [u64; 7] {
    let s = w.stats();
    [
        s.requests,
        s.accepted,
        s.refused,
        s.malformed,
        s.unmatched,
        s.late,
        s.pruned,
    ]
}

impl Session {
    fn new(seed: u64, n: u32) -> Self {
        let mut rng = Rng::new(seed);
        let cfg = HvConfig::new(
            rng.pick(&[64usize, 256, 4096]),
            rng.pick(&[64usize, 256, 4096]),
            rng.pick(&[1usize, 16, 64]),
        )
        .unwrap();
        let requested = rng.pick(&[1usize, 2, 3, 5, 8]);
        let overflow_cap = rng.pick(&[0usize, 1, 2, 5, 100]);
        let mut link = HvSockLink::new(cfg, requested);
        let default_overflow = link.max_connections() * 4;
        let use_cap = n % 3 != 0;
        let overflow_cap = if use_cap {
            link = link.with_overflow_cap(overflow_cap);
            overflow_cap
        } else {
            default_overflow
        };
        for p in ALLOWED {
            link.allow(p, sid(10 + p as u8));
        }
        let peer = link.peer();
        let version = rng.pick(&[0x0005_0000u32, 0x0005_0001, 0x0005_0002, 0x0006_0000]);
        let endpoint = sid(200);
        let wire_cap = rng.pick(&[1usize, 2, 4, 256]);
        let mut wire = HvSockWire::new(peer.clone(), version, endpoint).with_pending_cap(wire_cap);
        if rng.below(2) == 0 {
            wire = wire.with_third(sid(99));
        }
        let max_conn = link.max_connections();
        Self {
            rng,
            link,
            peer,
            wire,
            wire_cap,
            version,
            endpoint,
            max_conn,
            overflow_cap,
            queue: VecDeque::new(),
            overflow: VecDeque::new(),
            chans: BTreeMap::new(),
            service_of: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            next_id: 1,
            m: HvSockStats::default(),
            dropped_not_refused: 0,
            delivered_closed: 0,
            delivered_requests: 0,
            last_stats: HvSockStats::default(),
            last_wire: [0; 7],
            last_state: BTreeMap::new(),
            ops: 0,
            flood: n % 3 == 0,
        }
    }

    fn max_events(&self) -> usize {
        self.max_conn * 4
    }

    fn some_id(&mut self) -> ConnId {
        // Live, dropped, never opened.
        let hi = self.next_id + 2;
        match self.rng.below(5) {
            0 => 0,
            1 => hi,
            _ => 1 + self.rng.below(hi),
        }
    }

    fn live_id(&mut self) -> Option<ConnId> {
        if self.chans.is_empty() {
            return None;
        }
        let k = self.rng.below(self.chans.len() as u64) as usize;
        self.chans.keys().nth(k).copied()
    }

    fn open(&mut self) {
        let port = self.rng.pick(&PORTS);
        let r = self.link.open(port);
        if !ALLOWED.contains(&port) {
            assert!(
                matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
                "port {port} is not allowed"
            );
            self.m.refused_not_allowed += 1;
        } else if self.chans.len() >= self.max_conn {
            assert!(
                matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "at the cap"
            );
            self.m.refused_at_cap += 1;
        } else if self.queue.len() >= self.max_events() {
            assert!(
                matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "queue full"
            );
            self.m.refused_queue_full += 1;
        } else {
            let ch = r.expect("an allowed open under the caps succeeds");
            let id = self.next_id;
            self.next_id += 1;
            assert_eq!(ch.state(), hvworker_guestlink::ChannelState::Connecting);
            self.chans.insert(id, ch);
            self.service_of.insert(id, sid(10 + port as u8));
            self.queue.push_back(Ev::Request(id));
            self.m.opened += 1;
        }
    }

    fn drop_channel(&mut self) {
        let Some(id) = self.live_id() else { return };
        let refused = self.peer.state(id) == Ok(State::Refused);
        let ch = self.chans.remove(&id).unwrap();
        drop(ch);
        assert_eq!(
            self.peer.state(id),
            Err(HvSockError::UnknownConn(id)),
            "a dropped channel releases its slot"
        );
        self.last_state.remove(&id);
        if refused {
            return;
        }
        self.dropped_not_refused += 1;
        if self.queue.len() >= self.max_events() {
            self.m.events_dropped += 1;
            if self.overflow_cap == 0 {
                self.m.closed_evicted += 1;
            } else {
                if self.overflow.len() >= self.overflow_cap {
                    self.overflow.pop_front();
                    self.m.closed_evicted += 1;
                }
                self.overflow.push_back(id);
            }
        } else {
            self.queue.push_back(Ev::Closed(id));
        }
    }

    fn peer_call(&mut self) {
        let id = self.some_id();
        let live = self.chans.contains_key(&id);
        let r = match self.rng.below(9) {
            0 => self.peer.accept(id),
            1 => self.peer.refuse(id),
            2 => {
                let n = self.rng.below(100) as usize;
                let data: Vec<u8> = (0..n).map(|_| self.rng.byte()).collect();
                self.peer.send_raw(id, &data)
            }
            3 => {
                let n = self.rng.below(100) as usize;
                let data: Vec<u8> = (0..n).map(|_| self.rng.byte()).collect();
                self.peer.send_some(id, &data).map(|n| {
                    assert!(n <= data.len());
                })
            }
            4 => self.peer.close(id, self.rng.below(2) == 0),
            5 => {
                let ev = match self.rng.below(7) {
                    0 => Event::Offer,
                    1 => Event::ConnectRequest,
                    2 => Event::ConnectResult {
                        accepted: self.rng.below(2) == 0,
                    },
                    3 => Event::Data(&[1, 2, 3]),
                    4 => Event::Close { graceful: true },
                    5 => Event::Cancel,
                    _ => Event::Timeout,
                };
                self.peer.event(id, ev)
            }
            6 => self.peer.recv(id, self.rng.below(100) as usize).map(|v| {
                assert!(v.len() < 100);
            }),
            7 => self.peer.window(id).map(|w| {
                assert!(w <= 4096);
            }),
            _ => self.peer.state(id).map(|_| ()),
        };
        if live {
            if let Err(HvSockError::UnknownConn(_)) = r {
                panic!("a live connection {id} was reported unknown");
            }
        } else {
            assert_eq!(
                r,
                Err(HvSockError::UnknownConn(id)),
                "id {id} is not live; every call names it unknown"
            );
        }
    }

    fn channel_call(&mut self) {
        let Some(id) = self.live_id() else { return };
        let r = self.rng.below(4);
        let ch = self.chans.get_mut(&id).unwrap();
        match r {
            0 => {
                let n = self.rng.below(300) as usize;
                let data = vec![0xa5u8; n];
                if let Ok(w) = ch.write(&data) {
                    assert!(w <= n);
                }
            }
            1 => {
                let _ = ch.read(self.rng.below(300) as usize);
            }
            2 => {
                let _ = ch.shutdown();
            }
            _ => {
                let _ = ch.state();
            }
        }
    }

    fn timer(&mut self) {
        let n = self.link.time_out_connecting();
        let connecting = self
            .chans
            .keys()
            .filter(|id| self.peer.state(**id) == Ok(State::Closed(Cause::Timeout)))
            .count();
        assert!(n <= self.chans.len());
        assert!(connecting >= n, "{n} timed out, {connecting} are timed out");
        self.m.timed_out += n as u64;
    }

    fn next_outbound(&mut self) {
        let want = match self.queue.pop_front() {
            Some(e) => Some(e),
            None => self.overflow.pop_front().map(Ev::Closed),
        };
        let got = self.wire.next_outbound();
        match (want, got) {
            (None, None) => {}
            (Some(Ev::Request(id)), Some(Outbound::Request { id: g, message })) => {
                assert_eq!(g, id, "requests come in the order of the opens");
                let (ids, ev) =
                    decode_connect_request(&message, self.version).expect("own request");
                assert_eq!(ev, Event::ConnectRequest);
                assert_eq!(ids.endpoint, self.endpoint);
                assert_eq!(ids.service, self.service_of[&id]);
                assert_eq!(
                    ids.third != ServiceId::ZERO,
                    self.wire.sends_third_guid() && ids.third == sid(99),
                );
                self.outstanding.insert(id, (ids.endpoint, ids.service));
                self.delivered_requests += 1;
                // The wire's own cap.
                assert!(self.wire.pending() <= self.wire_cap);
            }
            (Some(Ev::Closed(id)), Some(Outbound::Closed { id: g, cause })) => {
                assert_eq!(
                    g, id,
                    "releases come in order, the overflow set after the queue"
                );
                let _ = cause;
                self.outstanding.remove(&id);
                self.delivered_closed += 1;
            }
            (w, g) => panic!("model {w:?}, wire {g:?}"),
        }
    }

    fn on_message(&mut self) {
        let before = wire_counters(&self.wire);
        let pick = self.rng.below(8);
        let pair = if !self.outstanding.is_empty() && self.rng.below(3) != 0 {
            let k = self.rng.below(self.outstanding.len() as u64) as usize;
            *self.outstanding.values().nth(k).unwrap()
        } else {
            (sid(self.rng.byte()), sid(self.rng.byte()))
        };
        let ids = WireIds {
            endpoint: pair.0,
            service: pair.1,
            third: ServiceId::ZERO,
        };
        let status = self.rng.pick(&[0u32, 0, 1, 2, u32::MAX]);
        let mut m = encode_connect_result(&ids, status);
        match pick {
            0 => m.truncate(self.rng.below(m.len() as u64) as usize),
            1 => m.extend(std::iter::repeat_n(0u8, MAX_WIRE_MESSAGE)),
            2 => {
                let k = self.rng.below(4) as usize;
                m[k] ^= 1 << self.rng.below(8);
            }
            3 => m = (0..self.rng.below(80)).map(|_| self.rng.byte()).collect(),
            _ => {}
        }
        let decoded = decode_connect_result(&m);
        let pruned_before = before[6];
        let r = self.wire.on_message(&m);
        let after = wire_counters(&self.wire);
        match (&decoded, &r) {
            (Err(e), Err(WireError::Oversize { .. } | WireError::Codec(_))) => {
                assert_eq!(r.unwrap_err(), *e);
                assert_eq!(
                    after[3],
                    before[3] + 1,
                    "a message that does not decode is malformed"
                );
            }
            (Err(_), other) => panic!("the decoder refused it, the wire gave {other:?}"),
            (Ok((ids, _)), r) => {
                assert_eq!(after[3], before[3]);
                let key = (ids.endpoint, ids.service);
                let oldest = self
                    .outstanding
                    .iter()
                    .find(|(_, k)| **k == key)
                    .map(|(id, _)| *id);
                match r {
                    Ok((id, accepted)) => {
                        assert_eq!(self.outstanding.get(id), Some(&key));
                        assert_eq!(*accepted, status == 0);
                        if after[6] == pruned_before && self.wire_cap >= 256 {
                            assert_eq!(Some(*id), oldest, "the oldest connection with the pair");
                        }
                        self.outstanding.remove(id);
                    }
                    Err(WireError::Unmatched) => {
                        assert_eq!(after[4], before[4] + 1);
                        // Nobody waits on the pair, unless the wire pruned its entry (a cap below the link's).
                        if self.wire_cap >= 256 {
                            assert_eq!(oldest, None, "a result for a pair that waits must match");
                        }
                    }
                    Err(WireError::Peer(_)) => {
                        assert_eq!(after[5], before[5] + 1);
                        if let Some(id) = oldest {
                            if self.wire_cap >= 256 {
                                self.outstanding.remove(&id);
                            }
                        }
                    }
                    Err(e) => panic!("a message that decodes gave {e:?}"),
                }
            }
        }
        // A result the wire consumed is gone from our table of waiting ones whatever the answer (late or not).
        if self.wire_cap < 256 {
            // A smaller wire cap prunes entries without telling us: keep only what the wire still counts.
            while self.outstanding.len() > self.wire.pending() {
                let first = *self.outstanding.keys().next().unwrap();
                self.outstanding.remove(&first);
            }
        }
    }

    fn check(&mut self) {
        // The link's counters against the model.
        let s = self.link.stats();
        assert_eq!(s.opened, self.m.opened, "opened");
        assert_eq!(s.refused_not_allowed, self.m.refused_not_allowed);
        assert_eq!(s.refused_at_cap, self.m.refused_at_cap);
        assert_eq!(s.refused_queue_full, self.m.refused_queue_full);
        assert_eq!(s.events_dropped, self.m.events_dropped, "events_dropped");
        assert_eq!(s.closed_evicted, self.m.closed_evicted, "closed_evicted");
        assert_eq!(s.timed_out, self.m.timed_out);
        // Monotone.
        let l = self.last_stats;
        assert!(
            s.opened >= l.opened
                && s.refused_not_allowed >= l.refused_not_allowed
                && s.refused_at_cap >= l.refused_at_cap
                && s.refused_queue_full >= l.refused_queue_full
                && s.events_dropped >= l.events_dropped
                && s.closed_evicted >= l.closed_evicted
                && s.violations >= l.violations
                && s.timed_out >= l.timed_out
        );
        assert!(s.closed_evicted <= s.events_dropped);
        self.m.violations = s.violations;
        self.last_stats = s;
        let w = wire_counters(&self.wire);
        for i in 0..7 {
            assert!(w[i] >= self.last_wire[i], "wire counter {i} went backwards");
        }
        self.last_wire = w;
        assert_eq!(w[0], self.delivered_requests);
        // Caps.
        assert_eq!(self.link.live_connections(), self.chans.len());
        assert!(self.chans.len() <= self.max_conn);
        assert!(self.queue.len() <= self.max_events());
        assert!(self.overflow.len() <= self.overflow_cap);
        assert!(self.wire.pending() <= self.wire_cap);
        assert_eq!(self.link.max_connections(), self.max_conn);
        // Terminal connections stay as they are.
        for id in self.chans.keys() {
            let st = self.peer.state(*id).unwrap();
            if let Some(prev) = self.last_state.get(id) {
                if prev.is_terminal() {
                    assert_eq!(*prev, st, "connection {id} left a terminal state");
                }
            }
            self.last_state.insert(*id, st);
        }
    }

    fn step(&mut self) {
        let r = self.rng.below(100);
        // Half of the sessions rarely drain the queue, so that it fills and the overflow set is used.
        let r = if self.flood && (70..85).contains(&r) && self.rng.below(6) != 0 {
            self.rng.below(35)
        } else {
            r
        };
        match r {
            0..=19 => self.open(),
            20..=34 => self.drop_channel(),
            35..=54 => self.peer_call(),
            55..=64 => self.channel_call(),
            65..=69 => self.timer(),
            70..=84 => self.next_outbound(),
            _ => self.on_message(),
        }
        self.ops += 1;
        self.check();
    }

    /// Drop everything, drain every event and check that each release was announced once or counted as evicted.
    fn finish(&mut self) {
        while let Some(&id) = self.chans.keys().next() {
            let ch = self.chans.remove(&id).unwrap();
            let refused = self.peer.state(id) == Ok(State::Refused);
            drop(ch);
            self.last_state.remove(&id);
            if refused {
                continue;
            }
            self.dropped_not_refused += 1;
            if self.queue.len() >= self.max_events() {
                self.m.events_dropped += 1;
                if self.overflow_cap == 0 {
                    self.m.closed_evicted += 1;
                } else {
                    if self.overflow.len() >= self.overflow_cap {
                        self.overflow.pop_front();
                        self.m.closed_evicted += 1;
                    }
                    self.overflow.push_back(id);
                }
            } else {
                self.queue.push_back(Ev::Closed(id));
            }
            self.check();
        }
        while !self.queue.is_empty() || !self.overflow.is_empty() {
            self.next_outbound();
            self.check();
        }
        assert_eq!(self.wire.next_outbound(), None);
        assert_eq!(self.peer.next_event(), None);
        assert_eq!(self.peer.next_redelivered(), None);
        // Every channel that was dropped without a refusal was announced, or counted as evicted.
        let s = self.link.stats();
        assert_eq!(
            self.delivered_closed + s.closed_evicted,
            self.dropped_not_refused,
            "released {} delivered {} evicted {}",
            self.dropped_not_refused,
            self.delivered_closed,
            s.closed_evicted
        );
        assert_eq!(self.link.live_connections(), 0);
        assert_eq!(self.wire.pending(), self.wire.pending().min(self.wire_cap));
    }
}

#[test]
fn hostile_sessions_against_a_model_of_the_queue_and_the_overflow_set() {
    let mut total_ops = 0u64;
    let (mut dropped, mut evicted, mut cap_hits, mut at_cap, mut matched, mut viol) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    for n in 0..300u32 {
        let mut s = Session::new(0x4A51_1000 + u64::from(n), n);
        for _ in 0..200 {
            s.step();
        }
        total_ops += s.ops;
        s.finish();
        let st = s.link.stats();
        dropped += st.events_dropped;
        evicted += st.closed_evicted;
        cap_hits += st.refused_queue_full;
        at_cap += st.refused_at_cap;
        viol += st.violations;
        matched += wire_counters(&s.wire)[1] + wire_counters(&s.wire)[2];
    }
    assert!(total_ops >= 20_000, "{total_ops}");
    assert!(dropped > 100, "the overflow path ran {dropped} times");
    assert!(evicted > 20, "evictions happened {evicted} times");
    assert!(at_cap > 200, "{at_cap} opens at the cap");
    assert!(matched > 100, "{matched} results matched");
    assert!(viol > 50, "{viol} violations");
    let _ = cap_hits;
}

// ---- 3: the wire messages ----

#[test]
fn wire_messages_round_trip_and_hostile_bytes_never_panic() {
    let mut rng = Rng::new(0x4A51_0003);
    let versions = [
        0u32,
        0x0004_0000,
        0x0005_0000,
        0x0005_0001,
        0x0005_0002,
        0x0006_0000,
        u32::MAX,
    ];
    let (mut ok_req, mut ok_res, mut bad) = (0u32, 0u32, 0u32);
    for i in 0..20_000u32 {
        let ids = WireIds {
            endpoint: sid(rng.byte()),
            service: sid(rng.byte()),
            third: if rng.below(2) == 0 {
                ServiceId::ZERO
            } else {
                sid(rng.byte())
            },
        };
        let version = rng.pick(&versions);
        let status = rng.pick(&[0u32, 1, 7, u32::MAX]);
        // Round trips.
        let req = encode_connect_request(&ids, version);
        let (got, ev) = decode_connect_request(&req, version).expect("own request decodes");
        assert_eq!(ev, Event::ConnectRequest);
        assert_eq!(
            (got.endpoint, got.service),
            (ids.endpoint, ids.service),
            "{i}"
        );
        if version > 5 << 16 | 1 {
            assert_eq!(got.third, ids.third);
        } else {
            assert_eq!(
                got.third,
                ServiceId::ZERO,
                "{i}: no third GUID at {version:#x}"
            );
        }
        let res = encode_connect_result(&ids, status);
        let (got, ev) = decode_connect_result(&res).expect("own result decodes");
        assert_eq!(
            (got.endpoint, got.service, got.third),
            (ids.endpoint, ids.service, ServiceId::ZERO)
        );
        assert_eq!(
            ev,
            Event::ConnectResult {
                accepted: status == 0
            }
        );
        // A request is not a result and a result is not a request.
        assert!(decode_connect_result(&req).is_err(), "{i}");
        assert!(decode_connect_request(&res, version).is_err(), "{i}");
        // Mutations and garbage: no panic, oversize refused first, a short message refused.
        let mut m = if rng.below(2) == 0 {
            req.clone()
        } else {
            res.clone()
        };
        match rng.below(5) {
            0 => m.truncate(rng.below(m.len() as u64 + 1) as usize),
            1 => {
                let k = rng.below(m.len() as u64) as usize;
                m[k] = rng.byte();
            }
            2 => m.extend((0..rng.below(2000)).map(|_| rng.byte())),
            3 => m = (0..rng.below(100)).map(|_| rng.byte()).collect(),
            _ => m.extend(std::iter::repeat_n(0u8, MAX_WIRE_MESSAGE)),
        }
        let a = decode_connect_request(&m, version);
        let b = decode_connect_result(&m);
        if m.len() > MAX_WIRE_MESSAGE {
            assert_eq!(a.err(), Some(WireError::Oversize { len: m.len() }));
            assert_eq!(b.err(), Some(WireError::Oversize { len: m.len() }));
            bad += 1;
        } else {
            ok_req += u32::from(a.is_ok());
            ok_res += u32::from(b.is_ok());
            // Both parse only their own type: a message cannot be both.
            assert!(!(a.is_ok() && b.is_ok()), "{i}: {m:02x?}");
        }
    }
    assert!(
        ok_req > 1_000 && ok_res > 1_000 && bad > 1_000,
        "{ok_req} {ok_res} {bad}"
    );
}
