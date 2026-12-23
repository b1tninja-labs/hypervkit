//! Seeded, deterministic, dependency-free session fuzz of `hypervkit_vmbus::Host` through its public API: more than
//! 20,000 operations in 100 sessions of offer, version negotiation, request offers, GPADL header and body (whole,
//! partial, duplicated, for unknown handles, with hostile range lengths and counts), open, close, teardown, relid
//! release, unload, late offers, rescinds and garbage, with random GPADL bounds and version ceilings.
//!
//! After every operation: the table caps hold (`MAX_GPADLS`, `MAX_GPADL_BYTES`, `MAX_CHANNELS`, the incomplete-GPADL
//! limit, `MAX_OFFERS`, `MAX_PENDING_HOST_MESSAGES`), every reply parses and fits a SynIC slot, the counters never
//! decrease and equal a tally kept here (late offers, rescinds), every open channel is for a live offer, a reply
//! matches its request (a version response, the offers and `ALL_OFFERS_DELIVERED`, an open result that echoes the ids,
//! a torn-down handle), a GPADL assembled from its own messages in order comes back frame for frame, a half-built
//! GPADL survives exactly `max_age` further messages and not one more, and an UNLOAD leaves no GPADL, channel,
//! pending message, rescinded relid or version behind.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

use hypervkit_vmbus::host::{MAX_CHANNELS, MAX_GPADL_BYTES, MAX_GPADLS};
use hypervkit_vmbus::{
    GpadlLimits, GpadlStats, Host, LateStats, MAX_OFFERS, MAX_PENDING_HOST_MESSAGES,
};
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Offer, Open, gpadl_messages};
use hypervkit_vmbus_protocol::message::{GPADL_FAILED, SUPPORTED_VERSIONS};
use hypervkit_vmbus_protocol::synic::MAX_PAYLOAD;
use hypervkit_vmbus_protocol::{GuestMessage, HostMessage};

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
    fn u32(&mut self) -> u32 {
        (self.next() >> 20) as u32
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

fn parse_all(out: &[hypervkit_vmbus_protocol::HvMessage]) -> Vec<HostMessage> {
    out.iter()
        .map(|m| {
            assert!(m.payload.len() <= MAX_PAYLOAD);
            assert_eq!(m.message_type, 1);
            HostMessage::parse(&m.payload).expect("every reply parses")
        })
        .collect()
}

/// A tally of what this file asked of the late-offer and rescind paths.
#[derive(Default)]
struct Tally {
    offers_ok: u64,
    offers_refused: u64,
    rescinds_ok: u64,
    rescinds_refused: u64,
}

#[derive(Default)]
struct Totals {
    ops: u64,
    unloads: u64,
    created_ok: u64,
    created_failed: u64,
    opens_ok: u64,
    opens_refused: u64,
    expiries: u64,
    full_gpadls: u64,
    gpadl_cap_hits: u64,
    byte_cap_hits: u64,
    incomplete_cap_hits: u64,
    late_ok: u64,
    rescinds_ok: u64,
    garbage: u64,
    versions_accepted: u64,
}

struct Session {
    host: Host,
    limits: GpadlLimits,
    ceiling: Option<(u16, u16)>,
    tally: Tally,
    prev_late: LateStats,
    prev_gpadl: GpadlStats,
    next_late: u8,
}

fn late_ge(a: &LateStats, b: &LateStats) -> bool {
    a.late_offers >= b.late_offers
        && a.late_offers_queued >= b.late_offers_queued
        && a.late_offers_refused >= b.late_offers_refused
        && a.rescinds >= b.rescinds
        && a.rescinds_refused >= b.rescinds_refused
        && a.relids_released >= b.relids_released
        && a.offers_declined >= b.offers_declined
        && a.stray_releases >= b.stray_releases
        && a.gpadls_refused_rescinded >= b.gpadls_refused_rescinded
}

impl Session {
    fn new(rng: &mut Rng) -> Self {
        let limits = GpadlLimits {
            max_incomplete: rng.pick(&[1usize, 2, 4, 16, 128, 300]),
            max_age: rng.pick(&[3u64, 8, 40, 200, 4096]),
        };
        let ceiling = rng.pick(&[
            None,
            None,
            Some((5u16, 0u16)),
            Some((4, 1)),
            Some((1, 1)),
            Some((0, 0)),
        ]);
        let mut host = Host::new(vec![
            Offer::new([1; 16], [2; 16], 1),
            Offer::new([3; 16], [4; 16], 2),
            Offer::new([5; 16], [6; 16], 3),
        ])
        .with_gpadl_limits(limits);
        if let Some((major, minor)) = ceiling {
            host = host.with_version_ceiling(major, minor);
        }
        Self {
            prev_late: host.late_stats(),
            prev_gpadl: host.gpadl_stats(),
            host,
            limits,
            ceiling,
            tally: Tally::default(),
            next_late: 0,
        }
    }

    /// The invariants that hold after every operation.
    fn check(&mut self, what: &str) {
        let h = &self.host;
        assert!(
            h.gpadl_count() <= MAX_GPADLS,
            "{what}: {} GPADLs",
            h.gpadl_count()
        );
        assert!(
            h.gpadl_bytes() <= MAX_GPADL_BYTES,
            "{what}: {} bytes",
            h.gpadl_bytes()
        );
        assert!(
            h.incomplete_gpadl_count() <= self.limits.max_incomplete,
            "{what}: {} incomplete over {}",
            h.incomplete_gpadl_count(),
            self.limits.max_incomplete
        );
        assert!(h.channels().len() <= MAX_CHANNELS, "{what}");
        assert!(h.pending_len() <= MAX_PENDING_HOST_MESSAGES, "{what}");
        let offered = h.offered_relids();
        let rescinded = h.rescinded_relids();
        assert!(offered.len() + rescinded.len() <= MAX_OFFERS, "{what}");
        let mut seen = std::collections::BTreeSet::new();
        for r in &offered {
            assert!(seen.insert(*r), "{what}: relid {r} offered twice");
            assert!(
                !rescinded.contains(r),
                "{what}: relid {r} offered and rescinded"
            );
        }
        let mut open = std::collections::BTreeSet::new();
        for c in h.channels() {
            assert!(
                open.insert(c.open.relid),
                "{what}: two channels share relid {}",
                c.open.relid
            );
            assert!(
                offered.contains(&c.open.relid),
                "{what}: channel {} has no live offer",
                c.open.relid
            );
        }
        let (late, g) = (h.late_stats(), h.gpadl_stats());
        assert!(
            late_ge(&late, &self.prev_late),
            "{what}: late stats went down"
        );
        assert!(
            g.incomplete_refused >= self.prev_gpadl.incomplete_refused
                && g.incomplete_expired >= self.prev_gpadl.incomplete_expired,
            "{what}: GPADL stats went down"
        );
        assert_eq!(late.late_offers, self.tally.offers_ok, "{what}");
        assert_eq!(
            late.late_offers_refused, self.tally.offers_refused,
            "{what}"
        );
        assert_eq!(late.rescinds, self.tally.rescinds_ok, "{what}");
        assert_eq!(late.rescinds_refused, self.tally.rescinds_refused, "{what}");
        assert!(late.late_offers_queued <= late.late_offers, "{what}");
        self.prev_late = late;
        self.prev_gpadl = g;
    }

    fn relid(&self, rng: &mut Rng) -> u32 {
        let offered = self.host.offered_relids();
        match rng.below(10) {
            0 => rng.u32(),
            1 => 0,
            2 => u32::MAX,
            3 => 1 + rng.below(8) as u32,
            _ if offered.is_empty() => 7,
            _ => offered[rng.below(offered.len() as u64) as usize],
        }
    }

    fn handle_for(rng: &mut Rng) -> u32 {
        match rng.below(12) {
            0 => rng.u32(),
            1 => u32::MAX,
            _ => 0xe0 + rng.below(8) as u32,
        }
    }

    fn unload(&mut self, totals: &mut Totals) {
        let out = self.host.handle(&message::unload());
        let msgs = parse_all(&out);
        assert_eq!(msgs, vec![HostMessage::UnloadResponse]);
        let h = &self.host;
        assert_eq!(h.version(), None);
        assert_eq!(h.gpadl_count(), 0);
        assert_eq!(h.incomplete_gpadl_count(), 0);
        assert_eq!(h.gpadl_bytes(), 0);
        assert!(h.channels().is_empty());
        assert_eq!(h.pending_len(), 0);
        assert!(!h.offers_requested());
        assert!(h.rescinded_relids().is_empty());
        totals.unloads += 1;
    }

    /// One operation.
    fn op(&mut self, rng: &mut Rng, totals: &mut Totals) -> &'static str {
        match rng.below(100) {
            0..=7 => {
                let v = rng.pick(&SUPPORTED_VERSIONS);
                let v = if rng.below(4) == 0 {
                    rng.pick(&[0u32, 5 << 16 | 4, 7 << 16, u32::MAX, 6 << 16 | 1])
                } else {
                    v
                };
                let before = self.host.version();
                let out = self.host.handle(
                    &InitiateContact {
                        version: v,
                        ..Default::default()
                    }
                    .to_message(),
                );
                let msgs = parse_all(&out);
                assert_eq!(msgs.len(), 1);
                let HostMessage::VersionResponse(r) = &msgs[0] else {
                    panic!("not a version response: {msgs:?}");
                };
                let under = self
                    .ceiling
                    .is_none_or(|(a, b)| v <= (u32::from(a) << 16 | u32::from(b)));
                assert_eq!(
                    r.accepted,
                    SUPPORTED_VERSIONS.contains(&v) && under,
                    "version {v:#x}"
                );
                if r.accepted {
                    assert_eq!(self.host.version(), Some(v));
                    totals.versions_accepted += 1;
                } else {
                    assert_eq!(self.host.version(), before);
                }
                "initiate"
            }
            8..=12 => {
                let n = self.host.offered_relids().len();
                let out = self.host.handle(&message::request_offers());
                let msgs = parse_all(&out);
                assert_eq!(msgs.len(), n + 1);
                assert!(matches!(msgs.last(), Some(HostMessage::AllOffersDelivered)));
                assert!(msgs[..n].iter().all(|m| matches!(m, HostMessage::Offer(_))));
                assert!(self.host.offers_requested());
                "request offers"
            }
            13..=30 => {
                // A GPADL from its own messages, in order: it comes back frame for frame or is refused by a cap.
                let relid = self.relid(rng);
                let handle = Self::handle_for(rng);
                let count = rng.pick(&[0usize, 1, 2, 3, 16, 17, 100, 500, 1000]);
                let base = rng.next() >> 14;
                let pfns: Vec<u64> = (0..count as u64)
                    .map(|i| base + i * rng.pick(&[1u64, 1, 7]))
                    .collect();
                let msgs = gpadl_messages(relid, handle, &pfns).unwrap();
                let mut last = Vec::new();
                for (i, m) in msgs.iter().enumerate() {
                    let out = self.host.handle(m);
                    if i + 1 == msgs.len() {
                        last = parse_all(&out);
                    }
                }
                match last.as_slice() {
                    [HostMessage::GpadlCreated(c)] => {
                        assert_eq!((c.relid, c.gpadl), (relid, handle));
                        if c.status == 0 {
                            totals.created_ok += 1;
                            totals.full_gpadls += 1;
                            assert_eq!(self.host.gpadl_pfns(handle), Some(pfns.as_slice()));
                        } else {
                            assert_eq!(c.status, GPADL_FAILED);
                            totals.created_failed += 1;
                        }
                    }
                    other => {
                        // No answer: the GPADL was refused earlier (the header was answered with a failure and the
                        // bodies for it were ignored) or expired mid-way. Either way it is not held complete.
                        assert!(other.is_empty(), "{other:?}");
                        // (A header refused for a rescinded relid leaves an older GPADL of the same handle alone.)
                    }
                }
                "full gpadl"
            }
            31..=38 => {
                // A header with hostile fields.
                let relid = self.relid(rng);
                let handle = Self::handle_for(rng);
                let r16 = rng.below(65536) as u16;
                let range_len = rng.pick(&[0u16, 1, 8, 16, 24, 232, 233, 1000, u16::MAX, r16]);
                let range_count = rng.pick(&[0u16, 1, 1, 1, 2, 5, 0xffff]);
                let n = rng.below(300) as usize;
                let data: Vec<u8> = (0..n)
                    .map(|_| if rng.below(3) == 0 { rng.byte() } else { 0 })
                    .collect();
                let out = self.host.handle(&message::gpadl_header(
                    relid,
                    handle,
                    range_len,
                    range_count,
                    &data,
                ));
                let msgs = parse_all(&out);
                assert!(msgs.len() <= 1);
                if let Some(HostMessage::GpadlCreated(c)) = msgs.first() {
                    assert_eq!((c.relid, c.gpadl), (relid, handle));
                    if c.status == 0 {
                        assert!(self.host.gpadl_pfns(handle).is_some());
                    } else {
                        assert_eq!(c.status, GPADL_FAILED);
                        // Not asserted: whether an older GPADL of the same handle survives (see the notes in
                        // docs/fuzz-coverage-2026-12-20.md, Round 2).
                    }
                } else {
                    assert!(msgs.is_empty());
                }
                "hostile header"
            }
            39..=46 => {
                // A body for a random handle, with oversize or tiny data and any message number.
                let handle = Self::handle_for(rng);
                let n = rng.below(400) as usize;
                let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                let out = self
                    .host
                    .handle(&message::gpadl_body(rng.u32(), handle, &data));
                let msgs = parse_all(&out);
                assert!(msgs.len() <= 1);
                if let Some(m) = msgs.first() {
                    assert!(matches!(m, HostMessage::GpadlCreated(c) if c.gpadl == handle));
                }
                "hostile body"
            }
            47..=58 => {
                let relid = self.relid(rng);
                let handle = Self::handle_for(rng);
                if rng.below(2) == 0 {
                    // Give the open a complete GPADL of its own to name, as a guest does.
                    let n = 2 + rng.below(30);
                    let pfns: Vec<u64> = (0..n).map(|i| 0x7000 + i).collect();
                    for m in gpadl_messages(relid, handle, &pfns).unwrap() {
                        self.host.handle(&m);
                    }
                }
                let pages = self.host.gpadl_pfns(handle).map_or(0, <[u64]>::len) as u32;
                let r40 = rng.below(40) as u32;
                let off = rng.pick(&[
                    0u32,
                    1,
                    pages / 2,
                    pages.saturating_sub(1),
                    pages,
                    pages + 1,
                    u32::MAX,
                    r40,
                ]);
                let id = rng.u32();
                let was = self.host.channels().len();
                let out = self.host.handle(
                    &Open {
                        relid,
                        open_id: id,
                        ring_gpadl: handle,
                        target_vcpu: rng.u32(),
                        downstream_offset: off,
                        user_data: vec![rng.byte(); rng.below(130) as usize],
                    }
                    .to_message(),
                );
                let msgs = parse_all(&out);
                assert_eq!(msgs.len(), 1);
                let HostMessage::OpenResult(r) = &msgs[0] else {
                    panic!("not an open result: {msgs:?}");
                };
                assert_eq!((r.relid, r.open_id), (relid, id));
                if r.status == 0 {
                    totals.opens_ok += 1;
                    assert!(self.host.offered_relids().contains(&relid));
                    assert!(self.host.channels().iter().any(|c| c.open.relid == relid));
                    let (a, b) = self.host.rings(relid).expect("an accepted open has rings");
                    assert_eq!(
                        [a.pages(), b.pages()].concat(),
                        self.host.gpadl_pfns(handle).unwrap(),
                        "the two rings partition the GPADL"
                    );
                } else {
                    totals.opens_refused += 1;
                    assert_eq!(r.status, hypervkit_vmbus_protocol::message::OPEN_REFUSED);
                    assert_eq!(
                        self.host.channels().len(),
                        was,
                        "a refused open changes no channel"
                    );
                }
                "open"
            }
            59..=63 => {
                let relid = self.relid(rng);
                let had = self.host.channels().iter().any(|c| c.open.relid == relid);
                let out = self.host.handle(&message::close(relid));
                assert!(out.is_empty());
                assert!(!self.host.channels().iter().any(|c| c.open.relid == relid));
                let _ = had;
                "close"
            }
            64..=69 => {
                let relid = self.relid(rng);
                let handle = Self::handle_for(rng);
                let out = self.host.handle(&message::gpadl_teardown(relid, handle));
                assert_eq!(
                    parse_all(&out),
                    vec![HostMessage::GpadlTorndown { gpadl: handle }]
                );
                assert!(self.host.gpadl_pfns(handle).is_none());
                "teardown"
            }
            70..=73 => {
                let relid = self.relid(rng);
                let before = self.host.late_stats();
                let out = self
                    .host
                    .handle(&GuestMessage::RelIdReleased { relid }.to_message());
                assert!(out.is_empty());
                let after = self.host.late_stats();
                // Exactly one of three outcomes.
                let moved = (after.relids_released - before.relids_released)
                    + (after.offers_declined - before.offers_declined)
                    + (after.stray_releases - before.stray_releases);
                assert_eq!(moved, 1, "a release is freed, declined or stray");
                "release"
            }
            74..=76 => {
                self.unload(totals);
                "unload"
            }
            77..=80 => {
                // A half-built GPADL survives exactly max_age further messages.
                let relid = self.relid(rng);
                let handle = 0xf000 + rng.below(8) as u32;
                let pfns: Vec<u64> = (0..40u64).map(|i| 0x4000 + i).collect();
                let msgs = gpadl_messages(relid, handle, &pfns).unwrap();
                assert!(msgs.len() >= 2);
                let out = self.host.handle(&msgs[0]);
                if !out.is_empty() {
                    return "expiry (header refused)";
                }
                let expired = self.host.gpadl_stats().incomplete_expired;
                let count = self.host.gpadl_count();
                let stage = self.host.incomplete_gpadl_count();
                assert!(stage >= 1);
                for _ in 0..self.limits.max_age {
                    self.host.handle(&message::channel_message(0x7777, &[]));
                }
                // Still held; the next message drops it.
                assert!(
                    self.host.gpadl_count() >= 1,
                    "alive after max_age messages (had {count})"
                );
                self.host.handle(&message::channel_message(0x7777, &[]));
                assert!(
                    self.host.gpadl_stats().incomplete_expired > expired,
                    "expired one message later"
                );
                // The body of a dropped handle is ignored.
                let out = self.host.handle(&msgs[1]);
                assert!(out.is_empty());
                assert!(self.host.gpadl_pfns(handle).is_none());
                totals.expiries += 1;
                "expiry"
            }
            81..=86 => {
                let relid = self.relid(rng);
                let _ = relid;
                let class = [rng.byte(); 16];
                let instance = [rng.byte(); 16];
                let r = if rng.below(2) == 0 {
                    self.host.offer_late(class, instance)
                } else {
                    self.next_late = self.next_late.wrapping_add(1);
                    self.host
                        .offer_probe_late(class, instance, "late")
                        .map(|id| id.0)
                };
                match r {
                    Ok(relid) => {
                        self.tally.offers_ok += 1;
                        totals.late_ok += 1;
                        assert!(self.host.offered_relids().contains(&relid));
                        assert!(!self.host.rescinded_relids().contains(&relid));
                    }
                    Err(_) => self.tally.offers_refused += 1,
                }
                "late offer"
            }
            87..=91 => {
                let relid = self.relid(rng);
                let live = self.host.offered_relids().contains(&relid);
                let was = self.host.rescinded_relids().contains(&relid);
                if self.host.rescind(relid).is_ok() {
                    self.tally.rescinds_ok += 1;
                    totals.rescinds_ok += 1;
                    assert!(live && !was);
                    assert!(!self.host.offered_relids().contains(&relid));
                    assert!(!self.host.channels().iter().any(|c| c.open.relid == relid));
                } else {
                    self.tally.rescinds_refused += 1;
                    assert!(!live || was || self.host.pending_len() >= MAX_PENDING_HOST_MESSAGES);
                }
                "rescind"
            }
            92..=93 => {
                let out = self.host.take_pending();
                let msgs = parse_all(&out);
                assert!(
                    msgs.iter()
                        .all(|m| matches!(m, HostMessage::Offer(_) | HostMessage::Rescind { .. }))
                );
                assert_eq!(self.host.pending_len(), 0);
                "take pending"
            }
            94..=96 => {
                // Garbage: random bytes, a truncated valid message, a valid header with an odd type.
                let mut m: Vec<u8> = match rng.below(3) {
                    0 => (0..rng.below(300)).map(|_| rng.byte()).collect(),
                    1 => {
                        let full = Open {
                            relid: 1,
                            open_id: 1,
                            ring_gpadl: 0xe0,
                            target_vcpu: 0,
                            downstream_offset: 1,
                            user_data: vec![],
                        }
                        .to_message();
                        full[..rng.below(full.len() as u64) as usize].to_vec()
                    }
                    _ => message::channel_message(
                        rng.u32(),
                        &(0..rng.below(64)).map(|_| rng.byte()).collect::<Vec<_>>(),
                    ),
                };
                // Never an UNLOAD here: it has its own operation.
                if message::message_kind(&m) == Some(message::kind::UNLOAD) {
                    m.clear();
                }
                let out = self.host.handle(&m);
                parse_all(&out);
                totals.garbage += 1;
                "garbage"
            }
            97 => {
                // Fill the table with small GPADLs of distinct handles: the count cap holds and refuses the rest.
                let relid = self.relid(rng);
                let base = 0x10_0000 + rng.below(1 << 16) as u32 * 512;
                let mut refused = 0;
                for i in 0..(MAX_GPADLS as u32 + 40) {
                    let msgs = gpadl_messages(relid, base + i, &[0x9000 + u64::from(i)]).unwrap();
                    let out = self.host.handle(&msgs[0]);
                    for m in parse_all(&out) {
                        if matches!(m, HostMessage::GpadlCreated(c) if c.status == GPADL_FAILED) {
                            refused += 1;
                        }
                    }
                }
                assert!(self.host.gpadl_count() <= MAX_GPADLS);
                if self.host.gpadl_count() == MAX_GPADLS {
                    totals.gpadl_cap_hits += 1;
                    assert!(refused > 0 || self.host.rescinded_relids().contains(&relid));
                }
                "fill small"
            }
            98 => {
                // Headers that declare 64 KiB each and never finish: the byte cap and the incomplete cap refuse.
                let relid = self.relid(rng);
                let base = 0x20_0000 + rng.below(1 << 16) as u32 * 512;
                let (before_refused, mut failed) =
                    (self.host.gpadl_stats().incomplete_refused, 0u64);
                for i in 0..(self.limits.max_incomplete.min(400) as u32 + 4) {
                    let out = self.host.handle(&message::gpadl_header(
                        relid,
                        base + i,
                        u16::MAX,
                        1,
                        &[0u8; 64],
                    ));
                    for m in parse_all(&out) {
                        if matches!(m, HostMessage::GpadlCreated(c) if c.status == GPADL_FAILED) {
                            failed += 1;
                        }
                    }
                    assert!(self.host.gpadl_bytes() <= MAX_GPADL_BYTES);
                }
                if failed > 0 {
                    if self.host.gpadl_stats().incomplete_refused > before_refused {
                        totals.incomplete_cap_hits += 1;
                    } else {
                        totals.byte_cap_hits += 1;
                    }
                }
                "fill big"
            }
            _ => {
                // A burst: unload then straight back to negotiating, with the old handles in use again.
                self.unload(totals);
                let out = self.host.handle(
                    &InitiateContact {
                        version: 5 << 16 | 3,
                        ..Default::default()
                    }
                    .to_message(),
                );
                parse_all(&out);
                "unload and renegotiate"
            }
        }
    }
}

#[test]
fn host_sessions_keep_every_cap_and_leak_nothing_over_an_unload() {
    let mut rng = Rng::new(0x4057_0001);
    let mut totals = Totals::default();
    for s in 0..100u32 {
        let mut session = Session::new(&mut rng);
        for step in 0..250u32 {
            let what = session.op(&mut rng, &mut totals);
            totals.ops += 1;
            session.check(&format!("session {s} step {step} ({what})"));
        }
        // End every session with an unload: whatever the state, it ends empty.
        session.unload(&mut totals);
        session.check(&format!("session {s} end"));
    }
    let t = &totals;
    assert!(t.ops >= 25_000, "{}", t.ops);
    assert!(
        t.created_ok > 300 && t.created_failed > 20,
        "created {} / {}",
        t.created_ok,
        t.created_failed
    );
    assert!(
        t.opens_ok > 100 && t.opens_refused > 500,
        "opens {} / {}",
        t.opens_ok,
        t.opens_refused
    );
    assert!(
        t.unloads > 100 && t.expiries > 50 && t.garbage > 400,
        "{} {} {}",
        t.unloads,
        t.expiries,
        t.garbage
    );
    assert!(
        t.gpadl_cap_hits > 3,
        "the GPADL count cap was reached {}",
        t.gpadl_cap_hits
    );
    assert!(
        t.incomplete_cap_hits + t.byte_cap_hits > 3,
        "{} {}",
        t.incomplete_cap_hits,
        t.byte_cap_hits
    );
    assert!(
        t.late_ok > 100 && t.rescinds_ok > 50 && t.versions_accepted > 50,
        "{} {} {}",
        t.late_ok,
        t.rescinds_ok,
        t.versions_accepted
    );
}
