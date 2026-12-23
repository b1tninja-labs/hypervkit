//! The host-shaped integration-component behaviours of `docs/ic-host-side-ghidra-2026-12-20.md` section 6, offline:
//! heartbeat (sequence 2, 4, 6; replies over 16 bytes refused; per-request timeouts 1, 2, 4, 8, 16 s; disconnect and
//! renegotiate on a non-timeout failure), time sync (5 s cadence, first sample SYNC, the 28-byte sample below message
//! version 4.0, the offered list), shutdown (version gate, constant reason and timeout, status mapping), the strict
//! receive path (`parse_packet_strict`, `split_packets`, one version per negotiation list), KVP (pools 0 and 3 pushed after
//! the negotiation, per-operation timeouts) and the first transaction id 1.
//!
//! Every behaviour here is **from decompile of the host binaries; no Windows guest has run**. Everything is under
//! `IcProfile::WindowsShaped` and, in the engine, behind `HostPolicy` switches that default to off; the Linux-profile
//! rows pin that nothing moved. Fixed seeds, no third-party dependencies, no wall clock.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::type_complexity
)]

use hypervkit_hv::ic::engine::{
    DisconnectReason, EngineConfig, EngineError, Event, GuestState, HostPolicy, IcEngine, KvpEvent,
    KvpOp, Service, ShutdownOutcome, TimeSyncEvent,
};
use hypervkit_hv::ic::timesync::{self, FixedClock, TimeSample};
use hypervkit_hv::ic::{
    HEADER_SIZE, HOST_MAX_MESSAGE_TYPE, IcError, IcHeader, IcProfile, IcVersion, IcVersions,
    heartbeat, kvp, negotiate, parse_packet, parse_packet_strict, shutdown, split_packets,
};

const WIN: IcProfile = IcProfile::WindowsShaped;
const LINUX: IcProfile = IcProfile::LinuxObserved;

fn v(major: u16, minor: u16) -> IcVersions {
    IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(major, minor),
    }
}

fn policy(f: impl FnOnce(&mut HostPolicy)) -> HostPolicy {
    let mut p = HostPolicy::OFF;
    f(&mut p);
    p
}

fn quiet(host_policy: HostPolicy) -> EngineConfig {
    EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        host_policy,
        ..EngineConfig::default()
    }
}

fn clock(reference: u64) -> FixedClock {
    FixedClock {
        host_utc: 134_000_000_000_000_000,
        reference_time: reference,
    }
}

fn sends(events: &[Event], service: Service) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Send { service: s, packet } if *s == service => Some(packet.clone()),
            _ => None,
        })
        .collect()
}

fn reply_to(request: &[u8], status: u32, payload: &[u8]) -> Vec<u8> {
    let (h, _) = parse_packet(request, None).unwrap();
    let r = h.reply(u16::try_from(payload.len()).unwrap(), status);
    let mut out = r.to_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn payload_of(packet: &[u8]) -> Vec<u8> {
    parse_packet(packet, None).unwrap().1.to_vec()
}

fn header_of(packet: &[u8]) -> IcHeader {
    parse_packet(packet, None).unwrap().0
}

fn hb_reply_with(request: &[u8], seq_delta: u64, len: usize) -> Vec<u8> {
    let seq = heartbeat::seq_for(WIN, &payload_of(request)).unwrap();
    let mut payload = vec![0u8; len];
    payload[..8].copy_from_slice(&(seq + seq_delta).to_le_bytes());
    reply_to(request, 0, &payload)
}

fn hb_reply(request: &[u8]) -> Vec<u8> {
    hb_reply_with(request, 1, 16)
}

// ---------------------------------------------------------------------------------------------------------------
// Heartbeat codec
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_host_sequence_is_2_4_6_and_never_zero() {
    let mut last = None;
    let mut seen = Vec::new();
    for _ in 0..5 {
        let s = heartbeat::next_seq(WIN, last);
        seen.push(s);
        last = Some(s);
    }
    assert_eq!(seen, [2, 4, 6, 8, 10]);
    assert_eq!(heartbeat::next_seq(WIN, Some(u64::MAX - 1)), 2);
    // The Linux sequence did not move.
    assert_eq!(heartbeat::next_seq(LINUX, None), 1);
    assert_eq!(heartbeat::next_seq(LINUX, Some(1)), 2);
}

#[test]
fn a_reply_over_16_bytes_is_refused_under_windows_and_accepted_under_linux() {
    let mut long = vec![0u8; 40];
    long[..8].copy_from_slice(&5u64.to_le_bytes());
    assert!(!heartbeat::is_valid_reply_for(WIN, 4, &long));
    assert!(heartbeat::is_valid_reply_for(LINUX, 4, &long));
    let mut exact = vec![0u8; 16];
    exact[..8].copy_from_slice(&5u64.to_le_bytes());
    assert!(heartbeat::is_valid_reply_for(WIN, 4, &exact));
    assert!(!heartbeat::is_valid_reply_for(WIN, 5, &exact));
    exact.push(0);
    assert!(!heartbeat::is_valid_reply_for(WIN, 4, &exact), "17 bytes");
}

#[test]
fn the_reply_state_maps_0_1_2_to_1_2_3_and_anything_else_to_1() {
    for (raw, want) in [(0u32, 1u32), (1, 2), (2, 3), (3, 1), (4, 1), (u32::MAX, 1)] {
        let mut p = vec![0u8; 16];
        p[8..12].copy_from_slice(&raw.to_le_bytes());
        assert_eq!(heartbeat::reply_state(&p), Ok(want), "state {raw}");
    }
    assert_eq!(heartbeat::reply_state(&[0; 11]), Err(IcError::Truncated));
}

#[test]
fn the_timeout_policy_is_1_2_4_8_16_seconds_and_cannot_overflow() {
    let t: Vec<u64> = (0..5).map(heartbeat::timeout_ms).collect();
    assert_eq!(t, [1_000, 2_000, 4_000, 8_000, 16_000]);
    assert_eq!(heartbeat::timeout_ms(u32::MAX), 1_000 << 20);
    assert_eq!(
        heartbeat::HOST_OFFERED_MESSAGE_VERSIONS,
        [IcVersion::new(3, 0), IcVersion::new(3, 1)]
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Heartbeat engine
// ---------------------------------------------------------------------------------------------------------------

fn hb_engine(extra: impl FnOnce(&mut EngineConfig)) -> IcEngine {
    let mut cfg = EngineConfig {
        heartbeat_interval_ms: 2_000,
        heartbeat_miss_limit: 5,
        host_policy: policy(|p| p.heartbeat_backoff = true),
        ..quiet(HostPolicy::OFF)
    };
    extra(&mut cfg);
    let mut e = IcEngine::new(cfg);
    e.set_negotiated(Service::Heartbeat, v(3, 0));
    e
}

#[test]
fn five_timeouts_at_1_2_4_8_16_seconds_declare_unresponsive_and_one_reply_recovers() {
    let mut e = hb_engine(|_| {});
    let c = clock(1);
    let mut timeouts = Vec::new();
    let mut requests = Vec::new();
    let mut states = Vec::new();
    let mut at = 0u64;
    e.tick(at, &c);
    loop {
        for ev in e.drain_events() {
            match ev {
                Event::Send {
                    service: Service::Heartbeat,
                    packet,
                } => requests.push((at, packet)),
                Event::HeartbeatTimeout { timeout_ms, misses } => {
                    timeouts.push((timeout_ms, misses));
                }
                Event::GuestState(s) => states.push((at, s)),
                Event::Disconnect { .. } => panic!("a timeout must not disconnect"),
                _ => {}
            }
        }
        if !states.is_empty() {
            break;
        }
        at = e.next_deadline_ms().expect("a request is outstanding");
        e.tick(at, &c);
    }
    assert_eq!(
        timeouts,
        [(1_000, 1), (2_000, 2), (4_000, 3), (8_000, 4), (16_000, 5)]
    );
    assert_eq!(states, [(32_000, GuestState::Unresponsive)]);
    assert_eq!(e.heartbeat_missed(), 5);
    assert_eq!(e.stats().heartbeat_misses, 5);
    // A request goes out only after the previous one finished: at 0, 2, 4, 8, 16 s, and the sixth at 32 s.
    let at_times: Vec<u64> = requests.iter().map(|r| r.0).collect();
    assert_eq!(at_times, [0, 2_000, 4_000, 8_000, 16_000, 32_000]);
    let seqs: Vec<u64> = requests
        .iter()
        .map(|r| heartbeat::seq_for(WIN, &payload_of(&r.1)).unwrap())
        .collect();
    assert_eq!(seqs, [2, 4, 6, 8, 10, 12]);
    // The level stops at miss_limit - 1: the timeout never passes 16 s.
    assert_eq!(e.heartbeat_backoff(), 4);
    assert_eq!(e.heartbeat_timeout_ms(), 16_000);
    // One valid reply recovers, clears the misses and shrinks the level by one.
    e.on_packet(32_100, Service::Heartbeat, &hb_reply(&requests[5].1));
    assert_eq!(e.drain_events(), [Event::GuestState(GuestState::Recovered)]);
    assert_eq!(e.heartbeat_missed(), 0);
    assert_eq!(e.heartbeat_backoff(), 3);
    assert_eq!(e.heartbeat_timeout_ms(), 8_000);
}

#[test]
fn the_first_request_is_the_first_deadline_and_the_next_waits_for_the_reply() {
    let mut e = hb_engine(|_| {});
    let c = clock(1);
    assert_eq!(e.next_deadline_ms(), Some(0));
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat);
    assert_eq!(req.len(), 1);
    // Outstanding: the deadline is the timeout, not the interval.
    assert_eq!(e.next_deadline_ms(), Some(1_000));
    // At the interval (2 s) nothing is sent while the request is outstanding... it already timed out at 1 s, so the tick at
    // 2 s sends the next one: show the in-flight case with a longer back-off instead.
    e.on_packet(500, Service::Heartbeat, &hb_reply(&req[0]));
    assert_eq!(
        e.drain_events(),
        [Event::GuestState(GuestState::Responsive)]
    );
    assert_eq!(e.next_deadline_ms(), Some(2_000));
    e.tick(1_999, &c);
    assert!(e.drain_events().is_empty());
    e.tick(2_000, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
}

#[test]
fn a_request_still_in_flight_at_the_interval_blocks_the_next_one() {
    let mut e = hb_engine(|_| {});
    let c = clock(1);
    // Raise the level to 2 (timeout 4 s): two timeouts.
    let mut at = 0;
    e.tick(at, &c);
    for _ in 0..3 {
        at = e.next_deadline_ms().unwrap();
        e.tick(at, &c);
    }
    assert_eq!(e.heartbeat_backoff(), 2);
    e.drain_events();
    // The third request is out at 4 s with a 4 s timeout; the interval (2 s) passes with it outstanding.
    assert_eq!(at, 4_000);
    e.tick(6_000, &c);
    assert!(sends(&e.drain_events(), Service::Heartbeat).is_empty());
    assert_eq!(e.heartbeat_missed(), 2);
}

#[test]
fn a_wrong_sequence_is_a_failure_but_not_a_disconnect() {
    let mut e = hb_engine(|_| {});
    let c = clock(1);
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat);
    e.on_packet(10, Service::Heartbeat, &hb_reply_with(&req[0], 5, 16));
    assert!(e.drain_events().is_empty(), "no disconnect, no event");
    assert_eq!(e.heartbeat_missed(), 1);
    assert_eq!(e.heartbeat_backoff(), 1);
    assert_eq!(e.stats().bad_replies, 1);
    assert_eq!(e.stats().disconnects, 0);
    assert!(e.negotiated(Service::Heartbeat).is_some());
}

#[test]
fn a_bad_status_an_oversized_reply_or_a_short_one_disconnects_and_renegotiates() {
    let c = clock(1);
    let cases: [(&str, Box<dyn Fn(&[u8]) -> Vec<u8>>, DisconnectReason); 4] = [
        (
            "status",
            Box::new(|r| {
                let mut p = vec![0u8; 16];
                p[..8].copy_from_slice(&3u64.to_le_bytes());
                reply_to(r, 0x8007_000d, &p)
            }),
            DisconnectReason::BadStatus(0x8007_000d),
        ),
        (
            "oversized",
            Box::new(|r| hb_reply_with(r, 1, 17)),
            DisconnectReason::OversizedReply,
        ),
        (
            "oversized 40",
            Box::new(|r| hb_reply_with(r, 1, 40)),
            DisconnectReason::OversizedReply,
        ),
        (
            "short",
            Box::new(|r| hb_reply_with(r, 1, 12)),
            DisconnectReason::BadReply,
        ),
    ];
    for (name, make, reason) in cases {
        let mut e = hb_engine(|_| {});
        e.tick(0, &c);
        let req = sends(&e.drain_events(), Service::Heartbeat);
        e.on_packet(10, Service::Heartbeat, &make(&req[0]));
        assert_eq!(
            e.drain_events(),
            [Event::Disconnect {
                service: Service::Heartbeat,
                reason
            }],
            "{name}"
        );
        assert_eq!(e.negotiated(Service::Heartbeat), None, "{name}");
        assert_eq!(e.stats().disconnects, 1, "{name}");
        // No request is sent until the caller negotiates again; the silence is counted (review 3 F24: a timeout of the
        // renegotiation is a miss) and a reply meanwhile is counted and dropped.
        e.tick(2_000, &c);
        assert!(
            e.drain_events()
                .iter()
                .all(|ev| matches!(ev, Event::HeartbeatTimeout { .. })),
            "{name}"
        );
        e.on_packet(2_001, Service::Heartbeat, &hb_reply(&req[0]));
        assert_eq!(e.stats().not_negotiated, 1, "{name}");
        // After the renegotiation the first request goes out at the next tick, at once.
        e.set_negotiated(Service::Heartbeat, v(3, 1));
        e.tick(2_002, &c);
        let again = sends(&e.drain_events(), Service::Heartbeat);
        assert_eq!(again.len(), 1, "{name}");
        assert_eq!(header_of(&again[0]).message, IcVersion::new(3, 1), "{name}");
    }
}

#[test]
fn an_unparseable_packet_with_a_request_waiting_disconnects_but_not_without_one() {
    let c = clock(1);
    let mut e = hb_engine(|_| {});
    e.on_packet(0, Service::Heartbeat, &[1, 2, 3]);
    assert!(e.drain_events().is_empty(), "nothing was waiting");
    e.tick(0, &c);
    e.drain_events();
    e.on_packet(5, Service::Heartbeat, &[1, 2, 3]);
    assert_eq!(
        e.drain_events(),
        [Event::Disconnect {
            service: Service::Heartbeat,
            reason: DisconnectReason::BadReply
        }]
    );
}

#[test]
fn the_policy_is_ignored_under_the_linux_profile_and_off_by_default() {
    let c = clock(1);
    // Linux profile with every switch on: behaves as before (40-byte request, sequence from 1, miss at the next tick).
    let mut e = IcEngine::new(EngineConfig {
        profile: LINUX,
        heartbeat_interval_ms: 2_000,
        host_policy: HostPolicy::HOST,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        ..EngineConfig::default()
    });
    assert_eq!(e.policy(), HostPolicy::OFF);
    e.set_negotiated(Service::Heartbeat, v(3, 0));
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat);
    let p = payload_of(&req[0]);
    assert_eq!(p.len(), 40);
    assert_eq!(heartbeat::seq_for(LINUX, &p), Ok(1));
    assert_eq!(header_of(&req[0]).transaction_id, 0);
    e.tick(1_000, &c);
    assert_eq!(
        e.heartbeat_missed(),
        0,
        "no timeout under the Linux profile"
    );
    e.tick(2_000, &c);
    assert_eq!(
        e.heartbeat_missed(),
        1,
        "a miss at the next tick, as before"
    );
    // The default config has every switch off, even for a Windows profile.
    assert_eq!(EngineConfig::default().host_policy, HostPolicy::OFF);
    let w = IcEngine::new(EngineConfig::default());
    assert_eq!(w.policy(), HostPolicy::OFF);
    assert_eq!(w.heartbeat_backoff(), 0);
}

#[test]
fn the_windows_host_preset_has_the_host_cadences() {
    let cfg = EngineConfig::windows_host();
    assert_eq!(cfg.profile, WIN);
    assert_eq!(cfg.heartbeat_interval_ms, 2_000);
    assert_eq!(cfg.heartbeat_miss_limit, 5);
    assert_eq!(cfg.timesync_interval_ms, 5_000);
    assert_eq!(cfg.host_policy, HostPolicy::HOST);
}

// ---------------------------------------------------------------------------------------------------------------
// Transaction ids
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_first_transaction_id_is_1_under_the_policy_and_0_otherwise() {
    let c = clock(1);
    for (on, first) in [(true, 1u8), (false, 0u8)] {
        let mut e = IcEngine::new(EngineConfig {
            heartbeat_interval_ms: 2_000,
            host_policy: policy(|p| p.txn_from_one = on),
            timesync_interval_ms: 0,
            kvp_harvest_interval_ms: 0,
            ..EngineConfig::default()
        });
        e.set_negotiated(Service::Heartbeat, v(3, 0));
        e.tick(0, &c);
        let req = sends(&e.drain_events(), Service::Heartbeat);
        assert_eq!(header_of(&req[0]).transaction_id, first, "policy {on}");
        e.on_packet(1, Service::Heartbeat, &hb_reply(&req[0]));
        e.tick(2_000, &c);
        let req = sends(&e.drain_events(), Service::Heartbeat);
        assert_eq!(header_of(&req[0]).transaction_id, first + 1);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Time sync
// ---------------------------------------------------------------------------------------------------------------

fn ts_engine(message: (u16, u16), p: HostPolicy, interval: u64) -> IcEngine {
    let mut e = IcEngine::new(EngineConfig {
        timesync_interval_ms: interval,
        host_policy: p,
        heartbeat_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        ..EngineConfig::default()
    });
    e.set_negotiated(Service::TimeSync, v(message.0, message.1));
    e
}

fn sample_flags(packet: &[u8]) -> u8 {
    let p = payload_of(packet);
    if p.len() == timesync::BELOW4_PAYLOAD_SIZE {
        p[24]
    } else {
        p[16]
    }
}

#[test]
fn the_host_offers_1_3_4_and_samples_every_5_seconds() {
    assert_eq!(
        timesync::HOST_OFFERED_MESSAGE_VERSIONS,
        [
            IcVersion::new(1, 0),
            IcVersion::new(3, 0),
            IcVersion::new(4, 0)
        ]
    );
    assert_eq!(timesync::HOST_INTERVAL_MS, 5_000);
    // The guest-shaped list is untouched; the Linux list too.
    assert_eq!(
        timesync::offered_message_versions(WIN),
        [IcVersion::new(4, 0)]
    );
    assert_eq!(
        timesync::offered_message_versions(LINUX),
        [IcVersion::new(3, 0), IcVersion::new(4, 0)]
    );
    // A guest that lists 4.0 only still matches the host list, and the pick is the last common entry.
    assert_eq!(
        negotiate::pick(
            &timesync::HOST_OFFERED_MESSAGE_VERSIONS,
            &[IcVersion::new(4, 0)]
        ),
        Some(IcVersion::new(4, 0))
    );
    assert_eq!(
        negotiate::pick(
            &timesync::HOST_OFFERED_MESSAGE_VERSIONS,
            &[IcVersion::new(1, 0), IcVersion::new(3, 0)]
        ),
        Some(IcVersion::new(3, 0))
    );
}

#[test]
fn the_first_sample_syncs_then_every_5_seconds_a_sample() {
    let mut e = ts_engine(
        (4, 0),
        policy(|p| p.timesync_first_sample_syncs = true),
        timesync::HOST_INTERVAL_MS,
    );
    let mut flags = Vec::new();
    for (i, at) in [0u64, 4_999, 5_000, 10_000].into_iter().enumerate() {
        e.tick(at, &clock(10 + i as u64));
        for p in sends(&e.drain_events(), Service::TimeSync) {
            flags.push((at, sample_flags(&p)));
        }
    }
    assert_eq!(
        flags,
        [
            (0, timesync::FLAG_SYNC),
            (5_000, timesync::FLAG_SAMPLE),
            (10_000, timesync::FLAG_SAMPLE)
        ]
    );
}

#[test]
fn a_skipped_first_sample_keeps_the_sync_for_the_next_one_and_a_renegotiation_syncs_again() {
    let mut e = ts_engine(
        (4, 0),
        policy(|p| p.timesync_first_sample_syncs = true),
        1_000,
    );
    // The guest's counter is below the sample's reference time: the sample is skipped, SYNC is not spent.
    e.set_guest_reference_time(Some(5));
    e.tick(0, &clock(10));
    assert_eq!(
        e.drain_events(),
        [Event::TimeSync(TimeSyncEvent::Skipped(
            hypervkit_hv::ic::engine::SkipReason::ReferenceNotBelowGuest
        ))]
    );
    e.set_guest_reference_time(None);
    e.tick(1_000, &clock(11));
    let sent = sends(&e.drain_events(), Service::TimeSync);
    assert_eq!(sample_flags(&sent[0]), timesync::FLAG_SYNC);
    e.tick(2_000, &clock(12));
    let sent = sends(&e.drain_events(), Service::TimeSync);
    assert_eq!(sample_flags(&sent[0]), timesync::FLAG_SAMPLE);
    // The host disconnects and reconnects: the next sample is a sync again.
    e.set_negotiated(Service::TimeSync, v(4, 0));
    e.tick(3_000, &clock(13));
    let sent = sends(&e.drain_events(), Service::TimeSync);
    assert_eq!(sample_flags(&sent[0]), timesync::FLAG_SYNC);
}

#[test]
fn without_the_switch_the_samples_are_as_they_were() {
    let mut e = ts_engine((4, 0), HostPolicy::OFF, 1_000);
    e.tick(0, &clock(10));
    let sent = sends(&e.drain_events(), Service::TimeSync);
    assert_eq!(sample_flags(&sent[0]), timesync::FLAG_SAMPLE);
    assert_eq!(payload_of(&sent[0]).len(), timesync::WINDOWS_PAYLOAD_SIZE);
}

#[test]
fn the_28_byte_sample_has_the_host_layout() {
    let s = TimeSample {
        parent_time: 0x0102_0304_0506_0708,
        reference_time: 0x1112_1314_1516_1718,
        flags: timesync::FLAG_SYNC,
        leap: 9,
        stratum: 9,
    };
    let p = s.to_payload_below4(0x2122_2324_2526_2728).unwrap();
    assert_eq!(p.len(), 28);
    assert_eq!(p[0..8], 0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(p[8..16], 0x1112_1314_1516_1718u64.to_le_bytes());
    assert_eq!(p[16..24], 0x2122_2324_2526_2728u64.to_le_bytes());
    assert_eq!(p[24], 1);
    assert_eq!(p[25..], [0, 0, 0]);
    let (back, rt) = TimeSample::from_payload_below4(&p).unwrap();
    assert_eq!(
        (back.parent_time, back.reference_time, back.flags),
        (s.parent_time, s.reference_time, 1)
    );
    assert_eq!(rt, 0x2122_2324_2526_2728);
    // Flags 0 (probe), 1 and 2 are the host's; 3 is not.
    for f in 0..=2u8 {
        assert!(TimeSample { flags: f, ..s }.to_payload_below4(0).is_ok());
    }
    assert_eq!(
        TimeSample { flags: 3, ..s }.to_payload_below4(0),
        Err(IcError::Invalid)
    );
    let mut bad = p;
    bad[24] = 3;
    assert_eq!(TimeSample::from_payload_below4(&bad), Err(IcError::Invalid));
    assert_eq!(
        TimeSample::from_payload_below4(&p[..27]),
        Err(IcError::Truncated)
    );
    assert_eq!(
        TimeSample::from_payload_below4(&[p.to_vec(), vec![0]].concat()),
        Err(IcError::SizeMismatch)
    );
}

#[test]
fn below_4_0_the_engine_sends_28_bytes_and_at_4_0_24() {
    for (message, len) in [((1, 0), 28usize), ((3, 0), 28), ((4, 0), 24), ((4, 1), 24)] {
        let mut e = ts_engine(message, policy(|p| p.timesync_below4_samples = true), 1_000);
        e.tick(0, &clock(10));
        let sent = sends(&e.drain_events(), Service::TimeSync);
        assert_eq!(sent.len(), 1, "message {message:?}");
        let h = header_of(&sent[0]);
        assert_eq!(h.message, IcVersion::new(message.0, message.1));
        assert_eq!(payload_of(&sent[0]).len(), len, "message {message:?}");
        // A reply of the same size is acknowledged; a 24-byte reply to a 28-byte request is not.
        let echo = reply_to(&sent[0], 0, &payload_of(&sent[0]));
        e.on_packet(1, Service::TimeSync, &echo);
        assert_eq!(
            e.drain_events(),
            [Event::TimeSync(TimeSyncEvent::Acknowledged)],
            "message {message:?}"
        );
    }
    let mut e = ts_engine((3, 0), policy(|p| p.timesync_below4_samples = true), 1_000);
    e.tick(0, &clock(10));
    let sent = sends(&e.drain_events(), Service::TimeSync);
    e.on_packet(1, Service::TimeSync, &reply_to(&sent[0], 0, &[0u8; 24]));
    assert!(e.drain_events().is_empty());
    assert_eq!(e.stats().bad_replies, 1);
    // Without the switch a version below 4.0 is a build fault, as it was.
    let mut e = ts_engine((3, 0), HostPolicy::OFF, 1_000);
    e.tick(0, &clock(10));
    assert_eq!(
        e.drain_events(),
        [Event::Fault {
            service: Service::TimeSync,
            error: IcError::VersionMismatch
        }]
    );
    // The Linux profile's 22-byte sample is untouched.
    assert_eq!(TimeSample::LEGACY.to_payload().len(), 22);
    assert_eq!(
        TimeSample::LEGACY.to_packet_host(LINUX, &v(3, 0), 1),
        TimeSample::LEGACY.to_packet_for(LINUX, &v(3, 0), 1)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------------------------------------------

fn sd_engine(message: (u16, u16), on: bool) -> IcEngine {
    let mut e = IcEngine::new(quiet(policy(|p| p.shutdown_host_shape = on)));
    e.set_negotiated(Service::Shutdown, v(message.0, message.1));
    e
}

#[test]
fn the_version_gate_is_3_1_for_restart_and_3_2_for_hibernate() {
    let gate = |flags: u32, ver: IcVersion| shutdown::version_gate_status(flags, ver);
    let n = Some(0x8007_0032);
    assert_eq!(gate(shutdown::FLAG_RESTART, IcVersion::new(3, 0)), n);
    assert_eq!(gate(shutdown::FLAG_RESTART, IcVersion::new(1, 0)), n);
    assert_eq!(gate(shutdown::FLAG_RESTART, IcVersion::new(3, 1)), None);
    assert_eq!(gate(shutdown::FLAG_RESTART, IcVersion::new(3, 2)), None);
    assert_eq!(gate(shutdown::FLAG_HIBERNATE, IcVersion::new(3, 1)), n);
    assert_eq!(gate(shutdown::FLAG_HIBERNATE, IcVersion::new(3, 2)), None);
    assert_eq!(gate(shutdown::FLAG_HIBERNATE, IcVersion::new(4, 0)), None);
    assert_eq!(gate(shutdown::FLAG_FORCE, IcVersion::new(1, 0)), None);
    assert_eq!(gate(0, IcVersion::new(1, 0)), None);
    assert_eq!(
        gate(
            shutdown::FLAG_RESTART | shutdown::FLAG_HIBERNATE,
            IcVersion::new(3, 1)
        ),
        n
    );
}

#[test]
fn the_host_default_request_has_the_constant_reason_and_timeout() {
    let r = shutdown::ShutdownRequest::host_default("bye", shutdown::FLAG_FORCE);
    assert_eq!(
        (r.reason_code, r.timeout_seconds, r.flags),
        (0x8000_0000, 0, 1)
    );
    let p = r.to_payload_for(WIN).unwrap();
    assert_eq!(p[0..4], 0x8000_0000u32.to_le_bytes());
    assert_eq!(p[4..8], [0; 4]);
    assert_eq!(p.len(), shutdown::PAYLOAD_SIZE);
}

#[test]
fn a_gated_request_is_refused_below_the_version_and_linux_is_not_gated() {
    let restart = shutdown::ShutdownRequest::host_default("x", shutdown::FLAG_RESTART);
    assert_eq!(
        restart.to_packet_gated(WIN, Some(&v(3, 0)), 1),
        Err(IcError::Unsupported)
    );
    assert!(restart.to_packet_gated(WIN, Some(&v(3, 1)), 1).is_ok());
    assert_eq!(
        restart.to_packet_gated(WIN, None, 1),
        Err(IcError::VersionMismatch)
    );
    assert_eq!(
        restart.to_packet_gated(LINUX, Some(&v(3, 0)), 1),
        restart.to_packet_for(LINUX, Some(&v(3, 0)), 1)
    );
    assert!(IcError::Unsupported.to_string().contains("version"));
}

#[test]
fn the_engine_gates_overwrites_reason_and_timeout_and_maps_the_status() {
    // Restart below 3.1: nothing sent, no outcome, and the caller may try again.
    let mut e = sd_engine((3, 0), true);
    let restart = shutdown::ShutdownRequest {
        reason_code: 7,
        timeout_seconds: 30,
        flags: shutdown::FLAG_RESTART,
        message: "r".into(),
    };
    assert_eq!(
        e.request_shutdown(0, &restart),
        Err(EngineError::Codec(IcError::Unsupported))
    );
    assert!(e.drain_events().is_empty());
    assert_eq!(e.shutdown_outcome(), None);
    let force = shutdown::ShutdownRequest {
        flags: shutdown::FLAG_FORCE,
        ..restart.clone()
    };
    e.request_shutdown(1, &force).unwrap();
    let sent = sends(&e.drain_events(), Service::Shutdown);
    let got = shutdown::ShutdownRequest::from_payload_for(WIN, &payload_of(&sent[0])).unwrap();
    assert_eq!((got.reason_code, got.timeout_seconds), (0x8000_0000, 0));
    // Replies: 0 accepted, a positive status becomes 0x80004005, a negative one passes through.
    for (status, want) in [
        (0u32, ShutdownOutcome::Accepted),
        (5, ShutdownOutcome::Refused(0x8000_4005)),
        (0x0000_ffff, ShutdownOutcome::Refused(0x8000_4005)),
        (0x8007_0005, ShutdownOutcome::Refused(0x8007_0005)),
        (0x8000_4005, ShutdownOutcome::Refused(0x8000_4005)),
    ] {
        let mut e = sd_engine((3, 2), true);
        e.request_shutdown(0, &force).unwrap();
        let sent = sends(&e.drain_events(), Service::Shutdown);
        e.on_packet(1, Service::Shutdown, &reply_to(&sent[0], status, &[]));
        assert_eq!(e.shutdown_outcome(), Some(want), "status {status:#x}");
    }
    // Hibernate needs 3.2.
    let hib = shutdown::ShutdownRequest {
        flags: shutdown::FLAG_HIBERNATE,
        ..force.clone()
    };
    assert_eq!(
        sd_engine((3, 1), true).request_shutdown(0, &hib),
        Err(EngineError::Codec(IcError::Unsupported))
    );
    assert_eq!(sd_engine((3, 2), true).request_shutdown(0, &hib), Ok(()));
    // The switch off: the request is as the caller wrote it, no gate, the raw status.
    let mut e = sd_engine((3, 0), false);
    e.request_shutdown(0, &restart).unwrap();
    let sent = sends(&e.drain_events(), Service::Shutdown);
    let got = shutdown::ShutdownRequest::from_payload_for(WIN, &payload_of(&sent[0])).unwrap();
    assert_eq!(
        (got.reason_code, got.timeout_seconds, got.flags),
        (7, 30, 2)
    );
    e.on_packet(1, Service::Shutdown, &reply_to(&sent[0], 5, &[]));
    assert_eq!(e.shutdown_outcome(), Some(ShutdownOutcome::Refused(5)));
}

#[test]
fn the_reply_status_mapping_is_total() {
    assert_eq!(shutdown::host_reply_status(0), 0);
    assert_eq!(shutdown::host_reply_status(1), 0x8000_4005);
    assert_eq!(shutdown::host_reply_status(0x7fff_ffff), 0x8000_4005);
    assert_eq!(shutdown::host_reply_status(0x8000_0000), 0x8000_0000);
    assert_eq!(shutdown::host_reply_status(u32::MAX), u32::MAX);
}

// ---------------------------------------------------------------------------------------------------------------
// Strict receive
// ---------------------------------------------------------------------------------------------------------------

fn hb_packet(flags: u8, msg_type: u16, frame: IcVersion, message: IcVersion) -> Vec<u8> {
    let mut h = IcHeader::request(msg_type, 16, 1);
    h.flags = flags;
    h.frame = frame;
    h.message = message;
    let mut out = h.to_bytes().to_vec();
    out.extend_from_slice(&[0; 16]);
    out
}

#[test]
fn strict_parsing_refuses_flags_outside_1_to_5_types_above_8_and_zero_versions() {
    let agreed = v(3, 0);
    let ok = |f: u8, t: u16, a: IcVersion, b: IcVersion| {
        parse_packet_strict(&hb_packet(f, t, a, b), Some(&agreed)).map(|(h, p)| (h, p.len()))
    };
    let (f30, m30) = (agreed.frame, agreed.message);
    for flags in 1..=5u8 {
        assert!(ok(flags, 1, f30, m30).is_ok(), "flags {flags}");
    }
    for flags in [0u8, 6, 7, 0x80, 0xff] {
        assert_eq!(
            ok(flags, 1, f30, m30),
            Err(IcError::Invalid),
            "flags {flags}"
        );
        // The lenient parser takes every one of them.
        assert!(parse_packet(&hb_packet(flags, 1, f30, m30), Some(&agreed)).is_ok());
    }
    for t in 0..=HOST_MAX_MESSAGE_TYPE {
        let r = ok(5, t, f30, m30);
        // Type 0 with the agreed (non-zero) versions is not checked here; every type up to 8 passes.
        assert!(r.is_ok(), "type {t}");
    }
    for t in [9u16, 10, 0x100, u16::MAX] {
        assert_eq!(ok(5, t, f30, m30), Err(IcError::Invalid), "type {t}");
    }
    // Zero versions on a non-negotiate message: strict refuses, lenient takes.
    let z = IcVersion::new(0, 0);
    assert_eq!(ok(5, 1, z, z), Err(IcError::VersionMismatch));
    assert!(parse_packet(&hb_packet(5, 1, z, z), Some(&agreed)).is_ok());
    // One of the two zero is a mismatch in both parsers.
    assert_eq!(ok(5, 1, z, m30), Err(IcError::VersionMismatch));
    // Zero versions on a negotiation message are fine, and without a negotiated pair nothing is compared.
    assert!(ok(5, 0, z, z).is_ok());
    assert!(parse_packet_strict(&hb_packet(5, 1, z, z), None).is_ok());
    // The size checks of the lenient parser still apply.
    let mut long = hb_packet(5, 1, f30, m30);
    long.push(0);
    assert_eq!(
        parse_packet_strict(&long, Some(&agreed)),
        Err(IcError::SizeMismatch)
    );
}

#[test]
fn a_negotiation_reply_with_more_than_one_version_per_list_is_refused() {
    let one = |a: &[IcVersion], b: &[IcVersion]| negotiate::build(a, b).unwrap();
    let (a, b, c) = (
        IcVersion::new(1, 0),
        IcVersion::new(3, 0),
        IcVersion::new(4, 0),
    );
    assert!(negotiate::parse_reply_strict(&one(&[b], &[c])).is_ok());
    assert_eq!(
        negotiate::parse_reply_strict(&one(&[a, b], &[c])),
        Err(IcError::Invalid)
    );
    assert_eq!(
        negotiate::parse_reply_strict(&one(&[b], &[b, c])),
        Err(IcError::Invalid)
    );
    // The lenient parser takes both; the failure reply is still NoCommonVersion.
    assert!(negotiate::parse_reply(&one(&[a, b], &[b, c])).is_ok());
    assert_eq!(
        negotiate::parse_reply_strict(&negotiate::failure_reply_payload()),
        Err(IcError::NoCommonVersion)
    );
}

#[test]
fn split_packets_walks_several_messages_and_treats_the_tail_as_the_host_does() {
    let a = hb_packet(5, 1, IcVersion::new(3, 0), IcVersion::new(3, 0));
    let b = hb_packet(5, 2, IcVersion::new(3, 0), IcVersion::new(4, 0));
    let mut two = a.clone();
    two.extend_from_slice(&b);
    assert_eq!(split_packets(&two).collect::<Vec<_>>(), [&a[..], &b[..]]);
    assert_eq!(split_packets(&a).collect::<Vec<_>>(), [&a[..]]);
    assert_eq!(split_packets(&[]).count(), 0);
    // Zero padding shorter than a header is dropped; non-zero tail bytes are yielded once for the caller to refuse.
    let mut padded = a.clone();
    padded.extend_from_slice(&[0; 7]);
    assert_eq!(split_packets(&padded).collect::<Vec<_>>(), [&a[..]]);
    let mut dirty = a.clone();
    dirty.extend_from_slice(&[0, 0, 1]);
    assert_eq!(
        split_packets(&dirty).collect::<Vec<_>>(),
        [&a[..], &[0u8, 0, 1][..]]
    );
    // A second message whose declared size runs past the end is yielded whole, once, and ends the walk.
    let mut cut = a.clone();
    cut.extend_from_slice(&b[..b.len() - 1]);
    assert_eq!(
        split_packets(&cut).collect::<Vec<_>>(),
        [&a[..], &b[..b.len() - 1]]
    );
    // A tail of a full header's size that is all zero is a message (flags 0): yielded, and strict parsing refuses it.
    let mut zeros = a.clone();
    zeros.extend_from_slice(&[0; HEADER_SIZE]);
    let parts: Vec<_> = split_packets(&zeros).collect();
    assert_eq!(parts.len(), 2);
    assert!(parse_packet_strict(parts[1], None).is_err());
}

fn kvp_engine(p: HostPolicy, max_pending: usize) -> IcEngine {
    let mut e = IcEngine::new(EngineConfig {
        max_pending_kvp: max_pending,
        ..quiet(p)
    });
    e.set_negotiated(Service::Kvp, v(4, 0));
    e
}

#[test]
fn two_replies_in_one_read_are_both_delivered_only_under_the_strict_switch() {
    let key = kvp::utf16z("k");
    let val = kvp::utf16z("v");
    for strict in [true, false] {
        let mut e = kvp_engine(policy(|p| p.strict_receive = strict), 16);
        e.kvp_set(0, 0, kvp::TYPE_STRING, &key, &val).unwrap();
        e.kvp_set(0, 3, kvp::TYPE_STRING, &key, &val).unwrap();
        let reqs = sends(&e.drain_events(), Service::Kvp);
        assert_eq!(reqs.len(), 2);
        let mut both = reply_to(&reqs[0], 0, &payload_of(&reqs[0]));
        both.extend_from_slice(&reply_to(&reqs[1], 0, &payload_of(&reqs[1])));
        // The ring pads the read: trailing zeros shorter than a header are not a message.
        both.extend_from_slice(&[0; 4]);
        e.on_packet(1, Service::Kvp, &both);
        let answered = e
            .drain_events()
            .into_iter()
            .filter(|ev| matches!(ev, Event::Kvp(KvpEvent::SetAnswered { .. })))
            .count();
        if strict {
            assert_eq!(answered, 2);
            assert_eq!(e.stats().bad_packets, 0);
            assert_eq!(e.pending_kvp(), 0);
        } else {
            assert_eq!(answered, 0, "the lenient engine refuses the whole read");
            assert_eq!(e.stats().bad_packets, 1);
            assert_eq!(e.pending_kvp(), 2);
        }
    }
}

#[test]
fn a_zero_version_reply_is_refused_strictly_and_taken_leniently() {
    let c = clock(1);
    for strict in [true, false] {
        let mut e = IcEngine::new(EngineConfig {
            heartbeat_interval_ms: 2_000,
            host_policy: policy(|p| p.strict_receive = strict),
            timesync_interval_ms: 0,
            kvp_harvest_interval_ms: 0,
            ..EngineConfig::default()
        });
        e.set_negotiated(Service::Heartbeat, v(3, 0));
        e.tick(0, &c);
        let req = sends(&e.drain_events(), Service::Heartbeat);
        let mut rep = hb_reply(&req[0]);
        rep[0..4].fill(0);
        rep[6..10].fill(0);
        e.on_packet(1, Service::Heartbeat, &rep);
        if strict {
            assert_eq!(e.stats().bad_packets, 1);
            assert_eq!(e.guest_state(), None);
        } else {
            assert_eq!(e.guest_state(), Some(GuestState::Responsive));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// KVP
// ---------------------------------------------------------------------------------------------------------------

fn kvp_sends(events: &[Event]) -> Vec<(kvp::Operation, u8, Vec<u8>)> {
    sends(events, Service::Kvp)
        .into_iter()
        .map(|p| {
            let pl = payload_of(&p);
            let (op, pool) = kvp::read_request_header(&pl).unwrap();
            (op, pool, p)
        })
        .collect()
}

#[test]
fn pools_0_then_3_are_pushed_after_the_negotiation_and_no_harvest_runs() {
    let mut e = IcEngine::new(EngineConfig {
        kvp_harvest_interval_ms: 1_000,
        host_policy: policy(|p| p.kvp_push = true),
        ..quiet(HostPolicy::OFF)
    });
    let s = |k: &str| kvp::utf16z(k);
    e.stage_host_item(3, kvp::TYPE_STRING, &s("b3"), &s("v"))
        .unwrap();
    e.stage_host_item(0, kvp::TYPE_STRING, &s("a0"), &s("v"))
        .unwrap();
    e.stage_host_item(0, kvp::TYPE_DWORD, &s("c0"), &[1, 0, 0, 0])
        .unwrap();
    assert_eq!(
        e.stage_host_item(1, kvp::TYPE_STRING, &s("x"), &s("v")),
        Err(EngineError::PoolNotSettable)
    );
    assert!(matches!(
        e.stage_host_item(0, kvp::TYPE_STRING, &[], &s("v")),
        Err(EngineError::Codec(_))
    ));
    // Nothing is sent before the negotiation.
    e.tick(0, &clock(1));
    assert!(e.drain_events().is_empty());
    e.set_negotiated(Service::Kvp, v(4, 0));
    assert_eq!(e.next_deadline_ms(), Some(0), "the push is due at once");
    e.tick(0, &clock(1));
    let sent = kvp_sends(&e.drain_events());
    let order: Vec<(kvp::Operation, u8)> = sent.iter().map(|s| (s.0, s.1)).collect();
    assert_eq!(
        order,
        [
            (kvp::Operation::Set, 0),
            (kvp::Operation::Set, 0),
            (kvp::Operation::Set, 3)
        ]
    );
    // No timer harvest, however long it runs; answers fill the host store.
    for (_, _, packet) in &sent {
        e.on_packet(5, Service::Kvp, &reply_to(packet, 0, &payload_of(packet)));
    }
    e.drain_events();
    assert_eq!(e.host_store().len(0), 2);
    assert_eq!(e.host_store().len(3), 1);
    for at in [1_000u64, 10_000, 100_000] {
        e.tick(at, &clock(at));
        assert!(e.drain_events().is_empty(), "no harvest at {at}");
    }
    assert_eq!(e.next_deadline_ms(), None);
    // The harvest is on demand.
    assert_eq!(e.request_harvest(200_000), Ok(true));
    let sent = kvp_sends(&e.drain_events());
    assert_eq!((sent[0].0, sent[0].1), (kvp::Operation::Enumerate, 0));
    assert_eq!(e.request_harvest(200_001), Ok(false), "one at a time");
}

#[test]
fn a_push_waits_for_the_in_flight_cap_and_a_renegotiation_pushes_again() {
    let mut e = IcEngine::new(EngineConfig {
        max_pending_kvp: 2,
        host_policy: policy(|p| p.kvp_push = true),
        ..quiet(HostPolicy::OFF)
    });
    for i in 0..5 {
        e.stage_host_item(
            0,
            kvp::TYPE_STRING,
            &kvp::utf16z(&format!("k{i}")),
            &kvp::utf16z("v"),
        )
        .unwrap();
    }
    e.set_negotiated(Service::Kvp, v(4, 0));
    let c = clock(1);
    e.tick(0, &c);
    let first = kvp_sends(&e.drain_events());
    assert_eq!(first.len(), 2, "the cap");
    e.tick(1, &c);
    assert!(e.drain_events().is_empty(), "still capped");
    e.on_packet(
        2,
        Service::Kvp,
        &reply_to(&first[0].2, 0, &payload_of(&first[0].2)),
    );
    e.on_packet(
        2,
        Service::Kvp,
        &reply_to(&first[1].2, 0, &payload_of(&first[1].2)),
    );
    e.drain_events();
    e.tick(3, &c);
    assert_eq!(kvp_sends(&e.drain_events()).len(), 2);
    // A new negotiation starts the push over from the staged list.
    e.set_negotiated(Service::Kvp, v(5, 0));
    e.tick(4, &c);
    assert_eq!(kvp_sends(&e.drain_events()).len(), 2);
}

#[test]
fn without_the_push_switch_the_timer_harvest_is_as_it_was_and_staged_items_are_kept_unsent() {
    let mut e = IcEngine::new(EngineConfig {
        kvp_harvest_interval_ms: 1_000,
        ..quiet(HostPolicy::OFF)
    });
    e.stage_host_item(0, kvp::TYPE_STRING, &kvp::utf16z("k"), &kvp::utf16z("v"))
        .unwrap();
    e.set_negotiated(Service::Kvp, v(4, 0));
    e.tick(0, &clock(1));
    let sent = kvp_sends(&e.drain_events());
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].1), (kvp::Operation::Enumerate, 0));
    assert_eq!(
        IcEngine::new(quiet(HostPolicy::OFF)).request_harvest(0),
        Err(EngineError::NotNegotiated)
    );
}

#[test]
fn the_operation_timeouts_are_750_and_2000_ms_under_the_switch() {
    let on = policy(|p| p.kvp_op_timeouts = true);
    let mut e = IcEngine::new(EngineConfig {
        kvp_reply_timeout_ms: 5_000,
        ..quiet(on)
    });
    assert_eq!(e.kvp_timeout_ms(KvpOp::Enumerate), 750);
    assert_eq!(e.kvp_timeout_ms(KvpOp::Set), 2_000);
    assert_eq!(e.kvp_timeout_ms(KvpOp::Delete), 2_000);
    e.set_negotiated(Service::Kvp, v(4, 0));
    let c = clock(1);
    // The first tick starts the (timer) harvest: an enumerate is pending from 0; the set goes out next to it.
    e.tick(0, &c);
    e.kvp_set(0, 0, kvp::TYPE_STRING, &kvp::utf16z("k"), &kvp::utf16z("v"))
        .unwrap();
    e.drain_events();
    assert_eq!(e.next_deadline_ms(), Some(750));
    e.tick(749, &c);
    assert!(e.drain_events().is_empty());
    e.tick(750, &c);
    assert!(matches!(
        e.drain_events()[..],
        [Event::Kvp(KvpEvent::HarvestAborted { .. })]
    ));
    assert_eq!(e.next_deadline_ms(), Some(2_000));
    e.tick(1_999, &c);
    assert!(e.drain_events().is_empty());
    e.tick(2_000, &c);
    assert_eq!(
        e.drain_events(),
        [Event::Kvp(KvpEvent::RequestTimedOut { pool: 0 })]
    );
    // Off: `kvp_reply_timeout_ms` for every operation (0 reads as 1).
    let off = IcEngine::new(EngineConfig {
        kvp_reply_timeout_ms: 5_000,
        ..quiet(HostPolicy::OFF)
    });
    assert_eq!(off.kvp_timeout_ms(KvpOp::Enumerate), 5_000);
    assert_eq!(off.kvp_timeout_ms(KvpOp::Set), 5_000);
    let zero = IcEngine::new(EngineConfig {
        kvp_reply_timeout_ms: 0,
        ..quiet(HostPolicy::OFF)
    });
    assert_eq!(zero.kvp_timeout_ms(KvpOp::Delete), 1);
    // The Linux profile ignores the switch.
    let linux = IcEngine::new(EngineConfig {
        profile: LINUX,
        kvp_reply_timeout_ms: 5_000,
        ..quiet(on)
    });
    assert_eq!(linux.kvp_timeout_ms(KvpOp::Enumerate), 5_000);
}

// ---------------------------------------------------------------------------------------------------------------
// Seeded fuzz
// ---------------------------------------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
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
}

/// A packet whose header fields are drawn from interesting values; the declared size matches the payload one time in four.
fn random_packet(rng: &mut Rng) -> Vec<u8> {
    let flags = [0u8, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xff][rng.below(10) as usize];
    let msg_type = [0u16, 1, 2, 3, 4, 5, 7, 8, 9, 0x100, u16::MAX][rng.below(11) as usize];
    let versions = [
        (0u16, 0u16),
        (3, 0),
        (3, 1),
        (1, 0),
        (0, 1),
        (u16::MAX, u16::MAX),
    ];
    let (fa, fb) = versions[rng.below(6) as usize];
    let (ma, mb) = versions[rng.below(6) as usize];
    let len = rng.below(40) as usize;
    let declared = if rng.below(4) == 0 {
        len as u16
    } else {
        rng.below(64) as u16
    };
    let mut out = Vec::with_capacity(HEADER_SIZE + len);
    out.extend_from_slice(&fa.to_le_bytes());
    out.extend_from_slice(&fb.to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&ma.to_le_bytes());
    out.extend_from_slice(&mb.to_le_bytes());
    out.extend_from_slice(&declared.to_le_bytes());
    out.extend_from_slice(&(rng.next() as u32).to_le_bytes());
    out.push(rng.next() as u8);
    out.push(flags);
    out.extend_from_slice(&[0, 0]);
    for _ in 0..len {
        out.push(rng.next() as u8);
    }
    // Sometimes cut the buffer, sometimes make it fully random.
    match rng.below(8) {
        0 => out.truncate(rng.below(out.len() as u64 + 1) as usize),
        1 => {
            let n = rng.below(60) as usize;
            out = (0..n).map(|_| rng.next() as u8).collect();
        }
        _ => {}
    }
    out
}

#[test]
fn strict_parsing_matches_an_independent_oracle_over_20000_seeded_buffers() {
    let mut rng = Rng(0x1c0f_fee5_eed5_0001);
    let agreed = v(3, 0);
    let (mut accepted, mut refused) = (0u32, 0u32);
    for i in 0..20_000 {
        let buf = random_packet(&mut rng);
        for negotiated in [None, Some(&agreed)] {
            let got = parse_packet_strict(&buf, negotiated);
            // The oracle, written from the documented rules and not from the implementation.
            let want_ok = buf.len() >= HEADER_SIZE && {
                let size = usize::from(u16::from_le_bytes([buf[10], buf[11]]));
                let flags = buf[17];
                let ty = u16::from_le_bytes([buf[4], buf[5]]);
                let frame = (
                    u16::from_le_bytes([buf[0], buf[1]]),
                    u16::from_le_bytes([buf[2], buf[3]]),
                );
                let msg = (
                    u16::from_le_bytes([buf[6], buf[7]]),
                    u16::from_le_bytes([buf[8], buf[9]]),
                );
                let zero = frame == (0, 0) && msg == (0, 0);
                let matches_pair = frame == (3, 0) && msg == (3, 0);
                buf.len() <= 0x3400
                    && size + HEADER_SIZE == buf.len()
                    && (1..=5).contains(&flags)
                    && ty <= 8
                    && (negotiated.is_none() || ty == 0 || matches_pair)
                    && !(negotiated.is_some() && ty != 0 && zero)
            };
            assert_eq!(got.is_ok(), want_ok, "case {i}: {buf:02x?}");
            if let Ok((h, p)) = got {
                accepted += 1;
                assert_eq!(p.len(), usize::from(h.payload_size));
                assert!((1..=5).contains(&h.flags) && h.msg_type <= 8);
            } else {
                refused += 1;
            }
        }
    }
    assert!(
        accepted > 200 && refused > 20_000,
        "{accepted} accepted, {refused} refused"
    );
}

#[test]
fn split_packets_loses_and_invents_nothing_over_20000_seeded_buffers() {
    let mut rng = Rng(0x5eed_0002_0000_0007);
    for i in 0..20_000 {
        let mut buf = Vec::new();
        for _ in 0..rng.below(4) {
            let mut p = random_packet(&mut rng);
            if rng.below(2) == 0 && p.len() >= HEADER_SIZE {
                // Make it a consistent message.
                let size = (p.len() - HEADER_SIZE) as u16;
                p[10..12].copy_from_slice(&size.to_le_bytes());
            }
            buf.extend_from_slice(&p);
        }
        let parts: Vec<&[u8]> = split_packets(&buf).collect();
        assert!(parts.len() <= buf.len() / HEADER_SIZE + 1, "case {i}");
        let joined: Vec<u8> = parts.concat();
        // The parts are a prefix of the buffer and what is missing is a zero tail shorter than a header.
        assert!(buf.starts_with(&joined), "case {i}");
        let rest = &buf[joined.len()..];
        assert!(
            rest.len() < HEADER_SIZE && rest.iter().all(|&b| b == 0),
            "case {i}: {rest:02x?}"
        );
        // Every part but the last is exactly one declared message.
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            assert!(part.len() >= HEADER_SIZE, "case {i}");
            let size = usize::from(u16::from_le_bytes([part[10], part[11]]));
            assert_eq!(part.len(), HEADER_SIZE + size, "case {i}");
        }
    }
}

#[test]
fn a_strict_engine_never_panics_on_20000_seeded_reads_and_every_read_is_counted() {
    let mut rng = Rng(0x00c0_ffee_0003_0001);
    let c = clock(1);
    let mut e = IcEngine::new(EngineConfig {
        heartbeat_interval_ms: 2_000,
        host_policy: HostPolicy::HOST,
        timesync_interval_ms: 5_000,
        ..EngineConfig::default()
    });
    for s in Service::ALL {
        e.set_negotiated(s, v(3, 0));
    }
    let mut now = 0u64;
    for i in 0..20_000u32 {
        now += rng.below(900);
        if rng.below(5) == 0 {
            e.tick(now, &c);
            e.drain_events();
        }
        if rng.below(50) == 0 {
            // A renegotiation from the host side.
            e.set_negotiated(
                Service::ALL[rng.below(4) as usize],
                v(3, rng.below(3) as u16),
            );
        }
        let mut buf = random_packet(&mut rng);
        if rng.below(3) == 0 {
            buf.extend_from_slice(&random_packet(&mut rng));
        }
        let service = Service::ALL[rng.below(4) as usize];
        let before = *e.stats();
        e.on_packet(now, service, &buf);
        let after = *e.stats();
        // Counters only grow, and the queue holds at most its cap.
        assert!(after.bad_packets >= before.bad_packets, "case {i}");
        assert!(after.disconnects >= before.disconnects, "case {i}");
        assert!(e.queued_events() <= e.config().max_events, "case {i}");
        e.drain_events();
    }
}
