//! Security review 3 (`docs/security-review-3-2026-12-20.md`), findings F23, F24 and F25 of the host-shaped integration engine.
//! Offline, no partition. A test that shows a finding is `#[ignore = "finding Fnn: ..."]` and fails when run with
//! `--ignored`; a test without the attribute pins what the code does today.
#![allow(clippy::too_many_lines)]

use hvworker_hv::ic::engine::{EngineConfig, Event, GuestState, HostPolicy, IcEngine, Service};
use hvworker_hv::ic::timesync::FixedClock;
use hvworker_hv::ic::{IcProfile, IcVersion, IcVersions, parse_packet};

fn v(major: u16, minor: u16) -> IcVersions {
    IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(major, minor),
    }
}

fn clock() -> FixedClock {
    FixedClock {
        host_utc: 134_000_000_000_000_000,
        reference_time: 1,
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

/// UTF-16LE, NUL terminated, as the KVP codec wants a key.
fn key(text: &str) -> Vec<u8> {
    let mut k: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    k.extend_from_slice(&[0, 0]);
    k
}

// F23: with more staged items than `max_pending_kvp` the push queue stays non-empty, and `next_deadline_ms` then answers
// `last_now` ("now") on every call until the guest answers or the 2 s timeout frees a slot. A caller that sleeps until
// the deadline wakes at once, again and again.
#[test]
#[ignore = "finding F23: a stuck KVP push queue makes next_deadline_ms answer now, so the monitor spins"]
fn a_stuck_kvp_push_queue_does_not_make_the_deadline_now() {
    let mut cfg = EngineConfig::windows_host();
    cfg.heartbeat_interval_ms = 0;
    cfg.timesync_interval_ms = 0;
    let mut e = IcEngine::new(cfg);
    for i in 0..40 {
        e.stage_host_item(0, 4, &key(&format!("k{i:02}")), &[1, 0, 0, 0])
            .unwrap();
    }
    e.set_negotiated(Service::Kvp, v(4, 0));
    let c = clock();
    e.tick(0, &c);
    let sent = sends(&e.drain_events(), Service::Kvp);
    assert_eq!(sent.len(), cfg.max_pending_kvp, "the in-flight cap");
    // The guest does not answer. Nothing can happen before the first request times out (2 000 ms).
    for now in [1u64, 10, 100, 1_000] {
        e.tick(now, &c);
        let deadline = e.next_deadline_ms().expect("a deadline");
        assert!(
            deadline > now,
            "at {now} ms the deadline is {deadline} ms: the caller would wake at once"
        );
    }
}

// F24: a malformed packet while a heartbeat request waits makes the engine forget the service (`Event::Disconnect`).
// If the guest then never negotiates again, nothing is scheduled and the guest is never reported unresponsive.
#[test]
#[ignore = "finding F24: after a heartbeat disconnect a silent guest is never reported unresponsive"]
fn a_guest_that_provokes_a_disconnect_and_goes_silent_is_still_declared_unresponsive() {
    let mut cfg = EngineConfig::windows_host();
    cfg.timesync_interval_ms = 0;
    let mut e = IcEngine::new(cfg);
    e.set_negotiated(Service::Heartbeat, v(3, 0));
    let c = clock();
    e.tick(0, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
    // One byte of garbage: the host would disconnect and negotiate again.
    e.on_packet(5, Service::Heartbeat, &[1, 2, 3]);
    assert!(
        e.drain_events()
            .iter()
            .any(|ev| matches!(ev, Event::Disconnect { .. })),
        "the disconnect"
    );
    // The guest never answers the new negotiation. An hour of ticks:
    let mut unresponsive = false;
    for s in 1..=3_600u64 {
        e.tick(s * 1_000, &c);
        unresponsive |= e
            .drain_events()
            .contains(&Event::GuestState(GuestState::Unresponsive));
    }
    assert!(
        unresponsive || e.guest_state() == Some(GuestState::Unresponsive),
        "an hour of silence and no unresponsive report; next deadline {:?}",
        e.next_deadline_ms()
    );
}

// F25: `HostPolicy::OFF` is documented as "the engine as it was before the policy existed", but the 16-byte reply limit and the
// sequence start of 2 are in the codec and follow the profile, not the policy. A Windows-shaped engine with every switch
// off now counts a 40-byte reply as bad. Pins today's behaviour (no ignore): the fix is a documentation one, or gating the
// codec on the policy.
#[test]
fn the_reply_limit_of_the_codec_applies_to_a_windows_engine_with_every_switch_off() {
    let mut e = IcEngine::new(EngineConfig {
        profile: IcProfile::WindowsShaped,
        heartbeat_interval_ms: 2_000,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        host_policy: HostPolicy::OFF,
        ..EngineConfig::default()
    });
    e.set_negotiated(Service::Heartbeat, v(3, 0));
    let c = clock();
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat);
    let (h, payload) = parse_packet(&req[0], None).unwrap();
    let seq = u64::from_le_bytes(payload[..8].try_into().unwrap());
    assert_eq!(
        seq, 2,
        "the first sequence is the host's 2 even with the policy off"
    );
    let mut reply_payload = vec![0u8; 40];
    reply_payload[..8].copy_from_slice(&(seq + 1).to_le_bytes());
    let mut reply = h.reply(40, 0).to_bytes().to_vec();
    reply.extend_from_slice(&reply_payload);
    e.on_packet(10, Service::Heartbeat, &reply);
    assert_eq!(e.stats().bad_replies, 1, "a 40-byte reply is refused");
    assert_eq!(e.guest_state(), None);
}
