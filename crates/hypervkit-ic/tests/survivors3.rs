//! Tests that kill the surviving mutants of `docs/mutation-audit-round3-2026-12-20.md` for the engine of
//! `hypervkit-hv`. Public API only. Line numbers are those of audit base `420ce88`.
#![allow(clippy::missing_panics_doc)]

use hypervkit_ic::engine::{
    AbortReason, EngineConfig, Event, IcEngine, KvpEvent, Service, ShutdownOutcome,
};
use hypervkit_ic::proto::timesync::FixedClock;
use hypervkit_ic::proto::{IcVersion, IcVersions, kvp, parse_packet, shutdown};

fn versions(major: u16) -> IcVersions {
    IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(major, 0),
    }
}

fn clock() -> FixedClock {
    FixedClock {
        host_utc: 134_000_000_000_000_000,
        reference_time: 1,
    }
}

fn all_negotiated(cfg: EngineConfig) -> IcEngine {
    let mut e = IcEngine::new(cfg);
    e.set_negotiated(Service::Heartbeat, versions(3));
    e.set_negotiated(Service::TimeSync, versions(4));
    e.set_negotiated(Service::Kvp, versions(4));
    e.set_negotiated(Service::Shutdown, versions(3));
    e
}

fn quiet() -> EngineConfig {
    EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        ..EngineConfig::default()
    }
}

fn shutdown_request() -> shutdown::ShutdownRequest {
    shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 30,
        flags: shutdown::FLAG_FORCE,
        message: "bye".to_owned(),
    }
}

fn reply_to(request: &[u8], status: u32, payload: &[u8]) -> Vec<u8> {
    let (h, _) = parse_packet(request, None).unwrap();
    let r = h.reply(u16::try_from(payload.len()).unwrap(), status);
    let mut out = r.to_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn kvp_sends(events: &[Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Send {
                service: Service::Kvp,
                packet,
            } => Some(packet.clone()),
            _ => None,
        })
        .collect()
}

/// A scripted guest: one item in every pool, then "no more items".
fn guest(request: &[u8]) -> Vec<u8> {
    let (_, p) = parse_packet(request, None).unwrap();
    let index = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
    if index >= 1 {
        return reply_to(
            request,
            kvp::STATUS_NO_MORE_ITEMS,
            &vec![0u8; kvp::PAYLOAD_SIZE],
        );
    }
    let key = kvp::utf16z("key");
    let val = kvp::utf16z("v");
    let body = kvp::build_enumerate_reply(index, kvp::TYPE_STRING, &key, &val).unwrap();
    reply_to(request, 0, &body)
}

// engine.rs:489 `at != u64::MAX` -> `==`: the "never" sentinel is skipped, and a real due time is returned exactly.
#[test]
fn next_deadline_is_none_for_a_service_that_is_never_due_again() {
    let c = clock();
    // Nothing negotiated: nothing scheduled.
    assert_eq!(
        IcEngine::new(EngineConfig::default()).next_deadline_ms(),
        None
    );
    // Every interval 0: due once (at 0), then never.
    let mut e = all_negotiated(quiet());
    assert_eq!(e.next_deadline_ms(), Some(0));
    e.tick(0, &c);
    e.drain_events();
    // The first harvest request waits for its reply: that is the only deadline.
    assert_eq!(e.next_deadline_ms(), Some(5_000));
    // Time sample alone, interval 0: after the first run it is due never.
    let mut e = IcEngine::new(quiet());
    e.set_negotiated(Service::TimeSync, versions(4));
    assert_eq!(e.next_deadline_ms(), Some(0));
    e.tick(0, &c);
    assert_eq!(e.next_deadline_ms(), None);
}

// engine.rs:494 heartbeat arm `&&` -> `||`: a heartbeat that is not negotiated, or has interval 0, contributes no deadline.
#[test]
fn a_heartbeat_that_is_off_or_not_negotiated_has_no_deadline() {
    let c = clock();
    // Negotiated, interval 0.
    let mut e = IcEngine::new(quiet());
    e.set_negotiated(Service::Heartbeat, versions(3));
    assert_eq!(e.next_deadline_ms(), None, "interval 0");
    e.tick(0, &c);
    assert_eq!(e.next_deadline_ms(), None, "interval 0 after a tick");
    // Interval 2000, not negotiated, with another service that is never due.
    let mut e = IcEngine::new(EngineConfig {
        heartbeat_interval_ms: 2_000,
        ..quiet()
    });
    e.set_negotiated(Service::TimeSync, versions(4));
    e.tick(0, &c);
    assert_eq!(e.next_deadline_ms(), None, "not negotiated");
}

// engine.rs:485 next_deadline_ms, direct: the earliest of the heartbeat, time sample, harvest, KVP wait and shutdown wait.
#[test]
fn next_deadline_is_the_earliest_of_the_schedules_and_the_waits() {
    let c = clock();
    let mut e = all_negotiated(EngineConfig::default());
    assert_eq!(e.next_deadline_ms(), Some(0), "everything is due at once");
    e.tick(1_000, &c);
    e.drain_events();
    // Heartbeat at 3000, time sample at 31000, harvest at 61000, the enumerate wait at 6000.
    assert_eq!(e.next_deadline_ms(), Some(3_000));
    e.tick(3_000, &c);
    e.drain_events();
    // The second heartbeat is due at 5000; the enumerate request, sent at 1000, times out at 6000.
    assert_eq!(e.next_deadline_ms(), Some(5_000));
    // A shutdown request at 4000 waits until 64000, later than the others: unchanged.
    e.request_shutdown(4_000, &shutdown_request()).unwrap();
    assert_eq!(e.next_deadline_ms(), Some(5_000));
    // Only the shutdown wait is left.
    let mut e = IcEngine::new(EngineConfig {
        shutdown_timeout_ms: 10,
        ..quiet()
    });
    e.set_negotiated(Service::Shutdown, versions(3));
    e.request_shutdown(100, &shutdown_request()).unwrap();
    assert_eq!(e.next_deadline_ms(), Some(110));
    let mut e = IcEngine::new(EngineConfig {
        shutdown_timeout_ms: 0,
        ..quiet()
    });
    e.set_negotiated(Service::Shutdown, versions(3));
    e.request_shutdown(100, &shutdown_request()).unwrap();
    assert_eq!(
        e.next_deadline_ms(),
        Some(101),
        "a timeout of 0 counts as 1"
    );
}

// engine.rs:1057 `pool + 1 < kvp::POOL_COUNT` -> `<=`: the harvest ends after the last pool; it does not ask for a
// pool that does not exist (which the codec refuses and the engine would report as an abort).
#[test]
fn a_kvp_harvest_stops_after_the_last_pool() {
    let mut e = all_negotiated(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        ..EngineConfig::default()
    });
    e.tick(0, &clock());
    let mut all = Vec::new();
    let mut batch = e.drain_events();
    let mut requests = 0;
    loop {
        let reqs = kvp_sends(&batch);
        all.extend(batch);
        if reqs.is_empty() {
            break;
        }
        for r in reqs {
            requests += 1;
            e.on_packet(1, Service::Kvp, &guest(&r));
        }
        batch = e.drain_events();
    }
    assert_eq!(kvp::POOL_COUNT, 4);
    // One item and the end marker for each of the four pools.
    assert_eq!(requests, 8);
    let pools: Vec<u8> = all
        .iter()
        .filter_map(|x| match x {
            Event::Harvested { pool, .. } => Some(*pool),
            _ => None,
        })
        .collect();
    assert_eq!(pools, vec![0, 1, 2, 3]);
    assert!(
        !all.iter().any(|x| matches!(
            x,
            Event::Kvp(KvpEvent::HarvestAborted {
                reason: AbortReason::Codec(_),
                ..
            })
        )),
        "no request for a fifth pool: {all:?}"
    );
    assert_eq!(e.pending_kvp(), 0);
    assert_eq!(e.next_deadline_ms(), None);
}

// engine.rs:527 `now_ms < self.last_now` -> `<=`: a repeated, equal time is not a regression; going back is.
#[test]
fn an_equal_time_is_not_a_regression() {
    let c = clock();
    let mut e = IcEngine::new(quiet());
    e.tick(0, &c);
    e.tick(0, &c);
    e.tick(5, &c);
    e.tick(5, &c);
    assert_eq!(e.stats().time_regressions, 0);
    e.tick(4, &c);
    assert_eq!(e.stats().time_regressions, 1);
}

// engine.rs:741 `now.saturating_sub(sent) >= shutdown_timeout_ms.max(1)` -> `>`: the request times out at the instant
// it has waited exactly the timeout, not one millisecond later; a timeout of 0 counts as 1.
#[test]
fn the_shutdown_request_times_out_at_exactly_the_timeout() {
    let c = clock();
    for (cfg_ms, wait) in [(10u64, 10u64), (0, 1), (1, 1)] {
        let mut e = IcEngine::new(EngineConfig {
            shutdown_timeout_ms: cfg_ms,
            ..quiet()
        });
        e.set_negotiated(Service::Shutdown, versions(3));
        e.request_shutdown(100, &shutdown_request()).unwrap();
        e.drain_events();
        e.tick(100 + wait - 1, &c);
        assert_eq!(e.shutdown_outcome(), None, "timeout {cfg_ms}: one early");
        e.tick(100 + wait, &c);
        assert_eq!(
            e.shutdown_outcome(),
            Some(ShutdownOutcome::Timeout),
            "timeout {cfg_ms}: exactly"
        );
        assert_eq!(
            e.drain_events(),
            vec![Event::Outcome(ShutdownOutcome::Timeout)]
        );
    }
}
