use super::*;
use crate::proto::IcVersion;
use crate::proto::timesync::FixedClock;

const FRAME: IcVersion = IcVersion::new(3, 0);

fn versions(major: u16) -> IcVersions {
    IcVersions {
        frame: FRAME,
        message: IcVersion::new(major, 0),
    }
}

fn engine_with(cfg: EngineConfig) -> IcEngine {
    let mut e = IcEngine::new(cfg);
    e.set_negotiated(Service::Heartbeat, versions(3));
    e.set_negotiated(Service::TimeSync, versions(4));
    e.set_negotiated(Service::Kvp, versions(4));
    e.set_negotiated(Service::Shutdown, versions(3));
    e
}

fn quiet_cfg() -> EngineConfig {
    EngineConfig {
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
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

/// The guest's reply to `request`: the same header with flags 5, `status`, and `payload`.
fn reply_to(request: &[u8], status: u32, payload: &[u8]) -> Vec<u8> {
    let (h, _) = parse_packet(request, None).unwrap();
    let r = h.reply(u16::try_from(payload.len()).unwrap(), status);
    let mut out = r.to_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn hb_reply(request: &[u8]) -> Vec<u8> {
    let (_, p) = parse_packet(request, None).unwrap();
    let seq = heartbeat::seq_for(IcProfile::WindowsShaped, p).unwrap();
    let mut payload = vec![0u8; 16];
    payload[..8].copy_from_slice(&(seq + 1).to_le_bytes());
    reply_to(request, 0, &payload)
}

fn hb_seq(request: &[u8]) -> u64 {
    let (_, p) = parse_packet(request, None).unwrap();
    heartbeat::seq_for(IcProfile::WindowsShaped, p).unwrap()
}

/// A scripted guest answering enumerate, set and delete; each pool holds `items(pool)` items.
fn guest_kvp(request: &[u8], items: impl Fn(u8) -> u32) -> Vec<u8> {
    let (_, p) = parse_packet(request, None).unwrap();
    let (op, pool) = kvp::read_request_header(p).unwrap();
    match op {
        kvp::Operation::Enumerate => {
            let index = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
            if index >= items(pool) {
                return reply_to(
                    request,
                    kvp::STATUS_NO_MORE_ITEMS,
                    &vec![0u8; kvp::PAYLOAD_SIZE],
                );
            }
            let key = kvp::utf16z(&format!("key{index:05}"));
            let val = kvp::utf16z("v");
            let body = kvp::build_enumerate_reply(index, kvp::TYPE_STRING, &key, &val).unwrap();
            reply_to(request, 0, &body)
        }
        _ => reply_to(request, 0, p),
    }
}

/// Answers every outstanding KVP request in `events` until the harvest stops asking.
fn run_harvest(e: &mut IcEngine, now: u64, items: impl Fn(u8) -> u32 + Copy) -> Vec<Event> {
    let mut all = Vec::new();
    let mut batch = e.drain_events();
    loop {
        let reqs = sends(&batch, Service::Kvp);
        all.extend(batch);
        if reqs.is_empty() {
            return all;
        }
        for r in reqs {
            let rep = guest_kvp(&r, items);
            e.on_packet(now, Service::Kvp, &rep);
        }
        batch = e.drain_events();
    }
}

#[test]
fn heartbeat_sequence_steps_by_two_and_never_zero() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    let mut seqs = Vec::new();
    for i in 0..20u64 {
        e.tick(i * 2_000, &c);
        for p in sends(&e.drain_events(), Service::Heartbeat) {
            seqs.push(hb_seq(&p));
        }
    }
    assert_eq!(seqs.len(), 20);
    // The host's counter adds 2 before each send, so the first request is 2 (decompile, no Windows guest run).
    assert_eq!(seqs[0], 2);
    for w in seqs.windows(2) {
        assert_eq!(w[1], w[0] + 2);
    }
    assert!(seqs.iter().all(|&s| s != 0));
}

#[test]
fn heartbeat_not_due_before_the_interval() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(0, &c);
    e.tick(1_999, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
    e.tick(2_000, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
}

#[test]
fn first_reply_is_responsive_and_later_replies_say_nothing() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat).remove(0);
    e.on_packet(10, Service::Heartbeat, &hb_reply(&req));
    assert_eq!(
        e.drain_events(),
        vec![Event::GuestState(GuestState::Responsive)]
    );
    e.tick(2_000, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat).remove(0);
    e.on_packet(2_010, Service::Heartbeat, &hb_reply(&req));
    assert_eq!(e.drain_events().len(), 0);
    assert_eq!(e.guest_state(), Some(GuestState::Responsive));
}

#[test]
fn n_misses_declare_unresponsive_once_and_the_next_reply_recovers() {
    let cfg = EngineConfig {
        heartbeat_miss_limit: 3,
        ..quiet_cfg()
    };
    let mut e = engine_with(cfg);
    let c = clock(1);
    let mut states = Vec::new();
    let mut last_req = Vec::new();
    // Request 1 at t=0; requests 2..=5 find the previous one unanswered: misses 1, 2, 3, 4.
    for i in 0..5u64 {
        e.tick(i * 2_000, &c);
        for ev in e.drain_events() {
            match ev {
                Event::GuestState(s) => states.push((i, s)),
                Event::Send { packet, .. } => last_req = packet,
                _ => {}
            }
        }
    }
    assert_eq!(states, vec![(3, GuestState::Unresponsive)]);
    assert_eq!(e.heartbeat_missed(), 4);
    e.on_packet(9_000, Service::Heartbeat, &hb_reply(&last_req));
    assert_eq!(
        e.drain_events(),
        vec![Event::GuestState(GuestState::Recovered)]
    );
    assert_eq!(e.heartbeat_missed(), 0);
    assert_eq!(e.stats().heartbeat_misses, 4);
}

#[test]
fn a_reply_before_the_limit_resets_the_miss_count() {
    let cfg = EngineConfig {
        heartbeat_miss_limit: 3,
        ..quiet_cfg()
    };
    let mut e = engine_with(cfg);
    let c = clock(1);
    e.tick(0, &c);
    e.tick(2_000, &c);
    e.tick(4_000, &c);
    assert_eq!(e.heartbeat_missed(), 2);
    let req = sends(&e.drain_events(), Service::Heartbeat).pop().unwrap();
    e.on_packet(4_001, Service::Heartbeat, &hb_reply(&req));
    assert_eq!(e.heartbeat_missed(), 0);
    e.tick(6_000, &c);
    e.tick(8_000, &c);
    assert_eq!(e.heartbeat_missed(), 1);
    assert_ne!(e.guest_state(), Some(GuestState::Unresponsive));
}

#[test]
fn duplicate_and_out_of_order_heartbeat_replies_are_counted_not_acted_on() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(0, &c);
    let first = sends(&e.drain_events(), Service::Heartbeat).remove(0);
    e.tick(2_000, &c);
    let second = sends(&e.drain_events(), Service::Heartbeat).remove(0);
    // The reply to the first request arrives after the second was sent: stale.
    e.on_packet(2_001, Service::Heartbeat, &hb_reply(&first));
    assert_eq!(e.drain_events().len(), 0);
    assert_eq!(e.stats().unexpected_replies, 1);
    assert_eq!(e.guest_state(), None);
    // The right one, then a duplicate of it.
    e.on_packet(2_002, Service::Heartbeat, &hb_reply(&second));
    e.on_packet(2_003, Service::Heartbeat, &hb_reply(&second));
    assert_eq!(
        e.drain_events(),
        vec![Event::GuestState(GuestState::Responsive)]
    );
    assert_eq!(e.stats().unexpected_replies, 2);
}

#[test]
fn a_heartbeat_reply_with_the_wrong_sequence_or_status_is_a_bad_reply() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(0, &c);
    let req = sends(&e.drain_events(), Service::Heartbeat).remove(0);
    let mut payload = vec![0u8; 16];
    payload[..8].copy_from_slice(&99u64.to_le_bytes());
    e.on_packet(1, Service::Heartbeat, &reply_to(&req, 0, &payload));
    let mut good = vec![0u8; 16];
    good[..8].copy_from_slice(&2u64.to_le_bytes());
    e.on_packet(2, Service::Heartbeat, &reply_to(&req, 0x8000_4005, &good));
    assert_eq!(e.stats().bad_replies, 2);
    assert_eq!(e.guest_state(), None);
    // A request (flags 3) echoed back is not a reply.
    e.on_packet(3, Service::Heartbeat, &req);
    assert_eq!(e.stats().unexpected_requests, 1);
}

#[test]
fn replies_for_a_service_that_was_not_negotiated_are_counted_and_dropped() {
    let mut e = IcEngine::new(quiet_cfg());
    e.set_negotiated(Service::Heartbeat, versions(3));
    let c = clock(1);
    e.tick(0, &c);
    let ev = e.drain_events();
    // Only the heartbeat channel exists: nothing is sent for the others.
    assert_eq!(sends(&ev, Service::TimeSync).len(), 0);
    assert_eq!(sends(&ev, Service::Kvp).len(), 0);
    let req = sends(&ev, Service::Heartbeat).remove(0);
    e.on_packet(1, Service::Shutdown, &reply_to(&req, 0, &[]));
    e.on_packet(1, Service::Kvp, &hb_reply(&req));
    e.on_packet(1, Service::TimeSync, &[1, 2, 3]);
    assert_eq!(e.stats().not_negotiated, 3);
    assert_eq!(e.drain_events().len(), 0);
    // A negotiated channel given another service's packet counts it as bad.
    let mut wrong_type = reply_to(&req, 0, &[0; 4]);
    wrong_type[4] = kvp::MESSAGE_TYPE as u8;
    e.on_packet(2, Service::Heartbeat, &wrong_type);
    assert_eq!(e.stats().bad_packets, 1);
    assert_eq!(
        e.request_shutdown(3, &shutdown_request()),
        Err(EngineError::NotNegotiated)
    );
    assert_eq!(
        e.kvp_set(3, 0, kvp::TYPE_STRING, &kvp::utf16z("k"), &kvp::utf16z("v")),
        Err(EngineError::NotNegotiated)
    );
}

#[test]
fn clearing_a_service_stops_its_schedule() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.clear_negotiated(Service::Heartbeat);
    e.tick(0, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 0);
    assert_eq!(e.negotiated(Service::Heartbeat), None);
}

#[test]
fn interval_zero_never_loops() {
    let cfg = EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        heartbeat_miss_limit: 0,
        kvp_reply_timeout_ms: 0,
        shutdown_timeout_ms: 0,
        max_events: 0,
        ..EngineConfig::default()
    };
    let mut e = engine_with(cfg);
    let mut sent = 0;
    for i in 0..1_000u64 {
        e.tick(i, &clock(i + 1));
        sent += sends(&e.drain_events(), Service::Heartbeat).len();
        assert!(e.queued_events() <= 1);
    }
    assert_eq!(sent, 0);
    // The first time sample and the first harvest request still happen once.
    let mut e = engine_with(EngineConfig {
        max_events: 16,
        ..cfg
    });
    e.tick(0, &clock(5));
    let ev = e.drain_events();
    assert_eq!(sends(&ev, Service::TimeSync).len(), 1);
    assert_eq!(sends(&ev, Service::Kvp).len(), 1);
    for i in 1..500u64 {
        e.tick(i, &clock(5 + i));
    }
    let ev = e.drain_events();
    assert_eq!(sends(&ev, Service::TimeSync).len(), 0);
}

#[test]
fn timesync_flags_follow_the_clock_step_permission() {
    let mut e = engine_with(EngineConfig {
        timesync_interval_ms: 1_000,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(10));
    let p = sends(&e.drain_events(), Service::TimeSync).remove(0);
    let (h, pl) = parse_packet(&p, None).unwrap();
    assert_eq!(h.msg_type, timesync::MESSAGE_TYPE);
    assert_eq!(pl.len(), timesync::WINDOWS_PAYLOAD_SIZE);
    assert_eq!(pl[16], timesync::FLAG_SAMPLE);
    e.set_allow_clock_step(true);
    e.tick(1_000, &clock(20));
    let p = sends(&e.drain_events(), Service::TimeSync).remove(0);
    let (_, pl) = parse_packet(&p, None).unwrap();
    assert_eq!(pl[16], timesync::FLAG_SYNC);
    // The Windows profile never sends flags 0 or anything but 1 or 2.
}

#[test]
fn timesync_reply_is_acknowledged_and_a_missing_one_is_reported() {
    let mut e = engine_with(EngineConfig {
        timesync_interval_ms: 1_000,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(10));
    let req = sends(&e.drain_events(), Service::TimeSync).remove(0);
    let (_, echo) = parse_packet(&req, None).unwrap();
    e.on_packet(1, Service::TimeSync, &reply_to(&req, 0, echo));
    e.on_packet(2, Service::TimeSync, &reply_to(&req, 0, echo));
    assert_eq!(
        e.drain_events(),
        vec![Event::TimeSync(TimeSyncEvent::Acknowledged)]
    );
    assert_eq!(e.stats().unexpected_replies, 1);
    e.tick(1_000, &clock(20));
    e.tick(2_000, &clock(30));
    let ev = e.drain_events();
    assert!(ev.contains(&Event::TimeSync(TimeSyncEvent::Unanswered)));
}

#[test]
fn a_sample_is_rejected_unless_its_reference_time_is_below_the_guests() {
    let mut e = engine_with(EngineConfig {
        timesync_interval_ms: 1_000,
        ..EngineConfig::default()
    });
    e.set_guest_reference_time(Some(100));
    e.tick(0, &clock(100));
    let only_ts = |ev: Vec<Event>| -> Vec<Event> {
        ev.into_iter()
            .filter(|x| matches!(x, Event::TimeSync(_)))
            .collect()
    };
    assert_eq!(
        only_ts(e.drain_events()),
        vec![Event::TimeSync(TimeSyncEvent::Skipped(
            SkipReason::ReferenceNotBelowGuest
        ))]
    );
    e.tick(1_000, &clock(99));
    assert_eq!(sends(&e.drain_events(), Service::TimeSync).len(), 1);
    assert_eq!(e.stats().timesync_skipped, 1);
    e.set_guest_reference_time(None);
    e.tick(2_000, &clock(5_000));
    assert_eq!(sends(&e.drain_events(), Service::TimeSync).len(), 1);
}

#[test]
fn a_clock_going_backwards_skips_the_sample_and_recovers() {
    let mut e = engine_with(EngineConfig {
        timesync_interval_ms: 1_000,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(1_000));
    e.tick(1_000, &clock(900));
    e.tick(2_000, &clock(1_000));
    e.tick(3_000, &clock(1_001));
    let ev = e.drain_events();
    assert_eq!(sends(&ev, Service::TimeSync).len(), 2);
    let skips = ev
        .iter()
        .filter(|x| {
            matches!(
                x,
                Event::TimeSync(TimeSyncEvent::Skipped(SkipReason::ClockBackwards))
            )
        })
        .count();
    assert_eq!(skips, 2);
}

#[test]
fn engine_time_going_backwards_is_clamped_and_counted() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(10_000, &c);
    e.drain_events();
    e.tick(5, &c);
    e.tick(0, &c);
    assert_eq!(e.stats().time_regressions, 2);
    assert_eq!(e.drain_events().len(), 0);
    e.tick(12_000, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
}

#[test]
fn no_catch_up_burst_after_a_long_gap() {
    let mut e = engine_with(quiet_cfg());
    let c = clock(1);
    e.tick(0, &c);
    e.drain_events();
    e.tick(10_000_000, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
    e.tick(u64::MAX, &c);
    assert_eq!(sends(&e.drain_events(), Service::Heartbeat).len(), 1);
    e.tick(u64::MAX, &c);
    assert_eq!(e.drain_events().len(), 0);
}

#[test]
fn harvest_reads_the_four_pools_until_no_more_items() {
    let mut e = engine_with(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(1));
    let ev = run_harvest(&mut e, 1, |pool| u32::from(pool) + 1);
    let harvested: Vec<(u8, usize, bool)> = ev
        .iter()
        .filter_map(|x| match x {
            Event::Harvested {
                pool,
                items,
                truncated,
            } => Some((*pool, items.len(), *truncated)),
            _ => None,
        })
        .collect();
    assert_eq!(
        harvested,
        vec![(0, 1, false), (1, 2, false), (2, 3, false), (3, 4, false)]
    );
    assert_eq!(e.harvest_store().len(2), 3);
    assert_eq!(e.pending_kvp(), 0);
}

#[test]
fn harvest_of_1100_items_stops_at_the_cap_and_counts() {
    let mut e = engine_with(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(1));
    let ev = run_harvest(&mut e, 1, |pool| if pool == 1 { 1_100 } else { 2 });
    let pool1 = ev
        .iter()
        .find_map(|x| match x {
            Event::Harvested {
                pool: 1,
                items,
                truncated,
            } => Some((items.len(), *truncated)),
            _ => None,
        })
        .unwrap();
    assert_eq!(pool1, (crate::MAX_ITEMS_PER_POOL, true));
    assert_eq!(e.stats().harvest_truncated, 1);
    assert_eq!(e.harvest_store().len(1), crate::MAX_ITEMS_PER_POOL);
    // The other pools were still read.
    assert_eq!(e.harvest_store().len(3), 2);
}

#[test]
fn a_second_harvest_replaces_a_pool_and_a_silent_guest_aborts_it() {
    let mut e = engine_with(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 10_000,
        ..EngineConfig::default()
    });
    e.tick(0, &clock(1));
    run_harvest(&mut e, 1, |_| 5);
    assert_eq!(e.harvest_store().len(0), 5);
    e.tick(10_000, &clock(2));
    run_harvest(&mut e, 10_001, |_| 2);
    assert_eq!(e.harvest_store().len(0), 2);
    // A silent guest: the request times out after the wait.
    e.tick(20_000, &clock(3));
    let first = sends(&e.drain_events(), Service::Kvp);
    assert_eq!(first.len(), 1);
    e.tick(20_000 + 4_999, &clock(4));
    assert_eq!(e.drain_events().len(), 0);
    e.tick(20_000 + 5_000, &clock(5));
    assert!(
        e.drain_events()
            .contains(&Event::Kvp(KvpEvent::HarvestAborted {
                pool: 0,
                reason: AbortReason::Timeout
            }))
    );
    assert_eq!(e.pending_kvp(), 0);
}

#[test]
fn harvest_replies_that_are_wrong_abort_or_are_ignored() {
    let cfg = EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        ..EngineConfig::default()
    };
    // A reply naming another index aborts the harvest.
    let mut e = engine_with(cfg);
    e.tick(0, &clock(1));
    let req = sends(&e.drain_events(), Service::Kvp).remove(0);
    let key = kvp::utf16z("k");
    let body = kvp::build_enumerate_reply(7, kvp::TYPE_STRING, &key, &kvp::utf16z("v")).unwrap();
    e.on_packet(1, Service::Kvp, &reply_to(&req, 0, &body));
    assert!(
        e.drain_events()
            .contains(&Event::Kvp(KvpEvent::HarvestAborted {
                pool: 0,
                reason: AbortReason::Malformed
            }))
    );
    // An unknown error status aborts, a duplicate of an answered reply is unexpected.
    let mut e = engine_with(cfg);
    e.tick(0, &clock(1));
    let req = sends(&e.drain_events(), Service::Kvp).remove(0);
    let rep = reply_to(&req, 0x8007_0057, &vec![0; kvp::PAYLOAD_SIZE]);
    e.on_packet(1, Service::Kvp, &rep);
    e.on_packet(1, Service::Kvp, &rep);
    let ev = e.drain_events();
    assert!(ev.contains(&Event::Kvp(KvpEvent::HarvestAborted {
        pool: 0,
        reason: AbortReason::Status(0x8007_0057)
    })));
    assert_eq!(e.stats().unexpected_replies, 1);
}

#[test]
fn host_set_and_delete_work_on_pools_0_and_3_only() {
    let mut e = engine_with(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        ..EngineConfig::default()
    });
    let key = kvp::utf16z("name");
    let val = kvp::utf16z("value");
    assert_eq!(
        e.kvp_set(0, 1, kvp::TYPE_STRING, &key, &val),
        Err(EngineError::PoolNotSettable)
    );
    assert_eq!(
        e.kvp_set(0, 9, kvp::TYPE_STRING, &key, &val),
        Err(EngineError::PoolNotSettable)
    );
    assert_eq!(
        e.kvp_set(0, 0, kvp::TYPE_STRING, &key, b"odd"),
        Err(EngineError::Codec(IcError::Invalid))
    );
    e.kvp_set(0, 3, kvp::TYPE_STRING, &key, &val).unwrap();
    let req = sends(&e.drain_events(), Service::Kvp).remove(0);
    // Not stored until the guest says so.
    assert_eq!(e.host_store().len(3), 0);
    e.on_packet(1, Service::Kvp, &guest_kvp(&req, |_| 0));
    assert_eq!(
        e.host_store().get(3, &key),
        Some((kvp::TYPE_STRING, val.as_slice()))
    );
    assert_eq!(
        e.drain_events(),
        vec![Event::Kvp(KvpEvent::SetAnswered { pool: 3, status: 0 })]
    );
    e.kvp_delete(2, 3, &key).unwrap();
    let req = sends(&e.drain_events(), Service::Kvp).remove(0);
    e.on_packet(3, Service::Kvp, &guest_kvp(&req, |_| 0));
    assert_eq!(e.host_store().len(3), 0);
    // A refused set (status not 0) leaves the store alone.
    e.kvp_set(4, 0, kvp::TYPE_STRING, &key, &val).unwrap();
    let req = sends(&e.drain_events(), Service::Kvp).remove(0);
    e.on_packet(
        5,
        Service::Kvp,
        &reply_to(&req, 0x8007_0057, &vec![0; kvp::PAYLOAD_SIZE]),
    );
    assert_eq!(e.host_store().len(0), 0);
}

#[test]
fn host_kvp_requests_in_flight_are_bounded_and_time_out() {
    let mut e = engine_with(EngineConfig {
        heartbeat_interval_ms: 0,
        timesync_interval_ms: 0,
        kvp_harvest_interval_ms: 0,
        max_pending_kvp: 3,
        max_events: 1_000,
        ..EngineConfig::default()
    });
    let val = kvp::utf16z("v");
    for i in 0..3 {
        e.kvp_set(0, 0, kvp::TYPE_STRING, &kvp::utf16z(&format!("k{i}")), &val)
            .unwrap();
    }
    assert_eq!(
        e.kvp_set(0, 0, kvp::TYPE_STRING, &kvp::utf16z("k9"), &val),
        Err(EngineError::QueueFull)
    );
    assert_eq!(e.pending_kvp(), 3);
    e.tick(5_000, &clock(1));
    // The three timed out; the first tick also began the one harvest the cadence allows.
    assert_eq!(e.pending_kvp(), 1);
    let timed_out = e
        .drain_events()
        .iter()
        .filter(|x| matches!(x, Event::Kvp(KvpEvent::RequestTimedOut { pool: 0 })))
        .count();
    assert_eq!(timed_out, 3);
}

fn shutdown_request() -> shutdown::ShutdownRequest {
    shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 30,
        flags: shutdown::FLAG_FORCE,
        message: "bye".to_owned(),
    }
}

#[test]
fn shutdown_accepted_refused_and_timeout() {
    let c = clock(1);
    // Accepted: header-only reply with status 0.
    let mut e = engine_with(quiet_cfg());
    e.request_shutdown(0, &shutdown_request()).unwrap();
    let req = sends(&e.drain_events(), Service::Shutdown).remove(0);
    e.on_packet(1, Service::Shutdown, &reply_to(&req, 0, &[]));
    e.on_packet(2, Service::Shutdown, &reply_to(&req, 0, &[]));
    assert_eq!(
        e.drain_events(),
        vec![Event::Outcome(ShutdownOutcome::Accepted)]
    );
    assert_eq!(e.stats().unexpected_replies, 1);
    assert_eq!(
        e.request_shutdown(3, &shutdown_request()),
        Err(EngineError::AlreadyRequested)
    );
    // Refused.
    let mut e = engine_with(quiet_cfg());
    e.request_shutdown(0, &shutdown_request()).unwrap();
    let req = sends(&e.drain_events(), Service::Shutdown).remove(0);
    e.on_packet(1, Service::Shutdown, &reply_to(&req, 0x8007_0032, &[]));
    assert_eq!(
        e.drain_events(),
        vec![Event::Outcome(ShutdownOutcome::Refused(0x8007_0032))]
    );
    // Timeout, once; a late reply afterwards is unexpected and changes nothing.
    let mut e = engine_with(quiet_cfg());
    e.request_shutdown(100, &shutdown_request()).unwrap();
    let req = sends(&e.drain_events(), Service::Shutdown).remove(0);
    e.tick(100 + 59_999, &c);
    assert_eq!(e.shutdown_outcome(), None);
    e.tick(100 + 60_000, &c);
    e.tick(200_000, &c);
    let outcomes: Vec<_> = e
        .drain_events()
        .into_iter()
        .filter(|x| matches!(x, Event::Outcome(_)))
        .collect();
    assert_eq!(outcomes, vec![Event::Outcome(ShutdownOutcome::Timeout)]);
    e.on_packet(200_001, Service::Shutdown, &reply_to(&req, 0, &[]));
    assert_eq!(e.shutdown_outcome(), Some(ShutdownOutcome::Timeout));
    assert_eq!(e.drain_events().len(), 0);
}

#[test]
fn shutdown_with_flags_the_windows_guest_refuses_is_not_sent() {
    let mut e = engine_with(quiet_cfg());
    let mut r = shutdown_request();
    r.flags = 6;
    assert_eq!(
        e.request_shutdown(0, &r),
        Err(EngineError::Codec(IcError::Invalid))
    );
    assert_eq!(e.drain_events().len(), 0);
    // The refused request did not use up the one allowed.
    e.request_shutdown(1, &shutdown_request()).unwrap();
}

#[test]
fn a_flood_of_garbage_and_ticks_never_exceeds_the_event_cap() {
    let cfg = EngineConfig {
        heartbeat_interval_ms: 1,
        timesync_interval_ms: 1,
        kvp_harvest_interval_ms: 1,
        kvp_reply_timeout_ms: 1,
        max_events: 8,
        ..EngineConfig::default()
    };
    let mut e = engine_with(cfg);
    // Ticks without ever draining: the queue stops at the cap and the rest is counted.
    for i in 0..10_000u64 {
        e.tick(i, &clock(i + 1));
        assert!(e.queued_events() <= 8);
    }
    assert_eq!(e.queued_events(), 8);
    assert!(e.stats().events_dropped > 0);
    // Garbage packets of every size, one oversized.
    for n in 0..2_000usize {
        let junk = vec![0xa5u8; n % 70_000];
        for s in Service::ALL {
            e.on_packet(10_000, s, &junk);
        }
    }
    assert!(e.queued_events() <= 8);
    assert!(e.stats().bad_packets > 0);
    assert!(e.pending_kvp() <= 1);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn fuzz_once(seed: u64, steps: u32, max_events: usize) {
    let mut rng = Rng(seed);
    let cfg = EngineConfig {
        profile: if rng.below(2) == 0 {
            IcProfile::WindowsShaped
        } else {
            IcProfile::LinuxObserved
        },
        heartbeat_interval_ms: rng.below(4) * 500,
        heartbeat_miss_limit: u32::try_from(rng.below(4)).unwrap(),
        timesync_interval_ms: rng.below(3) * 700,
        allow_clock_step: rng.below(2) == 0,
        kvp_harvest_interval_ms: rng.below(3) * 900,
        kvp_reply_timeout_ms: rng.below(3) * 400,
        shutdown_timeout_ms: rng.below(3) * 3_000,
        max_events,
        max_pending_kvp: 4,
        host_policy: HostPolicy {
            heartbeat_backoff: rng.below(2) == 0,
            timesync_first_sample_syncs: rng.below(2) == 0,
            timesync_below4_samples: rng.below(2) == 0,
            kvp_push: rng.below(2) == 0,
            kvp_op_timeouts: rng.below(2) == 0,
            shutdown_host_shape: rng.below(2) == 0,
            strict_receive: rng.below(2) == 0,
            txn_from_one: rng.below(2) == 0,
            // The engine does not read it; no draw, so the seeded streams stay as they were.
            immediate_negotiation: false,
        },
    };
    let mut e = engine_with(cfg);
    let mut now = 0u64;
    let mut sent: Vec<(Service, Vec<u8>)> = Vec::new();
    for _ in 0..steps {
        match rng.below(12) {
            0..=2 => {
                now = match rng.below(8) {
                    0 => now.saturating_sub(rng.below(5_000)),
                    1 => u64::MAX - rng.below(3),
                    _ => now.saturating_add(rng.below(2_500)),
                };
                let c = FixedClock {
                    host_utc: rng.next(),
                    reference_time: if rng.below(3) == 0 { rng.next() } else { now },
                };
                e.tick(now, &c);
            }
            3..=6 => {
                // A reply (sometimes valid, sometimes damaged) to something the engine sent, or pure junk.
                let s = Service::ALL[usize::try_from(rng.below(4)).unwrap()];
                let packet = match sent.iter().rev().find(|(sv, _)| *sv == s) {
                    Some((_, req)) if rng.below(4) != 0 => {
                        let status = [0, kvp::STATUS_NO_MORE_ITEMS, 0x8007_0057, rng.next() as u32]
                            [usize::try_from(rng.below(4)).unwrap()];
                        let (_, p) = parse_packet(req, None).unwrap();
                        let mut body = match s {
                            Service::Heartbeat => {
                                let q = u64::from_le_bytes(p[..8].try_into().unwrap());
                                let mut b = vec![0u8; if rng.below(3) == 0 { 40 } else { 16 }];
                                b[..8].copy_from_slice(
                                    &q.wrapping_add(if rng.below(2) == 0 { 1 } else { 99 })
                                        .to_le_bytes(),
                                );
                                b
                            }
                            Service::TimeSync => p.to_vec(),
                            Service::Kvp => {
                                let idx = u32::from_le_bytes(p[4..8].try_into().unwrap());
                                kvp::build_enumerate_reply(
                                    if rng.below(5) == 0 { idx + 1 } else { idx },
                                    kvp::TYPE_STRING,
                                    &kvp::utf16z("k"),
                                    &kvp::utf16z("v"),
                                )
                                .unwrap()
                            }
                            Service::Shutdown => Vec::new(),
                        };
                        if rng.below(6) == 0 {
                            body.truncate(usize::try_from(rng.below(30)).unwrap());
                        }
                        reply_to(req, status, &body)
                    }
                    _ => {
                        let n = usize::try_from(rng.below(120)).unwrap();
                        (0..n).map(|_| rng.next() as u8).collect()
                    }
                };
                e.on_packet(now, s, &packet);
            }
            7 => {
                let key = kvp::utf16z(&format!("k{}", rng.below(6)));
                let pool = u8::try_from(rng.below(5)).unwrap();
                let _ = if rng.below(2) == 0 {
                    e.kvp_set(now, pool, kvp::TYPE_STRING, &key, &kvp::utf16z("v"))
                } else {
                    e.kvp_delete(now, pool, &key)
                };
            }
            8 => {
                let mut r = shutdown_request();
                r.flags = u32::try_from(rng.below(9)).unwrap();
                let _ = e.request_shutdown(now, &r);
            }
            9 => {
                let s = Service::ALL[usize::try_from(rng.below(4)).unwrap()];
                if rng.below(2) == 0 {
                    e.clear_negotiated(s);
                } else {
                    e.set_negotiated(s, versions(3 + u16::try_from(rng.below(2)).unwrap()));
                }
            }
            10 => e.set_guest_reference_time((rng.below(2) == 0).then(|| rng.next())),
            _ => {
                for ev in e.drain_events() {
                    if let Event::Send { service, packet } = ev {
                        sent.push((service, packet));
                        if sent.len() > 64 {
                            sent.remove(0);
                        }
                    }
                }
            }
        }
        assert!(e.queued_events() <= max_events.max(1));
        assert!(e.pending_kvp() <= 4 + 1);
        for p in 0..4 {
            assert!(e.harvest_store().len(p) <= crate::MAX_ITEMS_PER_POOL);
            assert!(e.host_store().len(p) <= crate::MAX_ITEMS_PER_POOL);
        }
    }
}

#[test]
fn seeded_fuzz_of_ten_thousand_event_sequences_never_panics_or_exceeds_the_caps() {
    for k in 0..10_000u64 {
        let cap = [1usize, 4, 16, 256][usize::try_from(k % 4).unwrap()];
        fuzz_once(
            0x9e37_79b9_7f4a_7c15 ^ k.wrapping_mul(0x1000_0000_01b3),
            40,
            cap,
        );
    }
}
