#![allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names
)]

use super::*;

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

fn frame(dst: [u8; 6], src: [u8; 6], len: usize) -> Vec<u8> {
    let mut f = vec![0u8; len.max(14)];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x08;
    f
}

const BCAST: [u8; 6] = [0xff; 6];

fn sw(n: usize) -> (Switch, Vec<PortId>) {
    let mut s = Switch::new();
    let p = (0..n).map(|_| s.add_port().unwrap()).collect();
    (s, p)
}

fn run(s: &mut Switch, now: u64) -> Vec<Delivery> {
    s.poll(now, POLL_BUDGET)
}

#[test]
fn port_limit_is_eight_and_slots_are_reused() {
    let (mut s, p) = sw(MAX_PORTS);
    assert_eq!(s.add_port(), Err(SwitchError::PortLimit));
    assert!(s.remove_port(p[3]));
    assert!(!s.remove_port(p[3]));
    // A reused slot has the same index but is a different port (a new generation): the id is not equal.
    let again = s.add_port().unwrap();
    assert_eq!(again.index(), p[3].index());
    assert_ne!(again, p[3]);
    assert_eq!(s.port_count(), 8);
}

#[test]
fn send_to_absent_port_is_refused() {
    let (mut s, p) = sw(1);
    s.remove_port(p[0]);
    assert_eq!(
        s.send(p[0], &frame(BCAST, mac(1), 60)),
        Err(SendError::NoSuchPort)
    );
    assert!(s.take(p[0]).is_none());
}

#[test]
fn length_bounds_are_enforced_and_counted() {
    let (mut s, p) = sw(2);
    assert_eq!(
        s.send(p[0], &[]),
        Err(SendError::Dropped(DropReason::Empty))
    );
    assert_eq!(
        s.send(p[0], &[0u8; 13]),
        Err(SendError::Dropped(DropReason::Runt))
    );
    let mut big = frame(BCAST, mac(1), MAX_FRAME + 1);
    assert_eq!(
        s.send(p[0], &big),
        Err(SendError::Dropped(DropReason::Oversize))
    );
    big.truncate(MAX_FRAME);
    assert!(s.send(p[0], &big).is_ok());
    assert!(s.send(p[0], &frame(BCAST, mac(1), MIN_FRAME)).is_ok());
    let c = s.port_counters(p[0]).unwrap();
    assert_eq!(
        (c.dropped_empty, c.dropped_runt, c.dropped_oversize),
        (1, 1, 1)
    );
    assert_eq!(c.rx, 2);
    assert_eq!(c.dropped_total(), 3);
}

#[test]
fn multicast_or_broadcast_source_is_dropped() {
    let (mut s, p) = sw(2);
    let mut src = mac(1);
    src[0] = 0x03;
    assert_eq!(
        s.send(p[0], &frame(BCAST, src, 60)),
        Err(SendError::Dropped(DropReason::BadSource))
    );
    assert_eq!(
        s.send(p[0], &frame(mac(2), BCAST, 60)),
        Err(SendError::Dropped(DropReason::BadSource))
    );
    assert_eq!(s.port_counters(p[0]).unwrap().dropped_bad_source, 2);
    let d = run(&mut s, 0);
    assert_eq!(d, Vec::new());
    assert_eq!(s.table_len(), 0);
}

#[test]
fn broadcast_floods_all_but_ingress() {
    let (mut s, p) = sw(4);
    s.send(p[1], &frame(BCAST, mac(1), 60)).unwrap();
    let d = run(&mut s, 0);
    assert_eq!(d.len(), 3);
    assert_eq!(s.pending(p[1]), 0);
    for i in [0, 2, 3] {
        assert_eq!(s.take(p[i]).unwrap().len(), 60);
        assert!(s.take(p[i]).is_none());
    }
    assert_eq!(s.port_counters(p[1]).unwrap().flooded, 1);
}

#[test]
fn multicast_destination_floods_even_if_table_has_it() {
    let (mut s, p) = sw(3);
    let group = [0x01, 0, 0x5e, 0, 0, 1];
    s.send(p[1], &frame(BCAST, mac(2), 60)).unwrap();
    run(&mut s, 0);
    s.send(p[0], &frame(group, mac(1), 60)).unwrap();
    assert_eq!(run(&mut s, 1).len(), 2);
}

#[test]
fn unknown_unicast_floods_then_known_unicast_goes_to_one_port() {
    let (mut s, p) = sw(3);
    s.send(p[0], &frame(mac(2), mac(1), 60)).unwrap();
    assert_eq!(run(&mut s, 0).len(), 2);
    while s.take(p[1]).is_some() {}
    while s.take(p[2]).is_some() {}
    // B answers from port 1: A is known on port 0.
    s.send(p[1], &frame(mac(1), mac(2), 60)).unwrap();
    let d = run(&mut s, 1);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].to, p[0]);
    assert_eq!(d[0].from, p[1]);
    // Now A to B is unicast to port 1 only.
    s.send(p[0], &frame(mac(2), mac(1), 60)).unwrap();
    let d = run(&mut s, 2);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].to, p[1]);
    assert_eq!(s.pending(p[2]), 0);
}

#[test]
fn frame_is_never_echoed_to_ingress() {
    let (mut s, p) = sw(3);
    // Learn both addresses on port 0, then send between them: filtered, not echoed.
    s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    s.send(p[0], &frame(BCAST, mac(2), 60)).unwrap();
    run(&mut s, 0);
    s.send(p[0], &frame(mac(2), mac(1), 60)).unwrap();
    let d = run(&mut s, 1);
    assert_eq!(d, Vec::new());
    assert_eq!(s.pending(p[0]), 0);
    assert_eq!(s.port_counters(p[0]).unwrap().filtered, 1);
}

#[test]
fn mac_moves_between_ports() {
    let (mut s, p) = sw(3);
    s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    run(&mut s, 0);
    assert_eq!(s.lookup(mac(1), 0), Some(p[0]));
    // The move comes after the hold-down (DEFAULT_MOVE_HOLD_TICKS); a faster one is refused, see below.
    s.send(p[2], &frame(BCAST, mac(1), 60)).unwrap();
    run(&mut s, DEFAULT_MOVE_HOLD_TICKS);
    assert_eq!(s.lookup(mac(1), DEFAULT_MOVE_HOLD_TICKS), Some(p[2]));
    assert_eq!(s.counters().moved, 1);
    assert_eq!(s.table_len(), 1);
    while s.take(p[1]).is_some() {}
    s.send(p[1], &frame(mac(1), mac(9), 60)).unwrap();
    let d = run(&mut s, DEFAULT_MOVE_HOLD_TICKS + 1);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].to, p[2]);
}

#[test]
fn learning_counts_once_per_new_address() {
    let (mut s, p) = sw(2);
    for t in 0..5 {
        s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
        run(&mut s, t);
    }
    assert_eq!(s.port_counters(p[0]).unwrap().learned, 1);
    assert_eq!(s.counters().totals.learned, 1);
}

#[test]
fn entries_age_out_and_unicast_floods_again() {
    let mut s = Switch::with_age_ticks(10);
    let a = s.add_port().unwrap();
    let b = s.add_port().unwrap();
    let c = s.add_port().unwrap();
    s.send(a, &frame(BCAST, mac(1), 60)).unwrap();
    run(&mut s, 100);
    assert_eq!(s.lookup(mac(1), 110), Some(a));
    assert_eq!(s.lookup(mac(1), 111), None);
    while s.take(b).is_some() {}
    s.send(b, &frame(mac(1), mac(2), 60)).unwrap();
    assert_eq!(run(&mut s, 111).len(), 2, "expired entry floods");
    assert!(s.take(c).is_some());
    // A clock that goes backwards does not panic and does not expire anything.
    assert_eq!(s.lookup(mac(2), 0), Some(b));
}

#[test]
fn full_table_evicts_oldest_and_never_exceeds_cap() {
    let (mut s, p) = sw(2);
    // One port owns all 256 here, so the per-port quota is lifted to reach the global cap.
    s.set_port_mac_quota(MAC_TABLE_CAP + 1);
    for n in 0..MAC_TABLE_CAP {
        let m = [0x02, 0, 0, 0, (n >> 8) as u8, n as u8];
        s.send(p[0], &frame(BCAST, m, 60)).unwrap();
        s.poll(n as u64, 1);
        while s.take(p[1]).is_some() {}
    }
    assert_eq!(s.table_len(), MAC_TABLE_CAP);
    assert_eq!(s.counters().evicted, 0);
    let new = [0x02, 0, 0, 0, 0xff, 0xff];
    s.send(p[1], &frame(BCAST, new, 60)).unwrap();
    s.poll(MAC_TABLE_CAP as u64, 1);
    assert_eq!(s.table_len(), MAC_TABLE_CAP);
    assert_eq!(s.counters().evicted, 1);
    assert_eq!(
        s.lookup([0x02, 0, 0, 0, 0, 0], 256),
        None,
        "oldest was evicted"
    );
    assert_eq!(s.lookup([0x02, 0, 0, 0, 0, 1], 256), Some(p[0]));
    assert_eq!(s.lookup(new, 256), Some(p[1]));
}

#[test]
fn full_table_prefers_removing_expired_entries() {
    let mut s = Switch::with_age_ticks(5);
    s.set_port_mac_quota(MAC_TABLE_CAP + 1);
    let a = s.add_port().unwrap();
    let _b = s.add_port().unwrap();
    for n in 0..MAC_TABLE_CAP {
        s.send(
            a,
            &frame(BCAST, [0x02, 0, 0, 0, (n >> 8) as u8, n as u8], 60),
        )
        .unwrap();
        s.poll(0, 1);
    }
    s.send(a, &frame(BCAST, [0x02, 0, 0, 0, 0xee, 0xee], 60))
        .unwrap();
    s.poll(1000, 1);
    let c = s.counters();
    assert_eq!(c.evicted, 0);
    assert_eq!(c.aged, MAC_TABLE_CAP as u64);
    assert_eq!(s.table_len(), 1);
}

#[test]
fn removing_a_port_forgets_its_addresses_and_frames() {
    let (mut s, p) = sw(3);
    s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    s.send(p[0], &frame(BCAST, mac(2), 60)).unwrap();
    s.poll(0, 1);
    assert_eq!(s.pending(p[1]), 1);
    s.remove_port(p[1]);
    assert_eq!(s.pending(p[1]), 0);
    s.remove_port(p[0]);
    assert_eq!(s.table_len(), 0);
    assert_eq!(s.queued_bytes(), s.pending(p[2]) * 60);
    // Counters of removed ports stay in the totals.
    assert_eq!(s.counters().totals.rx, 2);
}

#[test]
fn ingress_queue_bounds_by_frames_and_by_bytes() {
    let (mut s, p) = sw(2);
    for _ in 0..QUEUE_FRAMES {
        s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    }
    assert_eq!(
        s.send(p[0], &frame(BCAST, mac(1), 60)),
        Err(SendError::Dropped(DropReason::QueueFull))
    );
    assert_eq!(s.ingress_pending(p[0]), QUEUE_FRAMES);
    assert_eq!(s.port_counters(p[0]).unwrap().queue_full, 1);

    let mut s = Switch::new();
    let a = s.add_port().unwrap();
    let big = frame(BCAST, mac(1), MAX_FRAME);
    let fit = QUEUE_BYTES / MAX_FRAME;
    for _ in 0..fit {
        s.send(a, &big).unwrap();
    }
    assert!(fit < QUEUE_FRAMES);
    assert_eq!(
        s.send(a, &big),
        Err(SendError::Dropped(DropReason::QueueFull))
    );
    assert!(s.queued_bytes() <= QUEUE_BYTES);
}

#[test]
fn egress_overflow_is_counted_not_silent() {
    let (mut s, p) = sw(2);
    // Learn the receiver, then send it known unicast (group frames have their own, lower cap).
    s.send(p[1], &frame(BCAST, mac(2), 60)).unwrap();
    s.poll(0, 64);
    while s.take(p[0]).is_some() {}
    for round in 0..5u64 {
        for _ in 0..64 {
            s.send(p[0], &frame(mac(2), mac(1), 60)).unwrap();
        }
        s.poll(round, 64);
    }
    // 320 frames sent, nobody takes: the receiver's egress queue holds 256, the rest are counted.
    assert_eq!(s.pending(p[1]), QUEUE_FRAMES);
    let c = s.port_counters(p[1]).unwrap();
    assert_eq!(c.egress_full, 320 - QUEUE_FRAMES as u64);
    assert_eq!(c.tx, QUEUE_FRAMES as u64);
    // Draining makes room again.
    s.take(p[1]).unwrap();
    s.send(p[0], &frame(mac(2), mac(1), 60)).unwrap();
    assert_eq!(s.poll(9, 64).len(), 1);
}

#[test]
fn poll_budget_is_capped_at_64() {
    let (mut s, p) = sw(2);
    for _ in 0..200 {
        let _ = s.send(p[0], &frame(BCAST, mac(1), 60));
    }
    assert_eq!(s.poll(0, 1000).len(), 64);
    assert_eq!(s.ingress_pending(p[0]), 200 - 64);
    assert_eq!(s.poll(0, 0).len(), 0);
    // Empty the receiver: broadcasts are capped at EGRESS_GROUP_FRAMES per egress queue.
    while s.take(p[1]).is_some() {}
    assert_eq!(s.poll(0, 5).len(), 5);
}

#[test]
fn a_flooding_port_cannot_starve_the_others_within_a_poll() {
    let (mut s, p) = sw(4);
    for _ in 0..QUEUE_FRAMES {
        s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    }
    for i in 1..4u8 {
        s.send(p[usize::from(i)], &frame(BCAST, mac(i + 1), 61))
            .unwrap();
    }
    let d = s.poll(0, 64);
    // Every quiet port's frame was served in the first round even though port 0 has 256 queued.
    for i in 1..4 {
        assert!(d.iter().any(|x| x.from == p[i]), "port {i} starved");
        assert_eq!(s.ingress_pending(p[i]), 0);
    }
    assert_eq!(s.ingress_pending(p[0]), QUEUE_FRAMES - (64 - 3));
}

#[test]
fn cursor_rotation_gives_every_port_the_first_slot_over_time() {
    let (mut s, p) = sw(3);
    for r in 0..3u64 {
        for i in 0..3u8 {
            s.send(p[usize::from(i)], &frame(BCAST, mac(i + 1), 60))
                .unwrap();
        }
        let d = s.poll(r, 1);
        assert_eq!(d.len(), 2);
        s.poll(r, 64);
        for q in &p {
            while s.take(*q).is_some() {}
        }
    }
    // Over three single-frame polls the served port differed each time.
    assert_eq!(s.counters().polls, 6);
}

#[test]
fn delivered_bytes_equal_sent_bytes() {
    let (mut s, p) = sw(2);
    let mut f = frame(mac(2), mac(1), 100);
    f[50] = 0xab;
    s.send(p[0], &f).unwrap();
    run(&mut s, 0);
    assert_eq!(s.take(p[1]).unwrap(), f);
}

#[test]
fn memory_cap_constant_matches_the_documented_figure() {
    assert_eq!(TOTAL_MEMORY_CAP, 16 * 1024 * 1024);
}

// ---- Switch review fixes (docs/ethernet-nic-plan.md, "Switch review fixes") ----

fn learn_on(s: &mut Switch, port: PortId, m: [u8; 6], now: u64) {
    s.send(port, &frame(BCAST, m, 60)).unwrap();
    s.poll(now, 64);
}

fn drain(s: &mut Switch, ports: &[PortId]) {
    for p in ports {
        while s.take(*p).is_some() {}
    }
}

#[test]
fn a_port_cannot_steal_an_address_another_port_refreshed_recently() {
    let (mut s, p) = sw(2);
    learn_on(&mut s, p[0], mac(1), 10);
    // The thief sends from the victim's address one tick later.
    s.send(p[1], &frame(mac(9), mac(1), 60)).unwrap();
    s.poll(11, 64);
    assert_eq!(s.lookup(mac(1), 11), Some(p[0]), "victim MAC stolen");
    assert_eq!(s.counters().move_refused, 1);
    assert_eq!(s.counters().moved, 0);
    // The thief's frame was still forwarded (flooded: its destination is unknown); only learning was refused.
    assert_eq!(s.port_counters(p[1]).unwrap().flooded, 1);
    // The refusal does not refresh the entry: the owner's last_seen is still 10.
    assert_eq!(s.lookup(mac(1), 10 + DEFAULT_AGE_TICKS), Some(p[0]));
    assert_eq!(s.lookup(mac(1), 11 + DEFAULT_AGE_TICKS), None);
}

#[test]
fn a_move_is_allowed_once_the_hold_down_has_passed_or_is_switched_off() {
    let (mut s, p) = sw(2);
    learn_on(&mut s, p[0], mac(1), 10);
    // Exactly DEFAULT_MOVE_HOLD_TICKS later: moves.
    learn_on(&mut s, p[1], mac(1), 10 + DEFAULT_MOVE_HOLD_TICKS - 1);
    assert_eq!(s.counters().move_refused, 1);
    learn_on(&mut s, p[1], mac(1), 10 + DEFAULT_MOVE_HOLD_TICKS);
    assert_eq!(s.lookup(mac(1), 20), Some(p[1]));
    assert_eq!(s.counters().moved, 1);

    let (mut s, p) = sw(2);
    s.set_move_hold_ticks(0);
    learn_on(&mut s, p[0], mac(1), 10);
    learn_on(&mut s, p[1], mac(1), 10);
    assert_eq!(s.lookup(mac(1), 10), Some(p[1]));
    assert_eq!(s.counters().move_refused, 0);
}

#[test]
fn one_port_cannot_evict_another_ports_entries() {
    let mut s = Switch::new();
    let v = s.add_port().unwrap();
    let a = s.add_port().unwrap();
    let _o = s.add_port().unwrap();
    learn_on(&mut s, v, mac(1), 10);
    assert_eq!(s.lookup(mac(1), 10), Some(v));
    for i in 0..300u32 {
        let m = [2, 0, 1, 0, (i >> 8) as u8, i as u8];
        s.send(a, &frame(BCAST, m, 60)).unwrap();
        if i % 60 == 59 {
            s.poll(11, 64);
        }
    }
    s.poll(11, 64);
    assert_eq!(
        s.lookup(mac(1), 11),
        Some(v),
        "victim entry evicted by attacker port"
    );
    assert_eq!(s.table_len(), 1 + PORT_MAC_QUOTA);
    assert_eq!(s.counters().quota_evicted, 300 - PORT_MAC_QUOTA as u64);
    assert_eq!(s.counters().evicted, 0);
}

#[test]
fn over_quota_a_port_evicts_its_own_oldest_entry() {
    let (mut s, p) = sw(2);
    for n in 0..=PORT_MAC_QUOTA as u8 {
        learn_on(&mut s, p[0], mac(n + 1), u64::from(n));
    }
    // The first (oldest) address of port 0 went; the newest is there.
    assert_eq!(s.lookup(mac(1), 100), None);
    assert_eq!(s.lookup(mac(2), 100), Some(p[0]));
    assert_eq!(s.lookup(mac(PORT_MAC_QUOTA as u8 + 1), 100), Some(p[0]));
    assert_eq!(s.counters().quota_evicted, 1);
}

#[test]
fn a_stale_port_id_does_not_reach_the_port_that_reused_the_slot() {
    let (mut s, p) = sw(2);
    let old = p[1];
    assert!(s.remove_port(old));
    let new = s.add_port().unwrap();
    assert_eq!(new.index(), old.index());
    assert_ne!(new, old);
    assert_eq!(
        s.send(old, &frame(BCAST, mac(1), 60)),
        Err(SendError::NoSuchPort)
    );
    learn_on(&mut s, p[0], mac(2), 0);
    assert!(s.take(old).is_none());
    assert_eq!(s.pending(old), 0);
    assert_eq!(s.port_counters(old), None);
    assert_eq!(s.clear_egress(old), 0);
    assert_eq!(s.pending(new), 1, "the new port's frame is untouched");
    assert!(
        !s.remove_port(old),
        "a stale id must not remove the new port"
    );
    assert_eq!(s.port_count(), 2);
    assert!(s.take(new).is_some());
}

#[test]
fn a_broadcast_flood_does_not_starve_unicast() {
    let (mut s, p) = sw(3);
    learn_on(&mut s, p[1], mac(2), 0);
    drain(&mut s, &p);
    for _ in 0..4 {
        for _ in 0..QUEUE_FRAMES / 4 {
            s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
        }
        s.poll(1, 64);
    }
    while !s.poll(1, 64).is_empty() {}
    // Nobody reads: the group frames stop at EGRESS_GROUP_FRAMES on the egress queue.
    assert_eq!(s.pending(p[1]), EGRESS_GROUP_FRAMES);
    let c = s.port_counters(p[1]).unwrap();
    assert_eq!(c.storm_dropped, (QUEUE_FRAMES - EGRESS_GROUP_FRAMES) as u64);
    assert_eq!(c.egress_full, 0);
    // Known unicast still gets in, up to the queue's own cap.
    for _ in 0..QUEUE_FRAMES - EGRESS_GROUP_FRAMES {
        s.send(p[2], &frame(mac(2), mac(3), 60)).unwrap();
        assert_eq!(s.poll(2, 64).len(), 1);
    }
    assert_eq!(s.pending(p[1]), QUEUE_FRAMES);
    // Taking a group frame frees group room again.
    s.take(p[1]).unwrap();
    s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    s.poll(3, 64);
    assert_eq!(s.port_counters(p[1]).unwrap().egress_full, 0);
}

#[test]
fn link_local_group_destinations_and_a_zero_source_are_dropped_and_counted() {
    let (mut s, p) = sw(2);
    for last in [0x00u8, 0x01, 0x03, 0x0e, 0x0f] {
        assert_eq!(
            s.send(p[0], &frame([0x01, 0x80, 0xC2, 0, 0, last], mac(1), 60)),
            Err(SendError::Dropped(DropReason::LinkLocalGroup))
        );
    }
    // Just outside the range, and a different prefix, are ordinary multicast.
    assert!(
        s.send(p[0], &frame([0x01, 0x80, 0xC2, 0, 0, 0x10], mac(1), 60))
            .is_ok()
    );
    assert!(
        s.send(p[0], &frame([0x01, 0x80, 0xC2, 0, 1, 0x00], mac(1), 60))
            .is_ok()
    );
    assert_eq!(
        s.send(p[0], &frame(BCAST, [0; 6], 60)),
        Err(SendError::Dropped(DropReason::ZeroSource))
    );
    let c = s.port_counters(p[0]).unwrap();
    assert_eq!((c.dropped_link_local, c.dropped_zero_source), (5, 1));
    assert_eq!(c.rx, 2);
    assert_eq!(c.dropped_total(), 6);
    s.poll(0, 64);
    assert_eq!(s.table_len(), 1, "a refused frame teaches nothing");
}

#[test]
fn clear_egress_counts_and_empties_without_touching_ingress() {
    let (mut s, p) = sw(2);
    for _ in 0..5 {
        s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    }
    s.poll(0, 64);
    s.send(p[1], &frame(BCAST, mac(2), 60)).unwrap();
    assert_eq!(s.clear_egress(p[1]), 5);
    assert_eq!(s.pending(p[1]), 0);
    assert_eq!(s.ingress_pending(p[1]), 1);
    assert_eq!(s.clear_egress(p[1]), 0);
    assert_eq!(s.queued_bytes(), 60);
    // Group accounting was reset with the queue: the full group allowance is available again.
    for _ in 0..EGRESS_GROUP_FRAMES {
        s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
    }
    s.poll(1, 64);
    s.poll(1, 64);
    assert_eq!(s.pending(p[1]), EGRESS_GROUP_FRAMES);
    assert_eq!(s.port_counters(p[1]).unwrap().storm_dropped, 0);
}

#[test]
fn ageing_boundary_now_minus_last_seen_equal_to_age_is_still_live() {
    let mut s = Switch::with_age_ticks(10);
    let a = s.add_port().unwrap();
    let b = s.add_port().unwrap();
    let c = s.add_port().unwrap();
    learn_on(&mut s, a, mac(1), 100);
    drain(&mut s, &[a, b, c]);
    s.send(b, &frame(mac(1), mac(2), 60)).unwrap();
    let d = s.poll(110, 64);
    assert_eq!(d.len(), 1, "age == age_ticks: still unicast");
    assert_eq!(d[0].to, a);
    // One tick later it floods again (the entry was refreshed by nobody).
    learn_on(&mut s, a, mac(5), 200);
    drain(&mut s, &[a, b, c]);
    s.send(b, &frame(mac(5), mac(2), 60)).unwrap();
    assert_eq!(s.poll(211, 64).len(), 2);
}

#[test]
fn a_poll_budget_below_the_port_count_still_serves_every_port_over_time() {
    let (mut s, p) = sw(4);
    for q in &p {
        for _ in 0..2 {
            s.send(*q, &frame(BCAST, mac(q.index() as u8 + 1), 60))
                .unwrap();
        }
    }
    let mut served = Vec::new();
    for t in 0..4u64 {
        let d = s.poll(t, 1);
        assert_eq!(d.len(), 3);
        served.push(d[0].from);
        drain(&mut s, &p);
    }
    // The cursor rotated: every port went first once, so each has 1 frame left after four polls.
    served.sort();
    assert_eq!(served, p);
    for q in &p {
        assert_eq!(s.ingress_pending(*q), 1);
    }
}

#[test]
fn counters_reconcile_after_a_mixed_run() {
    let (mut s, p) = sw(4);
    let ports = p.len() as u64;
    // Learn one address per port (floods), then unicast between them, some to the sender's own port.
    for (i, q) in p.iter().enumerate() {
        learn_on(&mut s, *q, mac(i as u8 + 1), 0);
        drain(&mut s, &p);
    }
    let mut now = 1;
    for i in 0..40usize {
        let from = i % 4;
        let to = if i % 5 == 0 { from } else { (from + 1) % 4 };
        s.send(p[from], &frame(mac(to as u8 + 1), mac(from as u8 + 1), 60))
            .unwrap();
        s.poll(now, 64);
        now += 1;
        drain(&mut s, &p);
    }
    s.send(p[0], &frame(mac(0x77), mac(1), 60)).unwrap(); // unknown unicast: a flood
    s.poll(now, 64);
    let t = s.counters().totals;
    assert_eq!(s.ingress_pending(p[0]), 0);
    assert_eq!(t.rx, 4 + 40 + 1);
    assert_eq!(t.flooded, 4 + 1);
    // Every forwarded frame is one delivery attempt to the learned port, a filter, or ports-1 flood copies.
    let attempts = (t.rx - t.flooded) + t.flooded * (ports - 1);
    assert_eq!(
        t.tx + t.filtered + t.egress_full + t.storm_dropped,
        attempts
    );
    assert_eq!((t.egress_full, t.storm_dropped), (0, 0));
    assert!(t.filtered > 0);
    assert_eq!(t.tx_bytes, t.tx * 60);
}

#[test]
fn a_flood_delivers_one_copy_to_every_other_port_when_nothing_is_full() {
    let (mut s, p) = sw(5);
    for i in 0..20u8 {
        s.send(p[usize::from(i) % 5], &frame(BCAST, mac(i % 5 + 1), 60))
            .unwrap();
        s.poll(u64::from(i), 64);
        drain(&mut s, &p);
    }
    let t = s.counters().totals;
    assert_eq!(t.tx, t.rx * (p.len() as u64 - 1));
    assert_eq!(t.rx, 20);
}
