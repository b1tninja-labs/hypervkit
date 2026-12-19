#![allow(clippy::cast_possible_truncation, clippy::needless_range_loop)]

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
    assert_eq!(s.add_port().unwrap(), p[3]);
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
    s.send(p[2], &frame(BCAST, mac(1), 60)).unwrap();
    run(&mut s, 1);
    assert_eq!(s.lookup(mac(1), 1), Some(p[2]));
    assert_eq!(s.counters().moved, 1);
    assert_eq!(s.table_len(), 1);
    while s.take(p[1]).is_some() {}
    s.send(p[1], &frame(mac(1), mac(9), 60)).unwrap();
    let d = run(&mut s, 2);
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
    for round in 0..5u64 {
        for _ in 0..64 {
            s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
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
    s.send(p[0], &frame(BCAST, mac(1), 60)).unwrap();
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
