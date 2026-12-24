//! Two or more virtio-net devices, driven like `hypervkit-virtio/tests/net_driver.rs` drives one, talking
//! through the in-process switch. No guest, no partition.

#![cfg(feature = "virtio")]
#![allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]

mod common;

use common::{BCAST, Guest, eth};
use hypervkit_netport::SwitchHandle;
use hypervkit_netswitch::{
    EGRESS_GROUP_FRAMES, MAX_FRAME, POLL_BUDGET, QUEUE_FRAMES, Switch, TOTAL_MEMORY_CAP,
};

const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0xa1];
const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0xb2];
const MAC_C: [u8; 6] = [0x02, 0, 0, 0, 0, 0xc3];

#[test]
fn a_broadcast_reaches_the_others_not_the_sender_and_the_unicast_reply_reaches_only_the_asker() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    let mut c = Guest::new(&h, MAC_C);

    let who_has = eth(BCAST, MAC_A, b"who has B");
    a.send(&who_has);
    assert_eq!(h.table_len(), 0, "nothing learned before the pump");
    let r = h.pump(1, 64);
    assert_eq!(r.deliveries, 2, "flooded to B and C");
    assert_eq!(b.recv(), Some(who_has.clone()));
    assert_eq!(c.recv(), Some(who_has.clone()));
    assert_eq!(a.recv(), None, "no echo to the sender");
    assert_eq!(h.lookup(MAC_A, 1), Some(a.port.id()), "learned A's port");
    assert_eq!(a.port.switch_counters().flooded, 1);

    let is_at = eth(MAC_A, MAC_B, b"B is here");
    b.send(&is_at);
    let r = h.pump(2, 64);
    assert_eq!(r.deliveries, 1, "learned unicast goes to one port");
    assert_eq!(a.recv(), Some(is_at));
    assert_eq!(c.recv(), None, "C does not see unicast to A");
    assert_eq!(b.recv(), None);
    assert_eq!(h.lookup(MAC_B, 2), Some(b.port.id()));
    assert_eq!(b.port.switch_counters().flooded, 0);
    assert_eq!(b.port.switch_counters().learned, 1);

    // A unicast to B now also goes to B only.
    let data = eth(MAC_B, MAC_A, b"data");
    a.send(&data);
    assert_eq!(h.pump(3, 64).deliveries, 1);
    assert_eq!(b.recv(), Some(data));
    assert_eq!(c.recv(), None);

    // Counters.
    let t = h.counters().totals;
    assert_eq!((t.rx, t.tx, t.flooded, t.learned), (3, 4, 1, 2));
    assert_eq!(a.port.stats().tx_frames, 2);
    assert_eq!(a.port.stats().rx_frames, 1);
    assert_eq!(b.w.dev.device().transmitted(), 1);
    assert_eq!(b.w.dev.device().received(), 2);
}

#[test]
fn a_frame_to_ones_own_learned_address_is_filtered_not_echoed() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    a.send(&eth(BCAST, MAC_A, b"hello"));
    let _ = h.pump(1, 64);
    assert_eq!(b.recv_all().len(), 1);
    a.send(&eth(MAC_A, MAC_A, b"to myself"));
    assert_eq!(h.pump(2, 64).deliveries, 0);
    assert_eq!(a.recv(), None);
    assert_eq!(b.recv(), None);
    assert_eq!(a.port.switch_counters().filtered, 1);
}

#[test]
fn frames_arrive_in_the_order_they_were_sent() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    let mut sent = Vec::new();
    for round in 0..4u8 {
        for k in 0..4u8 {
            let f = eth(BCAST, MAC_A, &[round, k, 0xee]);
            a.send(&f);
            sent.push(f);
        }
        let _ = h.pump(u64::from(round), 64);
    }
    assert_eq!(b.recv_all(), sent);
}

#[test]
fn what_the_switch_refuses_is_counted_on_the_port_the_device_and_the_switch() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    // Over the switch's MAX_FRAME (9014) but within the virtio device's own limit.
    a.send(&eth(BCAST, MAC_A, &vec![0u8; MAX_FRAME - 13]));
    // Group bit in the source address.
    a.send(&eth(MAC_B, [0x03, 0, 0, 0, 0, 1], b"bad source"));
    // The largest the switch takes.
    let ok = eth(BCAST, MAC_A, &vec![1u8; MAX_FRAME - 14]);
    assert_eq!(ok.len(), MAX_FRAME);
    a.send(&ok);
    let _ = h.pump(1, 64);
    let s = a.port.stats();
    assert_eq!((s.tx_frames, s.tx_refused), (1, 2));
    let c = a.port.switch_counters();
    assert_eq!((c.dropped_oversize, c.dropped_bad_source), (1, 1));
    assert_eq!(a.w.dev.device().dropped_tx_backend(), 2);
    assert_eq!(b.recv(), Some(ok), "the legal frame went through");
    assert_eq!(b.recv(), None);
}

#[test]
fn a_flooding_port_cannot_starve_another_port_ingress_or_egress() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let b = Guest::new(&h, MAC_B);
    let mut c = Guest::new(&h, MAC_C);

    // A sends far more than its ingress queue holds, with no pump in between.
    let mut refused = 0u64;
    for k in 0..(QUEUE_FRAMES as u32 + 40) {
        a.send(&eth(BCAST, MAC_A, &k.to_le_bytes()));
        refused = a.port.stats().tx_refused;
    }
    assert_eq!(a.port.ingress_pending(), QUEUE_FRAMES);
    assert_eq!(refused, 40, "the surplus is refused and counted");
    assert_eq!(a.port.switch_counters().queue_full, 40);

    // C sends one frame; with a budget of two (one per port in turn) it is forwarded in the first poll.
    let mine = eth(MAC_A, MAC_C, b"C to A");
    c.send(&mine);
    let _ = h.pump(1, 2);
    assert_eq!(
        c.port.ingress_pending(),
        0,
        "C was served within two frames"
    );
    let got = a.recv_all();
    assert_eq!(got, [mine], "C's frame; A never sees its own flood");

    // B never reads. A's remaining flood fills B's egress queue; the overflow is counted, memory stays bounded.
    let _ = h.pump(2, POLL_BUDGET * 4);
    for round in 0..2u8 {
        for k in 0..QUEUE_FRAMES as u32 {
            a.send(&eth(BCAST, MAC_A, &[round, k as u8, 1]));
        }
        for t in 0..8 {
            let _ = h.pump(10 + t, POLL_BUDGET);
        }
    }
    // A broadcast flood stops at the group allowance of the egress queue (EGRESS_GROUP_FRAMES), counted as
    // `storm_dropped` (before the storm cap this test pinned a full queue of 256 and `egress_full`).
    assert_eq!(b.port.pending(), EGRESS_GROUP_FRAMES);
    assert!(b.port.switch_counters().storm_dropped > 0);
    assert_eq!(b.port.switch_counters().egress_full, 0);
    // C's egress queue overflowed too (it was not reading either).
    assert!(c.port.switch_counters().storm_dropped > 0);
    assert!(h.counters().totals.storm_dropped >= b.port.switch_counters().storm_dropped);

    // A new frame from C still gets through to A while B is stuck.
    let again = eth(MAC_A, MAC_C, b"C to A again");
    c.send(&again);
    let _ = h.pump(41, POLL_BUDGET);
    assert_eq!(a.recv(), Some(again));
    assert!(h.queued_bytes() <= TOTAL_MEMORY_CAP);
}

#[test]
fn a_device_reset_flushes_what_waited_for_the_guest_and_counts_it() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    for k in 0..5u8 {
        a.send(&eth(BCAST, MAC_A, &[k]));
    }
    let _ = h.pump(1, 64);
    assert_eq!(b.port.pending(), 5);
    let resets_before = b.port.stats().resets;
    b.reset();
    assert_eq!(b.port.pending(), 0, "nothing reaches the next session");
    let s = b.port.stats();
    assert_eq!((s.flushed, s.resets), (5, resets_before + 1));
    // The reset device is still attached: A's later frame is queued for B, and A's own frames in flight stay.
    a.send(&eth(BCAST, MAC_A, b"after"));
    let _ = h.pump(2, 64);
    assert_eq!(b.port.pending(), 1);
    assert_eq!(h.port_count(), 2);
}

#[test]
fn dropping_the_device_detaches_the_port_and_forgets_its_addresses() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    let c = Guest::new(&h, MAC_C);
    a.send(&eth(BCAST, MAC_A, b"hi"));
    let _ = h.pump(1, 64);
    assert_eq!(h.lookup(MAC_A, 1), Some(a.port.id()));
    assert_eq!(h.port_count(), 3);
    drop(a);
    assert_eq!(h.port_count(), 2);
    assert_eq!(h.lookup(MAC_A, 1), None);
    // A frame for the departed address floods to the others and does not fail.
    b.send(&eth(MAC_A, MAC_B, b"anyone"));
    assert_eq!(h.pump(2, 64).deliveries, 1, "only C is left to flood to");
    drop(c);
    assert_eq!(h.port_count(), 1);
    // The slot is reusable.
    assert!(h.attach().is_ok());
}

#[test]
fn the_tick_is_the_callers_a_stale_entry_floods_and_a_backwards_tick_is_counted() {
    let h = SwitchHandle::wrap(Switch::with_age_ticks(10));
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    let mut c = Guest::new(&h, MAC_C);
    a.send(&eth(BCAST, MAC_A, b"learn A at tick 5"));
    assert_eq!(h.pump(5, 64).tick, 5);
    let _ = (b.recv_all(), c.recv_all());

    b.send(&eth(MAC_A, MAC_B, b"fresh"));
    let _ = h.pump(8, 64);
    assert_eq!(a.recv().map(|f| f.len()), Some(14 + 5));
    assert_eq!(c.recv(), None, "A's entry is live: unicast");

    // 100 ticks later the entry has aged out: the same frame floods and C sees it.
    b.send(&eth(MAC_A, MAC_B, b"stale"));
    let _ = h.pump(100, 64);
    assert!(a.recv().is_some());
    assert!(c.recv().is_some(), "flooded because the entry expired");

    // A tick that goes backwards is clamped to the last one and counted.
    assert_eq!(h.tick_regressions(), 0);
    let r = h.pump(3, 64);
    assert_eq!(r.tick, 100);
    assert_eq!(h.tick_regressions(), 1);
}

#[test]
fn a_pump_forwards_at_most_its_budget_and_the_rest_waits() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    for k in 0..8u8 {
        a.send(&eth(BCAST, MAC_A, &[k]));
    }
    assert_eq!(h.pump(1, 3).deliveries, 3);
    assert_eq!(a.port.ingress_pending(), 5);
    assert_eq!(
        h.pump(2, 1000).deliveries,
        5,
        "the budget is capped, not exceeded: 5 were left"
    );
    assert_eq!(b.recv_all().len(), 8);
}
