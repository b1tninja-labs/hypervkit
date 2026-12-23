//! Second review pass over `hypervkit-netswitch`: the ingress port of a delivered frame, a pinned destination whose
//! egress is full, and the per-port reconciliation of frames dropped at forwarding.
#![allow(clippy::cast_possible_truncation)]

use hypervkit_netswitch::{PortId, QUEUE_FRAMES, Switch};

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

fn frame(dst: [u8; 6], src: [u8; 6], tag: u8) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x08;
    f[14] = tag;
    f
}

fn sw(n: usize) -> (Switch, Vec<PortId>) {
    let mut s = Switch::new();
    let p = (0..n).map(|_| s.add_port().unwrap()).collect();
    (s, p)
}

#[test]
fn a_delivered_frame_names_the_port_it_came_in_on() {
    let (mut s, p) = sw(4);
    // Learn mac(4) on p[3], then a unicast from p[1] and a flood from p[2].
    s.send(p[3], &frame([0xff; 6], mac(4), 0)).unwrap();
    let _ = s.poll(0, 64);
    for q in &p {
        while s.take(*q).is_some() {}
    }
    s.send(p[1], &frame(mac(4), mac(2), 1)).unwrap();
    s.send(p[2], &frame([0xff; 6], mac(3), 2)).unwrap();
    let _ = s.poll(1, 64);
    let (f, from) = s.take_with_source(p[3]).unwrap();
    assert_eq!((f[14], from), (1, p[1]), "the unicast");
    let (f, from) = s.take_with_source(p[3]).unwrap();
    assert_eq!((f[14], from), (2, p[2]), "the flood");
    let (f, from) = s.take_with_source(p[0]).unwrap();
    assert_eq!(
        (f[14], from),
        (2, p[2]),
        "the flood reaches the others with its source"
    );
    assert!(s.take_with_source(p[3]).is_none());
    // `take` is the same queue.
    s.send(p[1], &frame(mac(4), mac(2), 7)).unwrap();
    let _ = s.poll(2, 64);
    assert_eq!(s.take(p[3]).unwrap()[14], 7);
}

#[test]
fn the_source_of_a_queued_frame_survives_the_removal_of_that_port_without_reaching_another() {
    let (mut s, p) = sw(3);
    s.send(p[1], &frame([0xff; 6], mac(2), 1)).unwrap();
    let _ = s.poll(0, 64);
    assert!(s.remove_port(p[1]));
    let again = s.add_port().unwrap();
    assert_eq!(again.index(), p[1].index(), "the slot is reused");
    let (_, from) = s.take_with_source(p[0]).unwrap();
    assert_eq!(from, p[1], "the id the frame came in on");
    assert_ne!(from, again, "a new port with the same slot is another id");
}

/// A pinned destination whose egress queue is full: the frame is refused there (counted `egress_full`), and a pinned
/// unicast destination never turns into a flood to the other ports.
#[test]
fn a_pinned_destination_with_a_full_egress_counts_egress_full_and_does_not_flood() {
    let (mut s, p) = sw(3);
    let (owner, sender, bystander) = (p[0], p[1], p[2]);
    s.pin_mac(owner, mac(1)).unwrap();
    // Fill the owner's egress queue: QUEUE_FRAMES unicast frames, nobody takes them.
    for i in 0..QUEUE_FRAMES {
        s.send(sender, &frame(mac(1), mac(2), i as u8)).unwrap();
    }
    for t in 0..8 {
        let _ = s.poll(t, 64);
    }
    assert_eq!(s.pending(owner), QUEUE_FRAMES);
    let before = s.port_counters(owner).unwrap();
    assert_eq!(before.egress_full, 0);
    for i in 0..10u8 {
        s.send(sender, &frame(mac(1), mac(2), i)).unwrap();
    }
    let out = s.poll(9, 64);
    assert!(out.is_empty(), "nothing was queued for anyone");
    let after = s.port_counters(owner).unwrap();
    assert_eq!(after.egress_full, 10, "counted on the full port");
    assert_eq!(after.tx, before.tx, "no delivery");
    assert_eq!(s.pending(bystander), 0, "the pin does not flood");
    assert_eq!(s.port_counters(sender).unwrap().flooded, 0);
    // The owner drains one frame: the next frame is delivered again.
    assert!(s.take(owner).is_some());
    s.send(sender, &frame(mac(1), mac(2), 99)).unwrap();
    assert_eq!(s.poll(10, 64).len(), 1);
}

/// Every frame a port got into its ingress queue ends in one counter: delivered (`tx` of the unicast destination),
/// refused there (`egress_full`), filtered, dropped late, or still queued. The late drop is counted on the sending
/// port, in `dropped_pinned_late` (and in the switch-wide `pinned_late_dropped`).
#[test]
fn a_frame_dropped_late_is_counted_on_its_sending_port_and_the_ledger_closes() {
    let (mut s, p) = sw(3);
    let (owner, atk, vic) = (p[0], p[1], p[2]);
    // The victim's address is learned, so every frame below is plain unicast.
    s.send(vic, &frame([0xff; 6], mac(9), 0)).unwrap();
    let _ = s.poll(0, 64);
    while s.take(owner).is_some() {}
    while s.take(atk).is_some() {}
    for i in 0..6u8 {
        s.send(atk, &frame(mac(9), mac(5), i)).unwrap();
    }
    // Two are forwarded before the pin lands; four are still queued when it does.
    assert_eq!(s.poll(1, 2).len(), 2);
    s.pin_mac(owner, mac(5)).unwrap();
    // The attacker keeps sending: refused at ingress, so not in rx.
    for i in 0..3u8 {
        assert!(s.send(atk, &frame(mac(9), mac(5), i)).is_err());
    }
    assert_eq!(s.poll(2, 64).len(), 0);
    let a = s.port_counters(atk).unwrap();
    let v = s.port_counters(vic).unwrap();
    assert_eq!(a.rx, 6);
    assert_eq!(a.dropped_pinned_source, 3, "ingress refusals only");
    assert_eq!(
        a.dropped_pinned_late, 4,
        "the four that were queued, on the sender"
    );
    assert_eq!(s.counters().pinned_late_dropped, 4);
    assert_eq!(s.port_counters(owner).unwrap().dropped_pinned_late, 0);
    assert_eq!(v.dropped_pinned_late, 0);
    assert_eq!(v.tx, 2);
    // The ledger of the sending port closes: rx = delivered + egress_full + filtered + late + still queued.
    assert_eq!(
        a.rx,
        v.tx + v.egress_full + a.filtered + a.dropped_pinned_late + s.ingress_pending(atk) as u64
    );
    // The switch-wide totals carry the same figure, and a removed port's count is kept.
    assert_eq!(s.counters().totals.dropped_pinned_late, 4);
    assert!(s.remove_port(atk));
    assert_eq!(s.counters().totals.dropped_pinned_late, 4);
}
