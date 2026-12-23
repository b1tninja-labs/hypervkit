//! Test-gap pass over `hypervkit-netswitch`: static address pins (no test touched them), the link-local group
//! predicate at its edges, and a fixed-seed model run with pins, spoofed sources, port removal and slot reuse.
#![allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]

use hypervkit_netswitch::{
    DropReason, MAC_TABLE_CAP, MAX_PORTS, PORT_PIN_MAX, PinError, PortId, SendError, Switch,
    is_link_local_group,
};

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

fn frame(dst: [u8; 6], src: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x08;
    f
}

fn sw(n: usize) -> (Switch, Vec<PortId>) {
    let mut s = Switch::new();
    let p = (0..n).map(|_| s.add_port().unwrap()).collect();
    (s, p)
}

#[test]
fn the_link_local_predicate_is_exact_on_every_byte_and_on_length() {
    let base = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];
    for last in 0..=255u8 {
        let mut d = base;
        d[5] = last;
        assert_eq!(is_link_local_group(&d), last <= 0x0F, "last byte {last:#x}");
    }
    // Any other byte of the prefix, changed, is not link-local.
    for i in 0..5 {
        for v in 0..=255u8 {
            if v == base[i] {
                continue;
            }
            let mut d = base;
            d[i] = v;
            assert!(!is_link_local_group(&d), "byte {i} = {v:#x}");
        }
    }
    // Too short is not link-local (and does not panic); extra bytes after the address are ignored.
    for len in 0..6 {
        assert!(!is_link_local_group(&base[..len]), "len {len}");
    }
    let mut long = base.to_vec();
    long.extend([0xFF; 20]);
    assert!(is_link_local_group(&long));
    assert!(!is_link_local_group(&[]));
}

#[test]
fn pin_mac_refuses_exactly_what_it_documents_and_counts_every_refusal_but_a_missing_port() {
    let (mut s, p) = sw(3);
    assert_eq!(s.pin_mac(p[0], mac(1)), Ok(()));
    assert_eq!(s.pinned(mac(1)), Some(p[0]));
    // Pinning again on the same port is accepted and counts as nothing.
    assert_eq!(s.pin_mac(p[0], mac(1)), Ok(()));
    assert_eq!(s.counters().pin_refused, 0);
    // Another port may not take it.
    assert_eq!(s.pin_mac(p[1], mac(1)), Err(PinError::PinnedElsewhere));
    assert_eq!(s.pinned(mac(1)), Some(p[0]));
    // Group addresses (any address with the low bit of byte 0 set) and all-zero are refused.
    for first in [0x01u8, 0x03, 0x33, 0x81, 0xFF] {
        assert_eq!(
            s.pin_mac(p[1], [first, 0, 0, 0, 0, 9]),
            Err(PinError::BadMac),
            "first byte {first:#x}"
        );
    }
    assert_eq!(s.pin_mac(p[1], [0; 6]), Err(PinError::BadMac));
    // A unicast address with other bits set (locally administered, vendor) is fine.
    assert_eq!(s.pin_mac(p[1], [0xFE, 1, 2, 3, 4, 5]), Ok(()));
    assert_eq!(s.pin_mac(p[1], [0x00, 0, 0, 0, 0, 1]), Ok(()));
    assert_eq!(s.counters().pin_refused, 1 + 5 + 1);
    // A removed port cannot pin, and that refusal is not counted.
    let gone = p[2];
    assert!(s.remove_port(gone));
    let before = s.counters().pin_refused;
    assert_eq!(s.pin_mac(gone, mac(7)), Err(PinError::NoSuchPort));
    assert_eq!(s.counters().pin_refused, before);
    assert_eq!(s.pinned(mac(7)), None);
}

#[test]
fn a_port_owns_at_most_the_pin_limit_and_the_limit_is_per_port() {
    let (mut s, p) = sw(2);
    for i in 0..PORT_PIN_MAX as u8 {
        assert_eq!(s.pin_mac(p[0], mac(10 + i)), Ok(()));
    }
    assert_eq!(s.pin_mac(p[0], mac(99)), Err(PinError::PortLimit));
    assert_eq!(s.pinned(mac(99)), None);
    // A repeat of one it already owns is still fine at the limit.
    assert_eq!(s.pin_mac(p[0], mac(10)), Ok(()));
    // The other port has its own budget, and the address already owned elsewhere still reports that first.
    assert_eq!(s.pin_mac(p[1], mac(10)), Err(PinError::PinnedElsewhere));
    for i in 0..PORT_PIN_MAX as u8 {
        assert_eq!(s.pin_mac(p[1], mac(50 + i)), Ok(()));
    }
    assert_eq!(s.pin_mac(p[1], mac(98)), Err(PinError::PortLimit));
    assert_eq!(s.counters().pin_refused, 1 + 1 + 1);
    // Removing a port frees its budget for the slot's next port.
    assert!(s.remove_port(p[0]));
    assert_eq!(s.pinned(mac(10)), None, "a pin goes with its port");
    let q = s.add_port().unwrap();
    for i in 0..PORT_PIN_MAX as u8 {
        assert_eq!(s.pin_mac(q, mac(10 + i)), Ok(()));
    }
    assert_eq!(s.pinned(mac(10)), Some(q));
    assert_ne!(Some(p[0]), s.pinned(mac(10)), "not the stale handle");
}

#[test]
fn a_pin_forwards_unicast_without_learning_and_is_never_aged_or_evicted() {
    let (mut s, p) = sw(3);
    s.pin_mac(p[2], mac(0x70)).unwrap();
    // Nothing was sent by the pinned host, yet frames for it go to its port only.
    s.send(p[0], &frame(mac(0x70), mac(1))).unwrap();
    s.poll(0, 64);
    assert_eq!((s.pending(p[2]), s.pending(p[1])), (1, 0));
    // The pinned host's own frames teach nothing (the static entry is already right).
    let learned_before = s.counters().totals.learned;
    let table_before = s.table_len();
    s.send(p[2], &frame(mac(1), mac(0x70))).unwrap();
    s.poll(1, 64);
    assert_eq!(s.counters().totals.learned, learned_before);
    assert_eq!(s.table_len(), table_before);
    // Fill and churn the whole MAC table far past its age: the pin stays.
    for round in 0..4u64 {
        for n in 0..(MAC_TABLE_CAP as u16 + 40) {
            let src = [0x02, 0, 0, 0, round as u8 + 1, n as u8];
            let _ = s.send(p[0], &frame(BCAST, src));
            if n % 16 == 0 {
                s.poll(1000 * round + u64::from(n), 64);
            }
        }
        s.poll(1000 * round + 999, 64);
        while s.take(p[0]).is_some() || s.take(p[1]).is_some() || s.take(p[2]).is_some() {}
    }
    for now in [0, 10_000, u64::MAX] {
        assert_eq!(s.lookup(mac(0x70), now), Some(p[2]), "now {now}");
    }
    assert_eq!(s.pinned(mac(0x70)), Some(p[2]));
    // A frame to the pinned port from its own address is not echoed back to it.
    s.send(p[2], &frame(mac(0x70), mac(0x70))).unwrap();
    s.poll(5, 64);
    assert_eq!(s.pending(p[2]), 0);
    assert_eq!(s.port_counters(p[2]).unwrap().filtered, 1);
}

const BCAST: [u8; 6] = [0xff; 6];

#[test]
fn a_frame_with_a_pinned_source_from_another_port_is_refused_and_teaches_nothing() {
    let (mut s, p) = sw(3);
    s.pin_mac(p[0], mac(0x70)).unwrap();
    for from in [p[1], p[2]] {
        assert_eq!(
            s.send(from, &frame(BCAST, mac(0x70))),
            Err(SendError::Dropped(DropReason::PinnedSource))
        );
    }
    assert_eq!(s.port_counters(p[1]).unwrap().dropped_pinned_source, 1);
    assert_eq!(s.port_counters(p[2]).unwrap().dropped_pinned_source, 1);
    assert_eq!(
        s.port_counters(p[1]).unwrap().rx,
        0,
        "refused is not received"
    );
    assert_eq!(s.ingress_pending(p[1]), 0);
    assert_eq!(s.counters().totals.dropped_total(), 2);
    // The owner is unaffected.
    assert!(s.send(p[0], &frame(BCAST, mac(0x70))).is_ok());
    // The pin check sits behind the structural checks: a runt or a link-local frame is reported as that.
    assert_eq!(
        s.send(p[1], &frame([0x01, 0x80, 0xC2, 0, 0, 0], mac(0x70))),
        Err(SendError::Dropped(DropReason::LinkLocalGroup))
    );
    assert_eq!(
        s.send(p[1], &frame(BCAST, mac(0x70))[..13]),
        Err(SendError::Dropped(DropReason::Runt))
    );
}

#[test]
fn a_frame_queued_before_its_source_was_pinned_elsewhere_is_dropped_at_forwarding() {
    let (mut s, p) = sw(3);
    s.send(p[1], &frame(BCAST, mac(0x70))).unwrap();
    s.send(p[1], &frame(mac(2), mac(0x71))).unwrap();
    // The pin lands while both frames wait in ingress.
    s.pin_mac(p[0], mac(0x70)).unwrap();
    let out = s.poll(0, 64);
    assert_eq!(s.counters().pinned_late_dropped, 1);
    // Only the other frame was forwarded, and the late one taught the table nothing.
    assert!(out.iter().all(|d| d.len == 60));
    assert_eq!(s.pending(p[0]), 1, "the unpinned frame was flooded");
    assert_eq!(s.pending(p[2]), 1);
    assert_eq!(s.table_len(), 1);
    assert_eq!(
        s.lookup(mac(0x70), 0),
        Some(p[0]),
        "the pin, not the sender"
    );
    // The late drop is not a send-time drop and shows in no port counter.
    assert_eq!(s.counters().totals.dropped_total(), 0);
}

#[test]
fn pinning_replaces_an_address_that_was_already_learned_somewhere_else() {
    let (mut s, p) = sw(3);
    s.send(p[1], &frame(BCAST, mac(0x70))).unwrap();
    s.poll(0, 64);
    assert_eq!(s.lookup(mac(0x70), 0), Some(p[1]));
    assert_eq!(s.table_len(), 1);
    s.pin_mac(p[2], mac(0x70)).unwrap();
    assert_eq!(s.table_len(), 0, "the learned entry is gone");
    assert_eq!(s.lookup(mac(0x70), 0), Some(p[2]));
    // And the old sender can no longer use it as a source.
    assert_eq!(
        s.send(p[1], &frame(BCAST, mac(0x70))),
        Err(SendError::Dropped(DropReason::PinnedSource))
    );
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_pins_sends_and_port_churn_never_break_the_pin_rules() {
    for seed in [3u64, 0xABCD_EF01, 0x5555_AAAA_1234] {
        let mut rng = Rng(seed | 1);
        let mut s = Switch::new();
        let mut ports: Vec<PortId> = (0..4).map(|_| s.add_port().unwrap()).collect();
        let mut stale: Vec<PortId> = Vec::new();
        let mut now = 0u64;
        let pool = 12u8;
        let mut delivered = 0usize;
        for _ in 0..4000 {
            match rng.below(10) {
                0 => {
                    let p = ports[rng.below(ports.len() as u64) as usize];
                    let _ = s.pin_mac(p, mac(1 + rng.below(u64::from(pool)) as u8));
                }
                1 if ports.len() > 1 => {
                    let i = rng.below(ports.len() as u64) as usize;
                    let gone = ports.remove(i);
                    assert!(s.remove_port(gone));
                    stale.push(gone);
                    // Everything pinned to it went with it.
                    for m in 1..=pool {
                        if let Some(owner) = s.pinned(mac(m)) {
                            assert_ne!(owner, gone);
                            assert!(ports.contains(&owner));
                        }
                    }
                }
                2 if ports.len() < MAX_PORTS => ports.push(s.add_port().unwrap()),
                3 if !stale.is_empty() => {
                    // A stale handle reaches nothing, even when its slot is in use again.
                    let h = stale[rng.below(stale.len() as u64) as usize];
                    assert_eq!(s.send(h, &frame(BCAST, mac(1))), Err(SendError::NoSuchPort));
                    assert_eq!(s.pin_mac(h, mac(1)), Err(PinError::NoSuchPort));
                    assert_eq!(s.pending(h), 0);
                    assert!(s.take(h).is_none());
                }
                4..=7 => {
                    let p = ports[rng.below(ports.len() as u64) as usize];
                    let dst = if rng.below(4) == 0 {
                        BCAST
                    } else {
                        mac(1 + rng.below(u64::from(pool)) as u8)
                    };
                    let src = mac(1 + rng.below(u64::from(pool)) as u8);
                    let r = s.send(p, &frame(dst, src));
                    match (s.pinned(src), r) {
                        // A pinned source from another port is refused; from its own port it is accepted
                        // (or the ingress queue is full, which never happens at this rate).
                        (Some(owner), r) if owner != p => {
                            assert_eq!(r, Err(SendError::Dropped(DropReason::PinnedSource)));
                        }
                        (_, r) => assert_eq!(r, Ok(())),
                    }
                }
                _ => {
                    now += rng.below(40);
                    let out = s.poll(now, 64);
                    delivered += out.len();
                    for d in &out {
                        assert_ne!(d.to, d.from, "never echoed");
                        assert!(ports.contains(&d.to) && ports.contains(&d.from));
                    }
                    // Drain every egress queue and check each frame against the pin table as it stands.
                    for &q in &ports {
                        while let Some(f) = s.take(q) {
                            let (dst, src) = (
                                <[u8; 6]>::try_from(&f[0..6]).unwrap(),
                                <[u8; 6]>::try_from(&f[6..12]).unwrap(),
                            );
                            if let Some(owner) = s.pinned(src) {
                                // A pinned address's own frames never come back to its port.
                                assert_ne!(owner, q, "echo to the pinned owner");
                            }
                            if dst[0] & 1 == 0 {
                                if let Some(owner) = s.pinned(dst) {
                                    assert_eq!(
                                        owner, q,
                                        "unicast to a pinned address went elsewhere"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            assert!(s.table_len() <= MAC_TABLE_CAP);
            for m in 1..=pool {
                if let Some(owner) = s.pinned(mac(m)) {
                    assert_eq!(s.lookup(mac(m), now), Some(owner));
                    assert!(ports.contains(&owner));
                }
            }
        }
        assert!(delivered > 100, "seed {seed}: {delivered}");
    }
}
