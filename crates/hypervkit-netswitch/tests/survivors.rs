//! Tests written for the mutants of `docs/mutation-audit-2026-12-19.md` that survived every test of this crate.
//!
//! Each test carries a line `file:line mutation` for every mutant it kills (line numbers are those of the audit's
//! base commit `7fff5c6`). The exact limit is asserted on both sides, so a `<=` / `<` flip fails.

#![allow(clippy::cast_possible_truncation)]

use hypervkit_netswitch::{
    DropReason, MAC_TABLE_CAP, MAX_FRAME, MIN_FRAME, QUEUE_BYTES, SendError, Switch,
};

const P: [u8; 6] = [2, 0, 0, 0, 0, 0x50];

fn frame_of(len: usize, dst: [u8; 6], src: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; len];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f
}

// lib.rs:451 `frame.len() >= MIN_FRAME -> frame.len() > MIN_FRAME` (the pinned-source check skipped at 14 bytes)
#[test]
fn a_min_frame_from_a_pinned_source_on_another_port_is_dropped_pinned_source() {
    let mut s = Switch::new();
    let owner = s.add_port().unwrap();
    let other = s.add_port().unwrap();
    s.pin_mac(owner, P).unwrap();
    let f = frame_of(MIN_FRAME, [0xff; 6], P);
    assert_eq!(f.len(), MIN_FRAME);
    assert_eq!(
        s.send(other, &f),
        Err(SendError::Dropped(DropReason::PinnedSource))
    );
    let c = s.port_counters(other).unwrap();
    assert_eq!((c.dropped_pinned_source, c.rx), (1, 0));
    // The owner's own frame of the same length is accepted, and a 13-byte frame is a runt, not a spoof.
    assert_eq!(s.send(owner, &f), Ok(()));
    assert_eq!(
        s.send(other, &f[..MIN_FRAME - 1]),
        Err(SendError::Dropped(DropReason::Runt))
    );
}

// lib.rs:254 `b <= QUEUE_BYTES -> b < QUEUE_BYTES` (an ingress queue filled to exactly QUEUE_BYTES)
#[test]
fn a_frame_that_fills_the_ingress_queue_to_exactly_queue_bytes_is_accepted() {
    let mut s = Switch::new();
    let p = s.add_port().unwrap();
    let len = 8192;
    assert!(len <= MAX_FRAME);
    assert_eq!(QUEUE_BYTES % len, 0);
    let n = QUEUE_BYTES / len;
    for _ in 0..n {
        s.send(p, &frame_of(len, [0xff; 6], P)).unwrap();
    }
    assert_eq!(s.ingress_pending(p), n);
    assert_eq!(s.port_counters(p).unwrap().queue_full, 0);
    // One byte more does not fit.
    assert_eq!(
        s.send(p, &frame_of(MIN_FRAME, [0xff; 6], P)),
        Err(SendError::Dropped(DropReason::QueueFull))
    );
    assert_eq!(s.port_counters(p).unwrap().queue_full, 1);
}

/// A one-port switch with `age` ticks of lifetime whose table is full of entries last seen at tick 0.
fn full_table(age: u64) -> Switch {
    let mut s = Switch::with_age_ticks(age);
    s.set_port_mac_quota(MAC_TABLE_CAP + 1);
    let p = s.add_port().unwrap();
    for n in 0..MAC_TABLE_CAP {
        let src = [2, 0, 0, 0, (n >> 8) as u8, n as u8];
        s.send(p, &frame_of(60, [0xff; 6], src)).unwrap();
        if n % 32 == 31 {
            let _ = s.poll(0, 64);
        }
    }
    let _ = s.poll(0, 64);
    assert_eq!(s.table_len(), MAC_TABLE_CAP);
    s
}

fn learn_new_source_at(s: &mut Switch, now: u64) {
    let p = s.add_port().unwrap_or_else(|_| unreachable!());
    s.send(p, &frame_of(60, [0xff; 6], [2, 0, 0, 0, 0xee, 0xee]))
        .unwrap();
    let _ = s.poll(now, 64);
}

// lib.rs:674 `<= age -> < age` (an entry exactly `age_ticks` old survives the sweep of a full table)
#[test]
fn an_entry_exactly_age_ticks_old_survives_the_full_table_sweep() {
    let mut s = full_table(10);
    learn_new_source_at(&mut s, 10);
    let c = s.counters();
    assert_eq!(c.aged, 0, "age == age_ticks is not expired");
    assert_eq!(c.evicted, 1, "so the oldest entry is evicted instead");
    assert_eq!(s.table_len(), MAC_TABLE_CAP);

    let mut s = full_table(10);
    learn_new_source_at(&mut s, 11);
    let c = s.counters();
    assert_eq!(c.aged, MAC_TABLE_CAP as u64, "age_ticks + 1 is expired");
    assert_eq!(c.evicted, 0);
    assert_eq!(s.table_len(), 1);
}
