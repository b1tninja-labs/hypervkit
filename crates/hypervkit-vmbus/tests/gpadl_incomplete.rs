//! Half-built GPADLs (`docs/security-review-2026-12-20.md` F8 and `docs/bounds-audit-2026-12-20.md` U6 follow-up): a
//! header whose bodies never complete it is bounded by a cap on how many may be held at once and by an age counted in
//! messages handled, and both are counted. A good GPADL is untouched by either.
#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::collections::BTreeMap;

use hypervkit_vmbus::host::{MAX_GPADL_BYTES, MAX_GPADLS};
use hypervkit_vmbus::{
    GpadlLimits, GpadlStats, Host, MAX_INCOMPLETE_GPADL_AGE, MAX_INCOMPLETE_GPADLS,
};
use hypervkit_vmbus_protocol::message::GPADL_FAILED;
use hypervkit_vmbus_protocol::message::{self, gpadl_messages};

const RELID: u32 = 1;

fn host() -> Host {
    Host::new(vec![message::Offer::new([7; 16], [0x11; 16], RELID)])
}

fn limited(max_incomplete: usize, max_age: u64) -> Host {
    host().with_gpadl_limits(GpadlLimits {
        max_incomplete,
        max_age,
    })
}

fn created(id: u32, status: u32) -> Vec<u8> {
    message::gpadl_created(RELID, id, status)
}

/// A header that declares 64 bytes of one range and carries 16 of them: it needs a body.
fn half(h: &mut Host, id: u32) -> Vec<Vec<u8>> {
    let mut range = Vec::new();
    range.extend_from_slice(&4096u32.to_le_bytes());
    range.extend_from_slice(&0u32.to_le_bytes());
    range.extend_from_slice(&(0x100 + u64::from(id)).to_le_bytes());
    let header = message::gpadl_header(RELID, id, 64, 1, &range);
    h.handle(&header).into_iter().map(|m| m.payload).collect()
}

/// The body that completes [`half`]: 48 more bytes of frame numbers.
fn finish(h: &mut Host, id: u32) -> Vec<Vec<u8>> {
    let body: Vec<u8> = (0..6u64)
        .flat_map(|i| (0x200 + i).to_le_bytes())
        .collect::<Vec<u8>>();
    h.handle(&message::gpadl_body(1, id, &body))
        .into_iter()
        .map(|m| m.payload)
        .collect()
}

/// One message the host ignores, which still counts as an operation.
fn tick(h: &mut Host, n: u64) {
    for _ in 0..n {
        assert!(h.handle(&[]).is_empty());
    }
}

#[test]
fn the_defaults_are_generous_and_the_stats_start_at_zero() {
    let h = host();
    assert_eq!(
        h.gpadl_limits(),
        GpadlLimits {
            max_incomplete: MAX_INCOMPLETE_GPADLS,
            max_age: MAX_INCOMPLETE_GPADL_AGE
        }
    );
    assert_eq!(h.gpadl_stats(), GpadlStats::default());
    assert_eq!(MAX_INCOMPLETE_GPADLS, 128);
    assert_eq!(h.incomplete_gpadl_count(), 0);
}

#[test]
fn an_ordinary_multi_message_gpadl_is_unchanged_by_the_bounds() {
    let mut h = host();
    let pfns: Vec<u64> = (0..2000).collect();
    let mut replies = Vec::new();
    for m in gpadl_messages(RELID, 9, &pfns).unwrap() {
        replies.extend(h.handle(&m).into_iter().map(|r| r.payload));
    }
    assert_eq!(replies, [created(9, 0)]);
    assert_eq!(h.gpadl_pfns(9), Some(pfns.as_slice()));
    assert_eq!(h.gpadl_stats(), GpadlStats::default());
    assert_eq!(h.incomplete_gpadl_count(), 0);
}

#[test]
fn the_cap_refuses_the_header_after_the_last_free_slot_and_a_completion_frees_one() {
    let mut h = limited(3, 1_000_000);
    for id in 0..3 {
        assert!(half(&mut h, id).is_empty(), "{id}");
    }
    assert_eq!(h.incomplete_gpadl_count(), 3);
    assert_eq!(half(&mut h, 3), [created(3, GPADL_FAILED)]);
    assert_eq!(h.gpadl_count(), 3, "the refused header is not kept");
    assert_eq!(h.gpadl_stats().incomplete_refused, 1);
    // A body for the refused handle finds nothing.
    assert!(finish(&mut h, 3).is_empty());
    // Completing one makes room for exactly one more.
    assert_eq!(finish(&mut h, 1), [created(1, 0)]);
    assert!(half(&mut h, 4).is_empty());
    assert_eq!(half(&mut h, 5), [created(5, GPADL_FAILED)]);
    assert_eq!(h.gpadl_stats().incomplete_refused, 2);
    assert_eq!(h.incomplete_gpadl_count(), 3);
}

#[test]
fn a_gpadl_that_arrives_whole_is_not_held_against_the_cap() {
    let mut h = limited(1, 1_000_000);
    assert!(half(&mut h, 1).is_empty());
    let pfns: Vec<u64> = (0..4).collect();
    for id in 10..30u32 {
        let mut out = Vec::new();
        for m in gpadl_messages(RELID, id, &pfns).unwrap() {
            out.extend(h.handle(&m).into_iter().map(|r| r.payload));
        }
        assert_eq!(out, [created(id, 0)], "{id}");
    }
    assert_eq!(h.gpadl_stats().incomplete_refused, 0);
}

#[test]
fn a_new_header_for_a_half_built_handle_replaces_it_even_at_the_cap() {
    let mut h = limited(2, 1_000_000);
    assert!(half(&mut h, 1).is_empty());
    assert!(half(&mut h, 2).is_empty());
    for _ in 0..50 {
        assert!(
            half(&mut h, 2).is_empty(),
            "a replacement is not a new slot"
        );
    }
    assert_eq!(h.gpadl_count(), 2);
    assert_eq!(h.gpadl_stats().incomplete_refused, 0);
}

#[test]
fn a_zero_cap_refuses_every_header_that_needs_a_body_and_nothing_else() {
    let mut h = limited(0, 1_000_000);
    assert_eq!(half(&mut h, 1), [created(1, GPADL_FAILED)]);
    let pfns = [5u64, 6];
    let mut out = Vec::new();
    for m in gpadl_messages(RELID, 2, &pfns).unwrap() {
        out.extend(h.handle(&m).into_iter().map(|r| r.payload));
    }
    assert_eq!(out, [created(2, 0)]);
}

#[test]
fn a_half_built_gpadl_expires_after_the_age_and_a_late_body_finds_nothing() {
    let mut h = limited(8, 10);
    assert!(half(&mut h, 1).is_empty());
    tick(&mut h, 10);
    assert_eq!(h.incomplete_gpadl_count(), 1, "10 messages is still inside");
    assert_eq!(h.gpadl_stats().incomplete_expired, 0);
    tick(&mut h, 1);
    assert_eq!(h.gpadl_count(), 0);
    assert_eq!(h.gpadl_bytes(), 0);
    assert_eq!(h.gpadl_stats().incomplete_expired, 1);
    assert!(
        finish(&mut h, 1).is_empty(),
        "no reply for a dropped handle"
    );
    assert_eq!(h.gpadl_pfns(1), None);
}

#[test]
fn the_last_message_inside_the_age_still_completes_the_gpadl() {
    let mut h = limited(8, 10);
    assert!(half(&mut h, 1).is_empty());
    tick(&mut h, 9);
    // This is the tenth message after the header.
    assert_eq!(finish(&mut h, 1), [created(1, 0)]);
    assert_eq!(h.gpadl_stats().incomplete_expired, 0);
}

#[test]
fn a_finished_gpadl_never_expires() {
    let mut h = limited(8, 0);
    let pfns = [5u64, 6, 7];
    for m in gpadl_messages(RELID, 4, &pfns).unwrap() {
        h.handle(&m);
    }
    tick(&mut h, 10_000);
    assert_eq!(h.gpadl_pfns(4), Some(&pfns[..]));
    assert_eq!(h.gpadl_stats(), GpadlStats::default());
}

#[test]
fn a_replaced_header_starts_a_new_age() {
    let mut h = limited(8, 10);
    assert!(half(&mut h, 1).is_empty());
    for _ in 0..5 {
        tick(&mut h, 8);
        assert!(half(&mut h, 1).is_empty());
    }
    assert_eq!(h.incomplete_gpadl_count(), 1);
    assert_eq!(h.gpadl_stats().incomplete_expired, 0);
}

#[test]
fn an_expiry_frees_room_under_the_byte_cap_and_the_count_cap() {
    let mut h = limited(MAX_GPADLS, 5);
    // Fill the byte cap with half-built GPADLs that declare the most.
    let mut kept = 0u32;
    for id in 0..300u32 {
        let header = message::gpadl_header(RELID, id, u16::MAX, 1, &[0u8; 100]);
        if h.handle(&header).is_empty() {
            kept += 1;
        }
    }
    assert!(kept > 0 && h.gpadl_bytes() <= MAX_GPADL_BYTES);
    tick(&mut h, 6);
    assert_eq!(h.gpadl_count(), 0);
    assert_eq!(h.gpadl_bytes(), 0);
    assert_eq!(h.gpadl_stats().incomplete_expired, u64::from(kept));
    let header = message::gpadl_header(RELID, 999, u16::MAX, 1, &[0u8; 100]);
    assert!(h.handle(&header).is_empty(), "room again");
}

#[test]
fn hostile_sequences_are_answered_or_ignored_and_never_panic() {
    let mut h = limited(2, 1000);
    // A body before any header, a body for a torn-down handle, a second body after completion.
    assert!(finish(&mut h, 77).is_empty());
    assert!(half(&mut h, 1).is_empty());
    assert_eq!(finish(&mut h, 1), [created(1, 0)]);
    assert!(finish(&mut h, 1).is_empty(), "a second body is ignored");
    h.handle(&message::gpadl_teardown(RELID, 1));
    assert!(finish(&mut h, 1).is_empty());
    // Header, teardown, body.
    assert!(half(&mut h, 2).is_empty());
    h.handle(&message::gpadl_teardown(RELID, 2));
    assert!(finish(&mut h, 2).is_empty());
    assert_eq!(h.incomplete_gpadl_count(), 0);
    // An UNLOAD clears the half-built ones; the counters survive it.
    assert!(half(&mut h, 3).is_empty());
    assert!(half(&mut h, 4).is_empty());
    assert_eq!(half(&mut h, 5), [created(5, GPADL_FAILED)]);
    h.handle(&message::unload());
    assert_eq!(h.gpadl_count(), 0);
    assert_eq!(h.gpadl_stats().incomplete_refused, 1);
    assert!(half(&mut h, 5).is_empty(), "room after the UNLOAD");
    // A flood of refused headers neither grows the table nor the byte count.
    assert!(half(&mut h, 6).is_empty());
    for id in 100..400u32 {
        assert_eq!(half(&mut h, id), [created(id, GPADL_FAILED)]);
    }
    assert_eq!(h.gpadl_count(), 2);
    assert_eq!(h.gpadl_stats().incomplete_refused, 301);
    // Expiry of both, counted once each.
    tick(&mut h, 1001);
    assert_eq!(h.gpadl_stats().incomplete_expired, 2);
}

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
        (self.next() >> 11) % n
    }
}

#[test]
fn a_seeded_fuzz_of_twenty_thousand_operations_keeps_every_bound() {
    for seed in [1u64, 0xdead_beef, 0x1234_5678_9abc_def1] {
        let limits = GpadlLimits {
            max_incomplete: 5,
            max_age: 40,
        };
        let mut h = host().with_gpadl_limits(limits);
        let mut rng = Rng(seed);
        let mut last = GpadlStats::default();
        let mut completed: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for step in 0..20_000u32 {
            let id = rng.below(16) as u32;
            let before = completed.clone();
            let mut touched_all = false;
            let replies = match rng.below(100) {
                0..=34 => {
                    let range_len = rng.below(200) as u16;
                    let n = rng.below(u64::from(range_len) + 1) as usize;
                    let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    h.handle(&message::gpadl_header(RELID, id, range_len, 1, &data))
                }
                35..=64 => {
                    let n = rng.below(80) as usize;
                    let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    h.handle(&message::gpadl_body(1, id, &data))
                }
                65..=74 => h.handle(&message::gpadl_teardown(RELID, id)),
                75..=76 => {
                    touched_all = true;
                    h.handle(&message::unload())
                }
                77..=84 => {
                    // A GPADL over several messages: its header may be refused by the cap, which is counted.
                    let pfns: Vec<u64> = (0..=rng.below(40)).map(|i| 0x100 + i).collect();
                    let mut out = Vec::new();
                    for m in gpadl_messages(RELID, id, &pfns).unwrap() {
                        out.extend(h.handle(&m));
                    }
                    out
                }
                _ => {
                    let n = rng.below(30) as usize;
                    let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    h.handle(&junk)
                }
            };
            assert!(replies.len() <= 8, "step {step}");
            // The bounds.
            assert!(
                h.incomplete_gpadl_count() <= limits.max_incomplete,
                "step {step}: {} half-built",
                h.incomplete_gpadl_count()
            );
            assert!(h.gpadl_count() <= MAX_GPADLS, "step {step}");
            assert!(h.gpadl_bytes() <= MAX_GPADL_BYTES, "step {step}");
            // Counters never go down.
            let s = h.gpadl_stats();
            assert!(s.incomplete_refused >= last.incomplete_refused, "{step}");
            assert!(s.incomplete_expired >= last.incomplete_expired, "{step}");
            last = s;
            // A completed GPADL is never lost to the bounds: only a teardown, a replacing header or an UNLOAD
            // removes it, so any handle that survives keeps its frame numbers.
            completed.clear();
            for i in 0..16u32 {
                if let Some(p) = h.gpadl_pfns(i) {
                    completed.insert(i, p.to_vec());
                }
            }
            if !touched_all {
                for (i, p) in &before {
                    if let Some(now) = completed.get(i) {
                        if *i != id {
                            assert_eq!(now, p, "step {step}: handle {i} changed");
                        }
                    } else {
                        assert_eq!(
                            *i, id,
                            "step {step}: completed handle {i} vanished on an op for {id}"
                        );
                    }
                }
            }
        }
        // Idle long enough and nothing half-built is left.
        tick(&mut h, limits.max_age + 1);
        assert_eq!(h.incomplete_gpadl_count(), 0, "seed {seed:#x}");
        assert!(last.incomplete_refused > 0 || last.incomplete_expired > 0);
    }
}
