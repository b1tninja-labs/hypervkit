//! The GPADL table's memory (`docs/bounds-audit-2026-12-20.md` U6): the raw range bytes are not kept once parsed, a GPADL
//! whose ranges do not parse is answered and not kept, and the table as a whole is held to `MAX_GPADL_BYTES`.

use hypervkit_vmbus::Host;
use hypervkit_vmbus::host::{MAX_GPADL_BYTES, MAX_GPADLS};
use hypervkit_vmbus_protocol::message::GPADL_FAILED;
use hypervkit_vmbus_protocol::message::{self, gpadl_messages};

const RELID: u32 = 1;
/// The most frame numbers one GPADL can carry: `range_len` is a u16 and 8 bytes of it are the range header.
const FULL: usize = 8190;

fn host() -> Host {
    Host::new(vec![message::Offer::new([7; 16], [0x11; 16], RELID)])
}

/// Sends every message of a GPADL over `pfns`; the replies, in order.
fn create(h: &mut Host, id: u32, pfns: &[u64]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for m in gpadl_messages(RELID, id, pfns).unwrap() {
        replies.extend(h.handle(&m).into_iter().map(|r| r.payload));
    }
    replies
}

fn created(id: u32, status: u32) -> Vec<u8> {
    message::gpadl_created(RELID, id, status)
}

fn full(seed: u64) -> Vec<u64> {
    (0..FULL as u64)
        .map(|i| 0x1000 + seed * 0x10_000 + i)
        .collect()
}

/// A header over `range_count` ranges of zeros, sent whole: it parses to nothing and is answered `GPADL_FAILED`.
fn zero_header(id: u32) -> Vec<u8> {
    message::gpadl_header(RELID, id, 64, u16::MAX, &[0u8; 64])
}

#[test]
fn three_hundred_gpadls_that_do_not_parse_leave_the_table_empty() {
    let mut h = host();
    for id in 0..300u32 {
        let out = h.handle(&zero_header(id));
        assert_eq!(out.len(), 1, "{id}");
        assert_eq!(out[0].payload, created(id, GPADL_FAILED), "{id}");
        assert_eq!(h.gpadl_count(), 0, "a failed GPADL {id} is not kept");
        assert_eq!(h.gpadl_bytes(), 0);
    }
    // The slots were never used up: a good GPADL is accepted afterwards.
    assert_eq!(create(&mut h, 1, &[0x10, 0x11])[0], created(1, 0));
    assert_eq!(h.gpadl_count(), 1);
}

#[test]
fn a_gpadl_whose_bodies_complete_it_into_garbage_is_evicted_when_answered() {
    let mut h = host();
    for id in 0..300u32 {
        // Declares 64 bytes, sends 8 of them: half built.
        let header = message::gpadl_header(RELID, id, 64, 3, &[0u8; 8]);
        assert_eq!(h.handle(&header).len(), 0);
        assert_eq!(h.gpadl_count(), 1);
        // The body completes it, as zeros that do not describe three ranges.
        let out = h.handle(&message::gpadl_body(1, id, &[0u8; 56]));
        assert_eq!(out.len(), 1, "{id}");
        assert_eq!(out[0].payload, created(id, GPADL_FAILED), "{id}");
        assert_eq!(h.gpadl_count(), 0, "{id}");
    }
}

#[test]
fn a_good_gpadl_holds_its_frame_numbers_and_nothing_else() {
    let mut h = host();
    let pfns = full(1);
    assert_eq!(create(&mut h, 5, &pfns)[0], created(5, 0));
    assert_eq!(h.gpadl_pfns(5), Some(pfns.as_slice()));
    assert_eq!(
        h.gpadl_bytes(),
        FULL * 8,
        "the raw range bytes are not kept"
    );
    h.handle(&message::gpadl_teardown(RELID, 5));
    assert_eq!(h.gpadl_bytes(), 0);
    assert_eq!(h.gpadl_count(), 0);
}

#[test]
fn the_table_is_held_to_the_total_byte_cap_over_three_hundred_attempts() {
    let mut h = host();
    let mut accepted = 0usize;
    for id in 0..300u32 {
        let replies = create(&mut h, id, &full(u64::from(id)));
        assert_eq!(replies.len(), 1, "one answer per GPADL ({id})");
        if replies[0] == created(id, 0) {
            accepted += 1;
        } else {
            assert_eq!(replies[0], created(id, GPADL_FAILED), "{id}");
        }
        assert!(h.gpadl_bytes() <= MAX_GPADL_BYTES, "{id}");
        assert!(h.gpadl_count() <= MAX_GPADLS, "{id}");
    }
    assert_eq!(accepted, MAX_GPADL_BYTES / (FULL * 8));
    assert!(
        accepted < MAX_GPADLS,
        "the byte cap binds before the count cap"
    );
    assert_eq!(h.gpadl_count(), accepted);
    assert_eq!(h.gpadl_bytes(), accepted * FULL * 8);
    // Tearing one down makes room for exactly one more.
    h.handle(&message::gpadl_teardown(RELID, 0));
    assert_eq!(create(&mut h, 1000, &full(9))[0], created(1000, 0));
    assert_eq!(
        create(&mut h, 1001, &full(9))[0],
        created(1001, GPADL_FAILED)
    );
}

#[test]
fn replacing_a_handle_does_not_grow_the_table() {
    let mut h = host();
    for round in 0..300u64 {
        assert_eq!(create(&mut h, 7, &full(round))[0], created(7, 0));
        assert_eq!(h.gpadl_count(), 1);
        assert_eq!(h.gpadl_bytes(), FULL * 8);
    }
    // A replacement that fails removes the old entry: the handle is gone, not stale.
    assert_eq!(
        h.handle(&zero_header(7))[0].payload,
        created(7, GPADL_FAILED)
    );
    assert_eq!(h.gpadl_pfns(7), None);
    assert_eq!(h.gpadl_count(), 0);
}

#[test]
fn half_built_gpadls_count_their_declared_length_against_the_byte_cap() {
    let mut h = host();
    let mut kept = 0usize;
    for id in 0..300u32 {
        let header = message::gpadl_header(RELID, id, u16::MAX, 1, &[0u8; 100]);
        let out = h.handle(&header);
        if out.is_empty() {
            kept += 1;
        } else {
            assert_eq!(out[0].payload, created(id, GPADL_FAILED), "{id}");
        }
        assert!(h.gpadl_bytes() <= MAX_GPADL_BYTES, "{id}");
    }
    assert_eq!(kept, MAX_GPADL_BYTES / usize::from(u16::MAX));
    assert_eq!(h.gpadl_count(), kept);
}
