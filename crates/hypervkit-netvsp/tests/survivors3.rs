//! Tests that kill the surviving mutants of `docs/mutation-audit-round3-2026-12-20.md` for `hypervkit-netvsc`.
//! Public API only. Line numbers are those of audit base `420ce88`.
#![allow(clippy::missing_panics_doc)]

use hypervkit_netvsc_protocol::rndis;
use hypervkit_netvsp::{NetVspLink, NetVspResponder};

fn counters(r: &NetVspResponder) -> (u64, u64) {
    let s = r.stats();
    (s.media_requested, s.media_superseded)
}

// link.rs:98 `old != up` -> `==` in set_link: a request that replaces a pending one with a different state counts as
// superseded; replacing it with the same state does not. Checked after every call, because the two kinds of call
// swap places under the mutation and a total over the sequence can hide it.
#[test]
fn a_media_request_replaced_before_it_is_published_counts_as_superseded() {
    let link = NetVspLink::new();
    let r = NetVspResponder::with_link(link.clone());
    assert_eq!(counters(&r), (0, 0));
    link.set_link(true);
    assert_eq!(counters(&r), (1, 0), "nothing pending to replace");
    link.set_link(false);
    assert_eq!(counters(&r), (2, 1), "up replaced by down");
    link.set_link(false);
    assert_eq!(
        counters(&r),
        (3, 1),
        "down replaced by down is not a change"
    );
    link.set_link(true);
    assert_eq!(counters(&r), (4, 2), "down replaced by up");
    assert_eq!(link.pending_media(), Some(true), "the latest state wins");
}

// rndis.rs:6 `HALT` 3 -> 4: nothing matches on the constant, so only its figure can be pinned.
#[test]
fn the_rndis_halt_message_type_is_3() {
    assert_eq!(rndis::HALT, 3);
}
