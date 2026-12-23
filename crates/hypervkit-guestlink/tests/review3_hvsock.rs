//! Security review 3 (`docs/security-review-3-2026-12-20.md`): the lossless close of the hvsock link under a peer that never
//! drains, and the relay's memory charge. Public API only, no partition. Every test passes today.

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::{
    GuestLink, HvSockLink, HvSockRelayConfig, MIN_LINK_BYTES_PER_CONNECTION, PeerEvent,
    RELAY_TOTAL_MEMORY_CAP,
};

const PORT: u32 = 0x4857;

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

// Not a finding: whatever the peer does or does not read, every released connection is announced exactly once and nothing is
// evicted; the link refuses new opens instead of growing without bound.
#[test]
fn a_peer_that_reads_late_still_gets_every_close_once() {
    let link = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), 2).with_overflow_cap(1);
    link.allow(PORT, service());
    let peer = link.peer();
    let mut live = Vec::new();
    let mut refused = 0u32;
    for _ in 0..200 {
        match link.open(PORT) {
            Ok(ch) => live.push(ch),
            Err(_) => refused += 1,
        }
        if live.len() >= 2 {
            drop(live.remove(0));
        }
    }
    drop(live);
    assert!(refused > 0, "the link refused once the queue was full");
    let opened = link.stats().opened;
    assert_eq!(link.stats().closed_evicted, 0);
    let mut closed = 0u64;
    loop {
        match peer.next_event().or_else(|| peer.next_redelivered()) {
            Some(PeerEvent::Closed { .. }) => closed += 1,
            Some(_) => {}
            None => break,
        }
    }
    assert_eq!(closed, opened, "one Closed per opened connection");
}

// Not a finding: a declaration of 0 cannot switch the relay's memory clamp off, and a link that reports its rings is charged
// for them whatever the caller declares.
#[test]
fn the_relay_charges_at_least_the_link_minimum_and_the_reported_rings() {
    let cfg = HvSockRelayConfig {
        link_bytes_per_connection: 0,
        max_connections: usize::MAX,
        ..HvSockRelayConfig::default()
    };
    let by_min = cfg.effective_max_connections();
    assert!(
        by_min <= RELAY_TOTAL_MEMORY_CAP / (MIN_LINK_BYTES_PER_CONNECTION + 3 * 16 * 1024),
        "{by_min}"
    );
    let big = cfg.effective_max_connections_for(Some(8 << 20));
    assert!(big < by_min && big >= 1, "{big} < {by_min}");
    assert_eq!(
        cfg.effective_max_connections_for(Some(usize::MAX)),
        1,
        "a saturated report still leaves one connection"
    );
}
