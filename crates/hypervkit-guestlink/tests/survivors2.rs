//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for the hvsock link of
//! `hypervkit-guestlink`. Public API only. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc)]

use std::io::ErrorKind;

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId, State};
use hypervkit_guestlink::{GuestLink, HvSockLink, MAX_HVSOCK_CONNECTIONS, PeerEvent};

const PORT: u32 = 0x4857;

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn link(max: usize) -> HvSockLink {
    let l = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), max);
    l.allow(PORT, service());
    l
}

// hvsock_link.rs:124 `events.len() >= max_events()` -> `>` in push_closed: the queue holds exactly four events per
// permitted connection; a Closed event that finds it full is dropped and counted.
#[test]
fn the_closed_event_queue_holds_exactly_four_per_connection() {
    let l = link(2);
    let peer = l.peer();
    // `b` stays open. Each open queues a ConnectRequest and each drop a Closed: 8 events, the cap of 2 * 4.
    let b = l.open(PORT).unwrap();
    let mut a = l.open(PORT).unwrap();
    for _ in 0..3 {
        drop(a); // events: 3, 5, 7
        a = l.open(PORT).unwrap(); // events: 4, 6, 8
    }
    assert_eq!(l.stats().events_dropped, 0);
    // The queue holds 8; `a` is dropped and its Closed event finds the queue full.
    drop(a);
    assert_eq!(l.stats().events_dropped, 1);
    let mut n = 0;
    while peer.next_event().is_some() {
        n += 1;
    }
    assert_eq!(n, 8, "exactly four per connection");
    drop(b);
    assert_eq!(l.stats().events_dropped, 1, "an empty queue takes it again");
    assert!(matches!(peer.next_event(), Some(PeerEvent::Closed { .. })));
}

// hvsock_link.rs:376 removed `return Ok(0)` in send_some: a send with nothing to send is a no-op, not an empty data event
// (which a connection that is still connecting would treat as out of order and reset).
#[test]
fn send_some_with_nothing_to_send_changes_nothing() {
    let l = link(4);
    let peer = l.peer();
    let ch = l.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!("a connect request");
    };
    // Still connecting: nothing to send is Ok(0), no violation, state unchanged.
    assert_eq!(peer.send_some(id, &[]), Ok(0));
    assert_eq!(l.stats().violations, 0);
    assert_eq!(peer.state(id), Ok(State::Connecting));
    // Open, with the host's receive window full: Ok(0) and the connection is untouched.
    peer.accept(id).unwrap();
    while peer.window(id).unwrap() > 0 {
        assert!(peer.send_some(id, &[7u8; 4096]).unwrap() > 0);
    }
    assert_eq!(peer.window(id), Ok(0));
    assert_eq!(peer.send_some(id, b"more"), Ok(0));
    assert_eq!(peer.send_some(id, &[]), Ok(0));
    assert_eq!(l.stats().violations, 0);
    assert_eq!(peer.state(id), Ok(State::Open));
    drop(ch);
}

// hvsock_link.rs:38 `MAX_HVSOCK_CONNECTIONS 256` -> `257`: the figure, and the clamp of a larger request to it.
#[test]
fn the_connection_cap_is_256_and_a_larger_request_is_clamped_to_it() {
    assert_eq!(MAX_HVSOCK_CONNECTIONS, 256);
    let l = link(1000);
    let mut held = Vec::new();
    for _ in 0..256 {
        held.push(l.open(PORT).unwrap());
    }
    let Err(e) = l.open(PORT) else {
        panic!("the 257th open must be refused");
    };
    assert_eq!(e.kind(), ErrorKind::WouldBlock);
    assert_eq!(l.stats().refused_at_cap, 1);
    assert_eq!(l.live_connections(), 256);
}
