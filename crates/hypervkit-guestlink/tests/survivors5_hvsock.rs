//! Round 5 survivors of `hvsock_link.rs` and `hvsock_relay.rs` (docs/mutation-audit-round5-2026-12-20.md, rows 12 and
//! 19; lines of `0ce67e9`). Public API only, no partition.
#![allow(clippy::missing_panics_doc)]

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::{
    DEFAULT_HVSOCK_CONNECTIONS, DEFAULT_RELAY_CONNECTIONS, GuestLink, HvSockLink, HvSockRelay,
    HvSockRelayConfig,
};

const PORT: u32 = 0x4857;

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn link(max: usize) -> HvSockLink {
    let l = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), max);
    l.allow(PORT, service());
    l
}

// hvsock_link.rs:36 `DEFAULT_HVSOCK_CONNECTIONS` 16 -> 17: the published default is sixteen, for the link and for the
// relay in front of it, and the seventeenth channel of a link at the default is refused.
#[test]
fn the_default_link_allows_sixteen_connections() {
    assert_eq!(DEFAULT_HVSOCK_CONNECTIONS, 16);
    assert_eq!(DEFAULT_RELAY_CONNECTIONS, 16);
    let l = link(DEFAULT_HVSOCK_CONNECTIONS);
    assert_eq!(l.max_connections(), 16);
    let open: Vec<_> = (0..16).map(|_| l.open(PORT).unwrap()).collect();
    assert_eq!(open.len(), 16);
    assert!(l.open(PORT).is_err(), "the seventeenth is over the cap");
}

// hvsock_relay.rs:308 drop `self.stop()` in `Drop for HvSockRelay`: dropping the relay closes the listener and ends
// its client connections, which the caller never asked to stop by hand.
#[test]
fn dropping_the_relay_stops_the_listener_and_ends_its_clients() {
    let l = link(4);
    let relay =
        HvSockRelay::serve(Arc::new(l.clone()), 0, PORT, HvSockRelayConfig::default()).unwrap();
    let addr = relay.local_addr();
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The connection is accepted and holds a channel; nobody answers the connect, and the relay's own timeouts are
    // far longer than this test.
    let end = Instant::now() + Duration::from_secs(10);
    while relay.stats().accepted == 0 {
        assert!(Instant::now() < end, "never accepted");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(relay);
    // The client is closed: end of stream or a reset, not a read that times out.
    let mut buf = [0u8; 8];
    match client.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("unexpected {n} bytes"),
        Err(e) => assert!(
            !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "the client was left open: {e}"
        ),
    }
    // The listener is gone with it.
    let again = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
    assert!(again.is_err(), "the port still accepts connections");
}
