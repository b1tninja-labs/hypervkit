//! Tests that kill the surviving mutants of `docs/mutation-audit-round3-2026-12-20.md` for the Hyper-V socket wire
//! adapter and relay of `hypervkit-guestlink`. Public API only. Line numbers are those of audit base `420ce88`.
#![allow(clippy::missing_panics_doc)]

use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use hypervkit_guestlink::hvsock::{HvConfig, ServiceId};
use hypervkit_guestlink::hvsock_wire::{
    HvSockWire, STATUS_REFUSED, WireIds, decode_connect_result, encode_connect_request,
    encode_connect_result,
};
use hypervkit_guestlink::{
    DEFAULT_RELAY_CONNECTIONS, HvSockLink, HvSockRelay, HvSockRelayConfig, HvSockRelayStats,
};

const PORT: u32 = 0x4857;

fn id(text: &str) -> ServiceId {
    ServiceId::parse(text).unwrap()
}

fn service() -> ServiceId {
    id("91546693-5ed0-457d-a6fb-eb9646751e08")
}

fn link(max: usize) -> HvSockLink {
    let l = HvSockLink::new(HvConfig::new(4096, 4096, 1024).unwrap(), max);
    l.allow(PORT, service());
    l
}

// hvsock_wire.rs:273 `version > HVSOCK_THIRD_GUID_AFTER` -> `>=`: the third GUID is sent above 5.1 and not at 5.1 or
// below; the request is 0x38 bytes long with the GUID at +0x28 and zero there at 5.1.
#[test]
fn the_third_guid_is_sent_only_above_version_5_1() {
    let v = |major: u32, minor: u32| major << 16 | minor;
    let wire = |version: u32| {
        let l = link(4);
        HvSockWire::new(
            l.peer(),
            version,
            id("11111111-2222-3333-4444-555555555555"),
        )
    };
    for (version, third) in [
        (v(4, 0), false),
        (v(5, 0), false),
        (v(5, 1), false),
        (v(5, 2), true),
        (v(6, 0), true),
    ] {
        assert_eq!(
            wire(version).sends_third_guid(),
            third,
            "version {version:#x}"
        );
    }
    let ids = WireIds {
        endpoint: id("11111111-2222-3333-4444-555555555555"),
        service: service(),
        third: id("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let at = encode_connect_request(&ids, v(5, 1));
    let above = encode_connect_request(&ids, v(5, 2));
    assert_eq!((at.len(), above.len()), (0x38, 0x38));
    assert!(
        at[0x28..0x38].iter().all(|&b| b == 0),
        "no third GUID at 5.1"
    );
    assert_eq!(&above[0x28..0x38], &ids.third.to_wire());
    assert_eq!(&at[..0x28], &above[..0x28]);
}

// hvsock_wire.rs:45 `STATUS_REFUSED` 1 -> 2: the figure, its place at +0x28 of a result, and that a result with it
// is a refusal while 0 accepts.
#[test]
fn the_default_refusal_status_is_one() {
    assert_eq!(STATUS_REFUSED, 1);
    let ids = WireIds {
        endpoint: id("11111111-2222-3333-4444-555555555555"),
        service: service(),
        third: ServiceId::ZERO,
    };
    let refused = encode_connect_result(&ids, STATUS_REFUSED);
    assert_eq!(refused.len(), 0x2c);
    assert_eq!(&refused[0x28..0x2c], &1u32.to_le_bytes());
    let accepted = encode_connect_result(&ids, 0);
    assert_eq!(&accepted[0x28..0x2c], &0u32.to_le_bytes());
    let (_, ev) = decode_connect_result(&refused).unwrap();
    assert_eq!(
        format!("{ev:?}"),
        "ConnectResult { accepted: false }",
        "status 1 refuses"
    );
    let (_, ev) = decode_connect_result(&accepted).unwrap();
    assert_eq!(format!("{ev:?}"), "ConnectResult { accepted: true }");
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

// hvsock_relay.rs:41 `DEFAULT_RELAY_CONNECTIONS` 16 -> 17: the figure, and 17 local clients of a default relay: sixteen
// get a channel, the seventeenth is closed at the cap and counted.
#[test]
fn a_default_relay_serves_sixteen_local_clients_and_refuses_the_seventeenth() {
    assert_eq!(DEFAULT_RELAY_CONNECTIONS, 16);
    assert_eq!(HvSockRelayConfig::default().max_connections, 16);
    let mut relay =
        HvSockRelay::serve(Arc::new(link(64)), 0, PORT, HvSockRelayConfig::default()).unwrap();
    let addr = relay.local_addr();
    let mut clients = Vec::new();
    for i in 0..17 {
        clients.push(TcpStream::connect(addr).unwrap());
        // One at a time: the accept loop serves clients in order.
        wait_for("the relay to take the client", || {
            let s = relay.stats();
            s.accepted + s.refused_at_cap + s.refused_by_link == i + 1
        });
    }
    assert_eq!(
        relay.stats(),
        HvSockRelayStats {
            accepted: 16,
            refused_at_cap: 1,
            ..HvSockRelayStats::default()
        }
    );
    assert_eq!(relay.live_connections(), 16);
    drop(clients);
    relay.stop();
}

// hvsock_relay.rs:204 `conns.is_empty() || now >= end` -> `&&`: a relay with no connections stops at once and does not
// wait for the three-second join deadline.
#[test]
fn stopping_an_idle_relay_returns_well_before_the_join_deadline() {
    let mut relay =
        HvSockRelay::serve(Arc::new(link(4)), 0, PORT, HvSockRelayConfig::default()).unwrap();
    let t = Instant::now();
    relay.stop();
    let took = t.elapsed();
    assert!(took < Duration::from_millis(750), "stop took {took:?}");
    // Idempotent, and also quick.
    let t = Instant::now();
    relay.stop();
    assert!(t.elapsed() < Duration::from_millis(750));
}
