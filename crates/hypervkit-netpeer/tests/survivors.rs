//! Tests for the survivors of the 2026-12-19 mutation audit (`docs/mutation-audit-2026-12-19.md`): each test is
//! named for the boundary it pins, and the comment above it names the mutant it kills. The frame builders are the
//! test's own.
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use hypervkit_netpeer::{
    ConfigError, DhcpConfig, KNOWN_GOOD_MAX, MAX_DHCP_OPTIONS, Peer, PeerConfig, checksum,
};
use hypervkit_netswitch::SwitchHandle;

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x01];
const PEER_IP: [u8; 4] = [10, 0, 0, 1];
const GUEST_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x50];

fn cfg(pool_first: u8, pool_size: u8, lease_secs: u32) -> PeerConfig {
    PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: Some(DhcpConfig {
            pool_first,
            pool_size,
            router: PEER_IP,
            lease_secs,
        }),
    }
}

fn peer_with(cfg: PeerConfig) -> Result<Peer, ConfigError> {
    let h = SwitchHandle::new();
    Peer::new(cfg, h.attach_host().unwrap())
}

fn peer(pool_first: u8, pool_size: u8, lease_secs: u32) -> Peer {
    peer_with(cfg(pool_first, pool_size, lease_secs)).unwrap()
}

fn eth(dst: [u8; 6], src: [u8; 6], ip: &[u8]) -> Vec<u8> {
    let mut f = dst.to_vec();
    f.extend_from_slice(&src);
    f.extend_from_slice(&[8, 0]);
    f.extend_from_slice(ip);
    f
}

/// An IPv4 packet whose header is `20 + extra` bytes (`extra` a multiple of 4, filled with NOP options), with the
/// total-length field `total` and `body` after the header (the body is not checked against `total`).
fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, extra: usize, total: u16, body: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x40 | (5 + (extra / 4) as u8), 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    ip.extend(std::iter::repeat_n(1u8, extra));
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(body);
    ip
}

fn echo_request(src: [u8; 4]) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0, 0, 1, 0, 1, 1, 2, 3, 4];
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    let ip = ipv4(src, PEER_IP, 1, 0, (20 + m.len()) as u16, &m);
    eth(PEER_MAC, GUEST_MAC, &ip)
}

/// A UDP datagram to port 67 with checksum 0 (none) and the length field `ulen`.
fn udp67(ulen: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0, 68, 0, 67];
    u.extend_from_slice(&ulen.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

/// A DHCP message from `mac` with the message type, then `opts` (tag, value), then END (or not, when `end` is false).
fn dhcp_payload(mac: [u8; 6], mtype: u8, opts: &[(u8, &[u8])], end: bool) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&1u32.to_be_bytes());
    d[28..34].copy_from_slice(&mac);
    d.extend_from_slice(&[99, 130, 83, 99, 53, 1, mtype]);
    for (t, v) in opts {
        d.push(*t);
        d.push(v.len() as u8);
        d.extend_from_slice(v);
    }
    if end {
        d.push(255);
    }
    d
}

fn dhcp_frame(mac: [u8; 6], mtype: u8, opts: &[(u8, &[u8])]) -> Vec<u8> {
    let d = dhcp_payload(mac, mtype, opts, true);
    let u = udp67((8 + d.len()) as u16, &d);
    let ip = ipv4([0; 4], [255; 4], 17, 0, (20 + u.len()) as u16, &u);
    eth([0xff; 6], mac, &ip)
}

fn mac_n(n: u8) -> [u8; 6] {
    [0x02, 0, 0x5e, 0, 1, n]
}

/// The yiaddr of a DHCP reply frame and its message type.
fn reply(f: &[u8]) -> ([u8; 4], u8) {
    let d = &f[14 + 20 + 8..];
    let mut i = 240;
    let mut t = 0;
    while d[i] != 255 {
        if d[i] == 53 {
            t = d[i + 2];
        }
        i += 2 + usize::from(d[i + 1]);
    }
    ([d[16], d[17], d[18], d[19]], t)
}

/// Offer then select: the client ends up with a bound lease, returns its address.
fn bind(p: &mut Peer, mac: [u8; 6], now: u64) -> [u8; 4] {
    let offer = p.process_frame(&dhcp_frame(mac, 1, &[]), now).unwrap();
    let (ip, t) = reply(&offer);
    assert_eq!(t, 2);
    let ack = p
        .process_frame(&dhcp_frame(mac, 3, &[(50, &ip), (54, &PEER_IP)]), now)
        .unwrap();
    assert_eq!(reply(&ack).1, 5);
    ip
}

// netpeer lib.rs:991 `in_pool` upper bound `<` -> `<=` (pool_first + pool_size itself counted as inside the pool).
#[test]
fn a_requested_address_just_past_the_pool_is_not_offered() {
    let mut p = peer(100, 4, 3600); // pool .100 to .103
    let f = dhcp_frame(mac_n(1), 1, &[(50, &[10, 0, 0, 104])]);
    let offer = p.process_frame(&f, 0).unwrap();
    let (ip, t) = reply(&offer);
    assert_eq!(t, 2);
    assert_eq!(ip, [10, 0, 0, 100], "the first free pool address, not .104");
    // The last pool address is a valid request (the bound is inclusive at the top).
    let f = dhcp_frame(mac_n(2), 1, &[(50, &[10, 0, 0, 103])]);
    assert_eq!(reply(&p.process_frame(&f, 0).unwrap()).0, [10, 0, 0, 103]);
}

// netpeer lib.rs:873 `src[0] >= 224` -> `> 224` (a 224.x.x.x source passed as an echo source).
#[test]
fn echo_from_a_224_dot_source_is_refused_as_a_bad_ip_source() {
    let mut p = peer(100, 4, 3600);
    assert!(
        p.process_frame(&echo_request([224, 0, 0, 1]), 0).is_none(),
        "no reply to a multicast source"
    );
    let c = p.counters();
    assert_eq!(c.drop_ip_bad_source, 1);
    assert_eq!(c.echo_replies, 0);
    // 223.x is an ordinary unicast source and is answered.
    assert!(
        p.process_frame(&echo_request([223, 255, 255, 1]), 0)
            .is_some()
    );
}

// netpeer lib.rs:589 `seen > MAX_DHCP_OPTIONS` -> `>=` (the 64th option refused).
#[test]
fn dhcp_with_exactly_max_options_is_parsed_and_one_more_is_refused() {
    let mut p = peer(100, 8, 3600);
    // The message type is the first option; fill the rest with empty vendor options.
    let fill = |n: usize| -> Vec<(u8, &'static [u8])> { vec![(200u8, &[][..]); n] };
    let f = dhcp_frame(mac_n(1), 1, &fill(MAX_DHCP_OPTIONS - 1));
    let r = p.process_frame(&f, 0).expect("64 options are accepted");
    assert_eq!(reply(&r).1, 2);
    assert_eq!(p.counters().drop_dhcp_malformed, 0);
    let f = dhcp_frame(mac_n(2), 1, &fill(MAX_DHCP_OPTIONS));
    assert!(p.process_frame(&f, 0).is_none());
    assert_eq!(p.counters().drop_dhcp_malformed, 1);
}

// netpeer lib.rs:645 `last > 254` -> `last >= 254` (a pool ending at .254 refused).
#[test]
fn pool_ending_at_254_is_accepted_and_255_refused() {
    assert!(peer_with(cfg(250, 5, 60)).is_ok());
    assert_eq!(
        peer_with(cfg(250, 6, 60)).err(),
        Some(ConfigError::PoolRange)
    );
}

// netpeer lib.rs:761 `now < self.last_now` -> `<=` (an unchanged clock counted as a regression).
#[test]
fn an_unchanged_clock_is_not_a_regression() {
    let mut p = peer(100, 4, 3600);
    let f = echo_request([10, 0, 0, 9]);
    assert!(p.process_frame(&f, 100).is_some());
    assert!(p.process_frame(&f, 100).is_some());
    assert_eq!(p.counters().now_regressions, 0);
    // Control: a real step back is counted.
    assert!(p.process_frame(&f, 99).is_some());
    assert_eq!(p.counters().now_regressions, 1);
}

// netpeer lib.rs:844 `b.len() < 20` -> `<= 20` (a header-only 20-byte datagram refused as malformed IP).
#[test]
fn a_20_byte_ipv4_datagram_reaches_the_protocol_handler() {
    let mut p = peer(100, 4, 3600);
    let ip = ipv4([10, 0, 0, 9], PEER_IP, 17, 0, 20, &[]);
    assert_eq!(ip.len(), 20);
    assert!(p.process_frame(&eth(PEER_MAC, GUEST_MAC, &ip), 0).is_none());
    let c = p.counters();
    assert_eq!(c.drop_ip_malformed, 0);
    assert_eq!(c.drop_udp_malformed, 1);
}

// netpeer lib.rs:848 `ihl > b.len()` -> `>=` (a header-only packet with options refused as malformed IP).
#[test]
fn an_ihl_equal_to_the_buffer_length_is_a_headers_only_packet() {
    let mut p = peer(100, 4, 3600);
    let ip = ipv4([10, 0, 0, 9], PEER_IP, 17, 4, 24, &[]);
    assert_eq!(ip.len(), 24);
    assert!(p.process_frame(&eth(PEER_MAC, GUEST_MAC, &ip), 0).is_none());
    let c = p.counters();
    assert_eq!(c.drop_ip_malformed, 0);
    assert_eq!(c.drop_udp_malformed, 1);
}

// netpeer lib.rs:852 `total < ihl` -> `<=` (total length equal to the header length refused as malformed IP).
#[test]
fn a_total_length_equal_to_the_header_length_is_an_empty_payload() {
    let mut p = peer(100, 4, 3600);
    // 28 bytes on the wire, total 20: the 8 trailing bytes are link padding.
    let ip = ipv4([10, 0, 0, 9], PEER_IP, 17, 0, 20, &[0; 8]);
    assert!(p.process_frame(&eth(PEER_MAC, GUEST_MAC, &ip), 0).is_none());
    let c = p.counters();
    assert_eq!(c.drop_ip_malformed, 0);
    assert_eq!(c.drop_udp_malformed, 1);
}

// netpeer lib.rs:969 `ulen < 8` -> `<= 8` (a UDP length of 8, an empty datagram, refused as malformed UDP).
#[test]
fn a_udp_length_of_8_is_an_empty_dhcp_datagram() {
    let mut p = peer(100, 4, 3600);
    let u = udp67(8, &[]);
    let ip = ipv4([10, 0, 0, 9], PEER_IP, 17, 0, (20 + u.len()) as u16, &u);
    assert!(p.process_frame(&eth(PEER_MAC, GUEST_MAC, &ip), 0).is_none());
    let c = p.counters();
    assert_eq!(c.drop_udp_malformed, 0);
    assert_eq!(c.drop_dhcp_malformed, 1);
}

// netpeer lib.rs:1113 `known_good.len() >= KNOWN_GOOD_MAX` -> `>` (a 17th remembered MAC; the oldest never evicted).
#[test]
fn the_known_good_list_holds_at_most_known_good_max_macs() {
    const LEASE: u32 = 100;
    let mut p = peer(100, 16, LEASE);
    // KNOWN_GOOD_MAX clients hold a lease, then every lease expires, then a further client binds: the oldest
    // client is dropped from the list.
    for n in 0..KNOWN_GOOD_MAX as u8 {
        bind(&mut p, mac_n(n), 0);
    }
    let later = u64::from(LEASE) + 1;
    bind(&mut p, mac_n(100), later);
    assert!(p.leases().iter().all(|l| l.mac != mac_n(0)));
    // Eight unbound offers (half the pool) fill the offer cap, with clients that never held a lease.
    for n in 0..8 {
        assert!(
            p.process_frame(&dhcp_frame(mac_n(200 + n), 1, &[]), later)
                .is_some()
        );
    }
    // The evicted client is not exempt from the cap ...
    assert!(
        p.process_frame(&dhcp_frame(mac_n(0), 1, &[]), later)
            .is_none()
    );
    assert_eq!(p.counters().drop_dhcp_offer_cap, 1);
    // ... and one that is still listed is.
    assert!(
        p.process_frame(&dhcp_frame(mac_n(1), 1, &[]), later)
            .is_some()
    );
    assert_eq!(p.counters().drop_dhcp_offer_cap, 1);
}
