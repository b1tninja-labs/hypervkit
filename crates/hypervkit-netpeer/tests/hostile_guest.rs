//! Hostile-guest review fixes (peer side and the switch pin): each test is one attack from the review and fails
//! without its fix. The frame builders here are the test's own.
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use hypervkit_netpeer::{DhcpConfig, Peer, PeerConfig, checksum};
use hypervkit_netswitch::{SwitchHandle, SwitchPort};

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x01];
const PEER_IP: [u8; 4] = [10, 0, 0, 1];

fn arp_req(src: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&src);
    f.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&spa);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&tpa);
    f
}

fn ip_eth(
    eth_dst: [u8; 6],
    eth_src: [u8; 6],
    ip_src: [u8; 4],
    ip_dst: [u8; 4],
    proto: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
    ip.extend_from_slice(&ip_src);
    ip.extend_from_slice(&ip_dst);
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(payload);
    let mut f = eth_dst.to_vec();
    f.extend_from_slice(&eth_src);
    f.extend_from_slice(&[8, 0]);
    f.extend_from_slice(&ip);
    f
}

fn echo(eth_src: [u8; 6], ip_src: [u8; 4]) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0, 0, 1, 0, 1, 1, 2, 3, 4];
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    ip_eth(PEER_MAC, eth_src, ip_src, PEER_IP, 1, &m)
}

/// A DHCP message from `mac`: `ciaddr`, message type, and extra options (tag, value).
fn dhcp(mac: [u8; 6], xid: u32, ciaddr: [u8; 4], mtype: u8, opts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&xid.to_be_bytes());
    d[12..16].copy_from_slice(&ciaddr);
    d[28..34].copy_from_slice(&mac);
    d.extend_from_slice(&[99, 130, 83, 99, 53, 1, mtype]);
    for (t, v) in opts {
        d.push(*t);
        d.push(v.len() as u8);
        d.extend_from_slice(v);
    }
    d.push(255);
    let mut u = vec![0, 68, 0, 67];
    u.extend_from_slice(&((8 + d.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(&d);
    ip_eth([0xff; 6], mac, [0; 4], [255; 4], 17, &u)
}

fn discover(mac: [u8; 6]) -> Vec<u8> {
    dhcp(mac, 1, [0; 4], 1, &[])
}

/// SELECTING: server id is the peer, requested address `want`.
fn select(mac: [u8; 6], want: [u8; 4], ciaddr: [u8; 4]) -> Vec<u8> {
    dhcp(mac, 2, ciaddr, 3, &[(50, &want), (54, &PEER_IP)])
}

/// The DHCP message type of a reply frame, its yiaddr and the IP and Ethernet destinations.
fn reply_info(f: &[u8]) -> (u8, [u8; 4], [u8; 4], [u8; 6]) {
    let d = &f[14 + 20 + 8..];
    let mut i = 240;
    let mut t = 0;
    while d[i] != 255 {
        if d[i] == 53 {
            t = d[i + 2];
        }
        i += 2 + usize::from(d[i + 1]);
    }
    let mut ipd = [0u8; 4];
    ipd.copy_from_slice(&f[14 + 16..14 + 20]);
    let mut yi = [0u8; 4];
    yi.copy_from_slice(&d[16..20]);
    let mut ed = [0u8; 6];
    ed.copy_from_slice(&f[0..6]);
    (t, yi, ipd, ed)
}

fn dhcp_cfg(size: u8) -> PeerConfig {
    PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: Some(DhcpConfig {
            pool_first: 100,
            pool_size: size,
            router: PEER_IP,
            lease_secs: 3600,
        }),
    }
}

fn bare() -> (SwitchHandle, SwitchPort, Peer) {
    let h = SwitchHandle::new();
    let other = h.attach().unwrap();
    let peer = Peer::new(dhcp_cfg(16), h.attach_host().unwrap()).unwrap();
    (h, other, peer)
}

fn reconciles(p: &Peer) {
    let c = p.counters();
    assert_eq!(c.rx_frames, c.total_replies() + c.total_drops());
}

// ---- finding 1: a guest steals the peer's MAC ----------------------------------------------------------------

#[test]
fn guest_steals_peer_mac() {
    let h = SwitchHandle::new();
    let atk = h.attach().unwrap();
    let vic = h.attach().unwrap();
    let mut peer = Peer::new(
        PeerConfig {
            mac: PEER_MAC,
            ip: PEER_IP,
            dhcp: None,
        },
        h.attach_host().unwrap(),
    )
    .unwrap();
    let v_mac = [2, 0, 0, 0, 0, 0xb];
    vic.send(&arp_req(v_mac, [10, 0, 0, 5], PEER_IP)).unwrap();
    let _ = h.pump(0, 64);
    let _ = peer.poll(0);
    let _ = h.pump(0, 64);
    assert_eq!(
        h.lookup(PEER_MAC, 0)
            .map(hypervkit_netswitch::PortId::index),
        Some(2)
    );
    // Past the move hold (10) and inside the age (300): the attacker sends frames sourced from the peer's MAC.
    let mut t = 100;
    for _ in 0..50 {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&PEER_MAC);
        f.extend_from_slice(&[0x88, 0xb5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let _ = atk.send(&f);
        let _ = h.pump(t, 64);
        t += 5;
    }
    assert_eq!(
        h.lookup(PEER_MAC, t)
            .map(hypervkit_netswitch::PortId::index),
        Some(2),
        "the peer's address is still on the peer's port"
    );
    // The victim's unicast to the peer reaches the peer, and not the attacker.
    while atk.take().is_some() {}
    let mut f = PEER_MAC.to_vec();
    f.extend_from_slice(&v_mac);
    f.extend_from_slice(&[0x88, 0xb5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    vic.send(&f).unwrap();
    let _ = h.pump(t, 64);
    assert_eq!(
        atk.pending(),
        0,
        "nothing meant for the peer reached the attacker"
    );
    assert!(atk.switch_counters().dropped_pinned_source >= 50);
    assert_eq!(h.counters().moved, 0);
}

#[test]
fn a_second_peer_cannot_take_a_pinned_mac() {
    let h = SwitchHandle::new();
    let cfg = PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: None,
    };
    let _first = Peer::new(cfg.clone(), h.attach_host().unwrap()).unwrap();
    let e = Peer::new(cfg, h.attach_host().unwrap()).unwrap_err();
    assert_eq!(e, hypervkit_netpeer::ConfigError::MacPinRefused);
}

#[test]
fn the_peer_drops_frames_sourced_from_its_own_mac_or_ip() {
    let (_h, _o, mut p) = bare();
    // Ethernet source is the peer's MAC.
    let spoof = arp_req(PEER_MAC, [10, 0, 0, 5], PEER_IP);
    assert!(p.process_frame(&spoof, 0).is_none());
    assert_eq!(p.counters().drop_self_source, 1);
    // IPv4 source is the peer's own address, from a guest MAC.
    let e = echo([2, 0, 0, 0, 0, 9], PEER_IP);
    assert!(p.process_frame(&e, 0).is_none());
    assert_eq!(p.counters().drop_ip_self_source, 1);
    // A normal echo still works.
    assert!(
        p.process_frame(&echo([2, 0, 0, 0, 0, 9], [10, 0, 0, 50]), 0)
            .is_some()
    );
    reconciles(&p);
}

// ---- finding 2: DHCP starvation ------------------------------------------------------------------------------

#[test]
fn dhcp_starvation_by_one_guest() {
    let h = SwitchHandle::new();
    let atk = h.attach().unwrap();
    let vic = h.attach().unwrap();
    let mut peer = Peer::new(dhcp_cfg(16), h.attach_host().unwrap()).unwrap();
    // The attacker repeats DISCOVER for 16 chaddr values every 50 s, inside the 60 s offer hold.
    for now in [0u64, 50] {
        for i in 0..16u8 {
            atk.send(&discover([2, 0, 0, 0, 1, i])).unwrap();
        }
        let _ = h.pump(now, 64);
        let _ = peer.poll(now);
        let _ = h.pump(now, 64);
    }
    // At 61 s the offers made at 0 have run out; the repeat at 50 did not extend them. A real client gets one.
    while vic.take().is_some() {} // the attacker's broadcasts were flooded to it
    vic.send(&discover([2, 0, 0, 0, 9, 9])).unwrap();
    let _ = h.pump(61, 64);
    let _ = peer.poll(61);
    let _ = h.pump(61, 64);
    assert_eq!(peer.counters().drop_dhcp_pool_exhausted, 0);
    assert!(
        vic.take().is_some_and(|f| reply_info(&f).0 == 2),
        "the victim was offered an address"
    );
    reconciles(&peer);
}

#[test]
fn unanswered_offers_hold_at_most_half_the_pool() {
    let (_h, _o, mut p) = bare();
    for i in 0..16u8 {
        let _ = p.process_frame(&discover([2, 0, 0, 0, 1, i]), 0);
    }
    let c = p.counters();
    assert_eq!(c.dhcp_offers, 8);
    assert_eq!(c.drop_dhcp_offer_cap, 8);
    assert_eq!(p.leases().len(), 8);
    // A client with a row already is answered again at once (same address), and does not count twice.
    let again = p.process_frame(&discover([2, 0, 0, 0, 1, 0]), 1).unwrap();
    assert_eq!(reply_info(&again).1, [10, 0, 0, 100]);
    assert_eq!(p.leases().len(), 8);
    // A repeat does not move the offer's end.
    assert_eq!(p.leases()[0].expires, 60);
    // Binding one frees a slot of the cap: the client that answered is no longer "unanswered".
    let sel = select([2, 0, 0, 0, 1, 0], [10, 0, 0, 100], [0; 4]);
    assert_eq!(reply_info(&p.process_frame(&sel, 2).unwrap()).0, 5);
    assert!(p.process_frame(&discover([2, 0, 0, 0, 1, 15]), 3).is_some());
    reconciles(&p);
}

// ---- finding 6 and 7 and 8 -----------------------------------------------------------------------------------

#[test]
fn an_echo_is_not_answered_to_loopback_or_the_networks_own_edges() {
    let (_h, _o, mut p) = bare();
    let g = [2, 0, 0, 0, 0, 9];
    for src in [
        [127, 0, 0, 1],
        [127, 9, 9, 9],
        [10, 0, 0, 0],
        [10, 0, 0, 255],
    ] {
        assert!(p.process_frame(&echo(g, src), 0).is_none(), "{src:?}");
    }
    assert_eq!(p.counters().drop_icmp_bad_source, 4);
    // Other /24s are not the peer's business: a host there is a plausible source.
    assert!(p.process_frame(&echo(g, [10, 0, 1, 255]), 0).is_some());
    assert!(p.process_frame(&echo(g, [10, 0, 0, 50]), 0).is_some());
    reconciles(&p);
}

#[test]
fn a_guest_chosen_ciaddr_is_not_where_an_offer_or_ack_goes() {
    let (_h, _o, mut p) = bare();
    let m = [2, 0, 0, 0, 2, 2];
    let offer = p
        .process_frame(&dhcp(m, 1, [8, 8, 8, 8], 1, &[]), 0)
        .unwrap();
    let (t, yi, ipd, ed) = reply_info(&offer);
    assert_eq!(
        (t, ipd, ed),
        (2, yi, m),
        "the offer goes to yiaddr and chaddr"
    );
    let ack = p.process_frame(&select(m, yi, [8, 8, 8, 8]), 1).unwrap();
    let (t, yi2, ipd, ed) = reply_info(&ack);
    assert_eq!((t, yi2, ipd, ed), (5, yi, yi, m));
    assert_eq!(
        &ack[14 + 20 + 8 + 12..14 + 20 + 8 + 16],
        &[0; 4],
        "ciaddr is not echoed"
    );
}

#[test]
fn naks_are_limited_per_client_and_in_number() {
    let (_h, _o, mut p) = bare();
    let m = [2, 0, 0, 0, 3, 3];
    // SELECTING this server for an address it did not offer: a NAK, once per second per client.
    let bad = select(m, [10, 0, 0, 120], [0; 4]);
    assert_eq!(reply_info(&p.process_frame(&bad, 5).unwrap()).0, 6);
    assert!(p.process_frame(&bad, 5).is_none());
    assert_eq!(p.counters().drop_dhcp_nak_limited, 1);
    assert!(
        p.process_frame(&bad, 6).is_some(),
        "a second later it may be told again"
    );
    // Many chaddr values in one second: the table holds 16 and a new client takes the oldest row, so a real client's
    // NAK is not starved by the flood (changed from "no more than 16 NAKs per second": the output is now bounded by
    // the poll size, like every other reply, and the table by NAK_TABLE; see docs/ethernet-nic-plan.md section 17).
    for i in 0..40u8 {
        let _ = p.process_frame(&select([2, 0, 0, 0, 4, i], [10, 0, 0, 120], [0; 4]), 20);
    }
    assert_eq!(p.counters().dhcp_naks, 2 + 40);
    assert_eq!(p.counters().drop_dhcp_nak_limited, 1);
    reconciles(&p);
}

#[test]
fn a_clock_that_runs_backwards_or_leaps_cannot_rewind_freeze_or_panic() {
    let (_h, _o, mut p) = bare();
    let _ = p.poll(100);
    let _ = p.process_frame(&discover([2, 0, 0, 0, 5, 5]), 5);
    assert_eq!(p.counters().now_regressions, 1);
    assert_eq!(
        p.leases()[0].expires,
        160,
        "the offer is timed from 100, not 5"
    );
    // Changed from "now = u64::MAX - 10 is taken and saturates the lease": a forward step above MAX_NOW_STEP is
    // refused (counted), the clock stays at 100, and the offer made then is timed from 100.
    let _ = p.process_frame(&discover([2, 0, 0, 0, 5, 6]), u64::MAX - 10);
    assert_eq!(p.counters().now_jumps_refused, 1);
    assert_eq!(p.leases().len(), 2, "the first offer did not expire");
    assert_eq!(p.leases()[1].expires, 160);
    let sel = select([2, 0, 0, 0, 5, 6], [10, 0, 0, 101], [0; 4]);
    assert!(p.process_frame(&sel, 101).is_some());
    assert_eq!(p.counters().dhcp_acks, 1);
    assert_eq!(p.leases()[1].expires, 101 + 3600, "normal time works after");
}
