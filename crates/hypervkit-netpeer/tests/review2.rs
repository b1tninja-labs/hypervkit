//! Second review pass over `hypervkit-netpeer`: the per-source DHCP budget, the known-client reserve, offer-cap and
//! source-cap edges for small pools, and the clock's jump bound. The frame builders are the test's own.
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use hypervkit_netpeer::{DhcpConfig, MAX_NOW_STEP, Peer, PeerConfig, checksum};
use hypervkit_netswitch::{PortId, SwitchHandle, SwitchPort};

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x01];
const PEER_IP: [u8; 4] = [10, 0, 0, 1];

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

fn cfg(size: u8, lease: u32) -> PeerConfig {
    PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: Some(DhcpConfig {
            pool_first: 100,
            pool_size: size,
            router: PEER_IP,
            lease_secs: lease,
        }),
    }
}

fn client(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 7, n]
}

/// A peer on a fresh switch and `n` guest ports.
fn rig(size: u8, lease: u32, n: usize) -> (SwitchHandle, Peer, Vec<SwitchPort>) {
    let h = SwitchHandle::new();
    let peer = Peer::new(cfg(size, lease), h.attach_host().unwrap()).unwrap();
    let ports = (0..n).map(|_| h.attach().unwrap()).collect();
    (h, peer, ports)
}

fn ids(ports: &[SwitchPort]) -> Vec<PortId> {
    ports.iter().map(SwitchPort::id).collect()
}

fn type_of(f: Option<Vec<u8>>) -> Option<u8> {
    f.map(|f| reply_info(&f).0)
}

// ---- F1: a port holds at most max(1, pool_size / 4) leases, bound or offered -------------------------------------

/// The review's probe: one guest completes DISCOVER and SELECTING for 16 chaddr values through the real switch.
#[test]
fn a_guest_that_completes_sixteen_exchanges_binds_only_its_share_and_others_are_still_served() {
    let (h, mut peer, ports) = rig(16, 3600, 2);
    let (atk, vic) = (&ports[0], &ports[1]);
    for i in 0..16u8 {
        atk.send(&discover(client(i))).unwrap();
        // Addresses are handed out in pool order, so the offer for the n-th row is .100 + n.
        atk.send(&select(client(i), [10, 0, 0, 100 + i], [0; 4]))
            .unwrap();
    }
    let _ = h.pump(0, 64);
    let _ = peer.poll(0);
    let c = peer.counters();
    assert_eq!(c.dhcp_offers, 4, "16 / 4 rows for one port");
    assert_eq!(c.dhcp_acks, 4);
    assert_eq!(c.drop_dhcp_source_cap, 12);
    assert_eq!(peer.leases().iter().filter(|l| l.bound).count(), 4);
    assert_eq!(c.rx_frames, c.total_replies() + c.total_drops());
    // The other port is served, and the bound four renew under the cap.
    vic.send(&discover(client(99))).unwrap();
    let _ = h.pump(1, 64);
    let _ = peer.poll(1);
    assert_eq!(peer.counters().dhcp_offers, 5);
    for i in 0..4u8 {
        atk.send(&dhcp(client(i), 9, [10, 0, 0, 100 + i], 3, &[]))
            .unwrap();
    }
    let _ = h.pump(2, 64);
    let _ = peer.poll(2);
    assert_eq!(peer.counters().dhcp_acks, 8, "renewals are not capped");
}

#[test]
fn the_share_is_a_quarter_of_the_pool_and_at_least_one() {
    for (size, share) in [
        (1u8, 1usize),
        (2, 1),
        (3, 1),
        (4, 1),
        (7, 1),
        (8, 2),
        (12, 3),
        (16, 4),
    ] {
        let (_h, mut peer, ports) = rig(size, 600, 1);
        let src = ids(&ports)[0];
        let mut offered = 0usize;
        for i in 0..size {
            if peer
                .process_frame_from(&discover(client(i)), 0, Some(src))
                .is_some()
            {
                offered += 1;
                // Answer it, so the half-pool cap on unanswered offers is not what stops the next one.
                let want = [10, 0, 0, 100 + i];
                let _ = peer.process_frame_from(&select(client(i), want, [0; 4]), 0, Some(src));
            }
        }
        assert_eq!(offered, share, "pool of {size}");
        assert_eq!(
            peer.counters().drop_dhcp_source_cap,
            u64::from(size) - share as u64,
            "pool of {size}"
        );
    }
}

#[test]
fn a_frame_given_without_a_source_is_not_charged_to_any_port() {
    let (_h, mut peer, _p) = rig(16, 600, 0);
    for i in 0..16u8 {
        assert!(peer.process_frame(&discover(client(i)), 0).is_some() || i >= 8);
    }
    assert_eq!(peer.counters().drop_dhcp_source_cap, 0);
}

// ---- the reserve: a client that held a lease may be offered one while unanswered offers hold half the pool --------

#[test]
fn a_client_that_held_a_lease_is_offered_one_when_the_offer_cap_is_full_and_a_new_client_is_not() {
    // Pool of 8: offer cap 4, share per port 2. K binds, its lease runs out, then two ports each hold two
    // unanswered offers (the cap), and a third port asks.
    let (_h, mut peer, ports) = rig(8, 100, 3);
    let p = ids(&ports);
    let k = client(1);
    assert!(
        peer.process_frame_from(&discover(k), 0, Some(p[2]))
            .is_some()
    );
    let want = [10, 0, 0, 100];
    assert_eq!(
        type_of(peer.process_frame_from(&select(k, want, [0; 4]), 0, Some(p[2]))),
        Some(5)
    );
    // 100 s later its row is gone.
    for i in 0..2u8 {
        assert!(
            peer.process_frame_from(&discover(client(10 + i)), 100, Some(p[0]))
                .is_some()
        );
        assert!(
            peer.process_frame_from(&discover(client(20 + i)), 100, Some(p[1]))
                .is_some()
        );
    }
    assert_eq!(peer.leases().len(), 4);
    let new = client(30);
    assert!(
        peer.process_frame_from(&discover(new), 101, Some(p[2]))
            .is_none()
    );
    assert_eq!(peer.counters().drop_dhcp_offer_cap, 1, "a new client waits");
    assert_eq!(
        type_of(peer.process_frame_from(&discover(k), 101, Some(p[2]))),
        Some(2),
        "the known client is offered an address"
    );
    // The offer made to it is the only row its port holds.
    let held = peer
        .leases()
        .iter()
        .filter(|l| l.source == Some(p[2]))
        .count();
    assert_eq!(held, 1);
}

// ---- the offer cap for pools of one, two and three addresses -------------------------------------------------------

#[test]
fn the_offer_cap_for_tiny_pools_is_one_and_never_zero() {
    for (size, cap_drops, exhausted) in [(1u8, 0u64, 2u64), (2, 2, 0), (3, 2, 0)] {
        let (_h, mut peer, _p) = rig(size, 600, 0);
        let offers = (0..3u8)
            .filter(|i| peer.process_frame(&discover(client(*i)), 0).is_some())
            .count();
        let c = peer.counters();
        assert_eq!(offers, 1, "pool of {size}");
        assert_eq!(c.dhcp_offers, 1, "pool of {size}");
        assert_eq!(c.drop_dhcp_offer_cap, cap_drops, "pool of {size}");
        assert_eq!(c.drop_dhcp_pool_exhausted, exhausted, "pool of {size}");
        // Answering the offer frees the cap: the next client gets one if an address is left.
        let _ = peer.process_frame(&select(client(0), [10, 0, 0, 100], [0; 4]), 1);
        let next = peer.process_frame(&discover(client(5)), 1);
        assert_eq!(next.is_some(), size > 1, "pool of {size}");
    }
}

// ---- F2: the clock's forward step is bounded -----------------------------------------------------------------

#[test]
fn a_huge_now_neither_freezes_nor_kills_dhcp_and_normal_traffic_recovers() {
    for first in [u64::MAX, u64::MAX - 10] {
        let (h, mut peer, ports) = rig(16, 3600, 1);
        // The very first call carries the bogus time.
        let r = peer.process_frame(&discover(client(0)), first);
        assert!(r.is_some(), "still answered, at the last good time (0)");
        assert_eq!(peer.counters().now_jumps_refused, 1);
        assert_eq!(
            peer.leases()[0].expires,
            60,
            "timed from 0, not from {first}"
        );
        // poll takes the same guard.
        ports[0].send(&discover(client(1))).unwrap();
        let _ = h.pump(0, 64);
        let _ = peer.poll(first);
        assert_eq!(peer.counters().now_jumps_refused, 2);
        // Normal time resumes: the offer expires, a lease is bound and expires on its own clock.
        let sel = select(client(0), [10, 0, 0, 100], [0; 4]);
        assert_eq!(type_of(peer.process_frame(&sel, 30)), Some(5));
        assert_eq!(peer.leases()[0].expires, 30 + 3600);
        let _ = peer.process_frame(&discover(client(2)), 4000);
        // The second offer (60 s) and the first lease (3630 s) ran out by 4000.
        assert_eq!(peer.counters().leases_expired, 2);
    }
}

#[test]
fn a_step_of_exactly_the_bound_is_taken_and_one_more_is_not() {
    let (_h, mut peer, _p) = rig(16, 3600, 0);
    let _ = peer.process_frame(&discover(client(0)), MAX_NOW_STEP);
    assert_eq!(peer.counters().now_jumps_refused, 0);
    assert_eq!(peer.leases()[0].expires, MAX_NOW_STEP + 60);
    let _ = peer.process_frame(&discover(client(1)), 2 * MAX_NOW_STEP + 1);
    assert_eq!(peer.counters().now_jumps_refused, 1);
    let _ = peer.process_frame(&discover(client(2)), 2 * MAX_NOW_STEP);
    assert_eq!(peer.counters().now_jumps_refused, 1);
    assert_eq!(peer.counters().now_regressions, 0);
}

// ---- F9: the NAK table is evicting ---------------------------------------------------------------------------------

#[test]
fn a_real_clients_nak_is_sent_after_a_flood_filled_the_table() {
    let (_h, mut peer, _p) = rig(16, 3600, 0);
    // 16 distinct chaddr values fill the table in one second; a seventeenth client is not starved.
    for i in 0..16u8 {
        let r = peer.process_frame(&select(client(i), [10, 0, 0, 120], [0; 4]), 50);
        assert_eq!(type_of(r), Some(6));
    }
    let legit = peer.process_frame(&select(client(200), [10, 0, 0, 120], [0; 4]), 50);
    assert_eq!(type_of(legit), Some(6), "the oldest row made room");
    assert_eq!(peer.counters().drop_dhcp_nak_limited, 0);
    // The newest client is still limited within its second; the oldest, whose row was evicted, is not.
    assert!(
        peer.process_frame(&select(client(200), [10, 0, 0, 120], [0; 4]), 50)
            .is_none()
    );
    assert_eq!(peer.counters().drop_dhcp_nak_limited, 1);
    let again = peer.process_frame(&select(client(0), [10, 0, 0, 120], [0; 4]), 50);
    assert_eq!(type_of(again), Some(6));
}
