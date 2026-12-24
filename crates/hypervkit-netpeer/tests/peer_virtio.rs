//! A virtio-net guest (driven like `hypervkit-netport/tests`) and the protocol peer on one switch. No guest
//! kernel, no partition: the "guest" is the test driver of the device model.

#![allow(clippy::cast_possible_truncation)]

#[path = "../../hypervkit-netport/tests/common/mod.rs"]
mod common;

use common::{BCAST, Guest};
use hypervkit_netpeer::{DhcpConfig, Peer, PeerConfig};
use hypervkit_netswitch::SwitchHandle;

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x01];
const PEER_IP: [u8; 4] = [10, 0, 0, 1];
const GUEST_MAC: [u8; 6] = [0x02, 0, 0x5e, 0x10, 0x20, 0x30];

fn sum(d: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for (i, b) in d.iter().enumerate() {
        s += if i % 2 == 0 {
            u32::from(*b) << 8
        } else {
            u32::from(*b)
        };
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn frame(dst: [u8; 6], src: [u8; 6], ty: u16, body: &[u8]) -> Vec<u8> {
    [&dst[..], &src, &ty.to_be_bytes(), body].concat()
}

fn ip(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 3, 0, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = sum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn udp(src: [u8; 4], dst: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut u = vec![0, 68, 0, 67];
    u.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let mut p = [&src[..], &dst, &[0, 17]].concat();
    p.extend_from_slice(&(u.len() as u16).to_be_bytes());
    p.extend_from_slice(&u);
    let c = sum(&p);
    u[6..8].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    u
}

fn dhcp(mtype: u8, xid: u32, extra: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&xid.to_be_bytes());
    d[10] = 0x80;
    d[28..34].copy_from_slice(&GUEST_MAC);
    d.extend_from_slice(&[99, 130, 83, 99, 53, 1, mtype]);
    d.extend_from_slice(extra);
    d.push(255);
    d
}

struct Rig {
    h: SwitchHandle,
    peer: Peer,
    guest: Guest,
    tick: u64,
}

impl Rig {
    fn new() -> Self {
        let h = SwitchHandle::new();
        let guest = Guest::new(&h, GUEST_MAC);
        let peer = Peer::new(
            PeerConfig {
                mac: PEER_MAC,
                ip: PEER_IP,
                dhcp: Some(DhcpConfig {
                    pool_first: 100,
                    pool_size: 8,
                    router: PEER_IP,
                    lease_secs: 600,
                }),
            },
            h.attach_host().unwrap(),
        )
        .unwrap();
        Self {
            h,
            peer,
            guest,
            tick: 0,
        }
    }

    /// The guest sends `f`; the switch, the peer and the switch run; the guest's received frames come back.
    fn round(&mut self, f: &[u8], now: u64) -> Vec<Vec<u8>> {
        self.guest.send(f);
        self.tick += 1;
        let _ = self.h.pump(self.tick, 64);
        let _ = self.peer.poll(now);
        self.tick += 1;
        let _ = self.h.pump(self.tick, 64);
        self.guest.recv_all()
    }
}

#[test]
fn the_guest_asks_who_has_the_peer_and_gets_the_answer() {
    let mut r = Rig::new();
    let body = [
        &[0, 1, 8, 0, 6, 4, 0, 1][..],
        &GUEST_MAC,
        &[10, 0, 0, 50],
        &[0; 6],
        &PEER_IP,
    ]
    .concat();
    let got = r.round(&frame(BCAST, GUEST_MAC, 0x0806, &body), 0);
    assert_eq!(got.len(), 1);
    let want = frame(
        GUEST_MAC,
        PEER_MAC,
        0x0806,
        &[
            &[0, 1, 8, 0, 6, 4, 0, 2][..],
            &PEER_MAC,
            &PEER_IP,
            &GUEST_MAC,
            &[10, 0, 0, 50],
        ]
        .concat(),
    );
    assert_eq!(got[0], want);
    assert_eq!(r.peer.counters().arp_replies, 1);
    // The switch learned the peer from its reply: it is now a known unicast destination.
    assert!(r.h.lookup(PEER_MAC, r.tick).is_some());
    assert_eq!(r.guest.port.stats().rx_frames, 1);
}

#[test]
fn dhcp_then_ping_end_to_end() {
    let mut r = Rig::new();
    // DISCOVER (broadcast, from 0.0.0.0)
    let d = dhcp(1, 0xabcd_0001, &[]);
    let f = frame(
        BCAST,
        GUEST_MAC,
        0x0800,
        &ip([0; 4], [255; 4], 17, &udp([0; 4], [255; 4], &d)),
    );
    let got = r.round(&f, 0);
    assert_eq!(got.len(), 1);
    let offer = &got[0];
    assert_eq!(&offer[0..6], &BCAST);
    assert_eq!(&offer[6..12], &PEER_MAC);
    assert_eq!(sum(&offer[14..34]), 0);
    let dh = &offer[14 + 20 + 8..];
    assert_eq!(&dh[4..8], &0xabcd_0001u32.to_be_bytes());
    assert_eq!(&dh[16..20], &[10, 0, 0, 100], "yiaddr");
    assert_eq!(&dh[240..243], &[53, 1, 2]);

    // REQUEST for it, naming the server
    let leased = [10, 0, 0, 100];
    let d = dhcp(
        3,
        0xabcd_0002,
        &[&[50, 4][..], &leased, &[54, 4], &PEER_IP].concat(),
    );
    let f = frame(
        BCAST,
        GUEST_MAC,
        0x0800,
        &ip([0; 4], [255; 4], 17, &udp([0; 4], [255; 4], &d)),
    );
    let got = r.round(&f, 1);
    assert_eq!(got.len(), 1);
    assert_eq!(&got[0][14 + 20 + 8 + 240..][..3], &[53, 1, 5], "ACK");
    assert_eq!(r.peer.counters().dhcp_acks, 1);
    assert_eq!(r.peer.leases()[0].ip, leased);

    // ARP is not needed for the reply path (the peer learned the guest from the ARP-less broadcast frames),
    // so ping the peer with the leased address: unicast frame, learned port.
    let mut icmp = vec![8, 0, 0, 0, 0x77, 0x88, 0, 9];
    icmp.extend_from_slice(b"ping data");
    let c = sum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let f = frame(PEER_MAC, GUEST_MAC, 0x0800, &ip(leased, PEER_IP, 1, &icmp));
    let got = r.round(&f, 2);
    assert_eq!(got.len(), 1);
    let rep = &got[0];
    assert_eq!(&rep[0..6], &GUEST_MAC);
    assert_eq!(&rep[26..30], &PEER_IP);
    assert_eq!(&rep[30..34], &leased);
    assert_eq!(rep[34], 0, "echo reply");
    assert_eq!(&rep[38..42], &[0x77, 0x88, 0, 9]);
    assert_eq!(&rep[42..], b"ping data");
    assert_eq!(sum(&rep[34..]), 0);
    assert_eq!(r.peer.counters().echo_replies, 1);
    let c = r.peer.counters();
    assert_eq!(c.rx_frames, c.total_replies() + c.total_drops());
    assert_eq!(c.tx_refused, 0);
}
