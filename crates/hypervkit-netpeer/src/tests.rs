//! Unit tests. The frame builders here are written independently of the peer's own (a plain loop for the
//! checksum, literal byte layouts), so a shared mistake cannot hide.
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::items_after_statements
)]

use super::*;
use hypervkit_netswitch::{SwitchHandle, SwitchPort};

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0x01];
const PEER_IP: [u8; 4] = [10, 0, 0, 1];
const MAC_A: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0xa1];
const MAC_B: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0xb2];
const IP_A: [u8; 4] = [10, 0, 0, 50];

fn ref_sum(d: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let mut i = 0;
    while i < d.len() {
        let hi = u32::from(d[i]);
        let lo = if i + 1 < d.len() {
            u32::from(d[i + 1])
        } else {
            0
        };
        s += (hi << 8) | lo;
        i += 2;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn dhcp_cfg(first: u8, size: u8, lease: u32) -> PeerConfig {
    PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: Some(DhcpConfig {
            pool_first: first,
            pool_size: size,
            router: PEER_IP,
            lease_secs: lease,
        }),
    }
}

struct Net {
    h: SwitchHandle,
    peer: Peer,
    host: SwitchPort,
    tick: u64,
}

impl Net {
    fn new(cfg: PeerConfig) -> Self {
        let h = SwitchHandle::new();
        let host = h.attach().unwrap();
        let peer = Peer::new(cfg, h.attach_host().unwrap()).unwrap();
        Self {
            h,
            peer,
            host,
            tick: 0,
        }
    }

    /// Send `frame` from the host port, run the switch, the peer at `now`, the switch again, and return
    /// what the host receives.
    fn exchange(&mut self, frame: &[u8], now: u64) -> Vec<Vec<u8>> {
        self.host.send(frame).unwrap();
        self.tick += 1;
        let _ = self.h.pump(self.tick, 64);
        let _ = self.peer.poll(now);
        self.tick += 1;
        let _ = self.h.pump(self.tick, 64);
        let mut v = Vec::new();
        while let Some(f) = self.host.take() {
            v.push(f);
        }
        v
    }

    fn one(&mut self, frame: &[u8], now: u64) -> Vec<u8> {
        let mut r = self.exchange(frame, now);
        assert_eq!(r.len(), 1, "exactly one reply");
        r.remove(0)
    }
}

fn eth(dst: [u8; 6], src: [u8; 6], ty: u16, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ty.to_be_bytes());
    f.extend_from_slice(body);
    f
}

fn arp_body(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
    let mut b = vec![0, 1, 8, 0, 6, 4];
    b.extend_from_slice(&op.to_be_bytes());
    b.extend_from_slice(&sha);
    b.extend_from_slice(&spa);
    b.extend_from_slice(&tha);
    b.extend_from_slice(&tpa);
    b
}

fn arp_request(src: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
    eth([0xff; 6], src, 0x0806, &arp_body(1, src, spa, [0; 6], tpa))
}

fn ip_packet(src: [u8; 4], dst: [u8; 4], proto: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&id.to_be_bytes());
    h.extend_from_slice(&[0, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = ref_sum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn icmp_echo(ty: u8, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![ty, 0, 0, 0];
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(data);
    let c = ref_sum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

fn echo_frame(src_mac: [u8; 6], src: [u8; 4], data: &[u8]) -> Vec<u8> {
    eth(
        PEER_MAC,
        src_mac,
        0x0800,
        &ip_packet(src, PEER_IP, 1, 7, &icmp_echo(8, 0x1234, 1, data)),
    )
}

fn udp_datagram(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    data: &[u8],
    with_checksum: bool,
) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    if with_checksum {
        let mut p = Vec::new();
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&[0, 17]);
        p.extend_from_slice(&(u.len() as u16).to_be_bytes());
        p.extend_from_slice(&u);
        let mut c = ref_sum(&p);
        if c == 0 {
            c = 0xffff;
        }
        u[6..8].copy_from_slice(&c.to_be_bytes());
    }
    u
}

type Opts<'a> = &'a [(u8, &'a [u8])];

fn dhcp_msg(
    mac: [u8; 6],
    xid: u32,
    flags: u16,
    ciaddr: [u8; 4],
    giaddr: [u8; 4],
    opts: Opts,
    end: bool,
) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&xid.to_be_bytes());
    d[10..12].copy_from_slice(&flags.to_be_bytes());
    d[12..16].copy_from_slice(&ciaddr);
    d[24..28].copy_from_slice(&giaddr);
    d[28..34].copy_from_slice(&mac);
    d.extend_from_slice(&[99, 130, 83, 99]);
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

fn client_frame(mac: [u8; 6], dhcp: &[u8], with_csum: bool) -> Vec<u8> {
    let u = udp_datagram([0; 4], [255; 4], 68, 67, dhcp, with_csum);
    eth(
        [0xff; 6],
        mac,
        0x0800,
        &ip_packet([0; 4], [255; 4], 17, 9, &u),
    )
}

fn discover(mac: [u8; 6], xid: u32, extra: Opts) -> Vec<u8> {
    let mut o: Vec<(u8, &[u8])> = vec![(53, &[1])];
    o.extend_from_slice(extra);
    client_frame(
        mac,
        &dhcp_msg(mac, xid, 0x8000, [0; 4], [0; 4], &o, true),
        true,
    )
}

fn request_selecting(mac: [u8; 6], xid: u32, want: [u8; 4], server: [u8; 4]) -> Vec<u8> {
    let o: Opts = &[(53, &[3]), (50, &want), (54, &server)];
    client_frame(
        mac,
        &dhcp_msg(mac, xid, 0x8000, [0; 4], [0; 4], o, true),
        true,
    )
}

fn renew(mac: [u8; 6], xid: u32, ciaddr: [u8; 4]) -> Vec<u8> {
    let o: Opts = &[(53, &[3])];
    let u = udp_datagram(
        ciaddr,
        PEER_IP,
        68,
        67,
        &dhcp_msg(mac, xid, 0, ciaddr, [0; 4], o, true),
        true,
    );
    eth(
        PEER_MAC,
        mac,
        0x0800,
        &ip_packet(ciaddr, PEER_IP, 17, 10, &u),
    )
}

/// A decoded server reply, with every checksum verified.
struct Reply {
    eth_dst: [u8; 6],
    ip_dst: [u8; 4],
    mtype: u8,
    yiaddr: [u8; 4],
    options: Vec<(u8, Vec<u8>)>,
}

fn decode(f: &[u8]) -> Reply {
    assert_eq!(&f[6..12], &PEER_MAC);
    assert_eq!(&f[12..14], &[8, 0]);
    assert_eq!(ref_sum(&f[14..34]), 0, "IPv4 header checksum");
    assert_eq!(f[23], 17);
    assert_eq!(&f[26..30], &PEER_IP);
    let ip_dst = [f[30], f[31], f[32], f[33]];
    let u = &f[34..];
    assert_eq!(
        u.len(),
        usize::from(u16::from_be_bytes([f[16], f[17]])) - 20
    );
    assert_eq!(&u[..4], &[0, 67, 0, 68]);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&PEER_IP);
    pseudo.extend_from_slice(&ip_dst);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(u.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(u);
    assert_eq!(ref_sum(&pseudo), 0, "UDP checksum");
    let d = &u[8..];
    assert_eq!(d[0], 2);
    assert_eq!(&d[236..240], &[99, 130, 83, 99]);
    let mut options = Vec::new();
    let mut i = 240;
    while d[i] != 255 {
        let l = usize::from(d[i + 1]);
        options.push((d[i], d[i + 2..i + 2 + l].to_vec()));
        i += 2 + l;
    }
    assert_eq!(i, d.len() - 1, "end is the last byte");
    let mtype = options.iter().find(|o| o.0 == 53).unwrap().1[0];
    Reply {
        eth_dst: [f[0], f[1], f[2], f[3], f[4], f[5]],
        ip_dst,
        mtype,
        yiaddr: [d[16], d[17], d[18], d[19]],
        options,
    }
}

fn opt(r: &Reply, code: u8) -> Option<&[u8]> {
    r.options
        .iter()
        .find(|o| o.0 == code)
        .map(|o| o.1.as_slice())
}

// ---- checksum ------------------------------------------------------------------------------------------------

#[test]
fn the_checksum_matches_a_known_ipv4_header() {
    // A widely used worked example: the header below carries checksum 0xb861.
    let mut h = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    assert_eq!(checksum(&h), 0xb861);
    h[10] = 0xb8;
    h[11] = 0x61;
    assert_eq!(checksum(&h), 0);
    assert_eq!(checksum(&[0xab]), !0xab00);
    assert_eq!(checksum(&[]), 0xffff);
}

// ---- ARP -----------------------------------------------------------------------------------------------------

#[test]
fn an_arp_request_for_the_peer_gets_the_exact_reply() {
    let mut n = Net::new(PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: None,
    });
    let r = n.one(&arp_request(MAC_A, IP_A, PEER_IP), 0);
    let want: Vec<u8> = [
        &MAC_A[..],
        &PEER_MAC,
        &[0x08, 0x06],
        &[0, 1, 8, 0, 6, 4, 0, 2],
        &PEER_MAC,
        &PEER_IP,
        &MAC_A,
        &IP_A,
    ]
    .concat();
    assert_eq!(r, want);
    assert_eq!(n.peer.counters().arp_replies, 1);
    assert_eq!(n.peer.counters().total_drops(), 0);
}

#[test]
fn arp_that_is_not_a_request_for_the_peer_is_dropped_and_counted() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    // for another address
    assert!(
        n.exchange(&arp_request(MAC_A, IP_A, [10, 0, 0, 77]), 0)
            .is_empty()
    );
    // a reply, not a request
    let rep = eth(
        [0xff; 6],
        MAC_A,
        0x0806,
        &arp_body(2, MAC_A, IP_A, PEER_MAC, PEER_IP),
    );
    assert!(n.exchange(&rep, 0).is_empty());
    // wrong hardware type, wrong protocol length
    let mut b = arp_body(1, MAC_A, IP_A, [0; 6], PEER_IP);
    b[1] = 6;
    assert!(n.exchange(&eth([0xff; 6], MAC_A, 0x0806, &b), 0).is_empty());
    let mut b = arp_body(1, MAC_A, IP_A, [0; 6], PEER_IP);
    b[5] = 16;
    assert!(n.exchange(&eth([0xff; 6], MAC_A, 0x0806, &b), 0).is_empty());
    // sender hardware address differs from the Ethernet source
    let b = arp_body(1, MAC_B, IP_A, [0; 6], PEER_IP);
    assert!(n.exchange(&eth([0xff; 6], MAC_A, 0x0806, &b), 0).is_empty());
    // short
    let b = arp_body(1, MAC_A, IP_A, [0; 6], PEER_IP);
    assert!(
        n.exchange(&eth([0xff; 6], MAC_A, 0x0806, &b[..27]), 0)
            .is_empty()
    );
    let c = n.peer.counters();
    assert_eq!(c.drop_arp_not_for_us, 1);
    assert_eq!(c.drop_arp_unsupported_op, 1);
    assert_eq!(c.drop_arp_malformed, 3);
    assert_eq!(c.drop_arp_sender_mismatch, 1);
    assert_eq!(c.rx_frames, c.total_drops() + c.total_replies());
}

// ---- ICMP echo -----------------------------------------------------------------------------------------------

#[test]
fn an_echo_request_gets_a_reply_with_the_same_data_and_right_checksums() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    let data: Vec<u8> = (0..33u8).collect(); // odd length on purpose
    let r = n.one(&echo_frame(MAC_A, IP_A, &data), 0);
    let want_icmp = icmp_echo(0, 0x1234, 1, &data);
    let want = eth(
        MAC_A,
        PEER_MAC,
        0x0800,
        &ip_packet(PEER_IP, IP_A, 1, 1, &want_icmp),
    );
    // The peer sets Don't Fragment; everything else is the plain reply. Compare field by field.
    assert_eq!(&r[..14], &want[..14]);
    assert_eq!(&r[14..20], &want[14..20], "version, tos, length, id");
    assert_eq!(&r[20..22], &[0x40, 0], "DF");
    assert_eq!(&r[22..24], &want[22..24], "ttl and protocol");
    assert_eq!(&r[26..], &want[26..], "addresses and the ICMP message");
    assert_eq!(ref_sum(&r[14..34]), 0);
    assert_eq!(ref_sum(&r[34..]), 0);
    assert_eq!(n.peer.counters().echo_replies, 1);
}

#[test]
fn echo_payload_at_the_cap_is_answered_and_one_more_byte_is_not() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    let ok = vec![0x5a; MAX_ECHO_PAYLOAD];
    let r = n.one(&echo_frame(MAC_A, IP_A, &ok), 0);
    assert_eq!(r.len(), 14 + 20 + 8 + MAX_ECHO_PAYLOAD);
    let big = vec![0x5a; MAX_ECHO_PAYLOAD + 1];
    assert!(n.exchange(&echo_frame(MAC_A, IP_A, &big), 0).is_empty());
    assert_eq!(n.peer.counters().drop_echo_oversize, 1);
}

#[test]
fn a_wrong_icmp_or_ip_checksum_is_dropped() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    let mut f = echo_frame(MAC_A, IP_A, b"hello");
    let last = f.len() - 1;
    f[last] ^= 1;
    assert!(n.exchange(&f, 0).is_empty());
    assert_eq!(n.peer.counters().drop_icmp_bad_checksum, 1);

    let mut f = echo_frame(MAC_A, IP_A, b"hello");
    f[14 + 8] = 63; // TTL changed after the checksum was made
    assert!(n.exchange(&f, 0).is_empty());
    assert_eq!(n.peer.counters().drop_ip_bad_checksum, 1);
    assert_eq!(n.peer.counters().echo_replies, 0);
}

#[test]
fn truncated_and_inconsistent_headers_are_dropped_and_counted_without_panic() {
    let mut p = Peer::new(dhcp_cfg(100, 4, 60), {
        let h = SwitchHandle::new();
        h.attach_host().unwrap()
    })
    .unwrap();
    let good = echo_frame(MAC_A, IP_A, b"abcd");
    // every prefix of a good frame
    for n in 0..good.len() {
        let _ = p.process_frame(&good[..n], 0);
    }
    let c = p.counters();
    assert_eq!(c.rx_frames, good.len() as u64);
    assert_eq!(c.echo_replies, 0, "no truncation is answered");
    assert_eq!(c.rx_frames, c.total_drops());
    assert_eq!(c.drop_runt, 14);

    // IHL of 4 words, IHL longer than the packet, total length longer than the frame, total shorter than IHL
    let before = p.counters().drop_ip_malformed;
    let mut cases = Vec::new();
    let mut f = good.clone();
    f[14] = 0x44;
    cases.push(f);
    let mut f = good.clone();
    f[14] = 0x4f;
    cases.push(f);
    let mut f = good.clone();
    f[16..18].copy_from_slice(&1000u16.to_be_bytes());
    cases.push(f);
    let mut f = good.clone();
    f[16..18].copy_from_slice(&10u16.to_be_bytes());
    cases.push(f);
    let mut f = good.clone();
    f[14] = 0x65; // version 6
    cases.push(f);
    for f in &cases {
        assert!(p.process_frame(f, 0).is_none());
    }
    // 5 frames, all counted as IP malformed
    assert_eq!(p.counters().drop_ip_malformed - before, 5);

    // ICMP shorter than its header (valid IP header and checksum around it)
    let f = eth(
        PEER_MAC,
        MAC_A,
        0x0800,
        &ip_packet(IP_A, PEER_IP, 1, 1, &[8, 0, 0, 0, 0, 0, 0]),
    );
    assert!(p.process_frame(&f, 0).is_none());
    assert_eq!(p.counters().drop_icmp_malformed, 1);
    // UDP shorter than its header, and a UDP length that exceeds the datagram or is below 8
    let f = eth(
        PEER_MAC,
        MAC_A,
        0x0800,
        &ip_packet(IP_A, PEER_IP, 17, 1, &[0; 7]),
    );
    assert!(p.process_frame(&f, 0).is_none());
    for l in [10u16, 7, 0] {
        let mut u = udp_datagram(IP_A, PEER_IP, 1, 67, &[0; 1], false);
        u[4..6].copy_from_slice(&l.to_be_bytes());
        let f = eth(
            PEER_MAC,
            MAC_A,
            0x0800,
            &ip_packet(IP_A, PEER_IP, 17, 1, &u),
        );
        assert!(p.process_frame(&f, 0).is_none());
    }
    assert_eq!(p.counters().drop_udp_malformed, 4);
    let c = p.counters();
    assert_eq!(c.rx_frames, c.total_drops() + c.total_replies());
}

#[test]
fn frames_not_addressed_to_the_peer_or_of_other_kinds_are_ignored() {
    let mut p = Peer::new(
        dhcp_cfg(100, 4, 60),
        SwitchHandle::new().attach_host().unwrap(),
    )
    .unwrap();
    // unicast to somebody else
    let mut f = echo_frame(MAC_A, IP_A, b"x");
    f[..6].copy_from_slice(&MAC_B);
    assert!(p.process_frame(&f, 0).is_none());
    // multicast destination other than broadcast
    f[..6].copy_from_slice(&[0x01, 0, 0x5e, 0, 0, 1]);
    assert!(p.process_frame(&f, 0).is_none());
    // group-bit source
    let mut f = echo_frame(MAC_A, IP_A, b"x");
    f[6] = 0x03;
    assert!(p.process_frame(&f, 0).is_none());
    // IPv6 ethertype
    let f = eth(PEER_MAC, MAC_A, 0x86dd, &[0x60; 60]);
    assert!(p.process_frame(&f, 0).is_none());
    // echo to the wrong IP, to broadcast, from a broadcast source
    let to = |dst: [u8; 4], src: [u8; 4]| {
        eth(
            PEER_MAC,
            MAC_A,
            0x0800,
            &ip_packet(src, dst, 1, 1, &icmp_echo(8, 1, 1, b"")),
        )
    };
    assert!(p.process_frame(&to([10, 0, 0, 2], IP_A), 0).is_none());
    assert!(p.process_frame(&to([255; 4], IP_A), 0).is_none());
    assert!(p.process_frame(&to(PEER_IP, [255; 4]), 0).is_none());
    assert!(p.process_frame(&to(PEER_IP, [0; 4]), 0).is_none());
    // a fragment, and TCP
    let mut ipp = ip_packet(IP_A, PEER_IP, 1, 1, &icmp_echo(8, 1, 1, b""));
    ipp[6] = 0x20; // MF
    ipp[10] = 0;
    ipp[11] = 0;
    let c = ref_sum(&ipp[..20]);
    ipp[10..12].copy_from_slice(&c.to_be_bytes());
    assert!(
        p.process_frame(&eth(PEER_MAC, MAC_A, 0x0800, &ipp), 0)
            .is_none()
    );
    let tcp = eth(
        PEER_MAC,
        MAC_A,
        0x0800,
        &ip_packet(IP_A, PEER_IP, 6, 1, &[0; 20]),
    );
    assert!(p.process_frame(&tcp, 0).is_none());
    // an echo reply, not a request
    let rep = eth(
        PEER_MAC,
        MAC_A,
        0x0800,
        &ip_packet(IP_A, PEER_IP, 1, 1, &icmp_echo(0, 1, 1, b"")),
    );
    assert!(p.process_frame(&rep, 0).is_none());
    let c = p.counters();
    assert_eq!(c.drop_not_for_us, 2);
    assert_eq!(c.drop_bad_source, 1);
    assert_eq!(c.drop_ethertype, 1);
    assert_eq!(c.drop_ip_not_for_us, 2);
    assert_eq!(c.drop_ip_bad_source, 2);
    assert_eq!(c.drop_ip_fragment, 1);
    assert_eq!(c.drop_ip_proto, 1);
    assert_eq!(c.drop_icmp_unsupported, 1);
    assert_eq!(c.total_replies(), 0);
    assert_eq!(c.rx_frames, c.total_drops());
}

// ---- DHCP ----------------------------------------------------------------------------------------------------

#[test]
fn discover_gets_the_exact_offer_and_request_the_exact_ack() {
    let mut n = Net::new(dhcp_cfg(100, 16, 3600));
    let r = n.one(&discover(MAC_A, 0x1234_5678, &[]), 0);

    // Expected OFFER, byte for byte (RFC 2131 table 3, RFC 2132 options 53, 54, 51, 1, 3, 255).
    let mut d = vec![0u8; 236];
    d[0] = 2;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    d[10] = 0x80; // BROADCAST flag copied
    d[16..20].copy_from_slice(&[10, 0, 0, 100]);
    d[28..34].copy_from_slice(&MAC_A);
    d.extend_from_slice(&[99, 130, 83, 99]);
    d.extend_from_slice(&[53, 1, 2, 54, 4, 10, 0, 0, 1, 51, 4, 0, 0, 0x0e, 0x10]);
    d.extend_from_slice(&[1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 0, 1, 255]);
    assert_eq!(d.len(), 268);
    let mut u = vec![0, 67, 0, 68, 0x01, 0x14, 0, 0];
    u.extend_from_slice(&d);
    let mut p = Vec::new();
    p.extend_from_slice(&[10, 0, 0, 1, 255, 255, 255, 255, 0, 17, 0x01, 0x14]);
    p.extend_from_slice(&u);
    let c = ref_sum(&p);
    u[6..8].copy_from_slice(&c.to_be_bytes());
    let mut ip = vec![
        0x45, 0, 0x01, 0x28, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 255, 255, 255, 255,
    ];
    let c = ref_sum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let want = [&[0xffu8; 6][..], &PEER_MAC, &[8, 0], &ip, &u].concat();
    assert_eq!(r, want, "OFFER");
    assert_eq!(n.peer.leases().len(), 1);
    assert!(!n.peer.leases()[0].bound);

    let a = n.one(
        &request_selecting(MAC_A, 0x1234_5679, [10, 0, 0, 100], PEER_IP),
        5,
    );
    let mut want_ack = want.clone();
    // ACK differs from the OFFER in: xid, message type, IP id, and the checksums.
    let d0 = 14 + 20 + 8;
    want_ack[d0 + 4..d0 + 8].copy_from_slice(&[0x12, 0x34, 0x56, 0x79]);
    want_ack[d0 + 240 + 2] = 5;
    want_ack[14 + 5] = 2;
    want_ack[14 + 10..14 + 12].copy_from_slice(&[0, 0]);
    let c = ref_sum(&want_ack[14..34]);
    want_ack[24..26].copy_from_slice(&c.to_be_bytes());
    want_ack[14 + 20 + 6..14 + 20 + 8].copy_from_slice(&[0, 0]);
    let mut p = Vec::new();
    p.extend_from_slice(&[10, 0, 0, 1, 255, 255, 255, 255, 0, 17, 0x01, 0x14]);
    p.extend_from_slice(&want_ack[34..]);
    let c = ref_sum(&p);
    want_ack[40..42].copy_from_slice(&c.to_be_bytes());
    assert_eq!(a, want_ack, "ACK");
    let l = n.peer.leases()[0];
    assert!(l.bound);
    assert_eq!(l.expires, 5 + 3600);
    let c = n.peer.counters();
    assert_eq!((c.dhcp_offers, c.dhcp_acks, c.dhcp_naks), (1, 1, 0));
}

#[test]
fn a_client_without_the_broadcast_flag_gets_a_unicast_reply() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    let o: Opts = &[(53, &[1])];
    let f = client_frame(MAC_A, &dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], o, true), true);
    let r = decode(&n.one(&f, 0));
    assert_eq!(r.eth_dst, MAC_A);
    assert_eq!(r.ip_dst, [10, 0, 0, 100]);
    assert_eq!(r.mtype, 2);
    assert_eq!(opt(&r, 1), Some(&[255, 255, 255, 0][..]));
    assert_eq!(opt(&r, 3), Some(&PEER_IP[..]));
    assert_eq!(opt(&r, 54), Some(&PEER_IP[..]));
    assert_eq!(opt(&r, 51), Some(&60u32.to_be_bytes()[..]));
}

#[test]
fn the_same_client_gets_the_same_address_and_a_requested_one_is_honoured_when_free() {
    let mut n = Net::new(dhcp_cfg(100, 16, 600));
    let a1 = decode(&n.one(&discover(MAC_A, 1, &[]), 0)).yiaddr;
    let a2 = decode(&n.one(&discover(MAC_A, 2, &[]), 1)).yiaddr;
    assert_eq!(a1, a2, "an existing binding is reused");
    assert_eq!(n.peer.leases().len(), 1);
    // B asks for .105
    let b = decode(&n.one(&discover(MAC_B, 3, &[(50, &[10, 0, 0, 105])]), 2)).yiaddr;
    assert_eq!(b, [10, 0, 0, 105]);
    // B asks for A's address: taken, so B keeps its own
    let b2 = decode(&n.one(&discover(MAC_B, 4, &[(50, &a1)]), 3)).yiaddr;
    assert_eq!(b2, [10, 0, 0, 105]);
    // a third client asks for an address outside the pool and gets the first free one
    let mac_c = [0x02, 0, 0x5e, 0, 0, 0xc3];
    let c = decode(&n.one(&discover(mac_c, 5, &[(50, &[10, 0, 0, 20])]), 4)).yiaddr;
    assert_eq!(c, [10, 0, 0, 101]);
    assert_eq!(n.peer.leases().len(), 3);
}

#[test]
fn the_seventeenth_client_is_refused_and_counted() {
    // Sixteen clients fill the pool. A port may hold only a quarter of a 16-address pool (4 rows), so they come from
    // four ports, four each; a fifth port brings the seventeenth.
    let h = SwitchHandle::new();
    let mut peer = Peer::new(dhcp_cfg(100, 16, 600), h.attach_host().unwrap()).unwrap();
    let ports: Vec<SwitchPort> = (0..5).map(|_| h.attach().unwrap()).collect();
    let mut tick = 0u64;
    let mut run = |peer: &mut Peer, port: &SwitchPort, frame: &[u8]| -> Vec<Vec<u8>> {
        port.send(frame).unwrap();
        tick += 1;
        let _ = h.pump(tick, 64);
        let _ = peer.poll(0);
        tick += 1;
        let _ = h.pump(tick, 64);
        let mut v = Vec::new();
        while let Some(f) = port.take() {
            // Other clients' broadcast DISCOVERs were flooded here too.
            if f[6..12] == PEER_MAC {
                v.push(f);
            }
        }
        v
    };
    let mut seen = Vec::new();
    for i in 0..16u8 {
        let mac = [0x02, 0, 0x5e, 0, 1, i];
        let port = &ports[usize::from(i / 4)];
        let r = run(&mut peer, port, &discover(mac, u32::from(i), &[]));
        let r = decode(r.last().expect("an offer"));
        assert_eq!(r.mtype, 2);
        // Each client completes the exchange: unanswered offers are capped at half the pool (review fix), bound
        // leases are not, and it is the bound leases that fill the pool here.
        let ack = run(
            &mut peer,
            port,
            &request_selecting(mac, u32::from(i), r.yiaddr, PEER_IP),
        );
        assert_eq!(decode(ack.last().expect("an ack")).mtype, 5);
        seen.push(r.yiaddr);
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 16, "16 distinct addresses");
    assert_eq!(peer.leases().len(), MAX_LEASES);
    let mac17 = [0x02, 0, 0x5e, 0, 1, 16];
    // Replies to the other clients may have been broadcast to this port; the seventeenth gets none of its own.
    while ports[4].take().is_some() {}
    assert!(run(&mut peer, &ports[4], &discover(mac17, 99, &[])).is_empty());
    let c = peer.counters();
    assert_eq!(c.drop_dhcp_pool_exhausted, 1);
    assert_eq!(c.drop_dhcp_source_cap, 0, "no port went over its share");
    assert_eq!(c.dhcp_offers, 16);
    assert_eq!(peer.leases().len(), MAX_LEASES, "the table does not grow");
}

#[test]
fn leases_and_offers_expire_against_the_injected_clock() {
    let mut n = Net::new(dhcp_cfg(100, 1, 100));
    // A is offered the only address, and takes it at t=10
    let _ = n.one(&discover(MAC_A, 1, &[]), 0);
    assert!(
        n.exchange(&discover(MAC_B, 2, &[]), 1).is_empty(),
        "pool is held by the offer"
    );
    let ack = decode(&n.one(&request_selecting(MAC_A, 3, [10, 0, 0, 100], PEER_IP), 10));
    assert_eq!(ack.mtype, 5);
    assert_eq!(n.peer.leases()[0].expires, 110);
    // still bound one second before expiry: B cannot get an address
    assert!(n.exchange(&discover(MAC_B, 4, &[]), 109).is_empty());
    // a renewal at 109 extends it to 209
    let r = decode(&n.one(&renew(MAC_A, 5, [10, 0, 0, 100]), 109));
    assert_eq!(r.mtype, 5);
    assert_eq!(r.eth_dst, MAC_A);
    assert_eq!(r.ip_dst, [10, 0, 0, 100], "unicast to ciaddr");
    assert_eq!(n.peer.leases()[0].expires, 209);
    // at 209 the binding is gone and B gets the address; A's renewal is now met with silence
    let b = decode(&n.one(&discover(MAC_B, 6, &[]), 209));
    assert_eq!(b.yiaddr, [10, 0, 0, 100]);
    assert_eq!(n.peer.counters().leases_expired, 1);
    assert!(
        n.exchange(&renew(MAC_A, 7, [10, 0, 0, 100]), 209)
            .is_empty()
    );
    assert_eq!(n.peer.counters().drop_dhcp_unknown_client, 1);
    // B's offer is held 60 s and then released
    assert!(n.exchange(&discover(MAC_A, 8, &[]), 268).is_empty());
    let a = decode(&n.one(&discover(MAC_A, 9, &[]), 269));
    assert_eq!(a.yiaddr, [10, 0, 0, 100]);
    assert_eq!(n.peer.counters().leases_expired, 2);
}

#[test]
fn a_request_for_the_wrong_address_is_nakked_by_broadcast_and_another_server_gets_silence() {
    let mut n = Net::new(dhcp_cfg(100, 4, 600));
    let _ = n.one(&discover(MAC_A, 1, &[]), 0);
    let r = decode(&n.one(&request_selecting(MAC_A, 2, [10, 0, 0, 103], PEER_IP), 1));
    assert_eq!(r.mtype, 6);
    assert_eq!(r.eth_dst, [0xff; 6]);
    assert_eq!(r.ip_dst, [255; 4]);
    assert_eq!(r.yiaddr, [0; 4]);
    assert!(opt(&r, 51).is_none(), "a NAK carries no lease time");
    assert!(opt(&r, 54).is_some());
    assert_eq!(n.peer.counters().dhcp_naks, 1);
    // A client that picked another server: our offer is released, nothing is sent
    assert!(
        n.exchange(
            &request_selecting(MAC_A, 3, [10, 0, 0, 100], [10, 0, 0, 9]),
            2
        )
        .is_empty()
    );
    assert_eq!(n.peer.counters().drop_dhcp_other_server, 1);
    assert!(n.peer.leases().is_empty());
    // a known client renewing a different address than its own is NAKed
    let _ = n.one(&discover(MAC_A, 4, &[]), 3);
    let _ = n.one(&request_selecting(MAC_A, 5, [10, 0, 0, 100], PEER_IP), 3);
    let r = decode(&n.one(&renew(MAC_A, 6, [10, 0, 0, 101]), 4));
    assert_eq!(r.mtype, 6);
}

#[test]
fn malformed_dhcp_is_dropped_and_counted() {
    let mut n = Net::new(dhcp_cfg(100, 4, 600));
    let ok: Opts = &[(53, &[1])];
    fn send(n: &mut Net, d: Vec<u8>, csum: bool) {
        let _ = n.exchange(&client_frame(MAC_A, &d, csum), 0);
    }
    // option length runs past the end
    let mut d = dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], ok, false);
    d.extend_from_slice(&[60, 200, 1, 2]);
    send(&mut n, d, true);
    // no END
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], ok, false),
        true,
    );
    // END but no message type
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], &[], true),
        true,
    );
    // message type of the wrong length
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], &[(53, &[1, 1])], true),
        true,
    );
    // tag with no length byte at the very end
    let mut d = dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], ok, false);
    d.push(60);
    send(&mut n, d, true);
    // wrong op, wrong cookie, too short for the fixed part
    let mut d = dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], ok, true);
    d[0] = 2;
    send(&mut n, d, true);
    let mut d = dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], ok, true);
    d[236] = 0;
    send(&mut n, d, true);
    send(&mut n, vec![1, 1, 6, 0, 0], true);
    // more options than the walk allows
    let many: Vec<(u8, &[u8])> = (0..=MAX_DHCP_OPTIONS).map(|_| (200u8, &[][..])).collect();
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], &many, true),
        true,
    );
    let c = n.peer.counters();
    assert_eq!(c.drop_dhcp_malformed, 9);
    // relay: giaddr set
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [10, 0, 0, 2], ok, true),
        true,
    );
    // chaddr differs from the Ethernet source
    send(
        &mut n,
        dhcp_msg(MAC_B, 1, 0, [0; 4], [0; 4], ok, true),
        true,
    );
    // RELEASE is not served
    send(
        &mut n,
        dhcp_msg(MAC_A, 1, 0, [0; 4], [0; 4], &[(53, &[7])], true),
        true,
    );
    let c = n.peer.counters();
    assert_eq!(c.drop_dhcp_relay, 1);
    assert_eq!(c.drop_dhcp_chaddr_mismatch, 1);
    assert_eq!(c.drop_dhcp_unsupported_type, 1);
    assert_eq!(c.total_replies(), 0);
    assert!(n.peer.leases().is_empty());
}

#[test]
fn udp_checksums_are_verified_but_zero_means_none_and_other_ports_are_ignored() {
    let mut n = Net::new(dhcp_cfg(100, 4, 600));
    let d = dhcp_msg(MAC_A, 1, 0x8000, [0; 4], [0; 4], &[(53, &[1])], true);
    // zero checksum: accepted
    assert_eq!(n.exchange(&client_frame(MAC_A, &d, false), 0).len(), 1);
    // a wrong one: dropped
    let mut f = client_frame(MAC_A, &d, true);
    f[14 + 20 + 6] ^= 0x55;
    assert!(n.exchange(&f, 0).is_empty());
    assert_eq!(n.peer.counters().drop_udp_bad_checksum, 1);
    // another port
    let u = udp_datagram([0; 4], [255; 4], 68, 5353, &d, true);
    let f = eth(
        [0xff; 6],
        MAC_A,
        0x0800,
        &ip_packet([0; 4], [255; 4], 17, 1, &u),
    );
    assert!(n.exchange(&f, 0).is_empty());
    assert_eq!(n.peer.counters().drop_udp_port, 1);
    // DHCP switched off
    let mut off = Net::new(PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: None,
    });
    assert!(off.exchange(&client_frame(MAC_A, &d, true), 0).is_empty());
    assert_eq!(off.peer.counters().drop_dhcp_disabled, 1);
}

#[test]
fn bad_configurations_are_refused() {
    let port = || SwitchHandle::new().attach_host().unwrap();
    let mk = |f: fn(&mut PeerConfig)| {
        let mut c = dhcp_cfg(100, 16, 60);
        f(&mut c);
        Peer::new(c, port()).err()
    };
    assert_eq!(mk(|c| c.mac[0] = 0x03), Some(ConfigError::MacNotUnicast));
    assert_eq!(mk(|c| c.ip = [10, 0, 0, 0]), Some(ConfigError::IpUnusable));
    assert_eq!(mk(|c| c.ip = [224, 0, 0, 1]), Some(ConfigError::IpUnusable));
    assert_eq!(
        mk(|c| c.dhcp.as_mut().unwrap().pool_size = 17),
        Some(ConfigError::PoolSize)
    );
    assert_eq!(
        mk(|c| c.dhcp.as_mut().unwrap().pool_size = 0),
        Some(ConfigError::PoolSize)
    );
    assert_eq!(
        mk(|c| c.dhcp.as_mut().unwrap().pool_first = 250),
        Some(ConfigError::PoolRange)
    );
    assert_eq!(
        mk(|c| c.ip = [10, 0, 0, 105]),
        Some(ConfigError::PoolContainsPeer)
    );
    assert_eq!(
        mk(|c| c.dhcp.as_mut().unwrap().lease_secs = 0),
        Some(ConfigError::LeaseZero)
    );
    assert_eq!(mk(|_| {}), None);
}

// ---- rate limit ----------------------------------------------------------------------------------------------

#[test]
fn one_poll_takes_at_most_64_frames_and_the_rest_wait() {
    let mut n = Net::new(dhcp_cfg(100, 4, 60));
    // Teach the switch the peer's address first, then send unicast requests: the switch holds at most 64
    // group-addressed frames per egress queue (EGRESS_GROUP_FRAMES), so 100 broadcasts could not wait for the peer.
    n.one(&arp_request(MAC_A, IP_A, PEER_IP), 0);
    let mut unicast = arp_request(MAC_A, IP_A, PEER_IP);
    unicast[0..6].copy_from_slice(&PEER_MAC);
    for _ in 0..100 {
        n.host.send(&unicast).unwrap();
    }
    // the switch itself moves at most its own poll budget (64) per pump
    for _ in 0..2 {
        n.tick += 1;
        let _ = n.h.pump(n.tick, 1000);
    }
    let r = n.peer.poll(0);
    assert_eq!(r.frames, MAX_POLL_FRAMES);
    assert_eq!(n.peer.counters().polls_limited, 1);
    let r = n.peer.poll(0);
    assert_eq!(r.frames, 36);
    assert_eq!(n.peer.counters().arp_replies, 101);
    assert_eq!(n.peer.counters().polls_limited, 1);
}

// ---- fuzz-style ------------------------------------------------------------------------------------------------

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn fuzz_peer() -> Peer {
    Peer::new(
        dhcp_cfg(100, 16, 100),
        SwitchHandle::new().attach_host().unwrap(),
    )
    .unwrap()
}

fn check_invariant(p: &Peer) {
    let c = p.counters();
    assert_eq!(c.rx_frames, c.total_drops() + c.total_replies());
    assert!(p.leases().len() <= MAX_LEASES);
}

#[test]
fn random_bytes_never_panic_and_every_frame_is_accounted_for() {
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut p = fuzz_peer();
    for i in 0..20_000u64 {
        let len = rng.below(200);
        let mut f: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // steer half of them to the peer's MAC and a known ethertype so the parsers are reached
        if len >= 14 && i % 2 == 0 {
            f[..6].copy_from_slice(if i % 4 == 0 { &PEER_MAC } else { &[0xff; 6] });
            f[6] &= 0xfe;
            let ty: u16 = if i % 3 == 0 { 0x0806 } else { 0x0800 };
            f[12..14].copy_from_slice(&ty.to_be_bytes());
        }
        let _ = p.process_frame(&f, i / 10);
    }
    check_invariant(&p);
}

#[test]
fn mutated_and_truncated_valid_frames_never_panic() {
    let mut rng = Xorshift(0x1234_5678_9abc_def1);
    let mut p = fuzz_peer();
    let seeds = vec![
        arp_request(MAC_A, IP_A, PEER_IP),
        echo_frame(MAC_A, IP_A, b"0123456789"),
        discover(MAC_A, 1, &[(50, &[10, 0, 0, 101]), (55, &[1, 3, 6])]),
        request_selecting(MAC_A, 2, [10, 0, 0, 100], PEER_IP),
        renew(MAC_A, 3, [10, 0, 0, 100]),
    ];
    for s in &seeds {
        for n in 0..=s.len() {
            let _ = p.process_frame(&s[..n], 0);
        }
    }
    for i in 0..30_000u64 {
        let mut f = seeds[rng.below(seeds.len())].clone();
        for _ in 0..=rng.below(4) {
            let at = rng.below(f.len());
            f[at] = rng.next() as u8;
        }
        if rng.below(4) == 0 {
            f.truncate(rng.below(f.len() + 1));
        }
        let _ = p.process_frame(&f, i / 50);
    }
    check_invariant(&p);
}

#[test]
fn random_dhcp_option_areas_with_valid_checksums_never_panic() {
    // The IP and UDP checksums are right, so every message reaches the option walk.
    let mut rng = Xorshift(0xdead_beef_cafe_f00d);
    let mut p = fuzz_peer();
    for i in 0..20_000u64 {
        let mut d = dhcp_msg(MAC_A, rng.next() as u32, 0, [0; 4], [0; 4], &[], false);
        let n = rng.below(120);
        for _ in 0..n {
            // bias to tags and lengths the server looks at
            let b = match rng.below(6) {
                0 => 53,
                1 => 54,
                2 => 50,
                3 => 255,
                4 => 0,
                _ => rng.next() as u8,
            };
            d.push(b);
        }
        let _ = p.process_frame(&client_frame(MAC_A, &d, true), i / 7);
    }
    check_invariant(&p);
    assert!(p.counters().drop_dhcp_malformed > 0);
}

#[test]
fn the_nak_table_never_holds_more_than_its_cap_while_it_evicts() {
    let mut p = Peer::new(
        dhcp_cfg(100, 16, 100),
        SwitchHandle::new().attach_host().unwrap(),
    )
    .unwrap();
    for i in 0..200u8 {
        let mac = [0x02, 0, 0x5e, 0, 2, i];
        let f = request_selecting(mac, u32::from(i), [10, 0, 0, 120], PEER_IP);
        let _ = p.process_frame(&f, 70);
        assert!(p.nak_log.len() <= NAK_TABLE, "after client {i}");
    }
    assert_eq!(p.nak_log.len(), NAK_TABLE);
    assert_eq!(p.counters().dhcp_naks, 200);
}

// ---- the not-for-us diagnostic table ----------------------------------------------------------------------

fn stray(dst_last: u8, ethertype: u16, len: usize) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0x5e, 0, 0, dst_last];
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.resize(len, 0x41);
    f
}

#[test]
fn the_not_for_us_table_keeps_eight_keys_and_counts_the_rest_as_other() {
    let mut t = NotForUsTable::default();
    assert!(t.is_empty());
    for i in 0..8u8 {
        t.record(&stray(0x10 + i, 0x86dd, 90));
    }
    assert_eq!(t.keys().len(), NOT_FOR_US_KEYS);
    assert_eq!(t.other(), 0);
    // a ninth distinct key, and a tenth: not stored
    t.record(&stray(0x99, 0x86dd, 90));
    t.record(&stray(0x10, 0x86dd, 91)); // same dst, other length: another key
    assert_eq!(t.keys().len(), 8);
    assert_eq!(t.other(), 2);
    // a stored key still counts
    t.record(&stray(0x10, 0x86dd, 90));
    t.record(&stray(0x10, 0x86dd, 90));
    assert_eq!(t.keys()[0].1, 3);
    assert_eq!(t.keys()[0].0.len, 90);
    assert_eq!(t.keys()[0].0.ethertype, 0x86dd);
    assert_eq!(t.keys()[0].0.dst, [0x02, 0, 0x5e, 0, 0, 0x10]);
}

#[test]
fn the_not_for_us_counts_saturate() {
    let mut t = NotForUsTable::default();
    t.record(&stray(1, 0x0800, 60));
    t.keys[0].1 = u64::MAX;
    t.record(&stray(1, 0x0800, 60));
    assert_eq!(t.keys()[0].1, u64::MAX);
    t.other = u64::MAX;
    t.short = u64::MAX;
    for i in 0..8u8 {
        t.record(&stray(0x20 + i, 0x0800, 60));
    }
    t.record(&[1, 2, 3]);
    assert_eq!(t.other(), u64::MAX);
    assert_eq!(t.short(), u64::MAX);
}

#[test]
fn a_frame_shorter_than_an_ethernet_header_is_counted_without_a_key() {
    let mut t = NotForUsTable::default();
    t.record(&[]);
    t.record(&[0xff; 13]);
    assert!(t.keys().is_empty());
    assert_eq!(t.short(), 2);
    assert_eq!(t.other(), 0);
    t.record(&[0xff; 14]);
    assert_eq!(t.keys().len(), 1, "14 bytes is a header and has a key");
    assert_eq!(t.short(), 2);
}

#[test]
fn the_peer_records_only_frames_it_drops_as_not_for_us() {
    let mut p = fuzz_peer();
    assert!(p.process_frame(&stray(0x77, 0x88b5, 90), 0).is_none());
    assert!(p.process_frame(&stray(0x77, 0x88b5, 90), 0).is_none());
    // for the peer: not recorded (ethertype drop is another counter)
    let mut mine = stray(0x01, 0x88b5, 60);
    mine[..6].copy_from_slice(&PEER_MAC);
    assert!(p.process_frame(&mine, 0).is_none());
    assert_eq!(p.counters().drop_not_for_us, 2);
    let t = p.not_for_us();
    assert_eq!(t.keys().len(), 1);
    assert_eq!(t.keys()[0].1, 2);
    assert_eq!(p.counters().drop_ethertype, 1);
}

#[test]
fn the_table_prints_hex_and_numbers_only_whatever_the_payload_holds() {
    let mut t = NotForUsTable::default();
    let mut f = stray(0x33, 0x0806, 90);
    f[14..25].copy_from_slice(b"\x1b[31m\n\r\x00\x07\x7f\xff");
    t.record(&f);
    t.record(&[0x1b, b'\n']);
    let s = t.to_string();
    assert_eq!(
        s,
        "dst 02:00:5e:00:00:33 type 0x0806 len 90 x1; other 0 short 1"
    );
    assert!(s.chars().all(|c| c.is_ascii_graphic() || c == ' '));
}
