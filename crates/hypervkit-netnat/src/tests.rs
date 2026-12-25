//! The core against a fake socket layer: no network at all.

// Small test values cast freely.
#![allow(
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::ip_constant,
    clippy::manual_assert,
    clippy::assert_is_empty,
    clippy::similar_names
)]

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::limits;
use crate::nat::{DNS_IP, Dns, GATEWAY_IP, GATEWAY_MAC, Nat, NatConfig};
use crate::policy::{Policy, Refusal};
use crate::sockets::{ReadStatus, ResolveStatus, SocketId, Sockets, TcpStatus};
use crate::wire::{self, ACK, FIN, Head, PSH, RST, SYN};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// A public address the fake pretends to reach; nothing is ever sent to it.
const SERVER: Ipv4Addr = Ipv4Addr::new(93, 184, 0, 9);
const OWN: Ipv4Addr = Ipv4Addr::new(93, 184, 0, 1);

#[derive(Default)]
struct Stream {
    to: Option<SocketAddrV4>,
    status: Option<TcpStatus>,
    incoming: VecDeque<u8>,
    eof: bool,
    written: Vec<u8>,
    write_limit: Option<usize>,
    shut: bool,
    datagrams_in: VecDeque<Vec<u8>>,
    datagrams_out: Vec<Vec<u8>>,
}

#[derive(Default)]
struct Fake {
    open: HashMap<SocketId, Stream>,
    next: SocketId,
    names: HashMap<SocketId, String>,
    answers: HashMap<String, Vec<Ipv4Addr>>,
    closed: usize,
}

impl Fake {
    fn add(&mut self, to: SocketAddrV4) -> SocketId {
        self.next += 1;
        self.open.insert(
            self.next,
            Stream {
                to: Some(to),
                ..Stream::default()
            },
        );
        self.next
    }

    fn only(&mut self) -> &mut Stream {
        assert_eq!(self.open.len(), 1);
        self.open.values_mut().next().unwrap()
    }
}

impl Sockets for Fake {
    fn tcp_connect(&mut self, to: SocketAddrV4) -> Option<SocketId> {
        Some(self.add(to))
    }
    fn tcp_status(&mut self, id: SocketId) -> TcpStatus {
        self.open[&id].status.unwrap_or(TcpStatus::Pending)
    }
    fn tcp_read(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus {
        let s = self.open.get_mut(&id).unwrap();
        let n = buf.len().min(s.incoming.len());
        if n == 0 {
            return if s.eof {
                ReadStatus::Eof
            } else {
                ReadStatus::Idle
            };
        }
        for (d, b) in buf.iter_mut().zip(s.incoming.drain(..n)) {
            *d = b;
        }
        ReadStatus::Data(n)
    }
    fn tcp_write(&mut self, id: SocketId, data: &[u8]) -> Option<usize> {
        let s = self.open.get_mut(&id)?;
        let n = s.write_limit.map_or(data.len(), |l| data.len().min(l));
        if let Some(l) = s.write_limit.as_mut() {
            *l -= n;
        }
        s.written.extend_from_slice(&data[..n]);
        Some(n)
    }
    fn tcp_shutdown_write(&mut self, id: SocketId) {
        self.open.get_mut(&id).unwrap().shut = true;
    }
    fn udp_open(&mut self, to: SocketAddrV4) -> Option<SocketId> {
        Some(self.add(to))
    }
    fn udp_send(&mut self, id: SocketId, data: &[u8]) -> bool {
        self.open
            .get_mut(&id)
            .unwrap()
            .datagrams_out
            .push(data.to_vec());
        true
    }
    fn udp_recv(&mut self, id: SocketId, buf: &mut [u8]) -> ReadStatus {
        match self.open.get_mut(&id).unwrap().datagrams_in.pop_front() {
            Some(d) => {
                buf[..d.len()].copy_from_slice(&d);
                ReadStatus::Data(d.len())
            }
            None => ReadStatus::Idle,
        }
    }
    fn resolve(&mut self, name: &str) -> Option<SocketId> {
        self.next += 1;
        self.names.insert(self.next, name.into());
        Some(self.next)
    }
    fn resolve_status(&mut self, id: SocketId) -> ResolveStatus {
        match self.answers.get(&self.names[&id]) {
            Some(a) => ResolveStatus::Done(a.clone()),
            None => ResolveStatus::Pending,
        }
    }
    fn is_host_address(&mut self, ip: Ipv4Addr) -> bool {
        ip == OWN
    }
    fn close(&mut self, id: SocketId) {
        self.closed += usize::from(self.open.remove(&id).is_some());
        self.names.remove(&id);
    }
}

fn nat() -> Nat<Fake> {
    Nat::new(NatConfig::default(), Fake::default())
}

fn drain(n: &mut Nat<Fake>) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| n.pop_output()).collect()
}

fn ip_frame(dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    wire::ipv4_frame(GATEWAY_MAC, MAC, GUEST, dst, proto, payload)
}

fn udp_frame(dst: Ipv4Addr, sp: u16, dp: u16, data: &[u8]) -> Vec<u8> {
    ip_frame(dst, wire::UDP, &wire::udp(GUEST, sp, dst, dp, data))
}

fn udp_of(frame: &[u8]) -> (Ipv4Addr, u16, Ipv4Addr, u16, Vec<u8>) {
    let ip = wire::parse_ipv4(&frame[14..]).unwrap();
    let (sp, dp, data) = wire::parse_udp(&ip).unwrap();
    (ip.src, sp, ip.dst, dp, data.to_vec())
}

#[derive(Debug)]
struct Got {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: Vec<u8>,
}

fn segments(frames: &[Vec<u8>]) -> Vec<Got> {
    frames
        .iter()
        .map(|f| {
            let ip = wire::parse_ipv4(&f[14..]).unwrap();
            let s = wire::parse_tcp(&ip).expect("a good TCP segment");
            Got {
                seq: s.seq,
                ack: s.ack,
                flags: s.flags,
                window: s.window,
                data: s.data.to_vec(),
            }
        })
        .collect()
}

/// The guest end of one connection.
struct Peer {
    to: SocketAddrV4,
    port: u16,
    seq: u32,
    ack: u32,
    window: u16,
}

impl Peer {
    fn new(to: SocketAddrV4) -> Self {
        Self {
            to,
            port: 40000,
            seq: 1000,
            ack: 0,
            window: 65535,
        }
    }

    fn frame(&self, flags: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
        let h = Head {
            src_port: self.port,
            dst_port: self.to.port(),
            seq: self.seq,
            ack: self.ack,
            flags,
            window: self.window,
        };
        ip_frame(
            *self.to.ip(),
            wire::TCP,
            &wire::tcp(GUEST, *self.to.ip(), h, options, data),
        )
    }

    fn send(&mut self, n: &mut Nat<Fake>, flags: u8, data: &[u8], now: u64) {
        n.input(&self.frame(flags, &[], data), now);
        self.seq = self
            .seq
            .wrapping_add(data.len() as u32 + u32::from(flags & (SYN | FIN) != 0));
    }

    /// Handshake with an MSS of 1000 and no window scaling.
    fn open(n: &mut Nat<Fake>) -> Self {
        let mut p = Self::new(SocketAddrV4::new(SERVER, 80));
        n.input(&p.frame(SYN, &[2, 4, 3, 232], &[]), 0);
        p.seq += 1;
        n.tick(0);
        assert!(drain(n).is_empty(), "no SYN-ACK before the host connects");
        n.sockets_mut().only().status = Some(TcpStatus::Connected);
        n.tick(1);
        let got = segments(&drain(n));
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].flags, got[0].ack), (SYN | ACK, p.seq));
        p.ack = got[0].seq.wrapping_add(1);
        p.send(n, ACK, &[], 2);
        assert_eq!(n.counters().tcp_established, 1);
        p
    }

    fn take(&mut self, n: &mut Nat<Fake>, now: u64) -> Vec<Got> {
        n.tick(now);
        segments(&drain(n))
    }
}

#[test]
fn a_request_and_a_response_cross_and_both_sides_close() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    p.send(&mut n, ACK | PSH, b"GET /", 3);
    let got = p.take(&mut n, 4);
    assert_eq!(n.sockets_mut().only().written, b"GET /");
    assert_eq!(got.last().unwrap().ack, p.seq);

    let body: Vec<u8> = (0..2500u32).map(|i| i as u8).collect();
    n.sockets_mut().only().incoming.extend(&body);
    n.sockets_mut().only().eof = true;
    let got = p.take(&mut n, 5);
    assert_eq!(got.len(), 3, "cut at the guest's MSS");
    assert!(got.iter().all(|g| g.data.len() <= 1000));
    assert_ne!(got[2].flags & FIN, 0);
    let joined: Vec<u8> = got.iter().flat_map(|g| g.data.clone()).collect();
    assert_eq!(joined, body);
    p.ack = p.ack.wrapping_add(2501);
    p.send(&mut n, ACK, &[], 6);
    p.send(&mut n, FIN | ACK, &[], 7);
    let got = p.take(&mut n, 8);
    assert_eq!(got.last().unwrap().ack, p.seq, "the FIN is acknowledged");
    assert!(n.sockets_mut().only().shut);
    assert_eq!(n.tcp_flows(), 1, "remembered for a while");
    n.tick(8 + limits::TIME_WAIT_MS);
    assert_eq!(n.tcp_flows(), 0);
    assert_eq!(n.sockets_mut().closed, 1);
}

#[test]
fn unacknowledged_data_is_sent_again_and_then_given_up() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    n.sockets_mut().only().incoming.extend(b"hello");
    let first = p.take(&mut n, 10);
    assert_eq!(first[0].data, b"hello");
    assert!(p.take(&mut n, 500).is_empty());
    let again = p.take(&mut n, 10 + limits::RTO_MS);
    assert_eq!(
        (again[0].seq, &again[0].data[..]),
        (first[0].seq, &b"hello"[..])
    );
    let mut now = 2000;
    let mut last = Vec::new();
    for _ in 0..20 {
        now += limits::RTO_MAX_MS;
        let got = p.take(&mut n, now);
        if !got.is_empty() {
            last = got;
        }
    }
    assert_ne!(last[0].flags & RST, 0);
    assert_eq!(n.tcp_flows(), 0);
}

#[test]
fn repeated_acknowledgments_and_full_windows_are_counted() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    n.sockets_mut().only().incoming.extend(&[7; 3000]);
    assert_eq!(p.take(&mut n, 10).len(), 3);
    for now in 11..14 {
        p.send(&mut n, ACK, &[], now);
    }
    assert_eq!(n.counters().tcp_duplicate_acks, 3);
    assert_eq!(n.counters().tcp_fast_retransmits, 1);
    let again = p.take(&mut n, 14);
    assert_eq!(
        (again.len(), again[0].seq),
        (1, p.ack),
        "the first one, at once"
    );
    assert_eq!(n.counters().tcp_retransmits, 0, "the timer did not run out");
    p.window = 0;
    p.send(&mut n, ACK, &[], 15);
    assert_eq!(n.counters().tcp_zero_window_acks, 1);
    p.take(&mut n, 14 + limits::RTO_MS);
    assert_eq!(n.counters().tcp_small_window_timeouts, 1);
}

#[test]
fn the_guest_window_is_honoured_and_a_closed_one_is_probed() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    n.sockets_mut().only().incoming.extend(&[7; 3000]);
    assert!(p.take(&mut n, 4).is_empty());
    let probe = p.take(&mut n, 4 + limits::RTO_MS);
    assert_eq!(probe[0].data.len(), 1);
    p.window = 1500;
    p.ack = p.ack.wrapping_add(1);
    p.send(&mut n, ACK, &[], 2000);
    let got = p.take(&mut n, 2001);
    assert_eq!(got.iter().map(|g| g.data.len()).sum::<usize>(), 1500);
}

#[test]
fn a_slow_host_closes_the_window_and_later_reopens_it() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    n.sockets_mut().only().write_limit = Some(0);
    let block = [1u8; 1460];
    for i in 0..100 {
        p.send(&mut n, ACK, &block, 3 + i);
    }
    let got = p.take(&mut n, 200);
    assert_eq!(got.last().unwrap().window, 0, "no scaling was agreed");
    let taken = got.last().unwrap().ack.wrapping_sub(1001) as usize;
    assert_eq!(taken, limits::TO_HOST_BYTES, "never more than the buffer");
    n.sockets_mut().only().write_limit = None;
    let got = p.take(&mut n, 201);
    assert!(got.last().unwrap().window > 0);
    assert_eq!(n.sockets_mut().only().written.len(), limits::TO_HOST_BYTES);
}

#[test]
fn a_segment_from_the_future_is_dropped_and_resets_need_the_exact_number() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    p.seq += 100;
    p.send(&mut n, ACK, b"x", 3);
    assert_eq!(n.counters().drop_tcp_out_of_order, 1);
    p.seq -= 101 - 7;
    p.send(&mut n, RST, &[], 4);
    assert_eq!(n.tcp_flows(), 1);
    p.seq -= 7;
    p.send(&mut n, RST, &[], 5);
    assert_eq!(n.tcp_flows(), 0);
}

#[test]
fn a_failed_connect_resets_the_syn_and_a_stray_segment_gets_a_reset() {
    let mut n = nat();
    let p = Peer::new(SocketAddrV4::new(SERVER, 80));
    n.input(&p.frame(SYN, &[], &[]), 0);
    n.sockets_mut().only().status = Some(TcpStatus::Failed);
    n.tick(1);
    let got = segments(&drain(&mut n));
    assert_eq!((got[0].flags, got[0].ack), (RST | ACK, 1001));
    n.input(&p.frame(ACK, &[], b"stray"), 2);
    assert_eq!(segments(&drain(&mut n))[0].flags, RST);
    assert_eq!(n.tcp_flows(), 0);
}

#[test]
fn hostile_destinations_are_refused_and_no_socket_is_opened() {
    let mut n = nat();
    let refused = [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(127, 1, 2, 3),
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(100, 64, 0, 1),
        GATEWAY_IP,
        Ipv4Addr::new(10, 0, 2, 99),
        OWN,
    ];
    for (i, to) in refused.into_iter().enumerate() {
        let mut p = Peer::new(SocketAddrV4::new(to, 80));
        p.port = 41000 + i as u16;
        n.input(&p.frame(SYN, &[], &[]), 0);
        assert_eq!(segments(&drain(&mut n))[0].flags, RST | ACK, "{to}");
        n.input(&udp_frame(to, 5000, 9999, b"x"), 0);
        assert!(drain(&mut n).is_empty(), "{to}");
    }
    assert!(n.sockets_mut().open.is_empty());
    assert_eq!(n.counters().refused_destination, 2 * refused.len() as u64);
    assert_eq!(n.counters().refused_private, 8);
}

#[test]
fn the_private_switch_opens_only_private_space() {
    let p = Policy::with_private();
    assert!(p.check(Ipv4Addr::new(192, 168, 1, 1), false).is_ok());
    assert_eq!(
        p.check(Ipv4Addr::new(192, 168, 1, 1), true),
        Err(Refusal::HostAddress)
    );
    for ip in [Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST] {
        assert!(p.check(ip, false).is_err());
    }
    let t = Policy::loopback_only_for_tests();
    assert!(t.check(Ipv4Addr::LOCALHOST, true).is_ok());
    assert!(t.check(SERVER, false).is_err());
}

#[test]
fn the_tcp_table_is_bounded() {
    let mut n = nat();
    let mut p = Peer::new(SocketAddrV4::new(SERVER, 80));
    for i in 0..(limits::TCP_FLOWS as u16 + 3) {
        p.port = 1000 + i;
        n.input(&p.frame(SYN, &[], &[]), 0);
    }
    assert_eq!(n.tcp_flows(), limits::TCP_FLOWS);
    assert_eq!(n.counters().refused_tcp_flow_limit, 3);
    n.tick(limits::HANDSHAKE_MS);
    assert_eq!(n.tcp_flows(), 0);
}

#[test]
fn udp_replies_come_back_from_the_address_the_guest_used() {
    let mut n = nat();
    n.input(&udp_frame(SERVER, 5000, 123, b"ping"), 0);
    assert_eq!(n.sockets_mut().only().datagrams_out, [b"ping".to_vec()]);
    n.sockets_mut()
        .only()
        .datagrams_in
        .push_back(b"pong".to_vec());
    n.tick(1);
    let out = drain(&mut n);
    assert_eq!(
        udp_of(&out[0]),
        (SERVER, 123, GUEST, 5000, b"pong".to_vec())
    );
    n.tick(1 + limits::UDP_IDLE_MS);
    assert_eq!(n.udp_flows(), 0);
}

#[test]
fn udp_flows_and_output_are_bounded() {
    let mut n = nat();
    for i in 0..(limits::UDP_FLOWS as u16 + 2) {
        n.input(&udp_frame(SERVER, 5000 + i, 123, b"x"), 0);
    }
    assert_eq!(n.udp_flows(), limits::UDP_FLOWS);
    assert_eq!(n.counters().drop_udp_flow_limit, 2);
    for s in n.sockets_mut().open.values_mut() {
        s.datagrams_in.extend([vec![0; 10], vec![0; 10]]);
    }
    n.tick(1);
    assert_eq!(drain(&mut n).len(), limits::OUTPUT_PER_TICK);
}

#[test]
fn arp_and_echo_answer_for_the_gateway_only() {
    let mut n = nat();
    let mut arp = vec![0xff; 6];
    arp.extend_from_slice(&MAC);
    arp.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    arp.extend_from_slice(&MAC);
    arp.extend_from_slice(&GUEST.octets());
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&GATEWAY_IP.octets());
    n.input(&arp, 0);
    let out = drain(&mut n);
    assert_eq!(out[0][..6], MAC);
    assert_eq!(out[0][6..12], GATEWAY_MAC);
    assert_eq!(out[0][20..22], [0, 2]);
    assert_eq!(out[0][28..32], GATEWAY_IP.octets());

    let mut echo = vec![8, 0, 0, 0, 1, 2, 3, 4, 5];
    let sum = wire::checksum(&[&echo]);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    n.input(&ip_frame(GATEWAY_IP, wire::ICMP, &echo), 0);
    let out = drain(&mut n);
    let ip = wire::parse_ipv4(&out[0][14..]).unwrap();
    assert_eq!((ip.src, ip.payload[0]), (GATEWAY_IP, 0));
    assert_eq!(wire::checksum(&[ip.payload]), 0);
    n.input(&ip_frame(SERVER, wire::ICMP, &echo), 0);
    assert!(drain(&mut n).is_empty());
    assert_eq!(n.counters().drop_icmp, 1);
}

fn dhcp_message(kind: u8, extra: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = 1;
    m[1] = 1;
    m[2] = 6;
    m[4..8].copy_from_slice(&[9, 9, 9, 9]);
    m[28..34].copy_from_slice(&MAC);
    m[236..240].copy_from_slice(&[99, 130, 83, 99]);
    m.extend_from_slice(&[53, 1, kind]);
    m.extend_from_slice(extra);
    m.push(255);
    let zero = Ipv4Addr::UNSPECIFIED;
    let udp = wire::udp(zero, 68, Ipv4Addr::BROADCAST, 67, &m);
    wire::ipv4_frame(
        wire::BROADCAST,
        MAC,
        zero,
        Ipv4Addr::BROADCAST,
        wire::UDP,
        &udp,
    )
}

#[test]
fn dhcp_offers_and_acknowledges_with_router_and_name_server() {
    let mut n = nat();
    n.input(&dhcp_message(1, &[]), 0);
    let offer = udp_of(&drain(&mut n)[0]).4;
    assert_eq!(offer[16..20], GUEST.octets());
    for option in [
        &[53, 1, 2][..],
        &[3, 4, 10, 0, 2, 2],
        &[6, 4, 10, 0, 2, 3],
        &[1, 4, 255, 255, 255, 0],
    ] {
        assert!(
            offer.windows(option.len()).any(|w| w == option),
            "{option:?}"
        );
    }
    let want = [50, 4, 10, 0, 2, 15, 54, 4, 10, 0, 2, 2];
    n.input(&dhcp_message(3, &want), 1);
    let ack = udp_of(&drain(&mut n)[0]).4;
    assert_eq!(ack[240..243], [53, 1, 5]);
    n.input(&dhcp_message(3, &[50, 4, 192, 168, 0, 5]), 2);
    let nak = udp_of(&drain(&mut n)[0]).4;
    assert_eq!(nak[240..243], [53, 1, 6]);
}

fn query(name: &str, qtype: u8) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, qtype, 0, 1]);
    q
}

#[test]
fn a_records_come_from_the_host_resolver_without_refused_addresses() {
    let mut n = nat();
    n.sockets_mut().answers.insert(
        "deb.example.org".into(),
        vec![SERVER, Ipv4Addr::LOCALHOST, OWN, Ipv4Addr::new(10, 1, 1, 1)],
    );
    n.input(
        &udp_frame(DNS_IP, 5353, 53, &query("Deb.Example.org", 1)),
        0,
    );
    n.tick(1);
    let (src, sp, _, dp, reply) = udp_of(&drain(&mut n)[0]);
    assert_eq!((src, sp, dp), (DNS_IP, 53, 5353));
    assert_eq!(reply[..2], [0x12, 0x34]);
    assert_eq!(reply[6..8], [0, 1], "one answer survives");
    assert_eq!(reply[reply.len() - 4..], SERVER.octets());
}

#[test]
fn other_types_local_names_and_slow_answers_get_a_reply() {
    let mut n = nat();
    let ask = |n: &mut Nat<Fake>, name, t| {
        n.input(&udp_frame(DNS_IP, 5353, 53, &query(name, t)), 0);
        drain(n).first().map(|f| udp_of(f).4[3] & 0x0f)
    };
    assert_eq!(ask(&mut n, "a.example", 28), Some(0));
    assert_eq!(ask(&mut n, "printer", 1), Some(3));
    assert_eq!(ask(&mut n, "nas.local", 1), Some(3));
    assert_eq!(ask(&mut n, "slow.example", 1), None);
    n.tick(limits::DNS_WAIT_MS);
    assert_eq!(udp_of(&drain(&mut n)[0]).4[3] & 0x0f, 2);
    assert!(n.sockets_mut().names.is_empty());
}

#[test]
fn a_configured_server_gets_the_datagrams_and_tcp() {
    let server = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 53);
    let config = NatConfig {
        policy: Policy::default(),
        dns: Dns::Forward(server),
    };
    let mut n = Nat::new(config, Fake::default());
    n.input(&udp_frame(DNS_IP, 5353, 53, b"anything"), 0);
    assert_eq!(n.sockets_mut().only().to, Some(server));
    let p = Peer::new(SocketAddrV4::new(DNS_IP, 53));
    n.input(&p.frame(SYN, &[], &[]), 0);
    assert!(n.sockets_mut().open.values().all(|s| s.to == Some(server)));
    assert_eq!(n.tcp_flows(), 1);
}

#[test]
fn garbage_is_counted_and_never_panics() {
    let mut n = nat();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let good = [
        udp_frame(DNS_IP, 1, 53, &query("a.example", 1)),
        dhcp_message(1, &[]),
        Peer::new(SocketAddrV4::new(SERVER, 80)).frame(SYN, &[2, 4, 5, 180, 3, 3, 7], &[1; 20]),
    ];
    for i in 0..30_000u64 {
        let mut f = good[(i % 3) as usize].clone();
        for _ in 0..=(next() % 6) {
            let at = next() as usize % f.len();
            f[at] = next() as u8;
        }
        if next() % 4 == 0 {
            f.truncate(next() as usize % f.len());
        }
        // Repair the checksums half the time, so that the deeper parsers are reached.
        if next() % 2 == 0 && f.len() >= 34 && f[14] == 0x45 {
            f[24..26].fill(0);
            let sum = wire::checksum(&[&f[14..34]]);
            f[24..26].copy_from_slice(&sum.to_be_bytes());
        }
        n.input(&f, i);
        if i % 64 == 0 {
            n.tick(i);
            drain(&mut n);
        }
        assert!(n.tcp_flows() <= limits::TCP_FLOWS && n.udp_flows() <= limits::UDP_FLOWS);
    }
}

/// A connection whose host has `bytes` waiting; the guest offers its largest window.
fn download(bytes: usize) -> (Nat<Fake>, Peer) {
    let mut n = nat();
    let p = Peer::open(&mut n);
    n.sockets_mut().only().incoming.extend(vec![7; bytes]);
    (n, p)
}

/// Where each segment of `got` starts, from `from`.
fn offsets(got: &[Got], from: u32) -> Vec<u32> {
    got.iter().map(|g| g.seq.wrapping_sub(from)).collect()
}

#[test]
fn a_download_starts_with_the_initial_window_and_grows_by_slow_start() {
    let (mut n, mut p) = download(100_000);
    let start = p.ack;
    // Four segments, as the MSS of 1000 is not over 1095.
    assert_eq!(offsets(&p.take(&mut n, 10), start), [0, 1000, 2000, 3000]);
    p.ack = start + 1000;
    p.send(&mut n, ACK, &[], 11);
    assert_eq!(offsets(&p.take(&mut n, 12), start), [4000, 5000]);
}

#[test]
fn the_third_duplicate_resends_one_segment_and_a_partial_ack_the_next_hole() {
    let (mut n, mut p) = download(100_000);
    let start = p.ack;
    assert_eq!(p.take(&mut n, 10).len(), 4);
    // One new segment for each of the first two duplicates.
    for (now, new) in [(11, 4000), (12, 5000)] {
        p.send(&mut n, ACK, &[], now);
        assert_eq!(offsets(&p.take(&mut n, now), start), [new]);
    }
    p.send(&mut n, ACK, &[], 13);
    let got = offsets(&p.take(&mut n, 13), start);
    assert_eq!(got[0], 0, "the missing one");
    assert!(
        got[1..].iter().all(|&o| o >= 6000),
        "nothing else again: {got:?}"
    );
    // The resend arrives, and the segment at 2000 was lost as well.
    p.ack = start + 2000;
    p.send(&mut n, ACK, &[], 14);
    let got = offsets(&p.take(&mut n, 14), start);
    assert_eq!(got[0], 2000, "without three more duplicates");
    assert!(got[1..].iter().all(|&o| o >= 6000), "{got:?}");
    let c = n.counters();
    assert_eq!((c.tcp_fast_retransmits, c.tcp_partial_resends), (1, 1));
}

#[test]
fn a_timeout_sends_one_segment_then_slow_starts_and_its_duplicates_are_not_a_new_loss() {
    let (mut n, mut p) = download(100_000);
    let start = p.ack;
    assert_eq!(p.take(&mut n, 10).len(), 4);
    let now = 10 + limits::RTO_MS;
    assert_eq!(offsets(&p.take(&mut n, now), start), [0]);
    for i in 1..=3 {
        p.send(&mut n, ACK, &[], now + i);
    }
    // Limited transmit is all that they release: segment 0 again would be a second fast retransmit.
    assert!(!offsets(&p.take(&mut n, now + 4), start).contains(&0));
    assert_eq!(n.counters().tcp_fast_retransmits, 0);
    p.ack = start + 1000;
    p.send(&mut n, ACK, &[], now + 5);
    assert_eq!(offsets(&p.take(&mut n, now + 6), start)[..2], [1000, 2000]);
}

#[test]
fn a_lost_fin_is_sent_again_by_the_timer_and_by_a_partial_ack() {
    let (mut n, mut p) = download(500);
    n.sockets_mut().only().eof = true;
    let start = p.ack;
    assert_ne!(p.take(&mut n, 10)[0].flags & FIN, 0);
    let got = p.take(&mut n, 10 + limits::RTO_MS);
    assert_eq!((got.len(), got[0].data.len()), (1, 500));
    assert_ne!(got[0].flags & FIN, 0);
    p.ack = start + 501;
    p.send(&mut n, ACK, &[], 2000);
    assert!(p.take(&mut n, 5000).is_empty(), "nothing is left to send");

    // The last of five segments carries the FIN and is lost together with the first.
    let (mut n, mut p) = download(4500);
    n.sockets_mut().only().eof = true;
    let start = p.ack;
    assert_eq!(p.take(&mut n, 10).len(), 4);
    for now in 11..14 {
        p.send(&mut n, ACK, &[], now);
        p.take(&mut n, now);
    }
    p.ack = start + 4000;
    p.send(&mut n, ACK, &[], 15);
    let got = p.take(&mut n, 16);
    assert_eq!(offsets(&got, start), [4000]);
    assert_ne!(got[0].flags & FIN, 0);
    assert_eq!(n.counters().tcp_retransmits, 0);
}

#[test]
fn a_window_probe_does_not_shrink_the_congestion_window() {
    let (mut n, mut p) = download(100_000);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    assert!(p.take(&mut n, 4).is_empty());
    assert_eq!(p.take(&mut n, 4 + limits::RTO_MS)[0].data.len(), 1);
    p.window = 65535;
    p.ack += 1;
    p.send(&mut n, ACK, &[], 2000);
    // The initial window still, in whole segments.
    let got = p.take(&mut n, 2001);
    assert_eq!(
        got.iter().map(|g| g.data.len()).collect::<Vec<_>>(),
        [1000; 4]
    );
}

#[test]
fn no_more_than_the_flight_cap_is_unacknowledged() {
    let (mut n, mut p) = download(100_000);
    let start = p.ack;
    let mut sent = 0;
    for now in 10..40 {
        for g in p.take(&mut n, now) {
            sent = sent.max(g.seq.wrapping_sub(start) + g.data.len() as u32);
        }
        let acked = p.ack.wrapping_sub(start);
        assert!((sent - acked) as usize <= limits::FLIGHT_SEGMENTS * 1000);
        if sent > acked {
            p.ack += 1000;
            p.send(&mut n, ACK, &[], now);
        }
    }
    assert!(sent >= 30_000, "{sent}");
    assert!(n.counters().tcp_flight_capped > 0);
}

#[test]
fn connections_share_the_flight_cap_and_none_is_shut_out() {
    let mut n = nat();
    let mut peers = Vec::new();
    for i in 0..3u16 {
        let mut p = Peer::new(SocketAddrV4::new(SERVER, 80));
        p.port += i;
        n.input(&p.frame(SYN, &[2, 4, 3, 232], &[]), 0);
        p.seq += 1;
        for s in n.sockets_mut().open.values_mut() {
            s.status = Some(TcpStatus::Connected);
        }
        n.tick(1);
        p.ack = segments(&drain(&mut n))[0].seq.wrapping_add(1);
        p.send(&mut n, ACK, &[], 2);
        peers.push(p);
    }
    for s in n.sockets_mut().open.values_mut() {
        s.incoming.extend(vec![7; 50_000]);
    }
    n.tick(3);
    let mut each = [0usize; 3];
    for f in drain(&mut n) {
        let ip = wire::parse_ipv4(&f[14..]).unwrap();
        each[usize::from(wire::parse_tcp(&ip).unwrap().dst_port - 40000)] += 1;
    }
    let total: usize = each.iter().sum();
    assert!(
        each.iter().all(|&k| k >= limits::FLIGHT_SEGMENTS_MIN),
        "{each:?}"
    );
    assert!(
        total <= limits::FLIGHT_SEGMENTS + 2 * limits::FLIGHT_SEGMENTS_MIN,
        "{each:?}"
    );
}

/// A guest whose receive path holds `QUEUE` frames: of each burst, what does not fit is lost. It keeps segments that
/// arrive early and acknowledges every one.
#[test]
fn a_guest_with_few_receive_buffers_gets_a_download_without_timeouts() {
    const QUEUE: usize = 6;
    const SIZE: u32 = 500_000;
    let (mut n, mut p) = download(SIZE as usize);
    let start = p.ack;
    let (mut have, mut early) = (0u32, std::collections::BTreeMap::new());
    let (mut frames, mut lost, mut now) = (0, 0, 10);
    while have < SIZE && now < 100_000 {
        let got = p.take(&mut n, now);
        frames += got.len();
        lost += got.len().saturating_sub(QUEUE);
        for g in got.iter().take(QUEUE) {
            let at = g.seq.wrapping_sub(start);
            if at >= have {
                early.insert(at, g.data.len() as u32);
            }
            while let Some((&at, &len)) = early.first_key_value() {
                if at > have {
                    break;
                }
                have = have.max(at + len);
                early.pop_first();
            }
            p.ack = start.wrapping_add(have);
            p.send(&mut n, ACK, &[], now);
        }
        now += 10;
    }
    let c = n.counters();
    assert_eq!(have, SIZE, "{c:?}");
    assert!(
        lost > 0,
        "the queue is smaller than the cap, so something is lost"
    );
    assert_eq!(c.tcp_retransmits, 0, "{c:?}");
    assert!(frames < 575, "{frames} frames for 500 segments, {c:?}");
}

#[test]
fn acknowledgments_of_resent_data_do_not_start_another_fast_retransmit() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    n.sockets_mut().only().incoming.extend(&[7; 3000]);
    assert_eq!(p.take(&mut n, 10).len(), 3);
    for now in 11..14 {
        p.send(&mut n, ACK, &[], now);
    }
    let again = p.take(&mut n, 14);
    assert_eq!((again.len(), again[0].seq), (1, p.ack));
    assert_eq!(n.counters().tcp_fast_retransmits, 1);
    // The guest had the last two segments already: it now holds all 3000 bytes, and more data is on its way to it
    // when further acknowledgments with that number arrive, as copies of what it holds would cause.
    p.ack = p.ack.wrapping_add(3000);
    p.send(&mut n, ACK, &[], 15);
    n.sockets_mut().only().incoming.extend(&[8; 3000]);
    assert_eq!(
        p.take(&mut n, 16).len(),
        2,
        "two segments, the window after the loss"
    );
    for now in 17..20 {
        p.send(&mut n, ACK, &[], now);
    }
    assert_eq!(n.counters().tcp_fast_retransmits, 1);
    // Limited transmit sends the third, which was never sent; nothing goes again.
    let got = p.take(&mut n, 20);
    assert_eq!(offsets(&got, p.ack), [2000]);
    // Once an acknowledgment covers more than that, a loss is recovered fast again.
    p.ack = p.ack.wrapping_add(1000);
    p.send(&mut n, ACK, &[], 21);
    for now in 22..25 {
        p.send(&mut n, ACK, &[], now);
    }
    assert_eq!(n.counters().tcp_fast_retransmits, 2);
    let again = p.take(&mut n, 25);
    assert_eq!(offsets(&again, p.ack), [0]);
}

#[test]
fn acknowledgments_after_a_timeout_do_not_start_a_fast_retransmit() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    n.sockets_mut().only().incoming.extend(&[7; 3000]);
    assert_eq!(p.take(&mut n, 10).len(), 3);
    assert_eq!(p.take(&mut n, 10 + limits::RTO_MS).len(), 1);
    p.ack = p.ack.wrapping_add(1000);
    p.send(&mut n, ACK, &[], 1100);
    for now in 1101..1104 {
        p.send(&mut n, ACK, &[], now);
    }
    assert_eq!(n.counters().tcp_duplicate_acks, 3);
    assert_eq!(n.counters().tcp_fast_retransmits, 0);
}

/// A guest that keeps what arrives out of order and acknowledges every segment, with one segment lost once.
#[test]
fn one_lost_segment_costs_one_segment_of_resends() {
    const BODY: usize = 200_000;
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    let body: Vec<u8> = (0..BODY).map(|i| (i % 251) as u8).collect();
    n.sockets_mut().only().incoming.extend(&body);
    let first = p.ack;
    let mut have = vec![false; BODY];
    let (mut next, mut sent, mut lost) = (0usize, 0usize, false);
    let mut wire: std::collections::VecDeque<Got> = p.take(&mut n, 10).into();
    let mut now = 11;
    while next < BODY && now < 20_000 {
        now += 1;
        if let Some(g) = wire.pop_front() {
            sent += g.data.len();
            let at = g.seq.wrapping_sub(first) as usize;
            if !lost && at == 20_000 {
                lost = true;
            } else {
                assert_eq!(&body[at..at + g.data.len()], &g.data[..]);
                have[at..at + g.data.len()].fill(true);
                while next < BODY && have[next] {
                    next += 1;
                }
                p.ack = first.wrapping_add(next as u32);
                p.send(&mut n, ACK, &[], now);
            }
        }
        wire.extend(p.take(&mut n, now));
    }
    assert_eq!(next, BODY, "the transfer finished");
    assert!(lost);
    assert_eq!(n.counters().tcp_fast_retransmits, 1);
    assert_eq!(sent, BODY + 1000, "only the lost segment goes twice");
    assert_eq!(n.counters().tcp_retransmits, 0);
}

/// The probe byte that a full guest did not take is the first thing sent when its window reopens. Waiting for the
/// timer instead would stall: duplicates for data in flight at a timeout start no fast retransmit (RFC 6582 section 3.2).
#[test]
fn a_reopened_window_resends_the_probe_that_was_not_taken() {
    let (mut n, mut p) = download(100_000);
    let start = p.ack;
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    assert!(p.take(&mut n, 4).is_empty());
    let mut now = 4;
    for wait in [limits::RTO_MS, 2 * limits::RTO_MS] {
        now += wait;
        let probe = p.take(&mut n, now);
        assert_eq!((offsets(&probe, start), probe[0].data.len()), (vec![0], 1));
        // Refused: the acknowledgment does not move.
        p.send(&mut n, ACK, &[], now);
        assert!(p.take(&mut n, now).is_empty());
    }
    p.window = 65535;
    p.send(&mut n, ACK, &[], now + 1);
    assert_eq!(
        offsets(&p.take(&mut n, now + 1), start),
        [0, 1000, 2000, 3000]
    );
}

#[test]
fn a_fin_sent_into_a_closed_window_goes_again_when_it_opens() {
    let mut n = nat();
    let mut p = Peer::open(&mut n);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    n.sockets_mut().only().eof = true;
    for now in [4, 5] {
        for _ in p.take(&mut n, now) {
            p.send(&mut n, ACK, &[], now);
        }
    }
    p.window = 65535;
    p.send(&mut n, ACK, &[], 6);
    let got = p.take(&mut n, 7);
    assert!(
        got.iter().any(|g| g.flags & FIN != 0 && g.seq == p.ack),
        "{got:?}"
    );
}

/// RFC 6298 section 2 (2.5) allows a maximum RTO of no less than 60 s, and RFC 9293 section 3.8.3 asks that a
/// connection be retried for at least 100 s.
#[test]
fn a_silent_guest_is_retried_for_at_least_a_hundred_seconds() {
    let (mut n, mut p) = download(1000);
    assert_eq!(p.take(&mut n, 10).len(), 1);
    for now in (1000..=100_000).step_by(100) {
        assert!(
            p.take(&mut n, now).iter().all(|g| g.flags & RST == 0),
            "reset at {now}"
        );
    }
    assert_eq!(n.tcp_flows(), 1);
}

/// A receiver with a zero window accepts a segment without data only at exactly the next sequence number it expects
/// (RFC 9293 section 3.10.7.4), so an acknowledgment sent past an unaccepted probe is thrown away.
#[test]
fn an_acknowledgment_into_a_closed_window_is_one_the_guest_accepts() {
    let (mut n, mut p) = download(100_000);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    assert!(p.take(&mut n, 4).is_empty());
    let now = 4 + limits::RTO_MS;
    assert_eq!(p.take(&mut n, now)[0].data.len(), 1);
    p.send(&mut n, ACK, &[], now);
    p.send(&mut n, ACK | PSH, b"more", now + 1);
    let got = p.take(&mut n, now + 1);
    assert_eq!((got.len(), got[0].ack, got[0].seq), (1, p.seq, p.ack));
}

#[test]
fn the_reset_of_a_guest_with_a_closed_window_is_one_it_accepts() {
    let (mut n, mut p) = download(100_000);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    let mut now = 4;
    let reset = loop {
        assert!(now < 2_000_000, "never reset");
        if let Some(g) = p.take(&mut n, now).into_iter().find(|g| g.flags & RST != 0) {
            break g;
        }
        now += 100;
    };
    assert_eq!(reset.seq, p.ack);
}

/// A window that opens shortly before the persist timer runs out: what is then sent gets a whole timeout.
#[test]
fn a_window_that_opens_late_does_not_inherit_the_persist_timer() {
    let (mut n, mut p) = download(100_000);
    p.window = 0;
    p.send(&mut n, ACK, &[], 3);
    assert!(p.take(&mut n, 4).is_empty());
    p.window = 65535;
    p.send(&mut n, ACK, &[], 3 + limits::RTO_MS);
    assert_eq!(p.take(&mut n, 3 + limits::RTO_MS).len(), 4);
    assert!(p.take(&mut n, 5 + limits::RTO_MS).is_empty());
    assert_eq!(n.counters().tcp_retransmits, 0);
}
