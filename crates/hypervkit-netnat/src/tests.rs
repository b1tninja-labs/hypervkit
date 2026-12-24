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
    assert_eq!(p.take(&mut n, 14).len(), 3, "sent again at once");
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
