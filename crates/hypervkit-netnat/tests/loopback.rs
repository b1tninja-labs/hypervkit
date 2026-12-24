//! The real socket layer against servers on 127.0.0.1, under the policy that allows nothing else.

// Small test values cast freely.
#![allow(
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::ip_constant,
    clippy::manual_assert,
    clippy::similar_names
)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use hypervkit_netnat::{
    GATEWAY_MAC, NatConfig, NatPort, Policy, ReadStatus, Sockets, StdSockets, TcpStatus,
};
use hypervkit_netswitch::{SwitchHandle, SwitchPort};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GUEST: [u8; 4] = [10, 0, 2, 15];

fn sum(parts: &[&[u8]]) -> [u8; 2] {
    let mut s = 0u32;
    for p in parts {
        for w in p.chunks(2) {
            s += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
        }
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    (!(s as u16)).to_be_bytes()
}

/// A frame to 127.0.0.1 carrying `l4`, whose checksum is at `at`.
fn frame(proto: u8, mut l4: Vec<u8>, at: usize) -> Vec<u8> {
    let dst = Ipv4Addr::LOCALHOST.octets();
    let mut pseudo = [GUEST, dst].concat();
    pseudo.extend_from_slice(&[0, proto]);
    pseudo.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    let c = sum(&[&pseudo, &l4]);
    l4[at..at + 2].copy_from_slice(&c);
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
    ip[2..4].copy_from_slice(&(20 + l4.len() as u16).to_be_bytes());
    ip.extend_from_slice(&GUEST);
    ip.extend_from_slice(&dst);
    let c = sum(&[&ip]);
    ip[10..12].copy_from_slice(&c);
    [&GATEWAY_MAC[..], &MAC, &[8, 0], &ip, &l4].concat()
}

fn tcp(port: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&40000u16.to_be_bytes());
    s.extend_from_slice(&port.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    s.extend_from_slice(data);
    frame(6, s, 16)
}

struct Net {
    switch: SwitchHandle,
    guest: SwitchPort,
    nat: NatPort,
    started: Instant,
}

impl Net {
    fn new() -> Self {
        let switch = SwitchHandle::new();
        let guest = switch.attach().unwrap();
        let config = NatConfig {
            policy: Policy::loopback_only_for_tests(),
            ..NatConfig::default()
        };
        let nat = NatPort::attach(&switch, config).unwrap();
        Self {
            switch,
            guest,
            nat,
            started: Instant::now(),
        }
    }

    /// Pumps until the NAT sends the guest a frame.
    fn receive(&mut self) -> Vec<u8> {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let ms = self.started.elapsed().as_millis() as u64;
            let _ = self.switch.pump(ms / 1000, 64);
            self.nat.poll(ms);
            let _ = self.switch.pump(ms / 1000, 64);
            if let Some(f) = self.guest.take() {
                return f;
            }
            assert!(Instant::now() < end, "{:?}", self.nat.nat().counters());
            thread::sleep(Duration::from_millis(1));
        }
    }
}

#[test]
fn a_download_over_tcp_arrives_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let served = body.clone();
    let server = thread::spawn(move || {
        let (mut s, from): (_, SocketAddr) = listener.accept().unwrap();
        assert!(from.ip().is_loopback());
        let mut request = [0u8; 4];
        s.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"GET\n");
        s.write_all(&served).unwrap();
    });
    let mut net = Net::new();
    net.guest.send(&tcp(port, 100, 0, 0x02, &[])).unwrap();
    let syn_ack = net.receive();
    assert_eq!(syn_ack[47], 0x12);
    let mut ack = u32::from_be_bytes(syn_ack[38..42].try_into().unwrap()) + 1;
    net.guest.send(&tcp(port, 101, ack, 0x10, &[])).unwrap();
    net.guest
        .send(&tcp(port, 101, ack, 0x18, b"GET\n"))
        .unwrap();
    let mut got = Vec::new();
    loop {
        let f = net.receive();
        let seq = u32::from_be_bytes(f[38..42].try_into().unwrap());
        let flags = f[47];
        assert_eq!(flags & 0x04, 0, "reset");
        let data = &f[54..];
        if seq == ack {
            got.extend_from_slice(data);
            ack += data.len() as u32 + u32::from(flags & 1);
        }
        if !data.is_empty() || flags & 1 != 0 {
            net.guest.send(&tcp(port, 105, ack, 0x10, &[])).unwrap();
        }
        if flags & 1 != 0 && got.len() == body.len() {
            break;
        }
    }
    assert_eq!(got, body);
    server.join().unwrap();
}

#[test]
fn a_datagram_is_echoed() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    server
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut net = Net::new();
    let mut d = Vec::new();
    d.extend_from_slice(&5000u16.to_be_bytes());
    d.extend_from_slice(&port.to_be_bytes());
    d.extend_from_slice(&[0, 12, 0, 0]);
    d.extend_from_slice(b"ping");
    net.guest.send(&frame(17, d, 6)).unwrap();
    let ms = 0;
    let _ = net.switch.pump(ms, 64);
    net.nat.poll(ms);
    let mut buf = [0; 64];
    let (n, from) = server.recv_from(&mut buf).unwrap();
    server.send_to(&buf[..n], from).unwrap();
    let back = net.receive();
    assert_eq!(&back[42..], b"ping");
}

#[test]
fn the_socket_layer_reports_a_refused_connect_and_knows_loopback() {
    let free = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut s = StdSockets::new();
    let id = s
        .tcp_connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, free))
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while s.tcp_status(id) == TcpStatus::Pending {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(s.tcp_status(id), TcpStatus::Failed);
    assert_eq!(s.tcp_read(id, &mut [0; 1]), ReadStatus::Error);
    assert!(s.is_host_address(Ipv4Addr::LOCALHOST));
}
