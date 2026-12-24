//! The mirror, end to end: a test-side client on a switch port does DHCP, DNS, TCP and HTTP against the peer. The
//! frame builders and checksums are the test's own. No partition, no socket, no file.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::struct_field_names,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty
)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use hypervkit_netpeer::{
    CheckedPath, ContentSource, DhcpConfig, MAX_CONNECTIONS, MirrorConfig, MirrorError, Peer,
    PeerConfig,
};
use hypervkit_netswitch::{SwitchHandle, SwitchPort};

const PEER_MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 1];
const PEER_IP: [u8; 4] = [10, 0, 2, 2];
const MAC: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 0xa1];
const NAME: &str = "deb.debian.org";

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

fn sum(d: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for (i, b) in d.iter().enumerate() {
        s += u32::from(*b) << if i % 2 == 0 { 8 } else { 0 };
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn transport(src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) -> u16 {
    let mut p = [&src[..], &dst, &[0, proto]].concat();
    p.extend_from_slice(&(seg.len() as u16).to_be_bytes());
    p.extend_from_slice(seg);
    sum(&p)
}

fn ip_frame(src: [u8; 4], dst: [u8; 4], eth_dst: [u8; 6], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = sum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    [&eth_dst[..], &MAC, &[8, 0], &h, payload].concat()
}

fn udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut u = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    u.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let c = transport(src, dst, 17, &u);
    u[6..8].copy_from_slice(&c.max(1).to_be_bytes());
    u
}

#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    asked: Arc<Mutex<Vec<String>>>,
    /// At most this many bytes per read, to show short reads are fine.
    chunk: usize,
}

impl ContentSource for Files {
    fn size(&mut self, path: &CheckedPath) -> Option<u64> {
        self.asked.lock().unwrap().push(path.as_str().to_owned());
        self.files.get(path.as_str()).map(|f| f.len() as u64)
    }

    fn read(&mut self, path: &CheckedPath, offset: u64, buf: &mut [u8]) -> usize {
        let Some(f) = self.files.get(path.as_str()) else {
            return 0;
        };
        let rest = &f[(offset as usize).min(f.len())..];
        let n = rest.len().min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&rest[..n]);
        n
    }
}

fn big() -> Vec<u8> {
    (0..200_000u32).map(|i| (i * 7 + i / 251) as u8).collect()
}

fn files() -> (Files, Arc<Mutex<Vec<String>>>) {
    let mut f = Files {
        chunk: 4096,
        ..Files::default()
    };
    f.files
        .insert("debian/dists/sid/Release".into(), b"Suite: sid\n".to_vec());
    f.files.insert("debian/pool/big.deb".into(), big());
    f.files.insert("debian/empty".into(), Vec::new());
    let asked = f.asked.clone();
    (f, asked)
}

fn peer_config() -> PeerConfig {
    PeerConfig {
        mac: PEER_MAC,
        ip: PEER_IP,
        dhcp: Some(DhcpConfig {
            pool_first: 15,
            pool_size: 4,
            router: PEER_IP,
            lease_secs: 3600,
        }),
    }
}

fn mirror_config() -> MirrorConfig {
    MirrorConfig {
        names: vec![NAME.into()],
        http_port: 80,
    }
}

struct Net {
    h: SwitchHandle,
    peer: Peer,
    port: SwitchPort,
    ip: [u8; 4],
    now: u64,
}

impl Net {
    fn with(mirror: bool) -> (Self, Arc<Mutex<Vec<String>>>) {
        let h = SwitchHandle::new();
        let port = h.attach().unwrap();
        let mut peer = Peer::new(peer_config(), h.attach_host().unwrap()).unwrap();
        let (f, asked) = files();
        if mirror {
            peer.enable_mirror(mirror_config(), Box::new(f)).unwrap();
        }
        let net = Net {
            h,
            peer,
            port,
            ip: [10, 0, 2, 15],
            now: 100,
        };
        (net, asked)
    }

    fn new() -> Self {
        Self::with(true).0
    }

    /// One round: the switch, the peer, the switch.
    fn step(&mut self) -> Vec<Vec<u8>> {
        let _ = self.h.pump(self.now, 64);
        let _ = self.peer.poll(self.now);
        let _ = self.h.pump(self.now, 64);
        std::iter::from_fn(|| self.port.take()).collect()
    }

    fn send(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        self.port.send(frame).unwrap();
        self.step()
    }

    fn accounted(&self) {
        let c = self.peer.counters();
        let m = self.peer.mirror_counters().map_or(0, |m| m.frames);
        assert_eq!(c.rx_frames, c.total_replies() + c.total_drops() + m);
    }
}

/// The options of a DHCP reply frame.
fn dhcp_options(f: &[u8]) -> BTreeMap<u8, Vec<u8>> {
    let mut o = &f[14 + 20 + 8 + 240..];
    let mut m = BTreeMap::new();
    while o[0] != 255 {
        let len = usize::from(o[1]);
        m.insert(o[0], o[2..2 + len].to_vec());
        o = &o[2 + len..];
    }
    m
}

fn dhcp(net: &mut Net, kind: u8, extra: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[10] = 0x80;
    d[28..34].copy_from_slice(&MAC);
    d.extend_from_slice(&[99, 130, 83, 99, 53, 1, kind]);
    d.extend_from_slice(extra);
    d.push(255);
    let f = ip_frame(
        [0; 4],
        [255; 4],
        [0xff; 6],
        17,
        &udp([0; 4], [255; 4], 68, 67, &d),
    );
    net.send(&f).remove(0)
}

fn question(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

/// The DNS message the peer answers `message` with, or none.
fn ask(net: &mut Net, message: &[u8]) -> Option<Vec<u8>> {
    let u = udp(net.ip, PEER_IP, 40000, 53, message);
    let got = net.send(&ip_frame(net.ip, PEER_IP, PEER_MAC, 17, &u));
    got.first().map(|f| {
        assert_eq!(transport(PEER_IP, net.ip, 17, &f[34..]), 0, "UDP checksum");
        assert_eq!(&f[34..38], [0, 53, 0x9c, 0x40]);
        f[42..].to_vec()
    })
}

struct Seg {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: Vec<u8>,
}

fn segment_of(f: &[u8], port: u16, me: [u8; 4]) -> Option<Seg> {
    if f.len() < 54 || f[23] != 6 || f[30..34] != me {
        return None;
    }
    let t = &f[34..14 + usize::from(u16::from_be_bytes([f[16], f[17]]))];
    if t[2..4] != port.to_be_bytes() {
        return None;
    }
    assert_eq!(transport(PEER_IP, me, 6, t), 0, "TCP checksum");
    Some(Seg {
        seq: u32::from_be_bytes(t[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(t[8..12].try_into().unwrap()),
        flags: t[13],
        window: u16::from_be_bytes([t[14], t[15]]),
        data: t[usize::from(t[12] >> 4) * 4..].to_vec(),
    })
}

/// A minimal client: cumulative acknowledgment, in-order receive, request retransmission.
struct Client {
    port: u16,
    seq: u32,
    ack: u32,
    window: u16,
    got: Vec<u8>,
    established: bool,
    fin: bool,
    reset: bool,
    unacked: VecDeque<(u32, Vec<u8>)>,
    /// Drop every `lose`th frame in each direction.
    lose: usize,
    frames: usize,
    last_progress: u64,
    data_segments: usize,
    largest: usize,
}

impl Client {
    fn new(port: u16) -> Self {
        Client {
            port,
            seq: 5000,
            ack: 0,
            window: 32000,
            got: Vec::new(),
            established: false,
            fin: false,
            reset: false,
            unacked: VecDeque::new(),
            lose: 0,
            frames: 0,
            last_progress: 0,
            data_segments: 0,
            largest: 0,
        }
    }

    fn frame(&self, net: &Net, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut t = [self.port.to_be_bytes(), 80u16.to_be_bytes()].concat();
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&self.ack.to_be_bytes());
        t.push(if flags & SYN != 0 { 0x60 } else { 0x50 });
        t.push(flags);
        t.extend_from_slice(&self.window.to_be_bytes());
        t.extend_from_slice(&[0; 4]);
        if flags & SYN != 0 {
            t.extend_from_slice(&[2, 4, 5, 0xb4]);
        }
        t.extend_from_slice(data);
        let c = transport(net.ip, PEER_IP, 6, &t);
        t[16..18].copy_from_slice(&c.to_be_bytes());
        ip_frame(net.ip, PEER_IP, PEER_MAC, 6, &t)
    }

    fn lost(&mut self) -> bool {
        self.frames += 1;
        self.lose != 0 && self.frames % self.lose == 0
    }

    fn put(&mut self, net: &mut Net, seq: u32, flags: u8, data: &[u8]) {
        if !self.lost() {
            let f = self.frame(net, seq, flags, data);
            net.port.send(&f).unwrap();
        }
    }

    fn connect(&mut self, net: &mut Net) {
        self.put(net, self.seq, SYN, &[]);
        self.unacked.push_back((self.seq, Vec::new()));
        self.seq += 1;
        self.run(net, |c| c.established);
    }

    fn request(&mut self, net: &mut Net, text: &str) {
        let seq = self.seq;
        self.put(net, seq, ACK, text.as_bytes());
        self.unacked.push_back((seq, text.as_bytes().to_vec()));
        self.seq += text.len() as u32;
    }

    fn receive(&mut self, net: &mut Net, s: Seg) {
        if s.flags & RST != 0 {
            self.reset = true;
            return;
        }
        if s.flags & SYN != 0 {
            if !self.established {
                assert_eq!(s.ack, self.seq);
                assert_eq!(s.window, 8192);
                self.ack = s.seq.wrapping_add(1);
                self.established = true;
                self.unacked.clear();
            }
            self.put(net, self.seq, ACK, &[]);
            return;
        }
        while self.unacked.front().is_some_and(|(q, d)| {
            s.ack.wrapping_sub(q.wrapping_add((d.len() as u32).max(1))) < 1 << 31
        }) {
            self.unacked.pop_front();
        }
        let fin = s.flags & FIN != 0;
        if s.seq == self.ack && (!s.data.is_empty() || fin) {
            if !s.data.is_empty() {
                self.data_segments += 1;
                self.largest = self.largest.max(s.data.len());
            }
            self.got.extend_from_slice(&s.data);
            self.ack = self.ack.wrapping_add(s.data.len() as u32 + u32::from(fin));
            self.fin |= fin;
            self.last_progress = net.now;
        }
        if !s.data.is_empty() || fin {
            self.put(net, self.seq, ACK, &[]);
        }
    }

    /// Run rounds until `done`, a second passing whenever nothing moves.
    fn run(&mut self, net: &mut Net, done: impl Fn(&Client) -> bool) {
        for _ in 0..20_000 {
            if done(self) || self.reset {
                break;
            }
            let frames = net.step();
            let quiet = frames.is_empty();
            for f in frames {
                if self.lost() {
                    continue;
                }
                if let Some(s) = segment_of(&f, self.port, net.ip) {
                    self.receive(net, s);
                }
            }
            if quiet {
                net.now += 1;
                if let Some((q, d)) = self.unacked.front().cloned() {
                    let flags = if d.is_empty() { SYN } else { ACK };
                    self.put(net, q, flags, &d);
                } else if self.established {
                    self.put(net, self.seq, ACK, &[]);
                }
            }
        }
        assert!(done(self), "stuck: {:?}", net.peer.mirror_counters());
    }

    /// Take one response off `got`: status, header block, body.
    fn response(&mut self, net: &mut Net, head_only: bool) -> (u16, String, Vec<u8>) {
        fn split(got: &[u8], head_only: bool) -> Option<(usize, usize)> {
            let end = got.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
            let head = std::str::from_utf8(&got[..end]).unwrap();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))?
                .parse()
                .unwrap();
            let len = if head_only { 0 } else { len };
            (got.len() >= end + len).then_some((end, len))
        }
        self.run(net, |c| split(&c.got, head_only).is_some());
        let (end, len) = split(&self.got, head_only).unwrap();
        let mut all: Vec<u8> = self.got.drain(..end + len).collect();
        let body = all.split_off(end);
        let head = String::from_utf8(all).unwrap();
        let status = head[9..12].parse().unwrap();
        (status, head, body)
    }

    fn get(&mut self, net: &mut Net, path: &str, extra: &str) -> (u16, String, Vec<u8>) {
        let text = format!("GET {path} HTTP/1.1\r\nHost: {NAME}\r\n{extra}\r\n");
        self.request(net, &text);
        self.response(net, false)
    }
}

#[test]
fn dhcp_dns_tcp_and_http_end_to_end() {
    let (mut net, _) = Net::with(true);

    let offer = dhcp(&mut net, 1, &[]);
    assert_eq!(dhcp_options(&offer)[&6], PEER_IP);
    let ack = dhcp(&mut net, 3, &[50, 4, 10, 0, 2, 15, 54, 4, 10, 0, 2, 2]);
    assert_eq!(dhcp_options(&ack)[&53], [5]);
    assert_eq!(dhcp_options(&ack)[&6], PEER_IP);

    let a = ask(&mut net, &question("Deb.Debian.ORG", 1)).unwrap();
    assert_eq!(&a[..4], [0xab, 0xcd, 0x85, 0x80]);
    assert_eq!(&a[6..8], [0, 1]);
    assert_eq!(a[a.len() - 4..], PEER_IP);
    let aaaa = ask(&mut net, &question(NAME, 28)).unwrap();
    assert_eq!((aaaa[3] & 15, aaaa[7]), (0, 0));
    let other = ask(&mut net, &question("example.org", 1)).unwrap();
    assert_eq!((other[3] & 15, other[7]), (3, 0));

    let mut c = Client::new(33000);
    c.connect(&mut net);
    let (status, head, body) = c.get(&mut net, "/debian/dists/sid/Release", "");
    assert_eq!((status, body.as_slice()), (200, &b"Suite: sid\n"[..]));
    assert!(head.contains("Connection: keep-alive"));
    assert!(!head.contains("Date:"));

    let (status, _, body) = c.get(&mut net, "http://deb.debian.org/debian//pool/big%2edeb", "");
    assert_eq!(status, 200);
    assert!(body == big(), "the body arrived whole");
    assert_eq!(c.largest, 1460);
    assert!(c.data_segments > 100);

    let (status, head, body) = c.get(&mut net, "/debian/pool/big.deb", "Range: bytes=199990-\r\n");
    assert_eq!((status, &body[..]), (206, &big()[199_990..]));
    assert!(head.contains("Content-Range: bytes 199990-199999/200000"));
    let (status, _, body) = c.get(&mut net, "/debian/pool/big.deb", "Range: bytes=10-19\r\n");
    assert_eq!((status, &body[..]), (206, &big()[10..20]));
    let (status, _, body) = c.get(&mut net, "/debian/pool/big.deb", "Range: bytes=-3\r\n");
    assert_eq!((status, &body[..]), (206, &big()[199_997..]));
    let (status, head, _) = c.get(&mut net, "/debian/pool/big.deb", "Range: bytes=200000-\r\n");
    assert_eq!(status, 416);
    assert!(head.contains("Content-Range: bytes */200000"));
    let (status, _, body) = c.get(
        &mut net,
        "/debian/pool/big.deb",
        "Range: bytes=5-\r\nIf-Range: \"x\"\r\n",
    );
    assert_eq!((status, body.len()), (200, 200_000));
    assert_eq!(c.get(&mut net, "/debian/nope", "").0, 404);
    assert_eq!(c.get(&mut net, "/debian/empty", "").2, b"");

    c.request(
        &mut net,
        "HEAD /debian/pool/big.deb HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1\r\n\r\n",
    );
    let (status, head, _) = c.response(&mut net, true);
    assert_eq!(status, 200);
    assert!(head.contains("Content-Length: 200000"));

    // Two requests in one segment, the second closing.
    c.request(
        &mut net,
        "GET /debian/dists/sid/Release HTTP/1.1\r\nHost: x\r\n\r\n\
         GET /debian/dists/sid/Release HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(c.response(&mut net, false).0, 200);
    let (status, head, _) = c.response(&mut net, false);
    assert_eq!(status, 200);
    assert!(head.contains("Connection: close"));
    c.run(&mut net, |c| c.fin);
    assert!(c.got.is_empty());
    let seq = c.seq;
    c.put(&mut net, seq, FIN | ACK, &[]);
    net.step();
    assert_eq!(net.peer.mirror_connections(), 1, "lingering");
    net.now += 10;
    net.step();
    assert_eq!(net.peer.mirror_connections(), 0);

    let m = net.peer.mirror_counters().unwrap();
    assert_eq!((m.dns_addresses, m.dns_no_data, m.dns_nxdomain), (1, 1, 1));
    assert_eq!(m.tcp_opened, 1);
    assert_eq!(m.tcp_retransmits, 0);
    assert_eq!(m.tcp_resets_sent, 0);
    assert_eq!(
        (m.http_partial, m.http_unsatisfiable, m.http_not_found),
        (3, 1, 1)
    );
    assert_eq!(net.peer.counters().tx_refused, 0);
    net.accounted();
}

#[test]
fn a_download_survives_loss_in_both_directions() {
    for lose in [5, 11] {
        let mut net = Net::new();
        let mut c = Client::new(33000);
        c.lose = lose;
        c.connect(&mut net);
        let (status, _, body) = c.get(&mut net, "/debian/pool/big.deb", "");
        assert_eq!(status, 200);
        assert!(body == big(), "lose every {lose}th");
        assert!(net.peer.mirror_counters().unwrap().tcp_retransmits > 0);
        net.accounted();
    }
}

#[test]
fn a_silent_client_is_retransmitted_to_and_then_reset() {
    let mut net = Net::new();
    let mut c = Client::new(33000);
    c.connect(&mut net);
    c.request(
        &mut net,
        "GET /debian/pool/big.deb HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let mut seen = Vec::new();
    for _ in 0..200 {
        for f in net.step() {
            if let Some(s) = segment_of(&f, c.port, net.ip) {
                seen.push((net.now, s.seq, s.flags, s.data.len()));
            }
        }
        net.now += 1;
    }
    let m = net.peer.mirror_counters().unwrap();
    assert_eq!(m.tcp_retries_exhausted, 1);
    assert_eq!(net.peer.mirror_connections(), 0);
    assert!(seen.last().unwrap().2 & RST != 0);
    let first = seen.iter().find(|s| s.3 > 0).unwrap().1;
    let times: Vec<u64> = seen
        .iter()
        .filter(|s| s.1 == first && s.3 > 0)
        .map(|s| s.0)
        .collect();
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, [2, 4, 8, 16, 16, 16], "backoff");
}

#[test]
fn a_half_open_connection_is_given_up() {
    let mut net = Net::new();
    let mut c = Client::new(33000);
    c.put(&mut net, 77, SYN, &[]);
    let mut syn_acks = 0;
    for _ in 0..60 {
        syn_acks += net
            .step()
            .iter()
            .filter(|f| segment_of(f, c.port, net.ip).is_some_and(|s| s.flags == SYN | ACK))
            .count();
        net.now += 1;
    }
    assert_eq!(syn_acks, 4);
    assert_eq!(net.peer.mirror_connections(), 0);
}

#[test]
fn a_closed_window_is_probed_and_the_transfer_resumes() {
    let mut net = Net::new();
    let mut c = Client::new(33000);
    c.connect(&mut net);
    c.window = 0;
    c.request(
        &mut net,
        "GET /debian/dists/sid/Release HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let mut probes = 0;
    for _ in 0..80 {
        for f in net.step() {
            let s = segment_of(&f, c.port, net.ip).unwrap();
            assert!(s.data.len() <= 1);
            if !s.data.is_empty() {
                probes += 1;
                // Refused: the window is still closed.
                c.put(&mut net, c.seq, ACK, &[]);
            }
        }
        net.now += 1;
    }
    assert!(probes > 3);
    assert_eq!(net.peer.mirror_connections(), 1, "alive while it answers");
    c.window = 1000;
    let (status, _, body) = c.response(&mut net, false);
    assert_eq!((status, body.len()), (200, 11));
}

#[test]
fn no_request_reaches_outside_the_tree() {
    let (mut net, asked) = Net::with(true);
    for (n, target) in [
        "/../etc/passwd",
        "/debian/../../x",
        "/debian/%2e%2e/%2e%2e/x",
        "/debian/..%2fx",
        "/debian%2f..%2fx",
        "/debian/.%00./x",
        "/debian\\..\\x",
        "/debian/%5c..%5cx",
        "/c:/windows",
        "/debian/file::$DATA",
        "/debian/CON",
        "/debian/nul.txt",
        "/debian/trail./x",
        "/debian/trail%20",
        "/debian/%",
        "/debian/%g1",
        "/debian/%c3%a9",
        "*",
        "ftp://x/debian",
        "debian",
    ]
    .iter()
    .enumerate()
    {
        let mut c = Client::new(34000 + n as u16);
        c.connect(&mut net);
        let (status, head, _) = c.get(&mut net, target, "");
        assert_eq!(status, 400, "{target}");
        assert!(head.contains("Connection: close"));
        c.run(&mut net, |c| c.fin);
        net.now += 130;
        net.step();
    }
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(net.peer.mirror_counters().unwrap().http_rejected, 20);
}

#[test]
fn bad_requests_get_a_status_and_a_close() {
    let mut net = Net::new();
    let long = format!("GET / HTTP/1.1\r\nX: {}", "a".repeat(8192));
    let cases: &[(&str, u16)] = &[
        ("GET /debian/empty HTTP/1.1\r\n\r\n", 400),
        (
            "GET /debian/empty HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n",
            400,
        ),
        (
            "GET /debian/empty HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nabcd",
            400,
        ),
        (
            "GET /debian/empty HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        ("GET /debian/empty HTTP/1.1\r\nHost : a\r\n\r\n", 400),
        (
            "GET /debian/empty HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            400,
        ),
        ("POST /debian/empty HTTP/1.1\r\nHost: a\r\n\r\n", 501),
        ("GET /debian/empty HTTP/2.0\r\nHost: a\r\n\r\n", 505),
        (&long[..1460], 0),
    ];
    for (n, (text, want)) in cases.iter().enumerate() {
        let mut c = Client::new(35000 + n as u16);
        c.connect(&mut net);
        if *want == 0 {
            for part in long.as_bytes().chunks(1024).take(8) {
                c.request(&mut net, std::str::from_utf8(part).unwrap());
            }
            assert_eq!(c.response(&mut net, false).0, 431);
        } else {
            c.request(&mut net, text);
            assert_eq!(c.response(&mut net, false).0, *want, "{text:?}");
        }
        c.run(&mut net, |c| c.fin);
        net.now += 130;
        net.step();
    }
    // HTTP/1.0 without Host is served and closed.
    let mut c = Client::new(36000);
    c.connect(&mut net);
    c.request(&mut net, "GET /debian/dists/sid/Release HTTP/1.0\r\n\r\n");
    assert_eq!(c.response(&mut net, false).0, 200);
    c.run(&mut net, |c| c.fin);
}

#[test]
fn a_file_that_cannot_be_read_resets_the_connection() {
    let mut net = Net::new();
    let (mut f, _) = files();
    f.chunk = 0;
    net.peer
        .enable_mirror(mirror_config(), Box::new(f))
        .unwrap();
    let mut c = Client::new(33000);
    c.connect(&mut net);
    c.request(
        &mut net,
        "GET /debian/pool/big.deb HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    c.run(&mut net, |c| c.reset);
    let m = net.peer.mirror_counters().unwrap();
    assert_eq!(
        (m.content_read_failures, net.peer.mirror_connections()),
        (1, 0)
    );
}

#[test]
fn hostile_segments_and_queries_are_bounded_and_counted() {
    let mut net = Net::new();
    let c = Client::new(33000);

    // A bad checksum, a stray segment, a closed port.
    let mut bad = c.frame(&net, 1, SYN, &[]);
    *bad.last_mut().unwrap() ^= 1;
    assert!(net.send(&bad).is_empty());
    let got = net.send(&c.frame(&net, 1, ACK, b"x"));
    assert_eq!(segment_of(&got[0], c.port, net.ip).unwrap().flags, RST);
    let got = net.send(&c.frame(&net, 1, RST, &[]));
    assert!(got.is_empty());

    // An off-link source gets nothing.
    let good = net.ip;
    net.ip = [192, 168, 1, 1];
    let f = c.frame(&net, 1, SYN, &[]);
    assert!(net.send(&f).is_empty());
    net.ip = good;

    // One station cannot hold more than its share; the oldest half-open one makes room.
    for i in 0..100u16 {
        let c = Client::new(1000 + i);
        let f = c.frame(&net, 9, SYN, &[]);
        net.send(&f);
    }
    assert!(net.peer.mirror_connections() <= MAX_CONNECTIONS / 2);
    let m = net.peer.mirror_counters().unwrap();
    assert_eq!(
        (m.drop_tcp_bad_checksum, m.drop_tcp_stray, m.drop_bad_source),
        (1, 1, 1)
    );
    assert_eq!(m.tcp_evicted, 92);

    // Truncations and bit flips of a segment and a query never panic and stay accounted.
    let syn = c.frame(&net, 1, SYN, b"GET / HTTP/1.1\r\n\r\n");
    let query = ip_frame(
        net.ip,
        PEER_IP,
        PEER_MAC,
        17,
        &udp(net.ip, PEER_IP, 4, 53, &question(NAME, 1)),
    );
    for f in [&syn, &query] {
        for len in 14..f.len() {
            net.send(&f[..len]);
        }
        for i in 14..f.len() {
            for bit in [1, 0x10, 0x80] {
                let mut g = f.clone();
                g[i] ^= bit;
                net.send(&g);
            }
        }
    }
    // Random bytes under correct checksums.
    let mut x = 0x1234_5678_u32;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for _ in 0..3000 {
        let len = next() as usize % 80;
        let mut body: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if next() % 2 == 0 {
            if body.len() >= 20 {
                body[0..2].copy_from_slice(&7u16.to_be_bytes());
                body[2..4].copy_from_slice(&80u16.to_be_bytes());
                body[16..18].fill(0);
                let k = transport(net.ip, PEER_IP, 6, &body);
                body[16..18].copy_from_slice(&k.to_be_bytes());
            }
            net.send(&ip_frame(net.ip, PEER_IP, PEER_MAC, 6, &body));
        } else {
            let u = udp(net.ip, PEER_IP, 9, 53, &body);
            net.send(&ip_frame(net.ip, PEER_IP, PEER_MAC, 17, &u));
        }
    }
    net.accounted();

    // Compression pointers, two questions and responses.
    let mut q = question(NAME, 1);
    q[12] = 0xc0;
    assert_eq!(ask(&mut net, &q).unwrap()[3] & 15, 1);
    let mut q = question(NAME, 1);
    q[5] = 2;
    assert_eq!(ask(&mut net, &q).unwrap()[3] & 15, 1);
    let mut q = question(NAME, 1);
    q[2] = 0x80;
    assert!(ask(&mut net, &q).is_none());
}

#[test]
fn another_station_cannot_touch_a_connection() {
    let mut net = Net::new();
    let mut c = Client::new(33000);
    c.connect(&mut net);
    net.step();
    let other = net.h.attach().unwrap();
    let mut rst = c.frame(&net, c.seq, RST, &[]);
    rst[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    other.send(&rst).unwrap();
    net.step();
    assert_eq!(net.peer.mirror_connections(), 1);
    assert_eq!(
        net.peer.mirror_counters().unwrap().drop_tcp_other_station,
        1
    );
}

#[test]
fn without_a_mirror_the_peer_is_as_before() {
    let (mut net, _) = Net::with(false);
    assert!(!dhcp_options(&dhcp(&mut net, 1, &[])).contains_key(&6));
    assert!(ask(&mut net, &question(NAME, 1)).is_none());
    let c = Client::new(33000);
    let f = c.frame(&net, 1, SYN, &[]);
    assert!(net.send(&f).is_empty());
    let n = net.peer.counters();
    assert_eq!((n.drop_udp_port, n.drop_ip_proto), (1, 1));
    assert_eq!(net.peer.mirror_counters(), None);
    assert!(net.peer.transmit(net.now, 10).is_empty());
}

#[test]
fn bad_settings_are_refused() {
    let mut net = Net::new();
    let mut set = |names: Vec<String>, http_port| {
        net.peer
            .enable_mirror(MirrorConfig { names, http_port }, Box::new(files().0))
    };
    assert_eq!(set(vec!["a..b".into()], 80), Err(MirrorError::BadName));
    assert_eq!(set(vec!["a".into(); 17], 80), Err(MirrorError::BadName));
    assert_eq!(set(Vec::new(), 0), Err(MirrorError::BadPort));
}
