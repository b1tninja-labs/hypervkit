//! The protocol core: frames in, frames out, sockets behind [`Sockets`].

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::dhcp::{self, Leases};
use crate::dns;
use crate::limits;
use crate::policy::{Policy, Refusal};
use crate::sockets::{ReadStatus, ResolveStatus, SocketId, Sockets};
use crate::tcp::{self, Flow, Key};
use crate::wire::{self, Ip, IpError};

/// The gateway's address.
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// The name server's address.
pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
/// The gateway's MAC (locally administered, unicast).
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x03];
/// The last octet of the first DHCP address.
pub const POOL_FIRST: u8 = 15;

/// How names are resolved for the guest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Dns {
    /// Answer A queries from the host's resolver. Other types get an empty answer. Single-label and `.local` names
    /// are not asked (the host would ask its neighbours by multicast), and addresses the [`Policy`] refuses are left
    /// out of answers, so the guest does not learn the host's internal addresses.
    #[default]
    HostResolver,
    /// Pass datagrams (and TCP port 53) to this server. It is the caller's choice, so the policy does not judge it.
    Forward(SocketAddrV4),
}

/// Settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatConfig {
    /// Which destinations are allowed.
    pub policy: Policy,
    /// How names are resolved.
    pub dns: Dns,
}

/// What was served and what was not. All saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)] // the names say it
pub struct Counters {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub arp_replies: u64,
    pub echo_replies: u64,
    pub dhcp_replies: u64,
    pub dns_queries: u64,
    pub dns_replies: u64,
    pub udp_flows: u64,
    pub udp_from_guest: u64,
    pub udp_to_guest: u64,
    pub tcp_connects: u64,
    pub tcp_established: u64,
    pub tcp_connect_failed: u64,
    pub tcp_resets_sent: u64,
    pub tcp_retransmits: u64,
    /// Acknowledgments that repeat the last one while data is in flight: the guest is missing a segment.
    pub tcp_duplicate_acks: u64,
    /// Resends started by the third of them, without waiting for the timer.
    pub tcp_fast_retransmits: u64,
    /// Resends started by an acknowledgment that covers only part of what was in flight at a fast retransmit: a
    /// further segment of the same window was lost.
    pub tcp_partial_resends: u64,
    /// Ticks in which a connection had data and window for another segment and [`limits::FLIGHT_SEGMENTS`] held it
    /// back.
    pub tcp_flight_capped: u64,
    /// Acknowledgments that offer no window: the guest is full.
    pub tcp_zero_window_acks: u64,
    /// Retransmission timeouts that ran out while the guest's window was under one segment.
    pub tcp_small_window_timeouts: u64,
    pub tcp_timeouts: u64,
    pub tcp_bytes_from_guest: u64,
    pub tcp_bytes_to_guest: u64,
    // Not served.
    pub drop_not_for_us: u64,
    pub drop_ethertype: u64,
    pub drop_malformed: u64,
    pub drop_fragment: u64,
    pub drop_bad_source: u64,
    pub drop_protocol: u64,
    /// ICMP other than an echo request to the gateway.
    pub drop_icmp: u64,
    pub drop_dhcp: u64,
    pub drop_dns_busy: u64,
    pub drop_udp_flow_limit: u64,
    pub drop_udp_oversize: u64,
    pub drop_udp_send: u64,
    /// A TCP segment out of order or outside the window.
    pub drop_tcp_out_of_order: u64,
    pub refused_tcp_flow_limit: u64,
    /// Destinations the policy refused, by packet.
    pub refused_destination: u64,
    pub refused_private: u64,
    /// A frame for the guest dropped because the output queue was full.
    pub drop_output_full: u64,
    /// A frame for the guest the switch refused.
    pub drop_switch_refused: u64,
}

pub(crate) fn bump(c: &mut u64) {
    *c = c.saturating_add(1);
}

struct UdpFlow {
    guest_mac: [u8; 6],
    guest: SocketAddrV4,
    /// The destination as the guest names it.
    to: SocketAddrV4,
    socket: SocketId,
    last: u64,
}

struct DnsPending {
    guest_mac: [u8; 6],
    guest: SocketAddrV4,
    query: dns::Query,
    lookup: SocketId,
    deadline: u64,
}

/// The output queue and the counters, apart from the flow tables so that both can be borrowed.
#[derive(Default)]
pub(crate) struct Out {
    pub frames: VecDeque<Vec<u8>>,
    pub counters: Counters,
}

impl Out {
    pub(crate) fn push(&mut self, frame: Vec<u8>) {
        if self.frames.len() < limits::OUTPUT_QUEUE {
            self.frames.push_back(frame);
        } else {
            bump(&mut self.counters.drop_output_full);
        }
    }

    fn udp(&mut self, dst_mac: [u8; 6], from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) {
        let datagram = wire::udp(*from.ip(), from.port(), *to.ip(), to.port(), data);
        self.push(wire::ipv4_frame(
            dst_mac,
            GATEWAY_MAC,
            *from.ip(),
            *to.ip(),
            wire::UDP,
            &datagram,
        ));
    }
}

/// The NAT.
pub struct Nat<S: Sockets> {
    config: NatConfig,
    sockets: S,
    out: Out,
    leases: Leases,
    tcp: Vec<Flow>,
    udp: Vec<UdpFlow>,
    dns: Vec<DnsPending>,
    now: u64,
    iss: u32,
    turn: usize,
}

impl<S: Sockets> std::fmt::Debug for Nat<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nat")
            .field("config", &self.config)
            .field("tcp", &self.tcp.len())
            .field("udp", &self.udp.len())
            .finish_non_exhaustive()
    }
}

impl<S: Sockets> Nat<S> {
    /// A NAT with no flows.
    pub fn new(config: NatConfig, sockets: S) -> Self {
        Self {
            config,
            sockets,
            out: Out::default(),
            leases: Leases::default(),
            tcp: Vec::new(),
            udp: Vec::new(),
            dns: Vec::new(),
            now: 0,
            iss: 0,
            turn: 0,
        }
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.out.counters
    }

    /// TCP connections in the table.
    #[must_use]
    pub fn tcp_flows(&self) -> usize {
        self.tcp.len()
    }

    /// UDP flows in the table.
    #[must_use]
    pub fn udp_flows(&self) -> usize {
        self.udp.len()
    }

    /// The socket layer.
    pub fn sockets_mut(&mut self) -> &mut S {
        &mut self.sockets
    }

    /// The next frame for the guest.
    pub fn pop_output(&mut self) -> Option<Vec<u8>> {
        let f = self.out.frames.pop_front()?;
        bump(&mut self.out.counters.tx_frames);
        Some(f)
    }

    /// Counts a frame the switch refused.
    pub(crate) fn switch_refused(&mut self) {
        bump(&mut self.out.counters.drop_switch_refused);
    }

    fn advance(&mut self, now_ms: u64) {
        self.now = self.now.max(now_ms);
    }

    /// Takes one frame from the guest. The caller bounds how many per poll ([`limits::INPUT_FRAMES`]).
    pub fn input(&mut self, frame: &[u8], now_ms: u64) {
        self.advance(now_ms);
        bump(&mut self.out.counters.rx_frames);
        if frame.len() < wire::ETH {
            bump(&mut self.out.counters.drop_malformed);
            return;
        }
        let (dst, src) = (wire::mac(frame, 0), wire::mac(frame, 6));
        if src[0] & 1 != 0 || src == GATEWAY_MAC {
            bump(&mut self.out.counters.drop_bad_source);
            return;
        }
        if dst != GATEWAY_MAC && dst != wire::BROADCAST {
            bump(&mut self.out.counters.drop_not_for_us);
            return;
        }
        let body = &frame[wire::ETH..];
        match wire::be16(frame, 12) {
            wire::ET_ARP => self.arp(src, body),
            wire::ET_IPV4 => match wire::parse_ipv4(body) {
                Ok(ip) => self.ipv4(dst, src, &ip),
                Err(IpError::Malformed) => bump(&mut self.out.counters.drop_malformed),
                Err(IpError::Fragment) => bump(&mut self.out.counters.drop_fragment),
            },
            _ => bump(&mut self.out.counters.drop_ethertype),
        }
    }

    fn arp(&mut self, src: [u8; 6], a: &[u8]) {
        // Ethernet and IPv4 addresses, a request.
        if a.len() < 28 || a[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || wire::mac(a, 8) != src {
            bump(&mut self.out.counters.drop_malformed);
            return;
        }
        let target = wire::ip4(a, 24);
        if target != GATEWAY_IP && target != DNS_IP {
            bump(&mut self.out.counters.drop_not_for_us);
            return;
        }
        let mut f = Vec::with_capacity(42);
        f.extend_from_slice(&src);
        f.extend_from_slice(&GATEWAY_MAC);
        f.extend_from_slice(&wire::ET_ARP.to_be_bytes());
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        f.extend_from_slice(&GATEWAY_MAC);
        f.extend_from_slice(&target.octets());
        f.extend_from_slice(&a[8..18]);
        bump(&mut self.out.counters.arp_replies);
        self.out.push(f);
    }

    fn ipv4(&mut self, dst_mac: [u8; 6], src: [u8; 6], ip: &Ip<'_>) {
        if ip.proto == wire::UDP {
            if let Some((67 | 68, 67, data)) = wire::parse_udp(ip) {
                self.dhcp(src, data);
                return;
            }
        }
        // A source in the guest subnet that is a host address and not one of the NAT's.
        let [a, b, c, d] = ip.src.octets();
        if [a, b, c] != GATEWAY_IP.octets()[..3] || d == 0 || d == 255 {
            bump(&mut self.out.counters.drop_bad_source);
            return;
        }
        if ip.src == GATEWAY_IP || ip.src == DNS_IP {
            bump(&mut self.out.counters.drop_bad_source);
            return;
        }
        if dst_mac != GATEWAY_MAC {
            bump(&mut self.out.counters.drop_not_for_us);
            return;
        }
        match ip.proto {
            wire::ICMP => self.icmp(src, ip),
            wire::UDP => match wire::parse_udp(ip) {
                Some((sp, dp, data)) => {
                    let from = SocketAddrV4::new(ip.src, sp);
                    self.udp(src, from, SocketAddrV4::new(ip.dst, dp), data);
                }
                None => bump(&mut self.out.counters.drop_malformed),
            },
            wire::TCP => match wire::parse_tcp(ip) {
                Some(seg) => self.tcp(src, ip, &seg),
                None => bump(&mut self.out.counters.drop_malformed),
            },
            _ => bump(&mut self.out.counters.drop_protocol),
        }
    }

    fn dhcp(&mut self, src: [u8; 6], data: &[u8]) {
        if let Some(r) = dhcp::serve(&mut self.leases, src, data) {
            bump(&mut self.out.counters.dhcp_replies);
            self.out.udp(
                r.dst_mac,
                SocketAddrV4::new(GATEWAY_IP, 67),
                SocketAddrV4::new(r.dst, 68),
                &r.message,
            );
        } else {
            bump(&mut self.out.counters.drop_dhcp);
        }
    }

    fn icmp(&mut self, src: [u8; 6], ip: &Ip<'_>) {
        let p = ip.payload;
        // Echo request (type 8, RFC 792) to the gateway or the name server.
        if (ip.dst != GATEWAY_IP && ip.dst != DNS_IP)
            || p.len() < 8
            || p.len() > 1480
            || p[0] != 8
            || p[1] != 0
            || wire::checksum(&[p]) != 0
        {
            bump(&mut self.out.counters.drop_icmp);
            return;
        }
        let mut r = p.to_vec();
        r[0] = 0;
        r[2..4].fill(0);
        let sum = wire::checksum(&[&r]);
        r[2..4].copy_from_slice(&sum.to_be_bytes());
        bump(&mut self.out.counters.echo_replies);
        self.out.push(wire::ipv4_frame(
            src,
            GATEWAY_MAC,
            ip.dst,
            ip.src,
            wire::ICMP,
            &r,
        ));
    }

    /// Where a flow to `to` connects on the host, or `None` if refused.
    fn route(&mut self, to: SocketAddrV4) -> Option<SocketAddrV4> {
        if *to.ip() == DNS_IP && to.port() == 53 {
            if let Dns::Forward(server) = self.config.dns {
                return Some(server);
            }
        }
        match self.judge(*to.ip()) {
            Ok(()) if to.port() != 0 => Some(to),
            Ok(()) => {
                bump(&mut self.out.counters.refused_destination);
                None
            }
            Err(r) => {
                bump(&mut self.out.counters.refused_destination);
                if r == Refusal::Private {
                    bump(&mut self.out.counters.refused_private);
                }
                None
            }
        }
    }

    fn judge(&mut self, ip: Ipv4Addr) -> Result<(), Refusal> {
        // The fixed ranges first, so that the host is asked only about addresses that could pass.
        self.config.policy.check(ip, false)?;
        let own = self.sockets.is_host_address(ip);
        self.config.policy.check(ip, own)
    }

    fn udp(&mut self, src: [u8; 6], from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) {
        if *to.ip() == DNS_IP && to.port() == 53 && self.config.dns == Dns::HostResolver {
            self.query(src, from, data);
            return;
        }
        if data.len() > limits::UDP_PAYLOAD {
            bump(&mut self.out.counters.drop_udp_oversize);
            return;
        }
        let at = self.udp.iter().position(|f| f.guest == from && f.to == to);
        let at = if let Some(at) = at {
            at
        } else {
            let Some(host) = self.route(to) else {
                return;
            };
            if self.udp.len() >= limits::UDP_FLOWS {
                bump(&mut self.out.counters.drop_udp_flow_limit);
                return;
            }
            let Some(socket) = self.sockets.udp_open(host) else {
                bump(&mut self.out.counters.drop_udp_send);
                return;
            };
            bump(&mut self.out.counters.udp_flows);
            self.udp.push(UdpFlow {
                guest_mac: src,
                guest: from,
                to,
                socket,
                last: self.now,
            });
            self.udp.len() - 1
        };
        let flow = &mut self.udp[at];
        flow.last = self.now;
        flow.guest_mac = src;
        if self.sockets.udp_send(flow.socket, data) {
            bump(&mut self.out.counters.udp_from_guest);
        } else {
            bump(&mut self.out.counters.drop_udp_send);
        }
    }

    fn query(&mut self, src: [u8; 6], from: SocketAddrV4, data: &[u8]) {
        let server = SocketAddrV4::new(DNS_IP, 53);
        bump(&mut self.out.counters.dns_queries);
        let q = match dns::parse(data) {
            Ok(q) => q,
            Err(Some(reply)) => {
                bump(&mut self.out.counters.dns_replies);
                self.out.udp(src, server, from, &reply);
                return;
            }
            Err(None) => {
                bump(&mut self.out.counters.drop_malformed);
                return;
            }
        };
        // A repeat of a query still being resolved gets the one answer.
        if self
            .dns
            .iter()
            .any(|p| p.guest == from && p.query.id == q.id && p.query.name == q.name)
        {
            return;
        }
        // The name was lowercased by the parser.
        let last = q.name.rsplit_once('.').map(|(_, last)| last);
        let code = if matches!(last, None | Some("local")) {
            Some(dns::NAME_ERROR)
        } else if !q.wants_a() {
            Some(dns::NO_ERROR)
        } else {
            None
        };
        let lookup = if code.is_none() && self.dns.len() < limits::DNS_PENDING {
            self.sockets.resolve(&q.name)
        } else {
            None
        };
        if let Some(lookup) = lookup {
            self.dns.push(DnsPending {
                guest_mac: src,
                guest: from,
                query: q,
                lookup,
                deadline: self.now.saturating_add(limits::DNS_WAIT_MS),
            });
            return;
        }
        let code = code.unwrap_or_else(|| {
            bump(&mut self.out.counters.drop_dns_busy);
            dns::SERVER_FAILURE
        });
        bump(&mut self.out.counters.dns_replies);
        self.out.udp(src, server, from, &dns::reply(&q, code, &[]));
    }

    fn tcp(&mut self, src: [u8; 6], ip: &Ip<'_>, seg: &wire::Segment<'_>) {
        let key = Key {
            guest: SocketAddrV4::new(ip.src, seg.src_port),
            to: SocketAddrV4::new(ip.dst, seg.dst_port),
        };
        let syn_only = seg.flags & (wire::SYN | wire::ACK | wire::RST | wire::FIN) == wire::SYN;
        if let Some(at) = self.tcp.iter().position(|f| f.key == key) {
            // A new connection may reuse the ports of one that is only being remembered.
            if !(syn_only && self.tcp[at].reusable(seg.seq)) {
                if !self.tcp[at].segment(seg, self.now, &mut self.out) {
                    self.drop_tcp(at);
                }
                return;
            }
            self.drop_tcp(at);
        }
        if !syn_only {
            tcp::reset_unknown(src, key, seg, &mut self.out);
            return;
        }
        let Some(host) = self.route(key.to) else {
            tcp::reset_unknown(src, key, seg, &mut self.out);
            return;
        };
        if self.tcp.len() >= limits::TCP_FLOWS {
            if let Some(at) = self.tcp.iter().position(Flow::in_time_wait) {
                self.drop_tcp(at);
            } else {
                bump(&mut self.out.counters.refused_tcp_flow_limit);
                tcp::reset_unknown(src, key, seg, &mut self.out);
                return;
            }
        }
        let Some(socket) = self.sockets.tcp_connect(host) else {
            bump(&mut self.out.counters.refused_tcp_flow_limit);
            tcp::reset_unknown(src, key, seg, &mut self.out);
            return;
        };
        bump(&mut self.out.counters.tcp_connects);
        // The guest is the only peer on this side, so the initial sequence number only has to differ between
        // successive connections.
        self.iss = self
            .iss
            .wrapping_add(0x0001_0000)
            .wrapping_add(u32::try_from(self.now & 0xffff).unwrap_or(0) << 8);
        self.tcp
            .push(Flow::new(key, src, socket, seg, self.iss, self.now));
    }

    fn drop_tcp(&mut self, at: usize) {
        let flow = self.tcp.swap_remove(at);
        self.sockets.close(flow.socket);
    }

    /// Does what is due: reads the host sockets, sends to the guest, retransmits and expires. Bounded work.
    pub fn tick(&mut self, now_ms: u64) {
        self.advance(now_ms);
        let mut budget =
            limits::OUTPUT_PER_TICK.min(limits::OUTPUT_QUEUE.saturating_sub(self.out.frames.len()));
        self.tick_dns(&mut budget);
        self.tick_udp(&mut budget);
        self.tick_tcp(&mut budget);
    }

    fn tick_dns(&mut self, budget: &mut usize) {
        let server = SocketAddrV4::new(DNS_IP, 53);
        let mut i = 0;
        while i < self.dns.len() && *budget > 0 {
            let p = &self.dns[i];
            let (code, found) = match self.sockets.resolve_status(p.lookup) {
                ResolveStatus::Pending if self.now < p.deadline => {
                    i += 1;
                    continue;
                }
                ResolveStatus::Pending | ResolveStatus::Failed => (dns::SERVER_FAILURE, Vec::new()),
                ResolveStatus::Done(found) => (dns::NO_ERROR, found),
            };
            let p = self.dns.swap_remove(i);
            self.sockets.close(p.lookup);
            let mut allowed = Vec::new();
            // The resolver's list is not the guest's, but is bounded all the same.
            for a in found.into_iter().take(64) {
                if allowed.len() < limits::DNS_ANSWERS
                    && !allowed.contains(&a)
                    && self.judge(a).is_ok()
                {
                    allowed.push(a);
                }
            }
            bump(&mut self.out.counters.dns_replies);
            let reply = dns::reply(&p.query, code, &allowed);
            self.out.udp(p.guest_mac, server, p.guest, &reply);
            *budget -= 1;
        }
    }

    fn tick_udp(&mut self, budget: &mut usize) {
        let mut buf = [0u8; 2048];
        let mut i = 0;
        while i < self.udp.len() {
            let f = &mut self.udp[i];
            for _ in 0..limits::UDP_READS_PER_TICK {
                if *budget == 0 {
                    break;
                }
                match self.sockets.udp_recv(f.socket, &mut buf) {
                    ReadStatus::Data(n) if n <= limits::UDP_PAYLOAD => {
                        f.last = self.now;
                        bump(&mut self.out.counters.udp_to_guest);
                        self.out.udp(f.guest_mac, f.to, f.guest, &buf[..n]);
                        *budget -= 1;
                    }
                    ReadStatus::Data(_) => bump(&mut self.out.counters.drop_udp_oversize),
                    _ => break,
                }
            }
            if self.now.saturating_sub(f.last) >= limits::UDP_IDLE_MS {
                let gone = self.udp.swap_remove(i);
                self.sockets.close(gone.socket);
            } else {
                i += 1;
            }
        }
    }

    fn tick_tcp(&mut self, budget: &mut usize) {
        // Start at another flow each time, so that one cannot take the whole budget for good.
        self.turn = self.turn.wrapping_add(1);
        let mut gone = Vec::new();
        let n = self.tcp.len();
        // Segments in flight over all connections, for the shared cap.
        let mut flights = self.tcp.iter().map(Flow::in_flight).sum();
        for k in 0..n {
            let at = (self.turn + k) % n;
            let flow = &mut self.tcp[at];
            if !flow.tick(
                &mut self.sockets,
                self.now,
                &mut self.out,
                budget,
                &mut flights,
            ) {
                gone.push(at);
            }
        }
        gone.sort_unstable_by(|a, b| b.cmp(a));
        for at in gone {
            self.drop_tcp(at);
        }
    }
}
