//! A server-side TCP (RFC 9293) that carries the HTTP server, and nothing more: passive open only, no urgent data,
//! no window scaling, no selective acknowledgment, data received in order only.
//!
//! Sending is go-back-N from the oldest unacknowledged byte, on a timeout or the third duplicate acknowledgment, with a
//! congestion window that starts small, grows by one segment per acknowledgment and drops to one segment on a timeout.
//! Time is the caller's whole seconds.

use std::collections::VecDeque;

use hypervkit_netswitch::PortId;

use super::content::{CheckedPath, ContentSource};
use super::http::{self, MAX_REQUEST, Parsed, Ranged};
use super::{MirrorCounters, bump};

/// Connections held at once, closing ones included. **Chosen.**
pub const MAX_CONNECTIONS: usize = 16;
/// Connections one station (source MAC) may hold. **Chosen.**
pub const MAX_STATION_CONNECTIONS: usize = 8;
/// Largest segment sent and the MSS announced: a 1500-byte MTU less the IPv4 and TCP headers.
pub const MSS: u16 = 1460;
/// MSS assumed when the SYN carries none (RFC 9293 section 3.7.1).
const DEFAULT_MSS: u16 = 536;
/// Smallest MSS honoured, so a guest cannot make the peer send one byte per frame. **Chosen.**
const MIN_MSS: u16 = 64;
/// Response bytes held per connection (sent and unacknowledged, and not yet sent). **Chosen.**
pub const SEND_BUFFER: usize = 16 * 1024;
/// Most segments in flight on one connection: a small emulated receive ring is not to be overrun. **Chosen.**
pub const MAX_CWND: u32 = 8;
const INITIAL_CWND: u32 = 3;
/// First retransmission timeout in seconds. With whole seconds it is between 1 and 2 seconds. **Chosen.**
pub const INITIAL_RTO: u64 = 2;
/// Largest retransmission timeout in seconds. **Chosen.**
pub const MAX_RTO: u64 = 16;
/// Retransmissions of data before the connection is reset. **Chosen.**
pub const MAX_RETRIES: u32 = 6;
/// Retransmissions of a SYN-ACK before the half-open connection is forgotten. **Chosen.**
pub const MAX_SYN_RETRIES: u32 = 3;
/// Seconds without a segment from the client before a connection is reset. **Chosen.**
pub const IDLE_SECS: u64 = 120;
/// Seconds a fully closed connection still answers a repeated FIN. **Chosen.**
pub const LINGER_SECS: u64 = 4;
/// Source reads for one connection in one fill. **Chosen.**
const MAX_READS: usize = 16;
/// Requests taken from one connection's buffer in one fill. **Chosen.**
const MAX_REQUESTS: usize = 8;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// A segment that passed the checksum, parsed.
#[derive(Debug)]
pub(super) struct Segment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    data: &'a [u8],
}

pub(super) fn parse(s: &[u8]) -> Option<Segment<'_>> {
    if s.len() < 20 {
        return None;
    }
    let hdr = usize::from(s[12] >> 4) * 4;
    if hdr < 20 || hdr > s.len() {
        return None;
    }
    let mut mss = None;
    let mut o = &s[20..hdr];
    // Options (RFC 9293 section 3.2): each step consumes at least one byte.
    while let Some(&kind) = o.first() {
        match kind {
            0 => break,
            1 => o = &o[1..],
            _ => {
                let len = usize::from(*o.get(1)?);
                if len < 2 || len > o.len() {
                    return None;
                }
                if kind == 2 && len == 4 {
                    mss = Some(u16::from_be_bytes([o[2], o[3]]));
                }
                o = &o[len..];
            }
        }
    }
    Some(Segment {
        src_port: u16::from_be_bytes([s[0], s[1]]),
        dst_port: u16::from_be_bytes([s[2], s[3]]),
        seq: u32::from_be_bytes([s[4], s[5], s[6], s[7]]),
        ack: u32::from_be_bytes([s[8], s[9], s[10], s[11]]),
        flags: s[13],
        window: u16::from_be_bytes([s[14], s[15]]),
        mss,
        data: &s[hdr..],
    })
}

/// A segment to send, without addresses of the peer and without the checksum.
#[derive(Debug)]
pub(super) struct Out {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    /// Header and data; the checksum field is zero.
    pub bytes: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn segment(
    mac: [u8; 6],
    ip: [u8; 4],
    ports: (u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: &[u8],
) -> Out {
    let syn = flags & SYN != 0;
    let mut b = Vec::with_capacity(24 + data.len());
    b.extend_from_slice(&ports.0.to_be_bytes());
    b.extend_from_slice(&ports.1.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&ack.to_be_bytes());
    b.push(if syn { 0x60 } else { 0x50 });
    b.push(flags);
    b.extend_from_slice(&window.to_be_bytes());
    b.extend_from_slice(&[0; 4]);
    if syn {
        b.extend_from_slice(&[2, 4]);
        b.extend_from_slice(&MSS.to_be_bytes());
    }
    b.extend_from_slice(data);
    Out { mac, ip, bytes: b }
}

/// The difference `a - b` in sequence space, negative when `a` is before `b`.
fn distance(a: u32, b: u32) -> i32 {
    i32::from_ne_bytes(a.wrapping_sub(b).to_ne_bytes())
}

/// `a` is after `b` in sequence space.
fn after(a: u32, b: u32) -> bool {
    distance(a, b) > 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    SynReceived,
    Established,
    /// Both FINs are sent and acknowledged; kept to acknowledge a repeated FIN.
    Linger {
        until: u64,
    },
}

/// Who a segment came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Station {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub source: Option<PortId>,
}

#[derive(Debug)]
struct Body {
    path: CheckedPath,
    offset: u64,
    remaining: u64,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one connection
struct Conn {
    from: Station,
    port: u16,
    server_port: u16,
    state: State,
    iss: u32,
    irs: u32,
    rcv_nxt: u32,
    /// Oldest unacknowledged sequence number; `out[0]` once established.
    snd_una: u32,
    /// Next to send.
    snd_nxt: u32,
    /// Highest sent.
    snd_max: u32,
    snd_wnd: u32,
    mss: u16,
    cwnd: u32,
    input: Vec<u8>,
    out: VecDeque<u8>,
    body: Option<Body>,
    peer_fin: bool,
    /// No further request is taken: the FIN follows the last response byte.
    closing: bool,
    fin_acked: bool,
    need_ack: bool,
    deadline: Option<u64>,
    rto: u64,
    retries: u32,
    dup_acks: u32,
    /// No second fast retransmit before this is acknowledged.
    recover: u32,
    last_seen: u64,
}

impl Conn {
    fn window(&self) -> u16 {
        u16::try_from(MAX_REQUEST.saturating_sub(self.input.len())).unwrap_or(u16::MAX)
    }

    fn emit(&self, seq: u32, flags: u8, data: &[u8]) -> Out {
        segment(
            self.from.mac,
            self.from.ip,
            (self.server_port, self.port),
            seq,
            self.rcv_nxt,
            flags,
            self.window(),
            data,
        )
    }

    /// A segment on an existing connection (RFC 9293 section 3.10.7.4). `false`: forget the connection.
    fn receive(
        &mut self,
        s: &Segment<'_>,
        now: u64,
        c: &mut MirrorCounters,
    ) -> (bool, Option<Out>) {
        if s.flags & RST != 0 {
            if s.seq == self.rcv_nxt {
                bump(&mut c.tcp_resets_received);
                return (false, None);
            }
            // In the window but not exact: a challenge ACK.
            let ahead = s.seq.wrapping_sub(self.rcv_nxt);
            self.need_ack |= ahead < u32::from(self.window());
            return (true, None);
        }
        self.last_seen = now;
        if s.flags & SYN != 0 {
            if self.state == State::SynReceived && s.seq == self.irs {
                self.snd_nxt = self.iss;
            } else {
                self.need_ack = true;
            }
            return (true, None);
        }
        if s.flags & ACK == 0 {
            return (true, None);
        }
        if self.state == State::SynReceived {
            if s.ack != self.iss.wrapping_add(1) {
                let rst = segment(
                    self.from.mac,
                    self.from.ip,
                    (self.server_port, self.port),
                    s.ack,
                    0,
                    RST,
                    0,
                    &[],
                );
                return (true, Some(rst));
            }
            self.state = State::Established;
            self.snd_una = s.ack;
            self.snd_nxt = s.ack;
            self.snd_max = s.ack;
            self.recover = s.ack;
            self.snd_wnd = u32::from(s.window);
            self.deadline = None;
            self.retries = 0;
            self.rto = INITIAL_RTO;
        }
        if after(s.ack, self.snd_max) {
            self.need_ack = true;
            return (true, None);
        }
        self.acknowledged(s, now, c);
        self.data(s, c);
        if self.peer_fin && self.fin_acked && !matches!(self.state, State::Linger { .. }) {
            self.state = State::Linger {
                until: now.saturating_add(LINGER_SECS),
            };
            self.deadline = None;
        }
        (true, None)
    }

    fn acknowledged(&mut self, s: &Segment<'_>, now: u64, c: &mut MirrorCounters) {
        if after(self.snd_una, s.ack) {
            return;
        }
        let window = u32::from(s.window);
        if s.ack == self.snd_una {
            // A client that keeps answering with a closed window is alive: the probes do not count against it.
            if window == 0 {
                self.retries = 0;
            }
            if s.data.is_empty() && window == self.snd_wnd && self.snd_max != self.snd_una {
                self.dup_acks = self.dup_acks.saturating_add(1);
                if self.dup_acks == 3 && !after(self.recover, self.snd_una) {
                    self.recover = self.snd_max;
                    self.snd_nxt = self.snd_una;
                    self.cwnd = (self.cwnd / 2).max(1);
                    bump(&mut c.tcp_retransmits);
                }
            }
        } else {
            let acked = s.ack.wrapping_sub(self.snd_una) as usize;
            let data = acked.min(self.out.len());
            self.out.drain(..data);
            self.fin_acked |= acked > data;
            self.snd_una = s.ack;
            if after(s.ack, self.snd_nxt) {
                self.snd_nxt = s.ack;
            }
            self.cwnd = (self.cwnd + 1).min(MAX_CWND);
            self.dup_acks = 0;
            self.retries = 0;
            self.rto = INITIAL_RTO;
            self.deadline = (self.snd_max != self.snd_una).then(|| now.saturating_add(self.rto));
        }
        // A window that reopens refused the probe byte: send it again with the rest.
        if self.snd_wnd == 0 && window > 0 {
            self.snd_nxt = self.snd_una;
        }
        self.snd_wnd = window;
    }

    fn data(&mut self, s: &Segment<'_>, c: &mut MirrorCounters) {
        let fin = s.flags & FIN != 0;
        if s.data.is_empty() && !fin {
            return;
        }
        self.need_ack = true;
        let old = distance(self.rcv_nxt, s.seq);
        if old < 0 {
            bump(&mut c.drop_tcp_out_of_order);
            return;
        }
        let old = old.unsigned_abs() as usize;
        if old >= s.data.len() + usize::from(fin) || self.peer_fin {
            bump(&mut c.tcp_duplicates);
            return;
        }
        let new = &s.data[old.min(s.data.len())..];
        let take = if self.closing {
            // Nothing more will be read: acknowledge and discard.
            new.len()
        } else {
            let take = new.len().min(MAX_REQUEST - self.input.len());
            self.input.extend_from_slice(&new[..take]);
            take
        };
        self.rcv_nxt = self.rcv_nxt.wrapping_add(u32::try_from(take).unwrap_or(0));
        if fin && take == new.len() {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.peer_fin = true;
        }
    }

    /// Move response bytes into the send buffer: parse the next request once the previous body is in. `false`: the
    /// source failed and the connection is to be reset.
    fn fill(&mut self, source: &mut dyn ContentSource, c: &mut MirrorCounters) -> bool {
        let (mut reads, mut requests) = (0, 0);
        let had = self.input.len();
        while self.out.len() < SEND_BUFFER {
            if let Some(body) = &mut self.body {
                if reads == MAX_READS {
                    break;
                }
                reads += 1;
                let room = SEND_BUFFER - self.out.len();
                let want = usize::try_from(body.remaining).map_or(room, |r| r.min(room));
                let mut chunk = vec![0; want];
                let got = source.read(&body.path, body.offset, &mut chunk).min(want);
                if got == 0 {
                    bump(&mut c.content_read_failures);
                    return false;
                }
                self.out.extend(&chunk[..got]);
                body.offset = body.offset.saturating_add(got as u64);
                body.remaining -= got as u64;
                c.body_bytes = c.body_bytes.saturating_add(got as u64);
                if body.remaining == 0 {
                    self.body = None;
                }
                continue;
            }
            if self.closing || requests == MAX_REQUESTS {
                break;
            }
            match http::parse(&self.input) {
                Parsed::Incomplete => {
                    // A half request followed by FIN is never completed.
                    self.closing |= self.peer_fin;
                    break;
                }
                Parsed::Reject(status) => {
                    bump(&mut c.http_rejected);
                    self.out.extend(http::response(status, 0, None, true));
                    self.closing = true;
                    self.input.clear();
                }
                Parsed::Request(r, used) => {
                    requests += 1;
                    self.input.drain(..used);
                    self.respond(r, source, c);
                }
            }
        }
        // The window reopens: say so.
        self.need_ack |= had >= MAX_REQUEST && self.input.len() < had;
        true
    }

    fn respond(
        &mut self,
        r: http::Request,
        source: &mut dyn ContentSource,
        c: &mut MirrorCounters,
    ) {
        bump(&mut c.http_requests);
        let head = match source.size(&r.path) {
            None => {
                bump(&mut c.http_not_found);
                http::response(404, 0, None, r.close)
            }
            Some(len) => match r
                .range
                .as_deref()
                .map_or(Ranged::Whole, |v| http::ranged(v, len))
            {
                Ranged::Unsatisfiable => {
                    bump(&mut c.http_unsatisfiable);
                    http::response(416, 0, Some(&format!("*/{len}")), r.close)
                }
                Ranged::Whole => {
                    bump(&mut c.http_ok);
                    if !r.head_only && len > 0 {
                        self.body = Some(Body {
                            path: r.path,
                            offset: 0,
                            remaining: len,
                        });
                    }
                    http::response(200, len, None, r.close)
                }
                Ranged::Part(first, last) => {
                    bump(&mut c.http_partial);
                    let part = last - first + 1;
                    self.body = Some(Body {
                        path: r.path,
                        offset: first,
                        remaining: part,
                    });
                    let range = format!("{first}-{last}/{len}");
                    http::response(206, part, Some(&range), r.close)
                }
            },
        };
        self.out.extend(head);
        if r.close {
            self.closing = true;
            self.input.clear();
        }
    }

    /// Run the timer. `false`: give the connection up.
    fn timer(&mut self, now: u64, c: &mut MirrorCounters) -> bool {
        if self.deadline.is_none_or(|d| now < d) {
            return true;
        }
        self.deadline = None;
        self.retries += 1;
        let limit = if self.state == State::SynReceived {
            MAX_SYN_RETRIES
        } else {
            MAX_RETRIES
        };
        if self.retries > limit {
            bump(&mut c.tcp_retries_exhausted);
            return false;
        }
        bump(&mut c.tcp_retransmits);
        self.rto = (self.rto * 2).min(MAX_RTO);
        self.cwnd = 1;
        self.dup_acks = 0;
        self.recover = self.snd_max;
        self.snd_nxt = if self.state == State::SynReceived {
            self.iss
        } else {
            self.snd_una
        };
        true
    }

    /// Put up to `limit - out.len()` segments of this connection on `out`.
    fn output(&mut self, now: u64, out: &mut Vec<Out>, limit: usize) {
        if out.len() >= limit {
            return;
        }
        match self.state {
            State::SynReceived => {
                if self.snd_nxt == self.iss {
                    out.push(self.emit(self.iss, SYN | ACK, &[]));
                    self.snd_nxt = self.iss.wrapping_add(1);
                    self.snd_max = self.snd_nxt;
                    self.deadline = Some(now.saturating_add(self.rto));
                }
                self.need_ack = false;
                return;
            }
            State::Established if !self.fin_acked => self.send_data(now, out, limit),
            _ => {}
        }
        if self.need_ack && out.len() < limit {
            out.push(self.emit(self.snd_max, ACK, &[]));
            self.need_ack = false;
        }
    }

    fn send_data(&mut self, now: u64, out: &mut Vec<Out>, limit: usize) {
        while out.len() < limit {
            let flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            // Past the end: the FIN is already out.
            if flight > self.out.len() {
                break;
            }
            let avail = self.out.len() - flight;
            let mut window = self.snd_wnd.min(self.cwnd * u32::from(self.mss)) as usize;
            // A zero window is probed with one byte once the timer has run.
            if self.snd_wnd == 0 && self.retries > 0 {
                window = 1;
            }
            let n = avail
                .min(usize::from(self.mss))
                .min(window.saturating_sub(flight));
            let fin = self.closing && self.body.is_none() && n == avail;
            if n == 0 && !fin {
                // Nothing may be sent: the persist timer keeps the connection from stalling.
                if avail > 0 && flight == 0 && self.deadline.is_none() {
                    self.deadline = Some(now.saturating_add(self.rto));
                }
                break;
            }
            let data: Vec<u8> = self.out.range(flight..flight + n).copied().collect();
            let mut flags = ACK;
            if n > 0 && n == avail {
                flags |= PSH;
            }
            if fin {
                flags |= FIN;
            }
            out.push(self.emit(self.snd_nxt, flags, &data));
            self.need_ack = false;
            self.snd_nxt = self
                .snd_nxt
                .wrapping_add(u32::try_from(n).unwrap_or(0) + u32::from(fin));
            if after(self.snd_nxt, self.snd_max) {
                self.snd_max = self.snd_nxt;
            }
            if self.deadline.is_none() {
                self.deadline = Some(now.saturating_add(self.rto));
            }
        }
    }
}

/// The connection table.
#[derive(Debug, Default)]
pub(super) struct Table {
    conns: Vec<Conn>,
    opened: u32,
    cursor: usize,
}

impl Table {
    pub(super) fn len(&self) -> usize {
        self.conns.len()
    }

    /// Take one segment addressed to the peer. The return is a reset to send at once; everything else comes from
    /// [`Table::transmit`].
    pub(super) fn receive(
        &mut self,
        from: Station,
        s: &Segment<'_>,
        http_port: u16,
        now: u64,
        c: &mut MirrorCounters,
    ) -> Option<Out> {
        let at = self.conns.iter().position(|x| {
            x.from.ip == from.ip && x.port == s.src_port && x.server_port == s.dst_port
        });
        if let Some(i) = at {
            let x = &mut self.conns[i];
            if x.from.mac != from.mac || x.from.source != from.source {
                bump(&mut c.drop_tcp_other_station);
                return None;
            }
            // A new SYN may reuse the pair of a connection that is only lingering.
            let reused = matches!(x.state, State::Linger { .. })
                && s.flags & (SYN | ACK | RST) == SYN
                && s.seq != x.irs;
            if !reused {
                let (keep, reply) = x.receive(s, now, c);
                if !keep {
                    self.conns.remove(i);
                }
                if reply.is_some() {
                    bump(&mut c.tcp_resets_sent);
                }
                return reply;
            }
            self.conns.remove(i);
        }
        if s.flags & RST != 0 {
            bump(&mut c.drop_tcp_stray);
            return None;
        }
        if s.flags & (SYN | ACK | FIN) == SYN && s.dst_port == http_port {
            self.open(from, s, now, c);
            return None;
        }
        // No such connection (RFC 9293 section 3.10.7.1).
        bump(&mut c.tcp_resets_sent);
        let ports = (s.dst_port, s.src_port);
        Some(if s.flags & ACK != 0 {
            segment(from.mac, from.ip, ports, s.ack, 0, RST, 0, &[])
        } else {
            let len = u32::try_from(s.data.len()).unwrap_or(0)
                + u32::from(s.flags & SYN != 0)
                + u32::from(s.flags & FIN != 0);
            let ack = s.seq.wrapping_add(len);
            segment(from.mac, from.ip, ports, 0, ack, RST | ACK, 0, &[])
        })
    }

    fn open(&mut self, from: Station, s: &Segment<'_>, now: u64, c: &mut MirrorCounters) {
        let station = self.conns.iter().filter(|x| x.from.mac == from.mac).count();
        let station_full = station >= MAX_STATION_CONNECTIONS;
        if station_full || self.conns.len() >= MAX_CONNECTIONS {
            // Make room from what is closing, then from the oldest half-open one.
            let mine = |x: &Conn| !station_full || x.from.mac == from.mac;
            let victim = self
                .conns
                .iter()
                .position(|x| mine(x) && matches!(x.state, State::Linger { .. }))
                .or_else(|| {
                    self.conns
                        .iter()
                        .position(|x| mine(x) && x.state == State::SynReceived)
                });
            let Some(i) = victim else {
                bump(&mut c.drop_tcp_table_full);
                return;
            };
            self.conns.remove(i);
            bump(&mut c.tcp_evicted);
        }
        self.opened = self.opened.wrapping_add(1);
        // Not secret: the only reader is a guest on the in-process switch.
        let low = u32::try_from(now & 0xffff_ffff).unwrap_or(0);
        let iss = low
            .wrapping_mul(250_000)
            .wrapping_add(self.opened.wrapping_mul(0x0001_0007));
        bump(&mut c.tcp_opened);
        self.conns.push(Conn {
            from,
            port: s.src_port,
            server_port: s.dst_port,
            state: State::SynReceived,
            iss,
            irs: s.seq,
            rcv_nxt: s.seq.wrapping_add(1),
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: u32::from(s.window),
            mss: s.mss.unwrap_or(DEFAULT_MSS).clamp(MIN_MSS, MSS),
            cwnd: INITIAL_CWND,
            input: Vec::new(),
            out: VecDeque::new(),
            body: None,
            peer_fin: false,
            closing: false,
            fin_acked: false,
            need_ack: false,
            deadline: None,
            rto: INITIAL_RTO,
            retries: 0,
            dup_acks: 0,
            recover: iss,
            last_seen: now,
        });
    }

    /// The segments due now, at most `limit`: expiry, retransmission, response data and acknowledgments. The first
    /// connection served rotates, so one cannot starve the others.
    pub(super) fn transmit(
        &mut self,
        source: &mut dyn ContentSource,
        now: u64,
        limit: usize,
        c: &mut MirrorCounters,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        let n = self.conns.len();
        if n == 0 {
            return out;
        }
        self.cursor = (self.cursor + 1) % n;
        let mut dead = Vec::new();
        for k in 0..n {
            let i = (self.cursor + k) % n;
            let x = &mut self.conns[i];
            if let State::Linger { until } = x.state {
                if now >= until {
                    dead.push(i);
                    continue;
                }
            }
            if out.len() >= limit {
                continue;
            }
            let idle = now.saturating_sub(x.last_seen) >= IDLE_SECS;
            if idle {
                bump(&mut c.tcp_idle_timeouts);
            }
            let alive =
                !idle && x.timer(now, c) && (x.state != State::Established || x.fill(source, c));
            if !alive {
                if x.state == State::Established {
                    bump(&mut c.tcp_resets_sent);
                    out.push(x.emit(x.snd_max, RST | ACK, &[]));
                }
                dead.push(i);
                continue;
            }
            x.output(now, &mut out, limit);
        }
        dead.sort_unstable();
        for i in dead.into_iter().rev() {
            self.conns.remove(i);
        }
        out
    }
}
