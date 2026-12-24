//! One TCP connection as the guest sees it: the NAT is the passive end (RFC 9293), the host stream is the other half.

// Segment and buffer lengths are bounded far below 2^32, and sequence differences are read as signed on purpose.
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]

use std::collections::VecDeque;
use std::net::SocketAddrV4;

use crate::limits;
use crate::nat::{GATEWAY_MAC, Out, bump};
use crate::sockets::{ReadStatus, SocketId, Sockets, TcpStatus};
use crate::wire::{self, ACK, FIN, Head, PSH, RST, SYN, Segment};

/// The receive window is offered shifted by this when the guest scales too (RFC 7323 section 2.2).
const SHIFT: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub guest: SocketAddrV4,
    /// The destination as the guest names it.
    pub to: SocketAddrV4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for the host connect; nothing sent to the guest yet.
    Connecting,
    SynReceived,
    /// Established and closing: the two FINs are flags.
    Open,
    TimeWait,
}

fn send(mac: [u8; 6], key: Key, h: Head, options: &[u8], data: &[u8], out: &mut Out) {
    let segment = wire::tcp(*key.to.ip(), *key.guest.ip(), h, options, data);
    out.push(wire::ipv4_frame(
        mac,
        GATEWAY_MAC,
        *key.to.ip(),
        *key.guest.ip(),
        wire::TCP,
        &segment,
    ));
}

/// The reset for a segment that belongs to no connection, or one refused (RFC 9293 section 3.10.7.1).
pub(crate) fn reset_unknown(mac: [u8; 6], key: Key, seg: &Segment<'_>, out: &mut Out) {
    if seg.flags & RST != 0 {
        return;
    }
    let (seq, ack, flags) = if seg.flags & ACK != 0 {
        (seg.ack, 0, RST)
    } else {
        let len = seg.data.len() as u32
            + u32::from(seg.flags & SYN != 0)
            + u32::from(seg.flags & FIN != 0);
        (0, seg.seq.wrapping_add(len), RST | ACK)
    };
    bump(&mut out.counters.tcp_resets_sent);
    let h = Head {
        src_port: key.to.port(),
        dst_port: key.guest.port(),
        seq,
        ack,
        flags,
        window: 0,
    };
    send(mac, key, h, &[], &[], out);
}

/// Whether `a` is after `b` in sequence space.
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

// Independent facts about the two halves, not one state.
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Flow {
    pub key: Key,
    pub socket: SocketId,
    mac: [u8; 6],
    state: State,
    irs: u32,
    rcv_nxt: u32,
    /// Oldest unacknowledged, next to send, and the highest ever sent.
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    guest_window: u32,
    guest_shift: Option<u8>,
    mss: usize,
    /// Host data from `snd_una` on.
    to_guest: VecDeque<u8>,
    to_host: VecDeque<u8>,
    host_eof: bool,
    fin_acked: bool,
    guest_fin: bool,
    write_shut: bool,
    ack_due: bool,
    /// The window last offered to the guest, in bytes.
    offered: usize,
    rto: u64,
    timer: Option<u64>,
    retries: u32,
    duplicates: u32,
    last: u64,
}

impl Flow {
    /// A connection asked for by the SYN `seg`.
    pub(crate) fn new(
        key: Key,
        mac: [u8; 6],
        socket: SocketId,
        seg: &Segment<'_>,
        iss: u32,
        now: u64,
    ) -> Self {
        Self {
            key,
            socket,
            mac,
            state: State::Connecting,
            irs: seg.seq,
            rcv_nxt: seg.seq.wrapping_add(1),
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            guest_window: u32::from(seg.window),
            guest_shift: seg.window_scale,
            // The default when the guest names none is 536 (RFC 9293 section 3.7.1); a tiny value is raised so
            // that it cannot make one byte cost one frame.
            mss: usize::from(seg.mss.unwrap_or(536).clamp(88, limits::MSS)),
            to_guest: VecDeque::new(),
            to_host: VecDeque::new(),
            host_eof: false,
            fin_acked: false,
            guest_fin: false,
            write_shut: false,
            ack_due: false,
            offered: 0,
            rto: limits::RTO_MS,
            timer: None,
            retries: 0,
            duplicates: 0,
            last: now,
        }
    }

    pub(crate) fn in_time_wait(&self) -> bool {
        self.state == State::TimeWait
    }

    /// Whether a SYN with this sequence number replaces this connection.
    pub(crate) fn reusable(&self, seq: u32) -> bool {
        self.state == State::TimeWait && seq != self.irs
    }

    fn room(&self) -> usize {
        limits::TO_HOST_BYTES.saturating_sub(self.to_host.len())
    }

    fn window(&mut self) -> u16 {
        let shift = if self.guest_shift.is_some() { SHIFT } else { 0 };
        let w = u16::try_from(self.room() >> shift).unwrap_or(u16::MAX);
        self.offered = usize::from(w) << shift;
        w
    }

    fn emit(&mut self, seq: u32, flags: u8, data: &[u8], out: &mut Out) {
        let window = self.window();
        let h = Head {
            src_port: self.key.to.port(),
            dst_port: self.key.guest.port(),
            seq,
            ack: self.rcv_nxt,
            flags,
            window,
        };
        self.ack_due = false;
        send(self.mac, self.key, h, &[], data, out);
    }

    fn syn_ack(&mut self, out: &mut Out) {
        let mut options = vec![2, 4];
        options.extend_from_slice(&limits::MSS.to_be_bytes());
        if self.guest_shift.is_some() {
            options.extend_from_slice(&[1, 3, 3, SHIFT]);
        }
        // The window of a SYN segment is never scaled.
        let window = u16::try_from(self.room()).unwrap_or(u16::MAX);
        self.offered = usize::from(window);
        let h = Head {
            src_port: self.key.to.port(),
            dst_port: self.key.guest.port(),
            seq: self.snd_una,
            ack: self.rcv_nxt,
            flags: SYN | ACK,
            window,
        };
        send(self.mac, self.key, h, &options, &[], out);
    }

    fn reset(&mut self, out: &mut Out) {
        bump(&mut out.counters.tcp_resets_sent);
        let flags = if self.state == State::Connecting {
            // Refusing the SYN.
            RST | ACK
        } else {
            RST
        };
        let seq = if self.state == State::Connecting {
            0
        } else {
            self.snd_nxt
        };
        self.emit(seq, flags, &[], out);
    }

    /// A segment from the guest. `false`: forget the connection.
    pub(crate) fn segment(&mut self, seg: &Segment<'_>, now: u64, out: &mut Out) -> bool {
        match self.state {
            State::Connecting => {
                // The guest gave up, or repeats its SYN while the host connects.
                return !(seg.flags & RST != 0 && seg.seq == self.rcv_nxt);
            }
            State::SynReceived if seg.flags & SYN != 0 && seg.seq == self.irs => {
                self.syn_ack(out);
                return true;
            }
            _ => {}
        }
        // RFC 9293 section 3.10.7.4: reset only on an exact sequence number, challenge inside the window.
        if seg.flags & RST != 0 {
            if seg.seq == self.rcv_nxt {
                return false;
            }
            let ahead = seg.seq.wrapping_sub(self.rcv_nxt);
            self.ack_due |= (ahead as usize) < self.offered;
            return true;
        }
        if seg.flags & SYN != 0 {
            self.ack_due = true;
            return self.state != State::SynReceived;
        }
        if seg.flags & ACK == 0 {
            return true;
        }
        if self.state == State::SynReceived {
            if seg.ack != self.snd_una.wrapping_add(1) {
                reset_unknown(self.mac, self.key, seg, out);
                return true;
            }
            self.state = State::Open;
            self.snd_una = seg.ack;
            self.snd_nxt = seg.ack;
            self.snd_max = seg.ack;
            self.timer = None;
            self.retries = 0;
            self.rto = limits::RTO_MS;
            bump(&mut out.counters.tcp_established);
        }
        self.last = now;
        if after(seg.ack, self.snd_max) {
            self.ack_due = true;
            return true;
        }
        self.acknowledged(seg, out);
        self.text(seg, out);
        if self.state == State::Open && self.guest_fin && self.fin_acked {
            self.state = State::TimeWait;
            self.timer = None;
        }
        true
    }

    fn acknowledged(&mut self, seg: &Segment<'_>, out: &mut Out) {
        if after(self.snd_una, seg.ack) {
            return;
        }
        let window = u32::from(seg.window) << self.guest_shift.unwrap_or(0);
        let acked = seg.ack.wrapping_sub(self.snd_una) as usize;
        if window == 0 {
            bump(&mut out.counters.tcp_zero_window_acks);
        }
        if acked == 0 {
            if window == 0 {
                // The guest is alive and full: keep probing.
                self.retries = 0;
            } else if self.snd_nxt != self.snd_una
                && seg.data.is_empty()
                && window == self.guest_window
            {
                self.duplicates += 1;
                bump(&mut out.counters.tcp_duplicate_acks);
                if self.duplicates == 3 {
                    bump(&mut out.counters.tcp_fast_retransmits);
                    self.snd_nxt = self.snd_una;
                }
            }
        } else {
            let data = acked.min(self.to_guest.len());
            self.to_guest.drain(..data);
            if acked > data && self.host_eof {
                self.fin_acked = true;
            }
            self.snd_una = seg.ack;
            if after(self.snd_una, self.snd_nxt) {
                self.snd_nxt = self.snd_una;
            }
            self.timer = None;
            self.retries = 0;
            self.duplicates = 0;
            self.rto = limits::RTO_MS;
        }
        self.guest_window = window;
    }

    /// The data and FIN of a segment, taken in order only.
    fn text(&mut self, seg: &Segment<'_>, out: &mut Out) {
        let fin = seg.flags & FIN != 0;
        if seg.data.is_empty() && !fin {
            // A keep-alive or a probe below the window asks for an acknowledgment.
            self.ack_due |= seg.seq != self.rcv_nxt;
            return;
        }
        self.ack_due = true;
        // Bytes already taken.
        let old = self.rcv_nxt.wrapping_sub(seg.seq) as usize;
        if after(seg.seq, self.rcv_nxt) || old > seg.data.len() || self.guest_fin {
            bump(&mut out.counters.drop_tcp_out_of_order);
            return;
        }
        let fresh = &seg.data[old..];
        let take = fresh.len().min(self.room());
        self.to_host.extend(&fresh[..take]);
        self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
        out.counters.tcp_bytes_from_guest = out
            .counters
            .tcp_bytes_from_guest
            .saturating_add(take as u64);
        if fin && take == fresh.len() {
            self.guest_fin = true;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        }
    }

    /// Host I/O, output and timers. `false`: forget the connection.
    pub(crate) fn tick<S: Sockets>(
        &mut self,
        sockets: &mut S,
        now: u64,
        out: &mut Out,
        budget: &mut usize,
    ) -> bool {
        match self.state {
            State::Connecting => {
                match sockets.tcp_status(self.socket) {
                    TcpStatus::Connected if *budget > 0 => {
                        *budget -= 1;
                        self.state = State::SynReceived;
                        self.syn_ack(out);
                        self.last = now;
                        self.timer = Some(now.saturating_add(self.rto));
                    }
                    // Nothing yet, or no room in this tick to answer.
                    TcpStatus::Pending | TcpStatus::Connected => {}
                    TcpStatus::Failed => {
                        bump(&mut out.counters.tcp_connect_failed);
                        self.reset(out);
                        return false;
                    }
                }
                now.saturating_sub(self.last) < limits::HANDSHAKE_MS
            }
            State::SynReceived => {
                if now.saturating_sub(self.last) >= limits::HANDSHAKE_MS {
                    bump(&mut out.counters.tcp_timeouts);
                    return false;
                }
                if self.timer.is_some_and(|t| now >= t) && *budget > 0 {
                    *budget -= 1;
                    bump(&mut out.counters.tcp_retransmits);
                    self.rto = (self.rto * 2).min(limits::RTO_MAX_MS);
                    self.timer = Some(now.saturating_add(self.rto));
                    self.syn_ack(out);
                }
                true
            }
            State::TimeWait => {
                if !self.flush(sockets) {
                    return false;
                }
                if self.ack_due && *budget > 0 {
                    *budget -= 1;
                    self.emit(self.snd_nxt, ACK, &[], out);
                }
                now.saturating_sub(self.last) < limits::TIME_WAIT_MS
                    || !self.to_host.is_empty()
                        && now.saturating_sub(self.last) < limits::HANDSHAKE_MS
            }
            State::Open => self.tick_open(sockets, now, out, budget),
        }
    }

    /// Writes what the guest sent to the host. `false`: the stream is broken.
    fn flush<S: Sockets>(&mut self, sockets: &mut S) -> bool {
        // A ring buffer has at most two pieces.
        for _ in 0..2 {
            let (head, _) = self.to_host.as_slices();
            if head.is_empty() {
                break;
            }
            match sockets.tcp_write(self.socket, head) {
                Some(n) => {
                    let all = n == head.len();
                    self.to_host.drain(..n.min(head.len()));
                    if !all {
                        break;
                    }
                }
                None => return false,
            }
        }
        if self.guest_fin && self.to_host.is_empty() && !self.write_shut {
            sockets.tcp_shutdown_write(self.socket);
            self.write_shut = true;
        }
        true
    }

    fn fill<S: Sockets>(&mut self, sockets: &mut S, now: u64) -> bool {
        let mut buf = [0u8; 16 * 1024];
        for _ in 0..4 {
            let room = limits::TO_GUEST_BYTES
                .saturating_sub(self.to_guest.len())
                .min(buf.len());
            if self.host_eof || room == 0 {
                break;
            }
            match sockets.tcp_read(self.socket, &mut buf[..room]) {
                ReadStatus::Data(n) if n > 0 => {
                    self.to_guest.extend(&buf[..n.min(room)]);
                    self.last = now;
                }
                ReadStatus::Eof => self.host_eof = true,
                ReadStatus::Error => return false,
                _ => break,
            }
        }
        true
    }

    fn tick_open<S: Sockets>(
        &mut self,
        sockets: &mut S,
        now: u64,
        out: &mut Out,
        budget: &mut usize,
    ) -> bool {
        if now.saturating_sub(self.last) >= limits::TCP_IDLE_MS {
            bump(&mut out.counters.tcp_timeouts);
            self.reset(out);
            return false;
        }
        if !self.flush(sockets) || !self.fill(sockets, now) {
            self.reset(out);
            return false;
        }
        // A window that was nearly closed and has opened is announced.
        if self.offered < self.mss && self.room() >= self.mss {
            self.ack_due = true;
        }

        let mut expired = false;
        if self.timer.is_some_and(|t| now >= t) {
            self.retries += 1;
            if self.retries > limits::RETRIES {
                bump(&mut out.counters.tcp_timeouts);
                self.reset(out);
                return false;
            }
            if self.snd_nxt != self.snd_una {
                bump(&mut out.counters.tcp_retransmits);
                if (self.guest_window as usize) < self.mss {
                    bump(&mut out.counters.tcp_small_window_timeouts);
                }
            }
            self.snd_nxt = self.snd_una;
            self.rto = (self.rto * 2).min(limits::RTO_MAX_MS);
            self.timer = None;
            expired = true;
        }

        while *budget > 0 {
            let offset = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            // Past the data: the FIN is in flight.
            if offset > self.to_guest.len() {
                break;
            }
            let left = self.to_guest.len() - offset;
            let mut window = self.guest_window as usize;
            // A closed window is probed with one byte when the timer runs out.
            if window == 0 && expired {
                window = 1;
            }
            let n = left.min(self.mss).min(window.saturating_sub(offset));
            let fin = self.host_eof && !self.fin_acked && n == left;
            if n == 0 && !fin {
                break;
            }
            let data: Vec<u8> = self.to_guest.range(offset..offset + n).copied().collect();
            let mut flags = ACK;
            if n > 0 && n == left {
                flags |= PSH;
            }
            if fin {
                flags |= FIN;
            }
            let seq = self.snd_nxt;
            self.emit(seq, flags, &data, out);
            *budget -= 1;
            self.snd_nxt = seq.wrapping_add(n as u32 + u32::from(fin));
            if after(self.snd_nxt, self.snd_max) {
                out.counters.tcp_bytes_to_guest =
                    out.counters.tcp_bytes_to_guest.saturating_add(n as u64);
                self.snd_max = self.snd_nxt;
            }
            if fin {
                break;
            }
        }
        let waiting = self.snd_nxt != self.snd_una
            || !self.to_guest.is_empty()
            || (self.host_eof && !self.fin_acked);
        if !waiting {
            self.timer = None;
        } else if self.timer.is_none() {
            self.timer = Some(now.saturating_add(self.rto));
        }
        if self.ack_due && *budget > 0 {
            *budget -= 1;
            self.emit(self.snd_nxt, ACK, &[], out);
        }
        true
    }
}
