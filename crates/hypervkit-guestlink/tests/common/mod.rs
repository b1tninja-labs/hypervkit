//! A scripted guest-side peer and a driver rig. The guest speaks the vsock handshake and credit rules on the
//! other side of `VsockBackend::guest_packet` / `next_packet`; no virtqueue is involved.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use hypervkit_guestlink::{Clock, LinkHandle, PumpReport, Relay, RelayConfig};
use hypervkit_virtio::vsock::{
    HOST_CID, OP_CREDIT_REQUEST, OP_CREDIT_UPDATE, OP_REQUEST, OP_RESPONSE, OP_RST, OP_RW,
    OP_SHUTDOWN, SHUTDOWN_RECEIVE, SHUTDOWN_SEND, TYPE_STREAM, VsockBackend, VsockHdr,
};

pub const GUEST_CID: u64 = 3;
pub const GUEST_BUF: u32 = 65536;
pub const GUEST_CHUNK: usize = 16 * 1024;

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // scripted-guest flags, independent
pub struct GConn {
    pub received: Vec<u8>,
    pub out: VecDeque<u8>,
    pub fwd: u32,
    pub adv_fwd: u32,
    pub tx: u32,
    pub tx_total: u64,
    pub host_buf: u32,
    pub host_fwd: u32,
    pub shutdown_flags: Option<u32>,
    pub closed: bool,
    pub force_update: bool,
    pub half_close_when_drained: bool,
    pub half_closed: bool,
    /// The host's SHUTDOWN carried the send flag: it will send no more.
    pub host_fin: bool,
    /// The guest has sent its own SHUTDOWN with both flags.
    pub closed_by_guest: bool,
    /// Bytes received but not yet counted in `fwd` (see `Guest::hold_credit`).
    pub held: u32,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // scripted-guest flags, independent
pub struct Guest {
    pub listen: HashSet<u32>,
    pub conns: BTreeMap<(u32, u32), GConn>,
    pub echo: bool,
    /// Do not advance the forwarded count: the host sees a guest that never frees its receive buffer.
    pub hold_rx: bool,
    pub greeting: Vec<u8>,
    pub half_close_after_greeting: bool,
    /// On the host's send-only SHUTDOWN, queue everything received so far as the reply.
    pub echo_on_fin: bool,
    /// Once the host has sent FIN and the reply has drained, close with SHUTDOWN (both flags), as a guest
    /// application that saw end of stream and finished would.
    pub close_after_host_fin: bool,
    pub requests_seen: usize,
    /// Never answer a REQUEST (no RESPONSE, no RST).
    pub no_response: bool,
    /// Right after the RESPONSE, send SHUTDOWN with only the receive flag: the guest takes no more bytes.
    pub shutdown_receive_on_open: bool,
    /// Received bytes advance `fwd` only through [`Guest::release`]: a guest that frees its buffer slowly.
    pub hold_credit: bool,
    tx: Vec<(VsockHdr, Vec<u8>)>,
}

impl Guest {
    pub fn listening(port: u32) -> Self {
        let mut g = Self::default();
        g.listen.insert(port);
        g.close_after_host_fin = true;
        g
    }

    fn hdr(&self, key: (u32, u32), op: u16, len: usize, flags: u32) -> VsockHdr {
        let fwd = self.conns.get(&key).map_or(0, |c| c.fwd);
        VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: key.0,
            dst_port: key.1,
            len: u32::try_from(len).unwrap(),
            ty: TYPE_STREAM,
            op,
            flags,
            buf_alloc: GUEST_BUF,
            fwd_cnt: if self.hold_rx { 0 } else { fwd },
        }
    }

    fn on_host(&mut self, h: &VsockHdr, payload: &[u8]) {
        let key = (h.dst_port, h.src_port);
        if h.op == OP_REQUEST {
            self.requests_seen += 1;
            if !self.listen.contains(&h.dst_port) {
                let r = self.hdr(key, OP_RST, 0, 0);
                self.tx.push((r, Vec::new()));
                return;
            }
            let mut c = GConn::default();
            c.out.extend(&self.greeting);
            c.half_close_when_drained = self.half_close_after_greeting;
            self.conns.insert(key, c);
        }
        let Some(c) = self.conns.get_mut(&key) else {
            return;
        };
        c.host_buf = h.buf_alloc;
        c.host_fwd = h.fwd_cnt;
        match h.op {
            OP_REQUEST => {
                if self.no_response {
                    return;
                }
                let r = self.hdr(key, OP_RESPONSE, 0, 0);
                self.tx.push((r, Vec::new()));
                if self.shutdown_receive_on_open {
                    let r = self.hdr(key, OP_SHUTDOWN, 0, SHUTDOWN_RECEIVE);
                    self.tx.push((r, Vec::new()));
                }
            }
            OP_RW => {
                c.received.extend_from_slice(payload);
                let n = u32::try_from(payload.len()).unwrap();
                if self.hold_credit {
                    c.held += n;
                } else {
                    c.fwd = c.fwd.wrapping_add(n);
                }
                if self.echo {
                    c.out.extend(payload);
                }
            }
            OP_SHUTDOWN => {
                c.shutdown_flags = Some(h.flags);
                if h.flags & SHUTDOWN_SEND != 0 {
                    c.host_fin = true;
                    if self.echo_on_fin {
                        let all = c.received.clone();
                        c.out.extend(all);
                    }
                }
                if h.flags & (SHUTDOWN_RECEIVE | SHUTDOWN_SEND)
                    == (SHUTDOWN_RECEIVE | SHUTDOWN_SEND)
                {
                    c.closed = true;
                    let r = self.hdr(key, OP_RST, 0, 0);
                    self.tx.push((r, Vec::new()));
                }
            }
            OP_RST => c.closed = true,
            OP_CREDIT_REQUEST => c.force_update = true,
            _ => {}
        }
    }

    /// Queue an RST for the first connection (a guest-side reset).
    pub fn reset_all(&mut self) {
        let keys: Vec<_> = self.conns.keys().copied().collect();
        for k in keys {
            if !self.conns[&k].closed {
                let r = self.hdr(k, OP_RST, 0, 0);
                self.tx.push((r, Vec::new()));
                self.conns.get_mut(&k).unwrap().closed = true;
            }
        }
    }

    pub fn produce_all(&mut self, data: &[u8]) {
        for c in self.conns.values_mut() {
            c.out.extend(data);
        }
    }

    /// Free up to `n` held bytes of receive buffer (with `hold_credit`); the next step advertises them.
    pub fn release(&mut self, n: u32) {
        for c in self.conns.values_mut() {
            let k = n.min(c.held);
            c.held -= k;
            c.fwd = c.fwd.wrapping_add(k);
        }
    }

    pub fn total_received(&self) -> usize {
        self.conns.values().map(|c| c.received.len()).sum()
    }

    pub fn total_sent(&self) -> u64 {
        self.conns.values().map(|c| c.tx_total).sum()
    }

    /// One pass: take every packet the host has, answer, and send what credit allows. True if anything moved.
    pub fn step(&mut self, be: &mut VsockBackend) -> bool {
        let mut progress = false;
        while let Some((h, p)) = be.next_packet(GUEST_CHUNK) {
            progress = true;
            self.on_host(&h, &p);
        }
        let keys: Vec<_> = self.conns.keys().copied().collect();
        for k in keys {
            let (closed, pending) = {
                let c = &self.conns[&k];
                (c.closed, c.out.len())
            };
            if closed {
                continue;
            }
            loop {
                let c = self.conns.get_mut(&k).unwrap();
                let credit = c.host_buf.saturating_sub(c.tx.wrapping_sub(c.host_fwd));
                let n = (credit as usize).min(c.out.len()).min(GUEST_CHUNK);
                if n == 0 {
                    break;
                }
                let data: Vec<u8> = c.out.drain(..n).collect();
                c.tx = c.tx.wrapping_add(u32::try_from(n).unwrap());
                c.tx_total += n as u64;
                let h = self.hdr(k, OP_RW, n, 0);
                self.tx.push((h, data));
            }
            let c = self.conns.get_mut(&k).unwrap();
            if c.half_close_when_drained && !c.half_closed && c.out.is_empty() {
                c.half_closed = true;
                let h = self.hdr(k, OP_SHUTDOWN, 0, SHUTDOWN_SEND);
                self.tx.push((h, Vec::new()));
            }
            let c = self.conns.get_mut(&k).unwrap();
            if self.close_after_host_fin
                && c.host_fin
                && !c.closed_by_guest
                && !c.closed
                && c.out.is_empty()
            {
                c.closed_by_guest = true;
                let h = self.hdr(k, OP_SHUTDOWN, 0, SHUTDOWN_RECEIVE | SHUTDOWN_SEND);
                self.tx.push((h, Vec::new()));
            }
            let c = self.conns.get_mut(&k).unwrap();
            let fresh = !self.hold_rx && c.fwd != c.adv_fwd;
            if fresh || c.force_update {
                c.adv_fwd = c.fwd;
                c.force_update = false;
                let h = self.hdr(k, OP_CREDIT_UPDATE, 0, 0);
                self.tx.push((h, Vec::new()));
            }
            let _ = pending;
        }
        for (h, p) in std::mem::take(&mut self.tx) {
            progress = true;
            be.guest_packet(&h, &p);
        }
        progress
    }
}

/// Relay, backend and scripted guest, driven from the test thread.
pub struct Rig {
    pub relay: Relay,
    pub be: VsockBackend,
    pub guest: Guest,
    pub link: LinkHandle,
    pub wakes: Arc<AtomicUsize>,
    pub last: PumpReport,
    pub max_pump: Duration,
}

impl Rig {
    pub fn new(cfg: RelayConfig, guest: Guest) -> Self {
        Self::with_clock(cfg, guest, Arc::new(Instant::now))
    }

    /// [`Rig::new`] with the relay's timeouts measured by `clock`.
    pub fn with_clock(cfg: RelayConfig, guest: Guest, clock: Clock) -> Self {
        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();
        let (relay, link) = Relay::with_clock(
            cfg,
            Arc::new(move || {
                w.fetch_add(1, Ordering::SeqCst);
            }),
            clock,
        );
        Self {
            relay,
            be: VsockBackend::new(GUEST_CID).unwrap(),
            guest,
            link,
            wakes,
            last: PumpReport::default(),
            max_pump: Duration::ZERO,
        }
    }

    pub fn pump(&mut self) -> PumpReport {
        let t = Instant::now();
        let r = self.relay.pump(&mut self.be);
        self.max_pump = self.max_pump.max(t.elapsed());
        self.last = r;
        r
    }

    pub fn tick(&mut self) -> bool {
        let a = self.pump();
        let b = self.guest.step(&mut self.be);
        let c = self.pump();
        a.backend_changed || b || c.backend_changed
    }

    /// Tick until `f` is true; `f` is where a test does its client I/O. Panics after 40 seconds.
    pub fn until(&mut self, what: &str, mut f: impl FnMut(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let progress = self.tick();
            if f(self) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out: {what}");
            if !progress {
                sleep(Duration::from_micros(300));
            }
        }
    }

    /// Like [`Rig::until`] but gives up after `limit` and returns whether `f` became true.
    pub fn until_for(&mut self, limit: Duration, mut f: impl FnMut(&mut Self) -> bool) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let progress = self.tick();
            if f(self) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            if !progress {
                sleep(Duration::from_micros(300));
            }
        }
    }

    /// Tick for `n` rounds, sleeping a little each time so socket threads can run.
    pub fn settle(&mut self, n: usize) {
        for _ in 0..n {
            self.tick();
            sleep(Duration::from_millis(1));
        }
    }
}

pub fn client(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    s.set_nonblocking(true).unwrap();
    s
}

/// Write as much of `data[*off..]` as the socket takes now.
pub fn nb_write(s: &mut TcpStream, data: &[u8], off: &mut usize) {
    while *off < data.len() {
        // Small writes: a Windows non-blocking send of a big buffer can be accepted whole, which hides backpressure.
        let end = data.len().min(*off + 16 * 1024);
        match s.write(&data[*off..end]) {
            Ok(n) => *off += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => panic!("client write: {e}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Rd {
    Open,
    /// Orderly end of stream.
    Eof,
    /// A reset or other error.
    Err,
}

/// Read what is there into `out`, up to `limit` more bytes.
pub fn nb_read(s: &mut TcpStream, out: &mut Vec<u8>, limit: usize) -> Rd {
    let mut buf = vec![0u8; 32768];
    let mut taken = 0;
    while taken < limit {
        let want = buf.len().min(limit - taken);
        match s.read(&mut buf[..want]) {
            Ok(0) => return Rd::Eof,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                taken += n;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Rd::Open,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Rd::Err,
        }
    }
    Rd::Open
}

#[allow(clippy::cast_possible_truncation)] // a byte pattern
pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            let i = i as u64;
            ((i ^ (i >> 8) ^ (i >> 16)).wrapping_mul(131) as u8).wrapping_add(seed)
        })
        .collect()
}

pub fn small_cfg() -> RelayConfig {
    RelayConfig {
        conn_buffer: 32 * 1024,
        ..RelayConfig::default()
    }
}
