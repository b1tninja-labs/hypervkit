//! The package mirror the peer can be: a DNS responder for names that point at it, and an HTTP/1.1 server over a
//! minimal TCP, serving what the caller's [`ContentSource`] holds. Off until [`Peer::enable_mirror`] is called.
//!
//! Frames of the mirror (UDP port 53 and TCP, addressed to the peer) are counted in [`MirrorCounters`], not in
//! [`PeerCounters`](crate::PeerCounters), so `rx_frames` equals replies plus drops plus
//! [`MirrorCounters::frames`].

mod content;
mod dns;
mod http;
mod tcp;

pub use content::{CheckedPath, ContentSource, MAX_PATH, MAX_SEGMENT, MAX_SEGMENTS};
pub use dns::MAX_DNS_MESSAGE;
pub use http::{MAX_HEADERS, MAX_REQUEST};
pub use tcp::{
    IDLE_SECS, INITIAL_RTO, LINGER_SECS, MAX_CONNECTIONS, MAX_CWND, MAX_RETRIES, MAX_RTO,
    MAX_STATION_CONNECTIONS, MAX_SYN_RETRIES, MSS, SEND_BUFFER,
};

use crate::{PROTO_TCP, Peer};

/// Names the mirror can answer for. **Chosen.**
pub const MAX_NAMES: usize = 16;
/// Mirror frames one [`Peer::poll`] sends. **Chosen** (half a switch pump).
pub const MAX_MIRROR_TX_PER_POLL: usize = 32;

/// Mirror settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorConfig {
    /// Names (no trailing dot, compared without case) whose A record is the peer's address. Every other name gets
    /// NXDOMAIN. At most [`MAX_NAMES`]; empty serves by address only.
    pub names: Vec<String>,
    /// The TCP port of the HTTP server (80 for a Debian mirror).
    pub http_port: u16,
}

/// Why [`Peer::enable_mirror`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorError {
    /// More than [`MAX_NAMES`] names, or one that is not a DNS name.
    BadName,
    /// `http_port` is 0.
    BadPort,
}

/// Saturating counts of everything the mirror took, sent and dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)] // the field names are the documentation; the README table says what each means
pub struct MirrorCounters {
    /// Frames from the port that went to the mirror.
    pub frames: u64,
    pub drop_bad_source: u64,
    pub dns_addresses: u64,
    pub dns_no_data: u64,
    pub dns_nxdomain: u64,
    pub dns_errors: u64,
    pub drop_dns: u64,
    pub drop_tcp_malformed: u64,
    pub drop_tcp_bad_checksum: u64,
    pub drop_tcp_stray: u64,
    pub drop_tcp_other_station: u64,
    pub drop_tcp_table_full: u64,
    pub drop_tcp_out_of_order: u64,
    pub tcp_duplicates: u64,
    pub tcp_opened: u64,
    pub tcp_evicted: u64,
    pub tcp_resets_sent: u64,
    pub tcp_resets_received: u64,
    pub tcp_retransmits: u64,
    pub tcp_retries_exhausted: u64,
    pub tcp_idle_timeouts: u64,
    pub http_requests: u64,
    pub http_ok: u64,
    pub http_partial: u64,
    pub http_not_found: u64,
    pub http_unsatisfiable: u64,
    pub http_rejected: u64,
    pub content_read_failures: u64,
    pub body_bytes: u64,
    /// TCP frames handed to the caller or the port.
    pub tcp_segments_sent: u64,
    /// Polls that stopped at [`MAX_MIRROR_TX_PER_POLL`].
    pub tx_limited: u64,
}

pub(crate) fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// The mirror's state inside a [`Peer`].
pub(crate) struct Mirror {
    cfg: MirrorConfig,
    source: Box<dyn ContentSource>,
    table: tcp::Table,
    pub(crate) counters: MirrorCounters,
}

impl std::fmt::Debug for Mirror {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mirror")
            .field("cfg", &self.cfg)
            .field("table", &self.table)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// Serve a mirror: DNS for `cfg.names`, HTTP on `cfg.http_port` from `source`, and the DNS server option (6) in
    /// the DHCP OFFER and ACK. A second call replaces the first and drops its connections.
    ///
    /// # Errors
    /// [`MirrorError`] when the settings are not usable.
    pub fn enable_mirror(
        &mut self,
        cfg: MirrorConfig,
        source: Box<dyn ContentSource>,
    ) -> Result<(), MirrorError> {
        if cfg.names.len() > MAX_NAMES || !cfg.names.iter().all(|n| dns::name_ok(n)) {
            return Err(MirrorError::BadName);
        }
        if cfg.http_port == 0 {
            return Err(MirrorError::BadPort);
        }
        self.mirror = Some(Mirror {
            cfg,
            source,
            table: tcp::Table::default(),
            counters: MirrorCounters::default(),
        });
        Ok(())
    }

    /// The mirror's counters, or `None` while there is no mirror.
    #[must_use]
    pub fn mirror_counters(&self) -> Option<MirrorCounters> {
        self.mirror.as_ref().map(|m| m.counters)
    }

    /// TCP connections held, closing ones included (at most [`MAX_CONNECTIONS`]).
    #[must_use]
    pub fn mirror_connections(&self) -> usize {
        self.mirror.as_ref().map_or(0, |m| m.table.len())
    }

    /// The mirror's frames that are due at `now`, at most `limit`: connection setup, response data, acknowledgments,
    /// retransmissions and resets. [`Peer::poll`] calls this; a caller of [`Peer::process_frame`] calls it itself.
    pub fn transmit(&mut self, now: u64, limit: usize) -> Vec<Vec<u8>> {
        let now = self.clamp_now(now);
        let Some(mirror) = &mut self.mirror else {
            return Vec::new();
        };
        let out = mirror
            .table
            .transmit(&mut *mirror.source, now, limit, &mut mirror.counters);
        out.into_iter().map(|o| self.tcp_frame(o)).collect()
    }

    fn tcp_frame(&mut self, mut o: tcp::Out) -> Vec<u8> {
        let c = transport_checksum(self.cfg.ip, o.ip, PROTO_TCP, &o.bytes);
        o.bytes[16..18].copy_from_slice(&c.to_be_bytes());
        if let Some(m) = &mut self.mirror {
            bump(&mut m.counters.tcp_segments_sent);
        }
        self.ip_frame(o.mac, o.ip, PROTO_TCP, &o.bytes)
    }

    /// A unicast host of the peer's /24 that is not the peer: there is no router to reach any other.
    fn on_link(&self, ip: [u8; 4]) -> bool {
        ip[..3] == self.cfg.ip[..3] && ip[3] != 0 && ip[3] != 255 && ip != self.cfg.ip
    }

    /// A UDP datagram to port 53 of the peer, checksum already verified. The return is the reply frame.
    pub(crate) fn handle_dns(
        &mut self,
        udp: &[u8],
        src: [u8; 4],
        eth_src: [u8; 6],
    ) -> Option<Vec<u8>> {
        let on_link = self.on_link(src);
        let ip = self.cfg.ip;
        let m = self.mirror.as_mut()?;
        bump(&mut m.counters.frames);
        let port = u16::from_be_bytes([udp[0], udp[1]]);
        if !on_link || port == 0 {
            bump(&mut m.counters.drop_bad_source);
            return None;
        }
        let Some((answer, message)) = dns::respond(&udp[8..], &m.cfg.names, ip) else {
            bump(&mut m.counters.drop_dns);
            return None;
        };
        bump(match answer {
            dns::Answer::Address => &mut m.counters.dns_addresses,
            dns::Answer::NoData => &mut m.counters.dns_no_data,
            dns::Answer::NxDomain => &mut m.counters.dns_nxdomain,
            dns::Answer::Error => &mut m.counters.dns_errors,
        });
        let mut u = Vec::with_capacity(8 + message.len());
        u.extend_from_slice(&53u16.to_be_bytes());
        u.extend_from_slice(&port.to_be_bytes());
        u.extend_from_slice(&u16::try_from(8 + message.len()).ok()?.to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(&message);
        let c = match transport_checksum(ip, src, crate::PROTO_UDP, &u) {
            0 => 0xffff,
            c => c,
        };
        u[6..8].copy_from_slice(&c.to_be_bytes());
        Some(self.ip_frame(eth_src, src, crate::PROTO_UDP, &u))
    }

    /// A TCP segment to the peer. The return is a reset to send at once.
    pub(crate) fn handle_tcp(
        &mut self,
        segment: &[u8],
        src: [u8; 4],
        eth_src: [u8; 6],
        now: u64,
    ) -> Option<Vec<u8>> {
        let on_link = self.on_link(src);
        let checksum = transport_checksum(src, self.cfg.ip, PROTO_TCP, segment);
        let source = self.source;
        let m = self.mirror.as_mut()?;
        bump(&mut m.counters.frames);
        if !on_link {
            bump(&mut m.counters.drop_bad_source);
            return None;
        }
        let Some(s) = tcp::parse(segment) else {
            bump(&mut m.counters.drop_tcp_malformed);
            return None;
        };
        if checksum != 0 {
            bump(&mut m.counters.drop_tcp_bad_checksum);
            return None;
        }
        if s.src_port == 0 {
            bump(&mut m.counters.drop_bad_source);
            return None;
        }
        let from = tcp::Station {
            mac: eth_src,
            ip: src,
            source,
        };
        let reset = m
            .table
            .receive(from, &s, m.cfg.http_port, now, &mut m.counters)?;
        Some(self.tcp_frame(reset))
    }

    /// Whether frames of the mirror are taken at all.
    pub(crate) fn has_mirror(&self) -> bool {
        self.mirror.is_some()
    }
}

/// The TCP and UDP checksum: the pseudo-header of RFC 9293 section 3.1 (RFC 768 has the same) and the segment. Over a
/// segment that holds its checksum the result is zero when it is right.
fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut acc = crate::sum16(&src, 0);
    acc = crate::sum16(&dst, acc);
    acc += u32::from(proto);
    acc += u32::try_from(segment.len()).unwrap_or(0);
    !crate::fold(crate::sum16(segment, acc))
}
