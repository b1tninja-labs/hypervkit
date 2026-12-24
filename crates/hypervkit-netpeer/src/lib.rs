//! A pure protocol peer for the in-process Ethernet switch (milestone M1 of `docs/ethernet-nic-plan.md`).
//!
//! A [`Peer`] is one more port on a [`hypervkit_netswitch::SwitchPort`]. It answers, deterministically and with
//! bounded work per call:
//!
//! * ARP requests for its own IPv4 address (RFC 826),
//! * `ICMPv4` echo requests to its address (RFC 792), checksum verified, reply payload capped,
//! * a minimal `DHCPv4` server (RFC 2131, RFC 2132): DISCOVER to OFFER and REQUEST to ACK or NAK, one pool of at
//!   most 16 addresses in the peer's /24.
//!
//! No sockets, no threads, no clock read, no logging. The caller supplies the time (`now`, in seconds) to
//! [`Peer::poll`]; leases expire against it. Every length the guest controls is checked before use, and every
//! frame is either answered or counted in [`PeerCounters`] under the reason it was dropped.
//!
//! `ICMPv6` and neighbor discovery are not implemented (listed as future in `README.md`).
//!
//! [`Peer::enable_mirror`] (off by default) adds a DNS responder and an HTTP server over a minimal TCP; see
//! [`MirrorConfig`].

mod mirror;

pub use mirror::*;

use hypervkit_netswitch::{HostPort, PortId};

/// Frames taken from the port by one [`Peer::poll`]. **Chosen**, as the plan's "64 per poll" (section 5).
pub const MAX_POLL_FRAMES: usize = 64;
/// Addresses in the DHCP pool (and so entries in the lease table). **Chosen.**
pub const MAX_LEASES: usize = 16;
/// Largest echo payload the peer answers. A larger request is dropped and counted, never truncated. **Chosen**
/// (1500-byte MTU less the IPv4 and ICMP headers).
pub const MAX_ECHO_PAYLOAD: usize = 1472;
/// Seconds an offered, not yet requested, address is held. **Chosen** (RFC 2131 section 4.3.2 says only that
/// the timeout is implementation-specific).
pub const OFFER_HOLD_SECS: u64 = 60;
/// Options walked in one DHCP message; more is malformed. **Chosen.**
pub const MAX_DHCP_OPTIONS: usize = 64;
/// The largest forward step of the caller's clock one call accepts, in seconds (2^32, **chosen**; the same idea as the
/// switch's `MAX_TICK_STEP`). A larger jump is refused, counted in [`PeerCounters::now_jumps_refused`], and the
/// last accepted time is used instead, so one bogus `now` can neither freeze the peer's clock nor expire every
/// lease at once. The clock starts at 0, so the first accepted `now` must be below this bound (epoch seconds are
/// until the year 2106).
pub const MAX_NOW_STEP: u64 = 1 << 32;
/// MAC addresses remembered as having held a lease (**chosen**): a client in this list may be offered an address
/// although half the pool is held by unanswered offers. The oldest entry makes room for a new one.
pub const KNOWN_GOOD_MAX: usize = MAX_LEASES;

const ETH_HDR: usize = 14;
const ARP_LEN: usize = 28;
const BCAST_MAC: [u8; 6] = [0xff; 6];
const BCAST_IP: [u8; 4] = [255; 4];
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const PROTO_ICMP: u8 = 1;
const PROTO_UDP: u8 = 17;
const PROTO_TCP: u8 = 6;
const DNS_PORT: u16 = 53;
const OPT_DNS_SERVER: u8 = 6;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
/// Fixed part of a DHCP message (RFC 2131 figure 1): 236 bytes, then the 4-byte magic cookie.
const DHCP_FIXED: usize = 236;
const DHCP_COOKIE: [u8; 4] = [99, 130, 83, 99];

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_END: u8 = 255;

const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;
const DHCPREQUEST: u8 = 3;
const DHCPACK: u8 = 5;
const DHCPNAK: u8 = 6;

/// The subnet mask the peer hands out and assumes (a /24).
pub const NETMASK: [u8; 4] = [255, 255, 255, 0];

/// DHCP service settings; the pool is `a.b.c.pool_first` onwards in the peer's /24.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpConfig {
    /// Last octet of the first pool address (1..=254).
    pub pool_first: u8,
    /// Number of pool addresses, 1..=[`MAX_LEASES`].
    pub pool_size: u8,
    /// The router option value.
    pub router: [u8; 4],
    /// Lease time in seconds (non-zero).
    pub lease_secs: u32,
}

/// Peer settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    /// The peer's MAC: unicast (group bit clear).
    pub mac: [u8; 6],
    /// The peer's IPv4 address (also the DHCP server identifier); the /24 around it is the network.
    pub ip: [u8; 4],
    /// DHCP service, or none.
    pub dhcp: Option<DhcpConfig>,
}

/// Why a [`PeerConfig`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The MAC has the group bit set.
    MacNotUnicast,
    /// The address is not a usable unicast host address (first octet 0 or 224 and up, last octet 0 or 255).
    IpUnusable,
    /// `pool_size` is 0 or above [`MAX_LEASES`], or `pool_first` is 0.
    PoolSize,
    /// The pool runs past `.254`.
    PoolRange,
    /// The pool contains the peer's own address.
    PoolContainsPeer,
    /// `lease_secs` is zero.
    LeaseZero,
    /// The switch refused to pin the peer's MAC to its port (already pinned to another port, or the port is gone).
    MacPinRefused,
}

/// Drop reasons and replies, per kind. Every frame the peer takes from its port ends in exactly one counter
/// of [`PeerCounters::total_replies`] or [`PeerCounters::total_drops`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)] // the field names are the documentation; the README table says what each means
pub struct PeerCounters {
    pub rx_frames: u64,
    // replies
    pub arp_replies: u64,
    pub echo_replies: u64,
    pub dhcp_offers: u64,
    pub dhcp_acks: u64,
    pub dhcp_naks: u64,
    // drops, link layer
    pub drop_runt: u64,
    pub drop_bad_source: u64,
    /// Ethernet source is the peer's own MAC (a spoof, or a loop).
    pub drop_self_source: u64,
    pub drop_not_for_us: u64,
    pub drop_ethertype: u64,
    // drops, ARP
    pub drop_arp_malformed: u64,
    pub drop_arp_unsupported_op: u64,
    pub drop_arp_not_for_us: u64,
    pub drop_arp_sender_mismatch: u64,
    // drops, IPv4
    pub drop_ip_malformed: u64,
    pub drop_ip_bad_checksum: u64,
    pub drop_ip_fragment: u64,
    pub drop_ip_not_for_us: u64,
    pub drop_ip_bad_source: u64,
    /// IPv4 source is the peer's own address.
    pub drop_ip_self_source: u64,
    pub drop_ip_proto: u64,
    // drops, ICMP
    pub drop_icmp_malformed: u64,
    pub drop_icmp_bad_checksum: u64,
    pub drop_icmp_unsupported: u64,
    /// Echo source is loopback (127/8) or the network or broadcast address of the peer's /24.
    pub drop_icmp_bad_source: u64,
    pub drop_echo_oversize: u64,
    // drops, UDP
    pub drop_udp_malformed: u64,
    pub drop_udp_bad_checksum: u64,
    pub drop_udp_port: u64,
    // drops, DHCP
    pub drop_dhcp_disabled: u64,
    pub drop_dhcp_malformed: u64,
    pub drop_dhcp_relay: u64,
    pub drop_dhcp_chaddr_mismatch: u64,
    pub drop_dhcp_unsupported_type: u64,
    pub drop_dhcp_other_server: u64,
    pub drop_dhcp_unknown_client: u64,
    pub drop_dhcp_pool_exhausted: u64,
    /// A new offer refused because half the pool is already held by unanswered offers.
    pub drop_dhcp_offer_cap: u64,
    /// A NAK withheld by the per-client rate limit.
    pub drop_dhcp_nak_limited: u64,
    /// A new lease refused because its source port already holds its share of the pool (`max(1, pool_size / 4)`
    /// rows, bound or offered). Needs the source port: frames given to [`Peer::process_frame`] without one are
    /// not counted against any source.
    pub drop_dhcp_source_cap: u64,
    // not frames
    /// Polls or frames given a `now` below the last one seen (the last one is used instead).
    pub now_regressions: u64,
    /// Polls or frames given a `now` more than [`MAX_NOW_STEP`] above the last one accepted (the last one is used).
    pub now_jumps_refused: u64,
    /// Replies the switch refused (counted; the peer does not retry).
    pub tx_refused: u64,
    /// Polls that stopped at [`MAX_POLL_FRAMES`] with frames still waiting.
    pub polls_limited: u64,
    /// Leases and offers removed because their time ran out.
    pub leases_expired: u64,
}

impl PeerCounters {
    /// Replies built.
    #[must_use]
    pub fn total_replies(&self) -> u64 {
        self.arp_replies + self.echo_replies + self.dhcp_offers + self.dhcp_acks + self.dhcp_naks
    }

    /// Frames dropped, all reasons.
    #[must_use]
    pub fn total_drops(&self) -> u64 {
        self.drop_runt
            + self.drop_bad_source
            + self.drop_self_source
            + self.drop_not_for_us
            + self.drop_ethertype
            + self.drop_arp_malformed
            + self.drop_arp_unsupported_op
            + self.drop_arp_not_for_us
            + self.drop_arp_sender_mismatch
            + self.drop_ip_malformed
            + self.drop_ip_bad_checksum
            + self.drop_ip_fragment
            + self.drop_ip_not_for_us
            + self.drop_ip_bad_source
            + self.drop_ip_self_source
            + self.drop_ip_proto
            + self.drop_icmp_malformed
            + self.drop_icmp_bad_checksum
            + self.drop_icmp_unsupported
            + self.drop_icmp_bad_source
            + self.drop_echo_oversize
            + self.drop_udp_malformed
            + self.drop_udp_bad_checksum
            + self.drop_udp_port
            + self.drop_dhcp_disabled
            + self.drop_dhcp_malformed
            + self.drop_dhcp_relay
            + self.drop_dhcp_chaddr_mismatch
            + self.drop_dhcp_unsupported_type
            + self.drop_dhcp_other_server
            + self.drop_dhcp_unknown_client
            + self.drop_dhcp_pool_exhausted
            + self.drop_dhcp_offer_cap
            + self.drop_dhcp_nak_limited
            + self.drop_dhcp_source_cap
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drop {
    Runt,
    BadSource,
    SelfSource,
    NotForUs,
    Ethertype,
    ArpMalformed,
    ArpUnsupportedOp,
    ArpNotForUs,
    ArpSenderMismatch,
    IpMalformed,
    IpBadChecksum,
    IpFragment,
    IpNotForUs,
    IpBadSource,
    IpSelfSource,
    IpProto,
    IcmpMalformed,
    IcmpBadChecksum,
    IcmpUnsupported,
    IcmpBadSource,
    EchoOversize,
    UdpMalformed,
    UdpBadChecksum,
    UdpPort,
    DhcpDisabled,
    DhcpMalformed,
    DhcpRelay,
    DhcpChaddrMismatch,
    DhcpUnsupportedType,
    DhcpOtherServer,
    DhcpUnknownClient,
    DhcpPoolExhausted,
    DhcpOfferCap,
    DhcpNakLimited,
    DhcpSourceCap,
}

/// What a frame that was not dropped got.
enum Outcome {
    /// A reply, counted in [`PeerCounters`].
    Reply(Kind, Vec<u8>),
    /// Taken by the mirror, which counts it itself; it may answer at once.
    Mirror(Option<Vec<u8>>),
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Arp,
    Echo,
    Offer,
    Ack,
    Nak,
}

impl PeerCounters {
    fn count_drop(&mut self, d: Drop) {
        let c = match d {
            Drop::Runt => &mut self.drop_runt,
            Drop::BadSource => &mut self.drop_bad_source,
            Drop::SelfSource => &mut self.drop_self_source,
            Drop::NotForUs => &mut self.drop_not_for_us,
            Drop::Ethertype => &mut self.drop_ethertype,
            Drop::ArpMalformed => &mut self.drop_arp_malformed,
            Drop::ArpUnsupportedOp => &mut self.drop_arp_unsupported_op,
            Drop::ArpNotForUs => &mut self.drop_arp_not_for_us,
            Drop::ArpSenderMismatch => &mut self.drop_arp_sender_mismatch,
            Drop::IpMalformed => &mut self.drop_ip_malformed,
            Drop::IpBadChecksum => &mut self.drop_ip_bad_checksum,
            Drop::IpFragment => &mut self.drop_ip_fragment,
            Drop::IpNotForUs => &mut self.drop_ip_not_for_us,
            Drop::IpBadSource => &mut self.drop_ip_bad_source,
            Drop::IpSelfSource => &mut self.drop_ip_self_source,
            Drop::IpProto => &mut self.drop_ip_proto,
            Drop::IcmpMalformed => &mut self.drop_icmp_malformed,
            Drop::IcmpBadChecksum => &mut self.drop_icmp_bad_checksum,
            Drop::IcmpUnsupported => &mut self.drop_icmp_unsupported,
            Drop::IcmpBadSource => &mut self.drop_icmp_bad_source,
            Drop::EchoOversize => &mut self.drop_echo_oversize,
            Drop::UdpMalformed => &mut self.drop_udp_malformed,
            Drop::UdpBadChecksum => &mut self.drop_udp_bad_checksum,
            Drop::UdpPort => &mut self.drop_udp_port,
            Drop::DhcpDisabled => &mut self.drop_dhcp_disabled,
            Drop::DhcpMalformed => &mut self.drop_dhcp_malformed,
            Drop::DhcpRelay => &mut self.drop_dhcp_relay,
            Drop::DhcpChaddrMismatch => &mut self.drop_dhcp_chaddr_mismatch,
            Drop::DhcpUnsupportedType => &mut self.drop_dhcp_unsupported_type,
            Drop::DhcpOtherServer => &mut self.drop_dhcp_other_server,
            Drop::DhcpUnknownClient => &mut self.drop_dhcp_unknown_client,
            Drop::DhcpPoolExhausted => &mut self.drop_dhcp_pool_exhausted,
            Drop::DhcpOfferCap => &mut self.drop_dhcp_offer_cap,
            Drop::DhcpNakLimited => &mut self.drop_dhcp_nak_limited,
            Drop::DhcpSourceCap => &mut self.drop_dhcp_source_cap,
        };
        *c += 1;
    }

    fn count_reply(&mut self, k: Kind) {
        match k {
            Kind::Arp => self.arp_replies += 1,
            Kind::Echo => self.echo_replies += 1,
            Kind::Offer => self.dhcp_offers += 1,
            Kind::Ack => self.dhcp_acks += 1,
            Kind::Nak => self.dhcp_naks += 1,
        }
    }
}

/// What one [`Peer::poll`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollReport {
    /// Frames taken from the port (at most [`MAX_POLL_FRAMES`]).
    pub frames: usize,
    /// Replies the switch accepted.
    pub sent: usize,
}

/// One row of the lease table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseInfo {
    /// The client's hardware address (`chaddr`).
    pub mac: [u8; 6],
    /// The address.
    pub ip: [u8; 4],
    /// `false` while only offered.
    pub bound: bool,
    /// The second (caller's clock) at which the row is gone.
    pub expires: u64,
    /// The switch port the DISCOVER that made the row came in on; `None` for a frame given without one.
    pub source: Option<PortId>,
}

/// Distinct (destination MAC, ethertype, length) keys the not-for-us table keeps (**chosen**); further keys
/// are counted in [`NotForUsTable::other`].
pub const NOT_FOR_US_KEYS: usize = 8;

/// What a frame dropped as not for us looked like: destination MAC, ethertype and total frame length. No
/// payload byte is kept, only these three fixed-format fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotForUsKey {
    /// Ethernet destination.
    pub dst: [u8; 6],
    /// The ethertype field (bytes 12 and 13).
    pub ethertype: u16,
    /// The whole frame's length in bytes.
    pub len: u32,
}

/// A bounded diagnostic table of frames dropped by [`PeerCounters::drop_not_for_us`]: at most
/// [`NOT_FOR_US_KEYS`] distinct keys with a saturating count each, a counter for frames of a further key
/// and a counter for frames too short to carry a key. Its [`Display`](std::fmt::Display) form is made of
/// hex digits, decimal numbers and fixed words only, so guest bytes cannot reach a log as text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotForUsTable {
    keys: Vec<(NotForUsKey, u64)>,
    other: u64,
    short: u64,
}

impl NotForUsTable {
    /// Record one dropped frame.
    pub fn record(&mut self, frame: &[u8]) {
        if frame.len() < ETH_HDR {
            self.short = self.short.saturating_add(1);
            return;
        }
        let key = NotForUsKey {
            dst: mac6(frame, 0),
            ethertype: be16(frame, 12),
            len: u32::try_from(frame.len()).unwrap_or(u32::MAX),
        };
        if let Some((_, n)) = self.keys.iter_mut().find(|(k, _)| *k == key) {
            *n = n.saturating_add(1);
        } else if self.keys.len() < NOT_FOR_US_KEYS {
            self.keys.push((key, 1));
        } else {
            self.other = self.other.saturating_add(1);
        }
    }

    /// The keys seen, oldest first, with their counts.
    #[must_use]
    pub fn keys(&self) -> &[(NotForUsKey, u64)] {
        &self.keys
    }

    /// Frames whose key did not fit in the table.
    #[must_use]
    pub fn other(&self) -> u64 {
        self.other
    }

    /// Frames shorter than an Ethernet header (no key).
    #[must_use]
    pub fn short(&self) -> u64 {
        self.short
    }

    /// True when nothing was recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.other == 0 && self.short == 0
    }
}

impl std::fmt::Display for NotForUsTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (k, n) in &self.keys {
            let d = k.dst;
            write!(
                f,
                "dst {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} type 0x{:04x} len {} x{}; ",
                d[0], d[1], d[2], d[3], d[4], d[5], k.ethertype, k.len, n
            )?;
        }
        write!(f, "other {} short {}", self.other, self.short)
    }
}

/// The protocol peer.
#[derive(Debug)]
pub struct Peer {
    not_for_us: NotForUsTable,
    cfg: PeerConfig,
    port: HostPort,
    ip_id: u16,
    leases: Vec<LeaseInfo>,
    counters: PeerCounters,
    /// The highest `now` seen; a lower one is replaced by it.
    last_now: u64,
    /// Clients a NAK was sent to, with the second it was sent: at most [`NAK_TABLE`] rows, each live for 1 s.
    nak_log: Vec<([u8; 6], u64)>,
    /// The port the frame being handled came in on, if the caller said.
    source: Option<PortId>,
    /// MACs that were bound before, oldest first, at most [`KNOWN_GOOD_MAX`].
    known_good: Vec<[u8; 6]>,
    /// The package mirror, when it was enabled.
    mirror: Option<mirror::Mirror>,
}

/// Clients the NAK rate limiter tracks at once (**chosen**). A new client when the table is full takes the place of the
/// oldest entry, so a flood of chaddr values cannot keep a real client's NAK from being sent; the table (memory) stays
/// bounded, the NAK output is bounded by the replies of one poll ([`MAX_POLL_FRAMES`]) like any other reply.
pub const NAK_TABLE: usize = 16;
/// Seconds between two NAKs to one client (**chosen**).
pub const NAK_INTERVAL_SECS: u64 = 1;

// ---- checksums (RFC 791 section 3.1, RFC 792, RFC 768) ---------------------------------------------------------

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    #[allow(clippy::cast_possible_truncation)]
    {
        acc as u16
    }
}

/// The Internet checksum of `data`: the one's complement of the one's complement sum, an odd tail padded with
/// zero. Over a message that already holds its own checksum the result is zero when the checksum is right.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    !fold(sum16(data, 0))
}

fn udp_checksum(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
    let mut acc = sum16(&src, 0);
    acc = sum16(&dst, acc);
    acc += u32::from(PROTO_UDP);
    #[allow(clippy::cast_possible_truncation)]
    {
        acc += udp.len() as u32;
    }
    acc = sum16(udp, acc);
    !fold(acc)
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn ip4(b: &[u8], o: usize) -> [u8; 4] {
    [b[o], b[o + 1], b[o + 2], b[o + 3]]
}

fn mac6(b: &[u8], o: usize) -> [u8; 6] {
    [b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5]]
}

fn eth_header(dst: [u8; 6], src: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(ETH_HDR + 64);
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v
}

// ---- DHCP message view -----------------------------------------------------------------------------------------

struct DhcpMsg {
    mtype: u8,
    xid: [u8; 4],
    flags: [u8; 2],
    ciaddr: [u8; 4],
    chaddr: [u8; 16],
    requested: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
}

fn parse_dhcp(d: &[u8]) -> Result<DhcpMsg, Drop> {
    // The fixed part and the cookie (RFC 2131 section 2 figure 1, section 3 paragraph 2).
    if d.len() < DHCP_FIXED + 4 {
        return Err(Drop::DhcpMalformed);
    }
    // op 1 = BOOTREQUEST, htype 1 = Ethernet, hlen 6.
    if d[0] != 1 || d[1] != 1 || d[2] != 6 || d[DHCP_FIXED..DHCP_FIXED + 4] != DHCP_COOKIE {
        return Err(Drop::DhcpMalformed);
    }
    if ip4(d, 24) != [0; 4] {
        return Err(Drop::DhcpRelay);
    }
    let mut chaddr = [0u8; 16];
    chaddr.copy_from_slice(&d[28..44]);
    let mut m = DhcpMsg {
        mtype: 0,
        xid: ip4(d, 4),
        flags: [d[10], d[11]],
        ciaddr: ip4(d, 12),
        chaddr,
        requested: None,
        server_id: None,
    };
    // Option walk (RFC 2132 section 2): tag 0 and 255 are one octet, every other option is tag, length, data.
    // `i` only moves forward and every read is checked against `d.len()`.
    let mut i = DHCP_FIXED + 4;
    let mut seen = 0usize;
    let mut ended = false;
    while i < d.len() {
        let tag = d[i];
        if tag == OPT_PAD {
            i += 1;
            continue;
        }
        if tag == OPT_END {
            ended = true;
            break;
        }
        seen += 1;
        if seen > MAX_DHCP_OPTIONS || i + 1 >= d.len() {
            return Err(Drop::DhcpMalformed);
        }
        let len = usize::from(d[i + 1]);
        let start = i + 2;
        let end = start + len;
        if end > d.len() {
            return Err(Drop::DhcpMalformed);
        }
        let data = &d[start..end];
        match tag {
            OPT_MESSAGE_TYPE => {
                if len != 1 {
                    return Err(Drop::DhcpMalformed);
                }
                m.mtype = data[0];
            }
            OPT_REQUESTED_IP => {
                if len != 4 {
                    return Err(Drop::DhcpMalformed);
                }
                m.requested = Some(ip4(data, 0));
            }
            OPT_SERVER_ID => {
                if len != 4 {
                    return Err(Drop::DhcpMalformed);
                }
                m.server_id = Some(ip4(data, 0));
            }
            _ => {}
        }
        i = end;
    }
    if !ended || m.mtype == 0 {
        return Err(Drop::DhcpMalformed);
    }
    Ok(m)
}

impl Peer {
    /// A peer on `port` with `cfg`.
    ///
    /// # Errors
    /// [`ConfigError`] when the settings are not usable.
    pub fn new(cfg: PeerConfig, port: HostPort) -> Result<Self, ConfigError> {
        if cfg.mac[0] & 1 != 0 {
            return Err(ConfigError::MacNotUnicast);
        }
        if cfg.ip[0] == 0 || cfg.ip[0] >= 224 || cfg.ip[3] == 0 || cfg.ip[3] == 255 {
            return Err(ConfigError::IpUnusable);
        }
        if let Some(d) = &cfg.dhcp {
            if d.pool_first == 0 || d.pool_size == 0 || usize::from(d.pool_size) > MAX_LEASES {
                return Err(ConfigError::PoolSize);
            }
            let last = u16::from(d.pool_first) + u16::from(d.pool_size) - 1;
            if last > 254 {
                return Err(ConfigError::PoolRange);
            }
            if (u16::from(d.pool_first)..=last).contains(&u16::from(cfg.ip[3])) {
                return Err(ConfigError::PoolContainsPeer);
            }
            if d.lease_secs == 0 {
                return Err(ConfigError::LeaseZero);
            }
        }
        // The peer's address is static: a guest on another port must not be able to take it over by sending frames
        // with it as the source (the switch would otherwise learn it onto the guest's port).
        port.pin_mac(cfg.mac)
            .map_err(|_| ConfigError::MacPinRefused)?;
        Ok(Self {
            cfg,
            port,
            ip_id: 0,
            leases: Vec::new(),
            counters: PeerCounters::default(),
            last_now: 0,
            nak_log: Vec::new(),
            source: None,
            known_good: Vec::new(),
            not_for_us: NotForUsTable::default(),
            mirror: None,
        })
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> PeerCounters {
        self.counters
    }

    /// The bounded table of frames dropped as not for us (destination MAC, ethertype, length; no payload).
    #[must_use]
    pub fn not_for_us(&self) -> &NotForUsTable {
        &self.not_for_us
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &PeerConfig {
        &self.cfg
    }

    /// The lease table (offers and bindings), at most [`MAX_LEASES`] rows.
    #[must_use]
    pub fn leases(&self) -> &[LeaseInfo] {
        &self.leases
    }

    /// Take at most [`MAX_POLL_FRAMES`] frames from the port, answer them, and put the replies on the port's
    /// ingress queue (the switch forwards them at its next pump). `now` is the caller's clock in seconds and
    /// must not go backwards: a lower value is replaced by the highest one seen and counted in
    /// [`PeerCounters::now_regressions`], so expiry cannot be rewound; a forward step above [`MAX_NOW_STEP`] is
    /// refused the same way ([`PeerCounters::now_jumps_refused`]). Within those bounds the caller's clock is
    /// trusted. Each frame is handled with the switch port it came in on, so the DHCP source budget applies.
    pub fn poll(&mut self, now: u64) -> PollReport {
        let now = self.clamp_now(now);
        self.expire(now);
        let mut rep = PollReport::default();
        while rep.frames < MAX_POLL_FRAMES {
            let Some((f, from)) = self.port.port().take_with_source() else {
                break;
            };
            rep.frames += 1;
            if let Some(r) = self.process_frame_from(&f, now, Some(from)) {
                if self.port.port().send(&r).is_ok() {
                    rep.sent += 1;
                } else {
                    self.counters.tx_refused += 1;
                }
            }
        }
        if rep.frames == MAX_POLL_FRAMES && self.port.port().pending() > 0 {
            self.counters.polls_limited += 1;
        }
        let due = self.transmit(now, MAX_MIRROR_TX_PER_POLL);
        if due.len() == MAX_MIRROR_TX_PER_POLL {
            if let Some(m) = &mut self.mirror {
                mirror::bump(&mut m.counters.tx_limited);
            }
        }
        for f in due {
            if self.port.port().send(&f).is_ok() {
                rep.sent += 1;
            } else {
                self.counters.tx_refused += 1;
            }
        }
        rep
    }

    /// Answer one frame without touching the port: the reply frame, or `None` (counted as a drop or, for a
    /// silent DHCP outcome, under its reason). The frame has no known source port, so the DHCP per-source budget
    /// does not apply to it: the caller vouches for it, and so for `now` (within [`MAX_NOW_STEP`] of the last).
    /// [`Peer::poll`] uses [`Peer::process_frame_from`].
    pub fn process_frame(&mut self, frame: &[u8], now: u64) -> Option<Vec<u8>> {
        self.process_frame_from(frame, now, None)
    }

    /// [`Peer::process_frame`] for a frame that came in on switch port `source`: a new DHCP lease is refused when
    /// that port already holds `max(1, pool_size / 4)` rows (bound or offered; `drop_dhcp_source_cap`).
    pub fn process_frame_from(
        &mut self,
        frame: &[u8],
        now: u64,
        source: Option<PortId>,
    ) -> Option<Vec<u8>> {
        let now = self.clamp_now(now);
        self.counters.rx_frames += 1;
        self.expire(now);
        self.source = source;
        let handled = self.handle(frame, now);
        self.source = None;
        match handled {
            Ok(Outcome::Reply(k, r)) => {
                self.counters.count_reply(k);
                Some(r)
            }
            Ok(Outcome::Mirror(r)) => r,
            Err(d) => {
                self.counters.count_drop(d);
                None
            }
        }
    }

    fn clamp_now(&mut self, now: u64) -> u64 {
        if now < self.last_now {
            self.counters.now_regressions += 1;
            self.last_now
        } else if now - self.last_now > MAX_NOW_STEP {
            self.counters.now_jumps_refused += 1;
            self.last_now
        } else {
            self.last_now = now;
            now
        }
    }

    fn expire(&mut self, now: u64) {
        let before = self.leases.len();
        self.leases.retain(|l| now < l.expires);
        self.counters.leases_expired += (before - self.leases.len()) as u64;
    }

    fn handle(&mut self, f: &[u8], now: u64) -> Result<Outcome, Drop> {
        if f.len() < ETH_HDR {
            return Err(Drop::Runt);
        }
        let dst = mac6(f, 0);
        let src = mac6(f, 6);
        if src[0] & 1 != 0 {
            return Err(Drop::BadSource);
        }
        if src == self.cfg.mac {
            return Err(Drop::SelfSource);
        }
        if dst != self.cfg.mac && dst != BCAST_MAC {
            self.not_for_us.record(f);
            return Err(Drop::NotForUs);
        }
        match be16(f, 12) {
            ETHERTYPE_ARP => self
                .handle_arp(&f[ETH_HDR..], src)
                .map(|(k, r)| Outcome::Reply(k, r)),
            ETHERTYPE_IPV4 => self.handle_ipv4(&f[ETH_HDR..], src, now),
            _ => Err(Drop::Ethertype),
        }
    }

    // ---- ARP (RFC 826) -------------------------------------------------------------------------------------

    fn handle_arp(&self, a: &[u8], eth_src: [u8; 6]) -> Result<(Kind, Vec<u8>), Drop> {
        if a.len() < ARP_LEN {
            return Err(Drop::ArpMalformed);
        }
        // ar$hrd = 1 (Ethernet), ar$pro = IPv4, ar$hln = 6, ar$pln = 4.
        if be16(a, 0) != 1 || be16(a, 2) != ETHERTYPE_IPV4 || a[4] != 6 || a[5] != 4 {
            return Err(Drop::ArpMalformed);
        }
        if be16(a, 6) != 1 {
            return Err(Drop::ArpUnsupportedOp);
        }
        let sha = mac6(a, 8);
        let spa = ip4(a, 14);
        let tpa = ip4(a, 24);
        if tpa != self.cfg.ip {
            return Err(Drop::ArpNotForUs);
        }
        if sha != eth_src {
            return Err(Drop::ArpSenderMismatch);
        }
        let mut r = eth_header(sha, self.cfg.mac, ETHERTYPE_ARP);
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        r.extend_from_slice(&[6, 4]);
        r.extend_from_slice(&2u16.to_be_bytes());
        r.extend_from_slice(&self.cfg.mac);
        r.extend_from_slice(&self.cfg.ip);
        r.extend_from_slice(&sha);
        r.extend_from_slice(&spa);
        Ok((Kind::Arp, r))
    }

    // ---- IPv4 (RFC 791) ------------------------------------------------------------------------------------

    fn handle_ipv4(&mut self, b: &[u8], eth_src: [u8; 6], now: u64) -> Result<Outcome, Drop> {
        if b.len() < 20 || b[0] >> 4 != 4 {
            return Err(Drop::IpMalformed);
        }
        let ihl = usize::from(b[0] & 15) * 4;
        if ihl < 20 || ihl > b.len() {
            return Err(Drop::IpMalformed);
        }
        let total = usize::from(be16(b, 2));
        if total < ihl || total > b.len() {
            return Err(Drop::IpMalformed);
        }
        if checksum(&b[..ihl]) != 0 {
            return Err(Drop::IpBadChecksum);
        }
        // More Fragments set, or a non-zero fragment offset: reassembly is not done.
        if be16(b, 6) & 0x3fff != 0 {
            return Err(Drop::IpFragment);
        }
        let src = ip4(b, 12);
        let dst = ip4(b, 16);
        if src == self.cfg.ip {
            return Err(Drop::IpSelfSource);
        }
        let payload = &b[ihl..total];
        match b[9] {
            PROTO_ICMP => {
                if dst != self.cfg.ip {
                    return Err(Drop::IpNotForUs);
                }
                if src == [0; 4] || src == BCAST_IP || src[0] >= 224 {
                    return Err(Drop::IpBadSource);
                }
                // Loopback, and the network and broadcast addresses of the peer's /24, are no echo source: the
                // reply would be sent to an address that names no host.
                if src[0] == 127 || (src[..3] == self.cfg.ip[..3] && (src[3] == 0 || src[3] == 255))
                {
                    return Err(Drop::IcmpBadSource);
                }
                self.handle_icmp(payload, src, eth_src)
                    .map(|(k, r)| Outcome::Reply(k, r))
            }
            PROTO_TCP if self.has_mirror() => {
                if dst != self.cfg.ip {
                    return Err(Drop::IpNotForUs);
                }
                Ok(Outcome::Mirror(self.handle_tcp(payload, src, eth_src, now)))
            }
            PROTO_UDP => {
                if dst != self.cfg.ip && dst != BCAST_IP {
                    return Err(Drop::IpNotForUs);
                }
                self.handle_udp(payload, src, dst, eth_src, now)
            }
            _ => Err(Drop::IpProto),
        }
    }

    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    /// A complete Ethernet frame carrying `payload` in an IPv4 datagram from the peer.
    fn ip_frame(
        &mut self,
        eth_dst: [u8; 6],
        ip_dst: [u8; 4],
        proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut r = eth_header(eth_dst, self.cfg.mac, ETHERTYPE_IPV4);
        let h = r.len();
        r.push(0x45);
        r.push(0);
        #[allow(clippy::cast_possible_truncation)]
        r.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        r.extend_from_slice(&self.next_id().to_be_bytes());
        r.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, no fragment
        r.push(64);
        r.push(proto);
        r.extend_from_slice(&[0, 0]);
        r.extend_from_slice(&self.cfg.ip);
        r.extend_from_slice(&ip_dst);
        let c = checksum(&r[h..h + 20]);
        r[h + 10..h + 12].copy_from_slice(&c.to_be_bytes());
        r.extend_from_slice(payload);
        r
    }

    // ---- ICMP echo (RFC 792) -------------------------------------------------------------------------------

    fn handle_icmp(
        &mut self,
        m: &[u8],
        src: [u8; 4],
        eth_src: [u8; 6],
    ) -> Result<(Kind, Vec<u8>), Drop> {
        if m.len() < 8 {
            return Err(Drop::IcmpMalformed);
        }
        if checksum(m) != 0 {
            return Err(Drop::IcmpBadChecksum);
        }
        if m[0] != 8 || m[1] != 0 {
            return Err(Drop::IcmpUnsupported);
        }
        if m.len() - 8 > MAX_ECHO_PAYLOAD {
            return Err(Drop::EchoOversize);
        }
        let mut icmp = m.to_vec();
        icmp[0] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        let c = checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        Ok((Kind::Echo, self.ip_frame(eth_src, src, PROTO_ICMP, &icmp)))
    }

    // ---- UDP (RFC 768) and DHCP ----------------------------------------------------------------------------

    fn handle_udp(
        &mut self,
        p: &[u8],
        src: [u8; 4],
        dst: [u8; 4],
        eth_src: [u8; 6],
        now: u64,
    ) -> Result<Outcome, Drop> {
        if p.len() < 8 {
            return Err(Drop::UdpMalformed);
        }
        let ulen = usize::from(be16(p, 4));
        if ulen < 8 || ulen > p.len() {
            return Err(Drop::UdpMalformed);
        }
        let udp = &p[..ulen];
        // A zero checksum field means the sender computed none (RFC 768); anything else is verified.
        if be16(udp, 6) != 0 && udp_checksum(src, dst, udp) != 0 {
            return Err(Drop::UdpBadChecksum);
        }
        if be16(udp, 2) == DNS_PORT && dst == self.cfg.ip && self.has_mirror() {
            return Ok(Outcome::Mirror(self.handle_dns(udp, src, eth_src)));
        }
        if be16(udp, 2) != DHCP_SERVER_PORT {
            return Err(Drop::UdpPort);
        }
        self.handle_dhcp(&udp[8..], eth_src, now)
            .map(|(k, r)| Outcome::Reply(k, r))
    }

    fn pool(&self) -> Option<&DhcpConfig> {
        self.cfg.dhcp.as_ref()
    }

    fn in_pool(&self, ip: [u8; 4]) -> bool {
        let Some(d) = self.pool() else { return false };
        ip[..3] == self.cfg.ip[..3]
            && u16::from(ip[3]) >= u16::from(d.pool_first)
            && u16::from(ip[3]) < u16::from(d.pool_first) + u16::from(d.pool_size)
    }

    fn handle_dhcp(
        &mut self,
        d: &[u8],
        eth_src: [u8; 6],
        now: u64,
    ) -> Result<(Kind, Vec<u8>), Drop> {
        let Some(cfg) = self.cfg.dhcp.clone() else {
            return Err(Drop::DhcpDisabled);
        };
        let mut m = parse_dhcp(d)?;
        // RFC 2131 section 4.3.2 (SELECTING: 'ciaddr' MUST be zero) and, unconfirmed, table 5 (DISCOVER: 0): the
        // client has no address yet, so a guest-supplied 'ciaddr' is not an address to answer to. The reply goes
        // to 'yiaddr' (or the broadcast address), never to a value the guest chose.
        if m.mtype == DHCPDISCOVER || (m.mtype == DHCPREQUEST && m.server_id.is_some()) {
            m.ciaddr = [0; 4];
        }
        let mac = mac6(&m.chaddr, 0);
        if mac != eth_src {
            return Err(Drop::DhcpChaddrMismatch);
        }
        match m.mtype {
            DHCPDISCOVER => {
                // RFC 2131 section 4.3.1: the client's current address, else the one it asked for if free,
                // else a new one from the pool.
                let existing = self.leases.iter().position(|l| l.mac == mac);
                let ip = if let Some(i) = existing {
                    self.leases[i].ip
                } else {
                    // A port holds at most a quarter of the pool, bound or offered, so one guest cannot bind every
                    // address by finishing the exchange with many chaddr values.
                    if let Some(src) = self.source {
                        let share = (usize::from(cfg.pool_size) / 4).max(1);
                        if self.leases.iter().filter(|l| l.source == Some(src)).count() >= share {
                            return Err(Drop::DhcpSourceCap);
                        }
                    }
                    let want = m
                        .requested
                        .filter(|r| self.in_pool(*r) && !self.leases.iter().any(|l| l.ip == *r));
                    let pick = want.or_else(|| {
                        (cfg.pool_first..=cfg.pool_first + (cfg.pool_size - 1))
                            .map(|o| [self.cfg.ip[0], self.cfg.ip[1], self.cfg.ip[2], o])
                            .find(|c| !self.leases.iter().any(|l| l.ip == *c))
                    });
                    let Some(ip) = pick else {
                        return Err(Drop::DhcpPoolExhausted);
                    };
                    // Unanswered offers may hold at most half the pool, so one client cycling chaddr values
                    // cannot pin every address. A repeat DISCOVER from a client that already has a row does not
                    // refresh its hold: the offer ends `OFFER_HOLD_SECS` after it was first made. A client that
                    // held a lease before is exempt from this cap (not from the per-source one).
                    let unbound = self.leases.iter().filter(|l| !l.bound).count();
                    if unbound >= (usize::from(cfg.pool_size) / 2).max(1)
                        && !self.known_good.contains(&mac)
                    {
                        return Err(Drop::DhcpOfferCap);
                    }
                    self.leases.push(LeaseInfo {
                        mac,
                        ip,
                        bound: false,
                        expires: now.saturating_add(OFFER_HOLD_SECS),
                        source: self.source,
                    });
                    ip
                };
                Ok((Kind::Offer, self.dhcp_reply(&m, mac, DHCPOFFER, ip, &cfg)))
            }
            DHCPREQUEST => {
                let entry = self.leases.iter().position(|l| l.mac == mac);
                if let Some(sid) = m.server_id {
                    // SELECTING (RFC 2131 section 4.3.2): the client answers one server's offer.
                    if sid != self.cfg.ip {
                        // Another server was chosen: release our offer (servers may reuse offered addresses).
                        if let Some(i) = entry {
                            if !self.leases[i].bound {
                                self.leases.remove(i);
                            }
                        }
                        return Err(Drop::DhcpOtherServer);
                    }
                    let want = m.requested.unwrap_or([0; 4]);
                    return match entry {
                        Some(i) if self.leases[i].ip == want => {
                            self.bind(i, now, &cfg);
                            Ok((Kind::Ack, self.dhcp_reply(&m, mac, DHCPACK, want, &cfg)))
                        }
                        _ => self.nak(&m, mac, now, &cfg),
                    };
                }
                // INIT-REBOOT, RENEWING, REBINDING: no server identifier.
                let addr = if m.ciaddr == [0; 4] {
                    match m.requested {
                        Some(r) => r,
                        None => return Err(Drop::DhcpMalformed),
                    }
                } else {
                    m.ciaddr
                };
                match entry {
                    // No record of the client: stay silent (RFC 2131 section 4.3.2, INIT-REBOOT).
                    None => Err(Drop::DhcpUnknownClient),
                    Some(i) if self.leases[i].ip == addr => {
                        self.bind(i, now, &cfg);
                        Ok((Kind::Ack, self.dhcp_reply(&m, mac, DHCPACK, addr, &cfg)))
                    }
                    Some(_) => self.nak(&m, mac, now, &cfg),
                }
            }
            _ => Err(Drop::DhcpUnsupportedType),
        }
    }

    fn bind(&mut self, i: usize, now: u64, cfg: &DhcpConfig) {
        let l = &mut self.leases[i];
        l.bound = true;
        l.expires = now.saturating_add(u64::from(cfg.lease_secs));
        let mac = l.mac;
        if !self.known_good.contains(&mac) {
            if self.known_good.len() >= KNOWN_GOOD_MAX {
                self.known_good.remove(0);
            }
            self.known_good.push(mac);
        }
    }

    /// A NAK to `mac`, at most one per [`NAK_INTERVAL_SECS`] per client and [`NAK_TABLE`] clients at once, so a
    /// guest cannot make the peer broadcast without bound. A NAK is built only for a client the peer knows or for a
    /// REQUEST that names the peer as server (both callers).
    fn nak(
        &mut self,
        m: &DhcpMsg,
        mac: [u8; 6],
        now: u64,
        cfg: &DhcpConfig,
    ) -> Result<(Kind, Vec<u8>), Drop> {
        self.nak_log
            .retain(|(_, at)| now < at.saturating_add(NAK_INTERVAL_SECS));
        if self.nak_log.iter().any(|(m2, _)| *m2 == mac) {
            return Err(Drop::DhcpNakLimited);
        }
        if self.nak_log.len() >= NAK_TABLE {
            // The rows are in time order: the first is the oldest.
            self.nak_log.remove(0);
        }
        self.nak_log.push((mac, now));
        Ok((Kind::Nak, self.dhcp_reply(m, mac, DHCPNAK, [0; 4], cfg)))
    }

    /// OFFER, ACK or NAK: the fields of RFC 2131 table 3, options in the order type, server identifier, lease
    /// time, subnet mask, router (RFC 2132 section 3.3 wants the mask before the router), end.
    fn dhcp_reply(
        &mut self,
        m: &DhcpMsg,
        mac: [u8; 6],
        mtype: u8,
        yiaddr: [u8; 4],
        cfg: &DhcpConfig,
    ) -> Vec<u8> {
        let nak = mtype == DHCPNAK;
        let mut d = vec![0u8; DHCP_FIXED];
        d[0] = 2; // BOOTREPLY
        d[1] = 1;
        d[2] = 6;
        d[4..8].copy_from_slice(&m.xid);
        d[10..12].copy_from_slice(&m.flags);
        if mtype == DHCPACK {
            d[12..16].copy_from_slice(&m.ciaddr);
        }
        d[16..20].copy_from_slice(&yiaddr);
        d[28..44].copy_from_slice(&m.chaddr);
        d.extend_from_slice(&DHCP_COOKIE);
        d.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, mtype]);
        d.push(OPT_SERVER_ID);
        d.push(4);
        d.extend_from_slice(&self.cfg.ip);
        if !nak {
            d.push(OPT_LEASE_TIME);
            d.push(4);
            d.extend_from_slice(&cfg.lease_secs.to_be_bytes());
            d.push(OPT_SUBNET_MASK);
            d.push(4);
            d.extend_from_slice(&NETMASK);
            d.push(OPT_ROUTER);
            d.push(4);
            d.extend_from_slice(&cfg.router);
            // With a mirror the peer is also the name server (RFC 2132 section 3.8).
            if self.mirror.is_some() {
                d.push(OPT_DNS_SERVER);
                d.push(4);
                d.extend_from_slice(&self.cfg.ip);
            }
        }
        d.push(OPT_END);

        // Addressing (RFC 2131 section 4.1 paragraph 5; giaddr is always zero here): a NAK is broadcast; else
        // ciaddr if set, else broadcast if the client asked, else unicast to chaddr and yiaddr.
        let (eth_dst, ip_dst) = if nak || (m.ciaddr == [0; 4] && m.flags[0] & 0x80 != 0) {
            (BCAST_MAC, BCAST_IP)
        } else if m.ciaddr != [0; 4] {
            (mac, m.ciaddr)
        } else {
            (mac, yiaddr)
        };
        let mut u = Vec::with_capacity(8 + d.len());
        u.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        u.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        #[allow(clippy::cast_possible_truncation)]
        u.extend_from_slice(&((8 + d.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(&d);
        let mut c = udp_checksum(self.cfg.ip, ip_dst, &u);
        if c == 0 {
            c = 0xffff; // a computed zero is sent as all ones (RFC 768)
        }
        u[6..8].copy_from_slice(&c.to_be_bytes());
        self.ip_frame(eth_dst, ip_dst, PROTO_UDP, &u)
    }
}

#[cfg(test)]
mod tests;
