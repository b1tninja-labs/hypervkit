//! Stages 1 and 2 of the network half of `docs/vmbus-storage-plan.md`: a [`ProbeResponder`] for the synthetic network
//! class that answers the NVSP (network VSP) handshake up to the two buffer registrations (stage 1) and the RNDIS control
//! requests of the guest's probe (stage 2). **There is no frame path and no NIC behind it; whether the guest registers a
//! net device is recorded in the plan, not assumed.**
//!
//! Every wire fact is from `docs/netvsc-from-kernel-image.md` (read from the WSL2 kernel image; nothing here was
//! checked against a real Hyper-V host):
//!
//! - guest NVSP messages are 40 bytes in a type-6 packet (section 3); `INIT` (1) carries the minimum and maximum
//!   protocol version at offsets 4 and 8; `NDIS_CONFIG` (0x7d) and `NDIS_VER` (0x64) expect no reply; `RECV_BUF` (0x65)
//!   and `SEND_BUF` (0x68) carry a GPADL handle at 4 and an id at 8 (section 4);
//! - the host replies with a type 0xb (completion) packet, transaction id echoed, with a payload of at least 28 bytes
//!   for `INIT_COMPLETE` (2) and `RECV_BUF_COMPLETE` (0x66) and 12 for `SEND_BUF_COMPLETE` (0x69); status at the
//!   offsets of section 4 must be 1 (section 3 and 8).
//!
//! # Chosen values (not observed on a real host)
//!
//! - `INIT_COMPLETE`: if the guest's `min..=max` contains `0x00060001` the reply is status 1 and negotiated version
//!   `0x00060001`; otherwise status 0 and version 0, which the note says makes the guest try its next version (after the
//!   sixth refusal it fails with -71). `max_mdl_chain_length` is 0 (the guest does not read it).
//! - `RECV_BUF_COMPLETE`: status 1, one section at offset 0, `sub_alloc_size` [`RECV_SECTION_SIZE`] = 1728 (the guest's
//!   own default, above the 0x43 floor and no smaller than the largest RNDIS message the host would send), `num_sub_allocs`
//!   [`RECV_SECTION_COUNT`] = 9709 (also the guest's default: `1728 * 9709 = 16,777,152`, under the 16 MiB buffer),
//!   `end_offset` = their product. All **chosen**.
//! - `SEND_BUF_COMPLETE`: status 1, `section_size` [`SEND_SECTION_SIZE`] = 6144 (the guest's default; the note requires
//!   more than 0x43). **Chosen.**
//!
//! # Stage 2: the RNDIS control layer
//!
//! A type-9 (GPA direct) packet carrying NVSP `SEND_RNDIS_PKT` (0x6b) holds one RNDIS control request in guest pages
//! (`docs/netvsc-from-kernel-image.md` sections 3 and 6, and section 10 for the field tables confirmed in stage 2). The
//! responder, given bounded guest-memory access ([`ProbeResponder::on_packet_with_memory`]), reads the request from the
//! ranges of the packet, builds the response, writes it into section `n` of the receive buffer (the GPADL of the last
//! `RECV_BUF`, sub-allocations of [`RECV_SECTION_SIZE`] bytes, a ring of [`RECV_SECTION_RING`] sections used in turn),
//! and returns two packets: a type-7 transfer-page packet (set id `0xcafe`, one range at the section, NVSP `0x6b`) and a
//! type-0xb completion `{0x6c, 1}` for the guest's transaction id. Answers (all **chosen**, none seen on a real host):
//!
//! - `INITIALIZE` -> `INITIALIZE_C`: status 0, version 1.0, device flags 1, medium 0, max packets per message
//!   [`RNDIS_MAX_PACKETS`], max transfer size [`RNDIS_MAX_TRANSFER`], alignment factor 0.
//! - `QUERY` `0x00010106` -> 1500; `0x01010101` -> [`MAC`]; `0x00010114` -> 0 (link up); `0x00010107` -> 1 Gbit/s
//!   (`10_000_000` in 100 bit/s units); `0xfc01020d` -> an NDIS object header `{0xa7, request revision, size}` of the
//!   request's size (clamped to `0x70..=0x9c`) and an all-zero body (no offload); `0x00020216`, `0x00010203` and every
//!   other OID -> an empty `QUERY_C` with status `0xc00000bb` (the guest reads no status for those; the status value is
//!   from memory, **unconfirmed**).
//! - `SET` `0xfc01020c` and `0x0001010e` -> `SET_C` status 0 (the guest requires 0 for the first); other OIDs `0xc00000bb`.
//! - `HALT`, `KEEPALIVE` and anything else: no RNDIS answer; the guest's packet is still completed.
//!
//! A type-9 packet that does not parse (no ranges, a range count or size over a cap, an offset of 4096 or more, a page
//! frame that is not an address, a NVSP message that is not `0x6b`, a RNDIS length over what the ranges hold) or whose
//! pages cannot be read gets no reply and is counted in [`NetvscStats::rndis_dropped`] and the reason counter. Without
//! memory access (plain [`ProbeResponder::on_packet`]) every type-9 packet is dropped as in stage 1. No data frame path
//! exists: a `SEND_RNDIS_PKT` of channel type 0 (type 9) or in a send-buffer section (type 6) is only completed.
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`NetvscStats`] of saturating `u64` counters; nothing the guest chooses grows it.
//! At most [`MAX_RANGES`] ranges of at most [`MAX_RANGE_PAGES`] pages and [`MAX_RNDIS_REQUEST`] bytes in all are read per
//! packet, at most two replies are returned per packet, and every memory operation is bounded by
//! [`hvworker_vmbus::probe::ProbeMemory`]. No input panics.

use std::sync::{Arc, Mutex};

use hvworker_vmbus::probe::{Packet, PacketKind, ProbeMemory, ProbeResponder, Reply};

use crate::vm::{ProbeResponderFactory, ProbeSpec};

/// The synthetic network class `f8615163-df3e-46c5-913f-f2d2f965ed0e` as the mixed-endian bytes of an offer.
pub const NETWORK_CLASS: [u8; 16] = [
    0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65, 0xed, 0x0e,
];

/// The NVSP version this responder accepts (6.1).
pub const NVSP_VERSION_6_1: u32 = 0x0006_0001;
/// Bytes of every reply payload (the guest copies 40).
pub const NVSP_REPLY_LEN: usize = 40;
/// `sub_alloc_size` of the `RECV_BUF_COMPLETE` section. **Chosen.**
pub const RECV_SECTION_SIZE: u32 = 1728;
/// `num_sub_allocs` of the `RECV_BUF_COMPLETE` section. **Chosen.**
pub const RECV_SECTION_COUNT: u32 = 9709;
/// `section_size` of the `SEND_BUF_COMPLETE`. **Chosen.**
pub const SEND_SECTION_SIZE: u32 = 6144;

/// Sections of the receive buffer the responder uses in turn for RNDIS answers. **Chosen.**
pub const RECV_SECTION_RING: u32 = 16;
/// `max_packets_per_message` of `INITIALIZE_C`. **Chosen.**
pub const RNDIS_MAX_PACKETS: u32 = 8;
/// `max_transfer_size` of `INITIALIZE_C`. **Chosen.**
pub const RNDIS_MAX_TRANSFER: u32 = 0x4000;
/// The MAC address answered to `0x01010101`: locally administered, unicast. **Chosen.**
pub const MAC: [u8; 6] = [0x02, 0x48, 0x57, 0x00, 0x00, 0x01];
/// Most ranges read from one type-9 packet. **Chosen.**
pub const MAX_RANGES: usize = 8;
/// Most pages one range may name. **Chosen.**
pub const MAX_RANGE_PAGES: usize = 3;
/// Most bytes of RNDIS request read from one type-9 packet. **Chosen.**
pub const MAX_RNDIS_REQUEST: usize = 0x2000;
/// The first transaction id the responder gives its own type-7 packets. **Chosen.**
pub const HOST_TXID_BASE: u64 = 0x1000;

/// NDIS `STATUS_NOT_SUPPORTED`, from memory: **unconfirmed** (the guest reads no status of the answers it gets it for).
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;

/// RNDIS message types and OIDs (`docs/netvsc-from-kernel-image.md` section 6).
pub mod rndis {
    /// `INITIALIZE` request.
    pub const INIT: u32 = 2;
    /// `INITIALIZE_C`.
    pub const INIT_C: u32 = 0x8000_0002;
    /// `HALT`.
    pub const HALT: u32 = 3;
    /// `QUERY` request.
    pub const QUERY: u32 = 4;
    /// `QUERY_C`.
    pub const QUERY_C: u32 = 0x8000_0004;
    /// `SET` request.
    pub const SET: u32 = 5;
    /// `SET_C`.
    pub const SET_C: u32 = 0x8000_0005;
    /// Frame size (maximum frame size).
    pub const OID_FRAME_SIZE: u32 = 0x0001_0106;
    /// Link speed.
    pub const OID_LINK_SPEED: u32 = 0x0001_0107;
    /// Packet filter (set at interface up).
    pub const OID_PACKET_FILTER: u32 = 0x0001_010e;
    /// Media connect state.
    pub const OID_MEDIA_CONNECT: u32 = 0x0001_0114;
    /// Permanent MAC address.
    pub const OID_PERMANENT_MAC: u32 = 0x0101_0101;
    /// Offload capabilities.
    pub const OID_OFFLOAD_CAPS: u32 = 0xfc01_020d;
    /// Offload parameters (set).
    pub const OID_OFFLOAD_PARAMS: u32 = 0xfc01_020c;
}

/// NVSP message types (`docs/netvsc-from-kernel-image.md` section 4).
pub mod nvsp {
    /// `INIT`.
    pub const INIT: u32 = 1;
    /// `INIT_COMPLETE`.
    pub const INIT_COMPLETE: u32 = 2;
    /// `SEND_NDIS_VER`.
    pub const SEND_NDIS_VER: u32 = 0x64;
    /// `SEND_RECV_BUF`.
    pub const SEND_RECV_BUF: u32 = 0x65;
    /// `SEND_RECV_BUF_COMPLETE`.
    pub const SEND_RECV_BUF_COMPLETE: u32 = 0x66;
    /// `SEND_SEND_BUF`.
    pub const SEND_SEND_BUF: u32 = 0x68;
    /// `SEND_SEND_BUF_COMPLETE`.
    pub const SEND_SEND_BUF_COMPLETE: u32 = 0x69;
    /// `SEND_NDIS_CONFIG`.
    pub const SEND_NDIS_CONFIG: u32 = 0x7d;
    /// `SEND_RNDIS_PKT`.
    pub const SEND_RNDIS_PKT: u32 = 0x6b;
    /// `SEND_RNDIS_PKT_COMPLETE`.
    pub const SEND_RNDIS_PKT_COMPLETE: u32 = 0x6c;
}

/// Counters of one responder. All saturate; none is reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetvscStats {
    /// Packets handed to the responder.
    pub packets: u64,
    /// `INIT` answered with status 1.
    pub init_accepted: u64,
    /// `INIT` answered with status 0 (version range excluded 6.1).
    pub init_refused: u64,
    /// `NDIS_CONFIG` accepted silently.
    pub ndis_config: u64,
    /// `NDIS_VER` accepted silently.
    pub ndis_ver: u64,
    /// `RECV_BUF` answered.
    pub recv_buf: u64,
    /// `SEND_BUF` answered.
    pub send_buf: u64,
    /// Type-9 (GPA direct) packets that produced no reply (see the reason counters below).
    pub rndis_dropped: u64,
    /// Type-9 packets answered (an RNDIS response and a completion, or a completion alone).
    pub rndis_answered: u64,
    /// RNDIS `INITIALIZE` answered.
    pub rndis_init: u64,
    /// RNDIS `QUERY` answered.
    pub rndis_query: u64,
    /// RNDIS `SET` answered.
    pub rndis_set: u64,
    /// RNDIS messages (HALT, keepalive, unknown) and data-channel packets only completed.
    pub rndis_completed_only: u64,
    /// Inband (type 6, send-buffer section) `SEND_RNDIS_PKT` packets completed without being read.
    pub data_completed: u64,
    /// Type-9 packets rejected for layout (ranges, offsets, NVSP type, RNDIS length).
    pub rndis_bad_layout: u64,
    /// Type-9 packets whose request or response pages could not be read or written, or that had no receive buffer.
    pub rndis_memory_errors: u64,
    /// The OID of the most recent `QUERY`, 0 if none.
    pub last_query_oid: u32,
    /// The OID of the most recent `SET`, 0 if none.
    pub last_set_oid: u32,
    /// Guest completions (type 0xb), counted.
    pub guest_completions: u64,
    /// Packets dropped because the descriptor type was neither 6, 9 nor 0xb.
    pub dropped_kind: u64,
    /// Inband packets too short for their message.
    pub dropped_length: u64,
    /// Inband packets with an NVSP type not listed above.
    pub dropped_other_type: u64,
    /// The GPADL handle of the most recent `RECV_BUF`, 0 if none.
    pub last_recv_gpadl: u32,
    /// The GPADL handle of the most recent `SEND_BUF`, 0 if none.
    pub last_send_gpadl: u32,
    /// The `(min, max)` of the most recent `INIT`.
    pub last_init_range: (u32, u32),
}

impl NetvscStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.init_accepted
            .saturating_add(self.init_refused)
            .saturating_add(self.recv_buf)
            .saturating_add(self.send_buf)
            .saturating_add(self.rndis_answered)
            .saturating_add(self.data_completed)
    }

    /// Packets that were neither answered nor counted as accepted-silently or guest completions.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.rndis_dropped
            .saturating_add(self.dropped_kind)
            .saturating_add(self.dropped_length)
            .saturating_add(self.dropped_other_type)
    }

    /// Every packet is exactly one of: replied, silently accepted, a guest completion, or dropped.
    #[must_use]
    pub fn accounted(&self) -> u64 {
        self.replies()
            .saturating_add(self.ndis_config)
            .saturating_add(self.ndis_ver)
            .saturating_add(self.guest_completions)
            .saturating_add(self.dropped())
    }
}

/// Answers the NVSP handshake and nothing else; see the module notes.
#[derive(Debug, Default)]
pub struct NetvscResponder {
    stats: NetvscStats,
    shared: Option<Arc<Mutex<NetvscStats>>>,
    recv_gpadl: Option<u32>,
    next_section: u32,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn completion(txid: u64, words: &[(usize, u32)]) -> Reply {
    let mut payload = vec![0u8; NVSP_REPLY_LEN];
    for &(at, v) in words {
        payload[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    Reply {
        packet_type: 0xb,
        flags: 0,
        transaction_id: txid,
        payload,
    }
}

impl NetvscResponder {
    /// A responder with fresh counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder that copies its counters to `shared` after every packet.
    #[must_use]
    pub fn with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> Self {
        Self {
            shared: Some(shared),
            ..Self::default()
        }
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> NetvscStats {
        self.stats
    }

    /// A factory for [`ProbeSpec::with_responder`].
    #[must_use]
    pub fn factory() -> ProbeResponderFactory {
        ProbeResponderFactory::new(|| Box::new(Self::new()))
    }

    /// A factory whose responders all publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || Box::new(Self::with_shared_stats(Arc::clone(&shared))))
    }

    /// A probe offering the network class with this responder.
    #[must_use]
    pub fn probe_spec(instance: [u8; 16], name: &str) -> ProbeSpec {
        ProbeSpec::new(NETWORK_CLASS, instance, name).with_responder(Self::factory())
    }

    fn publish(&self) {
        if let Some(shared) = &self.shared {
            if let Ok(mut guard) = shared.lock() {
                *guard = self.stats;
            }
        }
    }

    fn handle(&mut self, packet: &Packet, memory: Option<&mut ProbeMemory<'_>>) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        if packet.kind() == PacketKind::GpaDirect {
            let replies = match memory {
                Some(memory) => self.rndis(packet, memory),
                None => Vec::new(),
            };
            if replies.is_empty() {
                bump(&mut self.stats.rndis_dropped);
            } else {
                bump(&mut self.stats.rndis_answered);
            }
            return replies;
        }
        self.handle_other(packet).into_iter().collect()
    }

    fn handle_other(&mut self, packet: &Packet) -> Option<Reply> {
        match packet.kind() {
            PacketKind::Inband => {}
            PacketKind::GpaDirect => return None,
            PacketKind::Completion => {
                bump(&mut self.stats.guest_completions);
                return None;
            }
            _ => {
                bump(&mut self.stats.dropped_kind);
                return None;
            }
        }
        let payload = packet.payload();
        let Some(kind) = u32_at(payload, 0) else {
            bump(&mut self.stats.dropped_length);
            return None;
        };
        let txid = packet.transaction_id;
        match kind {
            nvsp::INIT => {
                let (Some(min), Some(max)) = (u32_at(payload, 4), u32_at(payload, 8)) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                self.stats.last_init_range = (min, max);
                if min <= NVSP_VERSION_6_1 && NVSP_VERSION_6_1 <= max {
                    bump(&mut self.stats.init_accepted);
                    Some(completion(
                        txid,
                        &[(0, nvsp::INIT_COMPLETE), (4, NVSP_VERSION_6_1), (12, 1)],
                    ))
                } else {
                    bump(&mut self.stats.init_refused);
                    Some(completion(txid, &[(0, nvsp::INIT_COMPLETE)]))
                }
            }
            nvsp::SEND_NDIS_CONFIG => {
                bump(&mut self.stats.ndis_config);
                None
            }
            nvsp::SEND_RNDIS_PKT => {
                // A frame placed in a send-buffer section: there is no frame path, so it is only completed.
                bump(&mut self.stats.data_completed);
                Some(completion(
                    txid,
                    &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
                ))
            }
            nvsp::SEND_NDIS_VER => {
                bump(&mut self.stats.ndis_ver);
                None
            }
            nvsp::SEND_RECV_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.recv_buf);
                self.stats.last_recv_gpadl = handle;
                self.recv_gpadl = Some(handle);
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_RECV_BUF_COMPLETE),
                        (4, 1),
                        (8, 1),
                        (0xc, 0),
                        (0x10, RECV_SECTION_SIZE),
                        (0x14, RECV_SECTION_COUNT),
                        (0x18, RECV_SECTION_SIZE * RECV_SECTION_COUNT),
                    ],
                ))
            }
            nvsp::SEND_SEND_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.send_buf);
                self.stats.last_send_gpadl = handle;
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_SEND_BUF_COMPLETE),
                        (4, 1),
                        (8, SEND_SECTION_SIZE),
                    ],
                ))
            }
            _ => {
                bump(&mut self.stats.dropped_other_type);
                None
            }
        }
    }
}

/// Why a type-9 packet was not answered.
enum Reject {
    Layout,
    Memory,
}

fn le32(buf: &mut [u8], at: usize, v: u32) {
    if let Some(s) = buf.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// A RNDIS control response: `type`, `length`, `req_id`, then `body`.
fn rndis_message(kind: u32, req_id: u32, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 12 + body.len()];
    le32(&mut m, 0, kind);
    le32(
        &mut m,
        4,
        u32::try_from(12 + body.len()).unwrap_or(u32::MAX),
    );
    le32(&mut m, 8, req_id);
    m[12..].copy_from_slice(body);
    m
}

/// `QUERY_C`: `status @0xc`, `info_buflen @0x10`, `info_buf_offset @0x14` (0x10, from `req_id`), info at `0x18`.
fn query_c(req_id: u32, status: u32, info: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    le32(&mut body, 0, status);
    le32(&mut body, 4, u32::try_from(info.len()).unwrap_or(0));
    le32(&mut body, 8, 0x10);
    body.extend_from_slice(info);
    rndis_message(rndis::QUERY_C, req_id, &body)
}

fn set_c(req_id: u32, status: u32) -> Vec<u8> {
    rndis_message(rndis::SET_C, req_id, &status.to_le_bytes())
}

/// `INITIALIZE_C`, 0x34 bytes (section 6).
fn init_c(req_id: u32) -> Vec<u8> {
    let mut body = vec![0u8; 0x34 - 12];
    // Offsets below are from the start of the message; the body starts at 12.
    let mut put = |at: usize, v: u32| le32(&mut body, at - 12, v);
    put(0x0c, 0); // status
    put(0x10, 1); // major
    put(0x14, 0); // minor
    put(0x18, 1); // device flags
    put(0x1c, 0); // medium: 802.3
    put(0x20, RNDIS_MAX_PACKETS);
    put(0x24, RNDIS_MAX_TRANSFER);
    put(0x28, 0); // packet alignment factor
    rndis_message(rndis::INIT_C, req_id, &body)
}

impl NetvscResponder {
    /// Reads the RNDIS request out of a type-9 packet's ranges.
    fn read_request(packet: &Packet, memory: &mut ProbeMemory<'_>) -> Result<Vec<u8>, Reject> {
        let b = &packet.bytes;
        let nvsp_at = usize::from(packet.data_offset) * 8;
        let nvsp = b
            .get(nvsp_at..)
            .filter(|n| n.len() >= 12)
            .ok_or(Reject::Layout)?;
        if u32_at(nvsp, 0) != Some(nvsp::SEND_RNDIS_PKT) {
            return Err(Reject::Layout);
        }
        let count =
            usize::try_from(u32_at(b, 0x14).ok_or(Reject::Layout)?).map_err(|_| Reject::Layout)?;
        if count == 0 || count > MAX_RANGES {
            return Err(Reject::Layout);
        }
        let mut pos = 0x18usize;
        let mut request = Vec::new();
        for _ in 0..count {
            let len = u32_at(b, pos).ok_or(Reject::Layout)?;
            let offset = u32_at(b, pos + 4).ok_or(Reject::Layout)?;
            let len = usize::try_from(len).map_err(|_| Reject::Layout)?;
            let offset = usize::try_from(offset).map_err(|_| Reject::Layout)?;
            if len == 0 || offset >= 4096 || request.len() + len > MAX_RNDIS_REQUEST {
                return Err(Reject::Layout);
            }
            let pages = (offset + len).div_ceil(4096);
            let end = pos + 8 + 8 * pages;
            if pages > MAX_RANGE_PAGES || end > nvsp_at {
                return Err(Reject::Layout);
            }
            let mut left = len;
            for i in 0..pages {
                let at = pos + 8 + 8 * i;
                let pfn = b
                    .get(at..at + 8)
                    .and_then(|s| s.try_into().ok())
                    .map(u64::from_le_bytes)
                    .ok_or(Reject::Layout)?;
                let start = if i == 0 { offset } else { 0 };
                let n = (4096 - start).min(left);
                let gpa = pfn
                    .checked_mul(4096)
                    .and_then(|g| g.checked_add(start as u64))
                    .ok_or(Reject::Layout)?;
                let got = memory.read_gpa(gpa, n).map_err(|_| Reject::Memory)?;
                request.extend_from_slice(&got);
                left -= n;
            }
            pos = end;
        }
        Ok(request)
    }

    /// The RNDIS response to a request message, if the type has one.
    fn respond(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let req_id = u32_at(msg, 8)?;
        match u32_at(msg, 0)? {
            rndis::INIT => {
                bump(&mut self.stats.rndis_init);
                Some(init_c(req_id))
            }
            rndis::QUERY => {
                bump(&mut self.stats.rndis_query);
                let oid = u32_at(msg, 0xc)?;
                self.stats.last_query_oid = oid;
                Some(Self::query_answer(msg, req_id, oid))
            }
            rndis::SET => {
                bump(&mut self.stats.rndis_set);
                let oid = u32_at(msg, 0xc)?;
                self.stats.last_set_oid = oid;
                let status = match oid {
                    rndis::OID_OFFLOAD_PARAMS | rndis::OID_PACKET_FILTER => 0,
                    _ => STATUS_NOT_SUPPORTED,
                };
                Some(set_c(req_id, status))
            }
            _ => None,
        }
    }

    fn query_answer(msg: &[u8], req_id: u32, oid: u32) -> Vec<u8> {
        let ok = |info: &[u8]| query_c(req_id, 0, info);
        match oid {
            rndis::OID_FRAME_SIZE => ok(&1500u32.to_le_bytes()),
            rndis::OID_PERMANENT_MAC => ok(&MAC),
            rndis::OID_MEDIA_CONNECT => ok(&0u32.to_le_bytes()),
            rndis::OID_LINK_SPEED => ok(&10_000_000u32.to_le_bytes()),
            rndis::OID_OFFLOAD_CAPS => {
                // The request carries an NDIS object header {type, revision, size u16} at the start of its info buffer
                // (`info_buf_offset` is from `req_id`, so the info is at `8 + offset`); answer with the same revision
                // and the size it asks for, clamped to what the guest accepts, and a zero body (no offload).
                let at = u32_at(msg, 0x14)
                    .and_then(|o| usize::try_from(o).ok())
                    .and_then(|o| o.checked_add(8));
                let (revision, size) = at
                    .and_then(|at| msg.get(at..at.checked_add(4)?))
                    .map_or((1, 0x70), |h| {
                        (h[1].max(1), usize::from(u16::from_le_bytes([h[2], h[3]])))
                    });
                let size = size.clamp(0x70, 0x9c);
                let mut info = vec![0u8; size];
                info[0] = 0xa7;
                info[1] = revision;
                info[2..4].copy_from_slice(&u16::try_from(size).unwrap_or(0x70).to_le_bytes());
                ok(&info)
            }
            _ => query_c(req_id, STATUS_NOT_SUPPORTED, &[]),
        }
    }

    /// One type-9 packet: read the request, build the answer, write it to the receive buffer, return the type-7 packet
    /// and the completion. Empty when nothing could be answered.
    fn rndis(&mut self, packet: &Packet, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let nvsp = packet.payload();
        if u32_at(nvsp, 0) != Some(nvsp::SEND_RNDIS_PKT) || nvsp.len() < 12 {
            bump(&mut self.stats.rndis_bad_layout);
            return Vec::new();
        }
        // The NVSP message: channel type @4 (1 = control), the send-buffer index @8. A data packet is only completed.
        let channel_type = u32_at(nvsp, 4).unwrap_or(u32::MAX);
        if channel_type != 1 {
            bump(&mut self.stats.rndis_completed_only);
            return vec![completion(
                packet.transaction_id,
                &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
            )];
        }
        let request = match Self::read_request(packet, memory) {
            Ok(r) => r,
            Err(Reject::Layout) => {
                bump(&mut self.stats.rndis_bad_layout);
                return Vec::new();
            }
            Err(Reject::Memory) => {
                bump(&mut self.stats.rndis_memory_errors);
                return Vec::new();
            }
        };
        let completion = completion(
            packet.transaction_id,
            &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
        );
        let length = u32_at(&request, 4).and_then(|l| usize::try_from(l).ok());
        let Some(length) = length.filter(|l| (12..=request.len()).contains(l)) else {
            bump(&mut self.stats.rndis_bad_layout);
            return Vec::new();
        };
        let message = &request[..length];
        let Some(response) = self.respond(message) else {
            bump(&mut self.stats.rndis_completed_only);
            return vec![completion];
        };
        let Some(handle) = self.recv_gpadl else {
            bump(&mut self.stats.rndis_memory_errors);
            return Vec::new();
        };
        let section = self.next_section % RECV_SECTION_RING;
        let offset = section * RECV_SECTION_SIZE;
        if response.len() > RECV_SECTION_SIZE as usize
            || memory
                .write_gpadl(handle, offset as usize, &response)
                .is_err()
        {
            bump(&mut self.stats.rndis_memory_errors);
            return Vec::new();
        }
        self.next_section = self.next_section.wrapping_add(1);
        let txid = HOST_TXID_BASE.wrapping_add(self.stats.rndis_answered);
        // Transfer-page packet payload: set id u16 @0, sender-owns u8 @2, range count u32 @4, one range
        // {byte count, byte offset} @8, then the NVSP message (data offset 4, i.e. 32 bytes into the packet).
        let mut payload = vec![0u8; 16 + NVSP_REPLY_LEN];
        payload[0..2].copy_from_slice(&0xcafe_u16.to_le_bytes());
        payload[2] = 1;
        le32(&mut payload, 4, 1);
        le32(&mut payload, 8, u32::try_from(response.len()).unwrap_or(0));
        le32(&mut payload, 12, offset);
        le32(&mut payload, 16, nvsp::SEND_RNDIS_PKT);
        le32(&mut payload, 20, 1);
        le32(&mut payload, 24, u32::MAX);
        let transfer = Reply {
            packet_type: 7,
            flags: 1,
            transaction_id: txid,
            payload,
        };
        vec![transfer, completion]
    }
}

impl ProbeResponder for NetvscResponder {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let replies = self.handle(packet, None);
        self.publish();
        replies
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let replies = self.handle(packet, Some(memory));
        self.publish();
        replies
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::cast_possible_truncation,
        clippy::many_single_char_names,
        clippy::range_plus_one
    )]
    use super::*;

    fn packet(kind: u16, txid: u64, payload: &[u8]) -> Packet {
        let padded = payload.len().div_ceil(8) * 8;
        let mut bytes = vec![0u8; 16 + padded];
        bytes[0..2].copy_from_slice(&kind.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..16].copy_from_slice(&txid.to_le_bytes());
        bytes[16..16 + payload.len()].copy_from_slice(payload);
        Packet::from_bytes(0, bytes).unwrap()
    }

    fn msg(words: &[(usize, u32)]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        for &(at, v) in words {
            p[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        p
    }

    fn init(min: u32, max: u32) -> Vec<u8> {
        msg(&[(0, 1), (4, min), (8, max)])
    }

    #[test]
    fn init_reply_is_the_bytes_of_section_8() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 1, &init(0x60001, 0x60001)));
        assert_eq!(replies.len(), 1);
        let reply = &replies[0];
        assert_eq!((reply.packet_type, reply.flags), (0xb, 0));
        assert_eq!(reply.transaction_id, 1);
        let mut expected = vec![0u8; 40];
        expected[0..4].copy_from_slice(&[0x02, 0, 0, 0]);
        expected[4..8].copy_from_slice(&[0x01, 0x00, 0x06, 0x00]);
        expected[12..16].copy_from_slice(&[0x01, 0, 0, 0]);
        assert_eq!(reply.payload, expected);
        assert_eq!(r.stats().init_accepted, 1);
    }

    #[test]
    fn init_whose_range_excludes_6_1_is_refused_with_status_0() {
        let mut r = NetvscResponder::new();
        for (min, max) in [(0x60000, 0x60000), (2, 0x50000), (0x60002, 0x60002)] {
            let replies = r.on_packet(&packet(6, 9, &init(min, max)));
            let p = &replies[0].payload;
            assert_eq!(&p[0..4], &[2, 0, 0, 0]);
            assert_eq!(&p[12..16], &[0, 0, 0, 0], "status");
            assert_eq!(&p[4..8], &[0, 0, 0, 0], "version");
        }
        assert_eq!(r.stats().init_refused, 3);
        // A wide range that contains it is accepted.
        let replies = r.on_packet(&packet(6, 9, &init(2, 0x60001)));
        assert_eq!(&replies[0].payload[12..16], &[1, 0, 0, 0]);
    }

    #[test]
    fn ndis_config_and_ver_are_silent_and_counted() {
        let mut r = NetvscResponder::new();
        assert!(
            r.on_packet(&packet(6, u64::MAX - 2, &msg(&[(0, 0x7d), (4, 1514)])))
                .is_empty()
        );
        assert!(
            r.on_packet(&packet(
                6,
                u64::MAX - 2,
                &msg(&[(0, 0x64), (4, 6), (8, 30)])
            ))
            .is_empty()
        );
        let s = r.stats();
        assert_eq!((s.ndis_config, s.ndis_ver, s.replies()), (1, 1, 0));
    }

    #[test]
    fn recv_buf_reply_has_one_section_at_offset_0() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 7, &msg(&[(0, 0x65), (4, 0x1234), (8, 0xcafe)])));
        let reply = &replies[0];
        assert_eq!(
            (reply.packet_type, reply.flags, reply.transaction_id),
            (0xb, 0, 7)
        );
        let p = &reply.payload;
        assert_eq!(p.len(), 40);
        assert_eq!(&p[0..4], &[0x66, 0, 0, 0]);
        assert_eq!(&p[4..8], &[1, 0, 0, 0], "status");
        assert_eq!(&p[8..12], &[1, 0, 0, 0], "num_sections");
        assert_eq!(&p[12..16], &[0, 0, 0, 0], "offset");
        assert_eq!(&p[16..20], &1728u32.to_le_bytes());
        assert_eq!(&p[20..24], &9709u32.to_le_bytes());
        assert_eq!(&p[24..28], &16_777_152u32.to_le_bytes());
        assert!(p[28..].iter().all(|b| *b == 0));
        const { assert!(RECV_SECTION_SIZE > 0x43) };
        assert!(u64::from(RECV_SECTION_SIZE) * u64::from(RECV_SECTION_COUNT) <= 16 << 20);
        assert_eq!(r.stats().last_recv_gpadl, 0x1234);
    }

    #[test]
    fn send_buf_reply_carries_the_section_size() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
        let p = &replies[0].payload;
        assert_eq!(replies[0].packet_type, 0xb);
        assert_eq!(&p[0..4], &[0x69, 0, 0, 0]);
        assert_eq!(&p[4..8], &[1, 0, 0, 0]);
        assert_eq!(&p[8..12], &6144u32.to_le_bytes());
        assert!(p[12..].iter().all(|b| *b == 0));
        assert_eq!(r.stats().last_send_gpadl, 0x77);
    }

    #[test]
    fn rndis_gpa_direct_is_counted_and_dropped() {
        let mut r = NetvscResponder::new();
        assert!(r.on_packet(&packet(9, 3, &[0u8; 80])).is_empty());
        assert!(r.on_packet(&packet(0xb, 3, &[0u8; 8])).is_empty());
        assert!(r.on_packet(&packet(7, 3, &[0u8; 8])).is_empty());
        let s = r.stats();
        assert_eq!(
            (s.rndis_dropped, s.guest_completions, s.dropped_kind),
            (1, 1, 1)
        );
    }

    #[test]
    fn short_and_unknown_inband_packets_are_dropped() {
        let mut r = NetvscResponder::new();
        for len in [0usize, 4, 8] {
            let mut payload = vec![0u8; len];
            if len >= 4 {
                payload[0] = 1; // INIT, but no room for min/max
            }
            if len == 8 {
                payload[4] = 1;
            }
            assert!(r.on_packet(&packet(6, 1, &payload)).is_empty(), "len {len}");
        }
        assert!(r.on_packet(&packet(6, 1, &msg(&[(0, 0x6d)]))).is_empty());
        assert!(
            r.on_packet(&packet(6, 1, &msg(&[(0, 0xffff_ffff)])))
                .is_empty()
        );
        let s = r.stats();
        assert_eq!((s.dropped_length, s.dropped_other_type), (3, 2));
    }

    #[test]
    fn garbage_never_panics_and_counters_stay_consistent() {
        let mut r = NetvscResponder::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut sent = 0u64;
        for _ in 0..2000 {
            let n = 4 + usize::try_from(next() % 200).unwrap();
            let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
            if next() % 2 == 0 {
                bytes[0] = 6;
                bytes[1] = 0;
                if next() % 2 == 0 {
                    bytes[2] = 2;
                    bytes[3] = 0;
                    bytes[16] = [1, 0x7d, 0x64, 0x65, 0x68][usize::try_from(next() % 5).unwrap()];
                    bytes[17] = 0;
                    bytes[18] = 0;
                    bytes[19] = 0;
                }
            }
            let packet = Packet::from_bytes(0, bytes).unwrap();
            let _ = r.on_packet(&packet);
            sent += 1;
        }
        let s = r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.accounted(), sent);
        assert!(s.replies() > 0, "the structured half should reach replies");
    }

    #[test]
    fn shared_stats_follow_the_responder() {
        let shared = Arc::new(Mutex::new(NetvscStats::default()));
        let factory = NetvscResponder::factory_with_shared_stats(Arc::clone(&shared));
        let spec = ProbeSpec::new(NETWORK_CLASS, [1; 16], "n").with_responder(factory);
        assert!(spec.responder.is_some());
        let mut r = NetvscResponder::with_shared_stats(Arc::clone(&shared));
        let _ = r.on_packet(&packet(6, 1, &init(0x60001, 0x60001)));
        assert_eq!(shared.lock().unwrap().init_accepted, 1);
    }

    // ---- Stage 2: RNDIS ----

    use hvworker_vmbus::probe::ProbeMemory;
    use hvworker_vmbus::{PageMemory, SparseMemory};
    use std::collections::BTreeMap;

    const RECV_HANDLE: u32 = 0xe1e11;
    const RECV_PFN0: u64 = 0x2000;
    const REQ_PFN: u64 = 0x100;

    struct World {
        mem: SparseMemory,
        table: BTreeMap<u32, Vec<u64>>,
        r: NetvscResponder,
    }

    impl World {
        fn new() -> Self {
            let mut mem = SparseMemory::new();
            // An 8-page receive buffer whose pages are not adjacent, and two request pages.
            let pfns = vec![
                RECV_PFN0, 0x3000, 0x2001, 0x4000, 0x5000, 0x2002, 0x6000, 0x2003,
            ];
            for p in pfns.iter().chain([REQ_PFN, REQ_PFN + 1].iter()) {
                mem.map_page(*p);
            }
            let mut table = BTreeMap::new();
            table.insert(RECV_HANDLE, pfns);
            let mut r = NetvscResponder::new();
            let _ = r.on_packet(&packet(
                6,
                2,
                &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
            ));
            Self { mem, table, r }
        }

        fn send(&mut self, p: &Packet) -> Vec<Reply> {
            let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
            self.r.on_packet_with_memory(p, &mut pm)
        }

        /// Puts `rndis` at byte `offset` of the request page and returns the type-9 packet naming it.
        fn request(&mut self, txid: u64, offset: usize, rndis: &[u8]) -> Packet {
            assert!(self.mem.write(REQ_PFN * 4096 + offset as u64, rndis));
            gpa_direct(
                txid,
                &[(rndis.len() as u32, offset as u32, &[REQ_PFN])],
                &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
            )
        }
    }

    /// A type-9 packet: ranges are `(len, offset, pfns)`, then the NVSP message at the data offset.
    fn gpa_direct(txid: u64, ranges: &[(u32, u32, &[u64])], nvsp: &[u8]) -> Packet {
        let mut body = vec![0u8; 8]; // reserved, range count
        body[4..8].copy_from_slice(&(ranges.len() as u32).to_le_bytes());
        for (len, off, pfns) in ranges {
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(&off.to_le_bytes());
            for pfn in *pfns {
                body.extend_from_slice(&pfn.to_le_bytes());
            }
        }
        let data_offset = 16 + body.len();
        body.extend_from_slice(nvsp);
        let padded = body.len().div_ceil(8) * 8;
        let mut bytes = vec![0u8; 16 + padded];
        bytes[0..2].copy_from_slice(&9u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&u16::try_from(data_offset / 8).unwrap().to_le_bytes());
        bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..16].copy_from_slice(&txid.to_le_bytes());
        bytes[16..16 + body.len()].copy_from_slice(&body);
        Packet::from_bytes(0, bytes).unwrap()
    }

    fn rndis_req(kind: u32, req_id: u32, rest: &[u32]) -> Vec<u8> {
        let mut m = vec![0u8; 12 + 4 * rest.len()];
        m[0..4].copy_from_slice(&kind.to_le_bytes());
        let l = u32::try_from(m.len()).unwrap();
        m[4..8].copy_from_slice(&l.to_le_bytes());
        m[8..12].copy_from_slice(&req_id.to_le_bytes());
        for (i, v) in rest.iter().enumerate() {
            m[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        m
    }

    fn query(req_id: u32, oid: u32, info: &[u8]) -> Vec<u8> {
        let mut m = rndis_req(
            4,
            req_id,
            &[oid, u32::try_from(info.len()).unwrap(), 0x14, 0],
        );
        m.extend_from_slice(info);
        let l = u32::try_from(m.len()).unwrap();
        m[4..8].copy_from_slice(&l.to_le_bytes());
        m
    }

    /// The RNDIS bytes a reply pair put into the receive buffer, found through the type-7 range.
    fn written(w: &World, replies: &[Reply]) -> Vec<u8> {
        assert_eq!(replies.len(), 2, "{replies:?}");
        let t = &replies[0];
        assert_eq!((t.packet_type, t.flags), (7, 1));
        assert_eq!(&t.payload[0..2], &0xcafe_u16.to_le_bytes());
        assert_eq!(&t.payload[4..8], &1u32.to_le_bytes(), "one range");
        let len = u32::from_le_bytes(t.payload[8..12].try_into().unwrap()) as usize;
        let off = u32::from_le_bytes(t.payload[12..16].try_into().unwrap()) as usize;
        assert_eq!(&t.payload[16..20], &0x6bu32.to_le_bytes());
        let pfns = &w.table[&RECV_HANDLE];
        let mut out = Vec::new();
        for i in off..off + len {
            let gpa = pfns[i / 4096] * 4096 + (i % 4096) as u64;
            out.push(w.mem.read(gpa, 1).unwrap()[0]);
        }
        let c = &replies[1];
        assert_eq!(c.packet_type, 0xb);
        assert_eq!(&c.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
        out
    }

    fn w32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn initialize_is_answered_with_initialize_c_in_the_receive_buffer() {
        let mut w = World::new();
        let p = w.request(0x44, 0x88, &rndis_req(2, 1, &[1, 0, 0x4000]));
        let replies = w.send(&p);
        assert_eq!(
            replies[1].transaction_id, 0x44,
            "completion echoes the guest txid"
        );
        let m = written(&w, &replies);
        assert_eq!(m.len(), 0x34);
        assert_eq!(w32(&m, 0), 0x8000_0002);
        assert_eq!(w32(&m, 4), 0x34);
        assert_eq!(w32(&m, 8), 1, "req id");
        assert_eq!(w32(&m, 0xc), 0, "status");
        assert_eq!((w32(&m, 0x10), w32(&m, 0x14)), (1, 0));
        assert_eq!((w32(&m, 0x18), w32(&m, 0x1c)), (1, 0));
        assert_eq!(w32(&m, 0x20), RNDIS_MAX_PACKETS);
        assert_eq!(w32(&m, 0x24), RNDIS_MAX_TRANSFER);
        assert_eq!(w32(&m, 0x28), 0);
        let t = &replies[0];
        assert_eq!(&t.payload[8..12], &0x34u32.to_le_bytes());
        assert_eq!(&t.payload[12..16], &0u32.to_le_bytes(), "section 0");
        let s = w.r.stats();
        assert_eq!((s.rndis_init, s.rndis_answered, s.rndis_dropped), (1, 1, 0));
    }

    #[test]
    fn queries_get_the_values_the_note_says_the_guest_needs() {
        let mut w = World::new();
        for (i, (oid, info_len, first)) in [
            (0x0001_0106u32, 4usize, 1500u32),
            (0x0101_0101, 6, 0x0057_4802),
            (0x0001_0114, 4, 0),
            (0x0001_0107, 4, 10_000_000),
        ]
        .into_iter()
        .enumerate()
        {
            let p = w.request(i as u64 + 5, 0, &query(i as u32 + 10, oid, &[]));
            let replies = w.send(&p);
            let m = written(&w, &replies);
            assert_eq!(w32(&m, 0), 0x8000_0004);
            assert_eq!(w32(&m, 8), i as u32 + 10);
            assert_eq!(w32(&m, 0xc), 0, "status");
            assert_eq!(w32(&m, 0x10) as usize, info_len);
            assert_eq!(w32(&m, 0x14), 0x10);
            assert_eq!(m.len(), 0x18 + info_len);
            // The guest's own checks (section 6).
            let msg_len = m.len() - 8 + 8;
            assert!(msg_len - 8 >= 0x10 && msg_len - 8 - 0x10 >= info_len);
            let mut v = [0u8; 4];
            v[..info_len.min(4)].copy_from_slice(&m[0x18..0x18 + info_len.min(4)]);
            assert_eq!(u32::from_le_bytes(v), first, "oid {oid:#x}");
            if info_len == 6 {
                assert_eq!(&m[0x18..0x1e], &MAC);
            }
        }
        // Each answer went to the next section of the ring.
        assert_eq!(w.r.stats().rndis_query, 4);
        assert_eq!(w.r.stats().last_query_oid, 0x0001_0107);
    }

    #[test]
    fn the_offload_query_gets_a_valid_object_header_of_the_requested_size() {
        for (rev, size) in [(1u8, 0x70u16), (2, 0x90), (3, 0x9c)] {
            let mut w = World::new();
            let mut info = vec![0u8; usize::from(size)];
            info[0] = 0xa7;
            info[1] = rev;
            info[2..4].copy_from_slice(&size.to_le_bytes());
            let p = w.request(9, 0x10, &query(77, 0xfc01_020d, &info));
            let replies = w.send(&p);
            let m = written(&w, &replies);
            assert_eq!(w32(&m, 0xc), 0);
            let n = w32(&m, 0x10) as usize;
            assert_eq!(n, usize::from(size));
            assert_eq!(m[0x18], 0xa7);
            assert_eq!(m[0x19], rev);
            assert_eq!(u16::from_le_bytes([m[0x1a], m[0x1b]]), size);
            assert!(m[0x1c..].iter().all(|b| *b == 0), "no offload");
        }
        // A request with no header still gets a valid one.
        let mut w = World::new();
        let p = w.request(9, 0, &query(78, 0xfc01_020d, &[]));
        let replies = w.send(&p);
        let m = written(&w, &replies);
        assert_eq!((m[0x18], m[0x19]), (0xa7, 1));
        assert_eq!(u16::from_le_bytes([m[0x1a], m[0x1b]]), 0x70);
        assert_eq!(w32(&m, 0x10), 0x70);
    }

    #[test]
    fn unsupported_queries_get_an_empty_answer_that_passes_the_guest_checks() {
        let mut w = World::new();
        for oid in [0x0002_0216u32, 0x0001_0203, 0xdead_beef] {
            let p = w.request(3, 0, &query(5, oid, &[]));
            let replies = w.send(&p);
            let m = written(&w, &replies);
            assert_eq!(m.len(), 0x18);
            assert_eq!((w32(&m, 0x10), w32(&m, 0x14)), (0, 0x10));
            assert_eq!(w32(&m, 0xc), STATUS_NOT_SUPPORTED);
        }
    }

    #[test]
    fn sets_get_set_c_with_status_zero_for_offload_and_filter() {
        let mut w = World::new();
        for (oid, status) in [
            (0xfc01_020cu32, 0),
            (0x0001_010e, 0),
            (0x1234, STATUS_NOT_SUPPORTED),
        ] {
            let p = w.request(3, 0, &rndis_req(5, 6, &[oid, 4, 0x14, 0, 0x0d]));
            let replies = w.send(&p);
            let m = written(&w, &replies);
            assert_eq!(m.len(), 0x10);
            assert_eq!((w32(&m, 0), w32(&m, 4), w32(&m, 8)), (0x8000_0005, 0x10, 6));
            assert_eq!(w32(&m, 0xc), status);
        }
        assert_eq!(w.r.stats().rndis_set, 3);
        assert_eq!(w.r.stats().last_set_oid, 0x1234);
    }

    #[test]
    fn sections_rotate_over_a_receive_buffer_of_non_adjacent_pages() {
        let mut w = World::new();
        let mut offsets = Vec::new();
        for i in 0..(RECV_SECTION_RING + 1) {
            let p = w.request(u64::from(i), 0, &query(i, 0x0001_0106, &[]));
            let replies = w.send(&p);
            offsets.push(w32(&replies[0].payload, 12));
            let m = written(&w, &replies);
            assert_eq!(w32(&m, 8), i);
        }
        assert_eq!(offsets[0], 0);
        assert_eq!(offsets[1], 1728);
        assert_eq!(
            offsets[usize::try_from(RECV_SECTION_RING).unwrap()],
            0,
            "wrapped"
        );
    }

    #[test]
    fn a_request_may_cross_a_page_in_two_ranges_or_one_range_with_two_pfns() {
        let mut w = World::new();
        let q = query(31, 0x0001_0106, &[]);
        // Two ranges, one page each (the netvsc form): the request's tail starts the second page.
        let (head, tail) = q.split_at(0x10);
        assert!(w.mem.write(REQ_PFN * 4096 + 0xff0, head));
        assert!(w.mem.write((REQ_PFN + 1) * 4096, tail));
        let p = gpa_direct(
            7,
            &[
                (0x10, 0xff0, &[REQ_PFN]),
                (u32::try_from(tail.len()).unwrap(), 0, &[REQ_PFN + 1]),
            ],
            &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        );
        let replies = w.send(&p);
        assert_eq!(w32(&written(&w, &replies), 8), 31);
        // One range with a pfn array (the storvsc form).
        let p = gpa_direct(
            8,
            &[(
                u32::try_from(q.len()).unwrap(),
                0xff0,
                &[REQ_PFN, REQ_PFN + 1],
            )],
            &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        );
        let replies = w.send(&p);
        assert_eq!(w32(&written(&w, &replies), 8), 31);
    }

    #[test]
    fn an_inband_send_rndis_pkt_is_completed_without_being_read() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(
            6,
            0x77,
            &msg(&[(0, 0x6b), (4, 0), (8, 3), (12, 60)]),
        ));
        assert_eq!(replies.len(), 1);
        assert_eq!(
            (replies[0].packet_type, replies[0].transaction_id),
            (0xb, 0x77)
        );
        assert_eq!(&replies[0].payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
        let s = r.stats();
        assert_eq!((s.data_completed, s.accounted(), s.packets), (1, 1, 1));
    }

    #[test]
    fn halt_data_and_unknown_messages_are_only_completed() {
        let mut w = World::new();
        let p = w.request(1, 0, &rndis_req(3, 1, &[]));
        let replies = w.send(&p);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].packet_type, 0xb);
        // Channel type 0 (data) with a valid INIT inside: no RNDIS answer.
        assert!(
            w.mem
                .write(REQ_PFN * 4096, &rndis_req(2, 1, &[1, 0, 0x4000]))
        );
        let p = gpa_direct(2, &[(0x18, 0, &[REQ_PFN])], &msg(&[(0, 0x6b), (4, 0)]));
        let replies = w.send(&p);
        assert_eq!(replies.len(), 1);
        let s = w.r.stats();
        assert_eq!(
            (s.rndis_completed_only, s.rndis_answered, s.rndis_dropped),
            (2, 2, 0)
        );
    }

    #[test]
    fn hostile_type_9_packets_get_no_reply_and_are_counted() {
        let mut w = World::new();
        let ok_nvsp = msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]);
        let init = rndis_req(2, 1, &[1, 0, 0x4000]);
        assert!(w.mem.write(REQ_PFN * 4096, &init));
        let cases: Vec<(&str, Packet)> = vec![
            ("no ranges", gpa_direct(1, &[], &ok_nvsp)),
            (
                "too many ranges",
                gpa_direct(1, &[(8u32, 0u32, &[REQ_PFN][..]); 9], &ok_nvsp),
            ),
            (
                "zero length",
                gpa_direct(1, &[(0, 0, &[REQ_PFN])], &ok_nvsp),
            ),
            (
                "offset 4096",
                gpa_direct(1, &[(0x18, 4096, &[REQ_PFN, REQ_PFN + 1])], &ok_nvsp),
            ),
            (
                "offset wraps",
                gpa_direct(1, &[(0x18, u32::MAX, &[REQ_PFN])], &ok_nvsp),
            ),
            (
                "oversize length",
                gpa_direct(1, &[(u32::MAX, 0, &[REQ_PFN])], &ok_nvsp),
            ),
            (
                "over the request cap",
                gpa_direct(1, &[(0x2001, 0, &[REQ_PFN, REQ_PFN, REQ_PFN])], &ok_nvsp),
            ),
            (
                "pfn array short",
                gpa_direct(1, &[(0x1000, 0xff0, &[REQ_PFN])], &ok_nvsp),
            ),
            (
                "pfn out of range",
                gpa_direct(1, &[(0x18, 0, &[u64::MAX])], &ok_nvsp),
            ),
            (
                "pfn unbacked",
                gpa_direct(1, &[(0x18, 0, &[0x7fff_ffff])], &ok_nvsp),
            ),
            (
                "pfn wraps shift",
                gpa_direct(1, &[(0x18, 0, &[1 << 52])], &ok_nvsp),
            ),
            (
                "not a rndis nvsp",
                gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &msg(&[(0, 0x65)])),
            ),
            (
                "nvsp too short",
                gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &[0x6b, 0, 0, 0]),
            ),
        ];
        for (name, p) in &cases {
            assert!(w.send(p).is_empty(), "{name}");
        }
        // A RNDIS length larger than what the range holds, and one under 12.
        for bad in [0x1000u32, 11, 0] {
            let mut m = init.clone();
            m[4..8].copy_from_slice(&bad.to_le_bytes());
            assert!(w.mem.write(REQ_PFN * 4096, &m));
            let p = gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &ok_nvsp);
            assert!(w.send(&p).is_empty(), "rndis length {bad:#x}");
        }
        let s = w.r.stats();
        assert_eq!(s.rndis_dropped, cases.len() as u64 + 3);
        assert_eq!(s.rndis_answered, 0);
        assert_eq!(s.rndis_bad_layout + s.rndis_memory_errors, s.rndis_dropped);
        assert!(
            s.rndis_memory_errors >= 1 && s.rndis_bad_layout >= 8,
            "{s:?}"
        );
    }

    #[test]
    fn without_a_receive_buffer_or_with_a_bad_one_the_answer_is_dropped() {
        // No RECV_BUF seen.
        let mut w = World::new();
        w.r = NetvscResponder::new();
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert!(w.send(&p).is_empty());
        assert_eq!(w.r.stats().rndis_memory_errors, 1);
        // A RECV_BUF whose GPADL is unknown, or too small for the section.
        let mut w = World::new();
        let _ =
            w.r.on_packet(&packet(6, 2, &msg(&[(0, 0x65), (4, 0x99), (8, 0xcafe)])));
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert!(w.send(&p).is_empty());
        w.table.insert(0x99, vec![RECV_PFN0]);
        w.r.next_section = 1; // section 1 is at 1728, inside the one page
        assert_eq!(w.send(&p).len(), 2);
        w.r.next_section = 3; // section 3 is at 5184, past the one page
        assert!(w.send(&p).is_empty());
        assert_eq!(w.r.stats().rndis_memory_errors, 2);
    }

    #[test]
    fn without_memory_a_type_9_packet_is_still_dropped() {
        let mut w = World::new();
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert!(w.r.on_packet(&p).is_empty());
        assert_eq!(w.r.stats().rndis_dropped, 1);
    }

    #[test]
    fn the_full_probe_sequence_is_answered_in_order_and_accounting_holds() {
        let mut w = World::new();
        let mut info = vec![0u8; 0x9c];
        info[0] = 0xa7;
        info[1] = 3;
        info[2..4].copy_from_slice(&0x9cu16.to_le_bytes());
        let seq: Vec<Vec<u8>> = vec![
            rndis_req(2, 1, &[1, 0, 0x4000]),
            query(2, 0x0001_0106, &[]),
            query(3, 0x0101_0101, &[]),
            query(4, 0x0002_0216, &[]),
            query(5, 0xfc01_020d, &info),
            rndis_req(5, 6, &[0xfc01_020c, 0x1c, 0x14, 0]),
            query(7, 0x0001_0114, &[]),
            query(8, 0x0001_0107, &[]),
            query(9, 0x0001_0203, &[]),
        ];
        let mut n = 1;
        for (i, m) in seq.iter().enumerate() {
            let p = w.request(i as u64 + 4, 0, m);
            let replies = w.send(&p);
            let out = written(&w, &replies);
            assert_eq!(
                w32(&out, 8),
                u32::try_from(i + 1).unwrap(),
                "req id echoed, step {i}"
            );
            n += 1;
        }
        let s = w.r.stats();
        assert_eq!(s.rndis_answered, seq.len() as u64);
        assert_eq!(s.packets, n);
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn rndis_garbage_never_panics_and_counters_stay_consistent() {
        let mut w = World::new();
        let mut seed = 0x1234_5678_9abc_def1_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut sent = 1u64; // the RECV_BUF of `World::new`
        for _ in 0..3000 {
            let n = 40 + usize::try_from(next() % 160).unwrap();
            let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
            bytes[0] = 9;
            bytes[1] = 0;
            if next() % 2 == 0 {
                // Plausible: a short range list and a 0x6b NVSP message where the data offset points.
                bytes[2] = 5;
                bytes[3] = 0;
                bytes[20..24].copy_from_slice(&(u32::try_from(next() % 12).unwrap()).to_le_bytes());
                if bytes.len() >= 44 {
                    bytes[40..44].copy_from_slice(&0x6bu32.to_le_bytes());
                }
                bytes[28..32]
                    .copy_from_slice(&(u32::try_from(next() % 6000).unwrap()).to_le_bytes());
                bytes[24..28]
                    .copy_from_slice(&(u32::try_from(next() % 20000).unwrap()).to_le_bytes());
                bytes[32..40].copy_from_slice(&(next() % 0x5000).to_le_bytes());
            }
            let p = Packet::from_bytes(0, bytes).unwrap();
            let _ = w.send(&p);
            sent += 1;
        }
        let s = w.r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.accounted(), sent);
    }
}
