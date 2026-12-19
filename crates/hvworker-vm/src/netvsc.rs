//! Stages 1 to 3 of the network half of `docs/vmbus-storage-plan.md`: a [`ProbeResponder`] for the synthetic network
//! class that answers the NVSP (network VSP) handshake up to the two buffer registrations (stage 1), the RNDIS control
//! requests of the guest's probe (stage 2) and carries Ethernet frames both ways (stage 3, below). **There is no NIC
//! behind it, no bridge and no network on the host; whether the guest registers a net device is recorded in the plan,
//! not assumed.**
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
//! and returns two packets: a type-7 transfer-page packet (set id the `id` of the accepted `RECV_BUF`, `0xcafe` from the
//! guest observed, one range at the section, NVSP `0x6b`) and a type-0xb completion `{0x6c, 1}` for the guest's
//! transaction id (sent only if the guest's packet asked for one, flags bit 0). Answers (all **chosen**, none seen on a real host):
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
//! frame that is not an address, a NVSP message that is not `0x6b`, a RNDIS length over what the ranges hold), whose
//! pages cannot be read, that has no receive buffer or whose answer finds no free section gets **no RNDIS answer**; it is
//! counted in its reason counter and its packet is still completed with `{0x6c, 1}` (counted in
//! [`NetvscStats::rndis_error_completed`]) so the guest's send path does not fill up, or, if it did not ask for a
//! completion, counted in [`NetvscStats::rndis_dropped`]. Without memory access (plain [`ProbeResponder::on_packet`])
//! every type-9 packet is dropped as in stage 1. A `SEND_RNDIS_PKT` of channel type 0 is a data packet (stage 3).
//!
//! # Stage 3: the frame path
//!
//! **Guest to host.** A `SEND_RNDIS_PKT` of channel type 0 carries one RNDIS `PACKET_MSG` ([`RNDIS_PACKET_HEADER`] = 44
//! bytes, then per-packet information the host ignores, then the frame). Inband (type 6) the message is in a section of
//! the send buffer the guest registered (`section index @8`, `size @0xc`; the index must be below
//! `pages * 4096 / SEND_SECTION_SIZE`, the size from a RNDIS header up to [`SEND_SECTION_SIZE`], every product
//! checked, and the GPADL is read through [`ProbeMemory::read_gpadl`]); in a type-9 packet it is the concatenation of
//! the ranges ([`MAX_DATA_RANGES`] ranges of [`MAX_DATA_RANGE_PAGES`] pages and [`MAX_DATA_MESSAGE`] = 16 KiB in all).
//! [`parse_rndis_data`] checks the type, `msg_len`, `data_offset` and `data_len` and that the frame, of [`MIN_FRAME`]
//! to [`MAX_FRAME`] bytes, lies wholly inside `msg_len` and after the header. A frame goes to the [`FrameSink`]s
//! (the link's [`SharedSink`], a [`CountingSink`] with the [`FrameSummary`] of the last [`RECENT_FRAMES`] frames, and
//! the one given to [`NetvscResponder::with_sink`]); **payload bytes are never logged**. Every data packet, good or not,
//! is completed with `{0x6c, 1}` if it asked, so the guest's send path cannot fill up; a bad one is counted by reason
//! (`data_malformed` and one of `data_bad_layout`, `data_not_packet_msg`, `data_frame_too_short`,
//! `data_frame_too_long`, `data_bad_section`, `data_unreadable`) and each packet still lands in exactly one outcome
//! counter, so [`NetvscStats::accounted`] still equals `packets`.
//!
//! **Host to guest.** [`NetvscResponder::inject_frame`] (or [`NetvscLink::inject_frame`], the same queue, usable from
//! outside the probe) queues a frame of [`MIN_FRAME`] to [`MAX_INJECT_FRAME`] bytes (what fits a 1728-byte receive
//! section after the header) in a queue of [`MAX_INJECT_QUEUE`] = 64; a frame the queue has no room for is refused and
//! counted. The responder's [`ProbeResponder::on_poll`] hook, which the probe calls at the end of every poll, wraps
//! each queued frame in a `PACKET_MSG`, writes it into a free section of the receive ring (the ownership bitmap of
//! "Receive-buffer sections"), and publishes a type-7 packet whose NVSP message has channel type 0; at most
//! [`MAX_REPLIES_PER_PACKET`] frames per poll. With no receive buffer or no free section the frame stays queued
//! (`inject_no_buffer`, `inject_no_section`); a write that fails drops that frame (`inject_write_errors`). The guest's
//! `{0x6c, status}` completion frees the section and its status is counted (`inject_completed_ok`, `inject_completed_other`).
//! What the guest does with the frame (whether a net device exists to receive it) is not decided here.
//!
//! # Receive-buffer sections
//!
//! A section of the ring of [`RECV_SECTION_RING`] belongs to the guest from the moment its type-7 packet is published
//! until the guest completes that packet (type 0xb, the host's transaction id, `HOST_TXID_BASE` + n). The responder keeps
//! a bitmap of those sections and a map from transaction id to section; with every section in flight a control request
//! is refused (counted in [`NetvscStats::rndis_no_section`]), never overwritten. `INIT`, a revoke, and a `RECV_BUF` (any
//! outcome) reset the map. A `RECV_BUF` is accepted only if, with memory access, its GPADL exists and has at least
//! [`RECV_RING_PAGES`] pages; the lookup is scoped by the host to GPADLs of this channel other than its ring
//! (`hvworker_vmbus::Host::poll_probes`). Otherwise it is answered with [`NVSP_STATUS_FAIL`].
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`NetvscStats`] of saturating `u64` counters; nothing the guest chooses grows it.
//! At most [`MAX_RANGES`] ranges of at most [`MAX_RANGE_PAGES`] pages and [`MAX_RNDIS_REQUEST`] bytes in all are read per
//! packet, at most two replies are returned per packet, and every memory operation is bounded by
//! [`hvworker_vmbus::probe::ProbeMemory`]. No input panics.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use hvworker_vmbus::probe::{
    MAX_REPLIES_PER_PACKET, Packet, PacketKind, ProbeMemory, ProbeResponder, Reply,
};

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
/// Pages of the receive buffer the responder writes into (the first [`RECV_SECTION_RING`] sections); a `RECV_BUF`
/// whose GPADL is smaller is refused. `ceil(16 * 1728 / 4096)` = 7.
pub const RECV_RING_PAGES: usize =
    (RECV_SECTION_RING as usize * RECV_SECTION_SIZE as usize).div_ceil(4096);
/// The status of a refused `RECV_BUF_COMPLETE`: any value other than 1 makes the guest fail its probe with -22
/// (`docs/netvsc-from-kernel-image.md` section 7). 2 is the Linux header's `NVSP_STAT_FAIL`, from memory:
/// **unconfirmed** (the guest only compares with 1).
pub const NVSP_STATUS_FAIL: u32 = 2;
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

/// Bytes of the RNDIS `PACKET_MSG` header the guest sends and the host builds (`docs/netvsc-from-kernel-image.md`
/// section 6, "PACKET"): the 8-byte message header and the 36 bytes of data-offset, data-length, OOB and
/// per-packet-info fields, the connection handle and the reserved word.
pub const RNDIS_PACKET_HEADER: usize = 0x2c;
/// `MessageType` of a RNDIS `PACKET_MSG`.
pub const RNDIS_PACKET_MSG: u32 = 1;
/// Smallest Ethernet frame (two MACs and an EtherType) the data path hands to a sink.
pub const MIN_FRAME: usize = 14;
/// Largest Ethernet frame the data path hands to a sink: a 9000-byte MTU and the 14-byte header. **Chosen.**
pub const MAX_FRAME: usize = 9014;
/// Most bytes of one guest data message (RNDIS header, per-packet info and frame) read from guest memory. **Chosen.**
pub const MAX_DATA_MESSAGE: usize = 16 * 1024;
/// Most ranges read from one type-9 data packet. **Chosen.**
pub const MAX_DATA_RANGES: usize = 20;
/// Most pages one range of a type-9 data packet may name (`MAX_DATA_MESSAGE` and an offset, in pages). **Chosen.**
pub const MAX_DATA_RANGE_PAGES: usize = 5;
/// Frames the default sink keeps for inspection. **Chosen.**
pub const RECENT_FRAMES: usize = 16;
/// Frames waiting for a free receive section; the 65th is refused. **Chosen.**
pub const MAX_INJECT_QUEUE: usize = 64;
/// The longest frame [`NetvscLink::inject_frame`] takes: what fits a receive section after the RNDIS header
/// (`1728 - 44` = 1684). **Chosen**: it is the section size the host advertised, not a limit of the guest.
pub const MAX_INJECT_FRAME: usize = RECV_SECTION_SIZE as usize - RNDIS_PACKET_HEADER;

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
    /// `REVOKE_RECV_BUF` (guest to host, on teardown; layout not read, **unconfirmed**).
    pub const REVOKE_RECV_BUF: u32 = 0x67;
    /// `REVOKE_SEND_BUF` (guest to host, on teardown; layout not read, **unconfirmed**).
    pub const REVOKE_SEND_BUF: u32 = 0x6a;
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
    /// `RECV_BUF` answered with status 1.
    pub recv_buf: u64,
    /// `RECV_BUF` refused (GPADL unknown or under [`RECV_RING_PAGES`] pages) with [`NVSP_STATUS_FAIL`].
    pub recv_buf_refused: u64,
    /// `SEND_BUF` answered.
    pub send_buf: u64,
    /// `REVOKE_RECV_BUF` accepted silently (the receive buffer and every section in flight were forgotten).
    pub revoke_recv_buf: u64,
    /// `REVOKE_SEND_BUF` accepted silently.
    pub revoke_send_buf: u64,
    /// Type-9 (GPA direct) packets that produced no reply (see the reason counters below).
    pub rndis_dropped: u64,
    /// Type-9 packets whose error (a reason counter below) was still completed with `{0x6c, 1}`.
    pub rndis_error_completed: u64,
    /// Type-9 packets answered on the control channel (an RNDIS response and a completion, or a completion alone).
    pub rndis_answered: u64,
    /// Type-9 packets of NVSP channel type other than 1 (data), completed only. Not in `rndis_answered`.
    pub rndis_data_completed: u64,
    /// Packets that needed only a `{0x6c, 1}` completion whose guest packet did not ask for one (flags bit 0 clear),
    /// so nothing was sent.
    pub completions_not_requested: u64,
    /// Guest completions of a type-7 packet of this responder (a receive-buffer section was released).
    pub completions_matched: u64,
    /// Guest completions of a transaction id this responder has no section in flight for.
    pub completions_unmatched: u64,
    /// Type-9 control packets with an answer, refused because every section of the ring was still with the guest.
    pub rndis_no_section: u64,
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
    // ---- Stage 3: the frame path. These detail the outcome counters above (a data packet is still counted once in
    // `rndis_data_completed`, `data_completed` or `completions_not_requested`), so `accounted()` is unchanged. ----
    /// Ethernet frames the guest sent that were handed to the sink.
    pub data_frames: u64,
    /// Bytes of those frames.
    pub data_bytes: u64,
    /// Data packets that were completed without a frame reaching the sink (every reason below counts here too).
    pub data_malformed: u64,
    /// ... the RNDIS message was not a `PACKET_MSG`.
    pub data_not_packet_msg: u64,
    /// ... the RNDIS lengths or offsets did not fit the message.
    pub data_bad_layout: u64,
    /// ... the frame was under [`MIN_FRAME`] bytes.
    pub data_frame_too_short: u64,
    /// ... the frame was over [`MAX_FRAME`] bytes.
    pub data_frame_too_long: u64,
    /// ... the send-buffer section index or size was out of range, or the message was not in channel type 0.
    pub data_bad_section: u64,
    /// ... there was no send buffer, or no memory access, or the guest's pages could not be read.
    pub data_unreadable: u64,
    /// Guest completions of a data frame (a type-7 packet from [`NetvscResponder::inject_frame`]) with status 1.
    pub inject_completed_ok: u64,
    /// Guest completions of such a packet with any other status, and the most recent status of either kind.
    pub inject_completed_other: u64,
    /// The status word of the guest's most recent completion of an injected frame, `None` before one.
    pub last_inject_status: Option<u32>,
    /// Frames put in the receive buffer and published to the guest.
    pub inject_published: u64,
    /// Polls that found a queued frame and every section of the ring with the guest (the frame stays queued).
    pub inject_no_section: u64,
    /// Polls that found a queued frame and no receive buffer (the frame stays queued).
    pub inject_no_buffer: u64,
    /// Queued frames dropped because the write into the receive buffer failed.
    pub inject_write_errors: u64,
    /// Frames accepted into the queue.
    pub inject_queued: u64,
    /// Frames refused because the queue held [`MAX_INJECT_QUEUE`] already.
    pub inject_refused_full: u64,
    /// Frames refused for being under [`MIN_FRAME`] or over [`MAX_INJECT_FRAME`] bytes.
    pub inject_refused_size: u64,
}

impl NetvscStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.init_accepted
            .saturating_add(self.init_refused)
            .saturating_add(self.recv_buf)
            .saturating_add(self.recv_buf_refused)
            .saturating_add(self.send_buf)
            .saturating_add(self.rndis_answered)
            .saturating_add(self.rndis_error_completed)
            .saturating_add(self.rndis_data_completed)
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
            .saturating_add(self.revoke_recv_buf)
            .saturating_add(self.revoke_send_buf)
            .saturating_add(self.completions_not_requested)
            .saturating_add(self.guest_completions)
            .saturating_add(self.dropped())
    }
}

/// What a [`FrameSink`] is told about a frame the guest sent: the two MACs, the EtherType and the length. Never the
/// payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSummary {
    /// Destination MAC.
    pub dst: [u8; 6],
    /// Source MAC.
    pub src: [u8; 6],
    /// EtherType, host order (the two bytes at offset 12, big-endian on the wire).
    pub ethertype: u16,
    /// Length of the whole frame in bytes.
    pub len: usize,
}

impl FrameSummary {
    /// The summary of `frame`, `None` if it is under [`MIN_FRAME`] bytes.
    #[must_use]
    pub fn of(frame: &[u8]) -> Option<Self> {
        let header = frame.get(..MIN_FRAME)?;
        Some(Self {
            dst: header[0..6].try_into().ok()?,
            src: header[6..12].try_into().ok()?,
            ethertype: u16::from_be_bytes([header[12], header[13]]),
            len: frame.len(),
        })
    }
}

/// Where the frames the guest sends go. Called with a frame of [`MIN_FRAME`]..=[`MAX_FRAME`] bytes. An implementation
/// must not log the payload; it runs while the poll's responder lock is held, so it must not block.
pub trait FrameSink: Send + fmt::Debug {
    /// One Ethernet frame (no FCS) the guest sent.
    fn on_frame(&mut self, frame: &[u8]);
}

/// The default sink: counts frames and bytes and keeps the [`FrameSummary`] of the last [`RECENT_FRAMES`] frames.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountingSink {
    /// Frames seen.
    pub frames: u64,
    /// Bytes of those frames.
    pub bytes: u64,
    /// The last [`RECENT_FRAMES`] frames, oldest first.
    pub recent: VecDeque<FrameSummary>,
}

impl FrameSink for CountingSink {
    fn on_frame(&mut self, frame: &[u8]) {
        self.frames = self.frames.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
        if let Some(summary) = FrameSummary::of(frame) {
            if self.recent.len() >= RECENT_FRAMES {
                self.recent.pop_front();
            }
            self.recent.push_back(summary);
        }
    }
}

/// A [`CountingSink`] that can be read from outside the responder (the probe owns the responder).
#[derive(Clone, Debug, Default)]
pub struct SharedSink(Arc<Mutex<CountingSink>>);

impl SharedSink {
    /// A copy of the sink's state now.
    #[must_use]
    pub fn snapshot(&self) -> CountingSink {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl FrameSink for SharedSink {
    fn on_frame(&mut self, frame: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_frame(frame);
    }
}

/// Why [`NetvscLink::inject_frame`] refused a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectRefused {
    /// Under [`MIN_FRAME`] bytes.
    TooShort,
    /// Over [`MAX_INJECT_FRAME`] bytes.
    TooLong,
    /// [`MAX_INJECT_QUEUE`] frames are already waiting.
    QueueFull,
}

#[derive(Debug, Default)]
struct Inbound {
    frames: VecDeque<Vec<u8>>,
    queued: u64,
    refused_full: u64,
    refused_size: u64,
    /// Bumped by every [`NetvscLink::pop_injected`]: a frame the responder read before it is no longer the front.
    epoch: u64,
    /// Frames removed from the queue, by the responder or by [`NetvscLink::pop_injected`]; `queued` is
    /// `popped` plus the frames still waiting.
    popped: u64,
}

/// The two ends a test or a host needs besides the responder itself: the sink the guest's frames reach and the queue
/// of frames to deliver to the guest. Cloneable; every clone sees the same state.
#[derive(Clone, Debug, Default)]
pub struct NetvscLink {
    sink: SharedSink,
    inbound: Arc<Mutex<Inbound>>,
}

impl NetvscLink {
    /// A link with an empty sink and queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The default sink, for [`SharedSink::snapshot`].
    #[must_use]
    pub fn sink(&self) -> &SharedSink {
        &self.sink
    }

    /// Queues one Ethernet frame (no FCS) for delivery to the guest; the responder publishes it at the next poll that
    /// finds a receive section free.
    ///
    /// # Errors
    /// [`InjectRefused`], counted in [`NetvscStats`], if the frame is under [`MIN_FRAME`] or over [`MAX_INJECT_FRAME`]
    /// bytes or [`MAX_INJECT_QUEUE`] frames already wait.
    pub fn inject_frame(&self, frame: &[u8]) -> Result<(), InjectRefused> {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if frame.len() < MIN_FRAME || frame.len() > MAX_INJECT_FRAME {
            q.refused_size = q.refused_size.saturating_add(1);
            return Err(if frame.len() < MIN_FRAME {
                InjectRefused::TooShort
            } else {
                InjectRefused::TooLong
            });
        }
        if q.frames.len() >= MAX_INJECT_QUEUE {
            q.refused_full = q.refused_full.saturating_add(1);
            return Err(InjectRefused::QueueFull);
        }
        q.frames.push_back(frame.to_vec());
        q.queued = q.queued.saturating_add(1);
        Ok(())
    }

    /// Frames waiting for a section.
    #[must_use]
    pub fn queue_len(&self) -> usize {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .frames
            .len()
    }

    /// Takes back the oldest frame still waiting for the guest. For a host that resets a session, or a test that
    /// stands in for the guest; the responder uses the same queue, so a frame taken here is never delivered.
    #[must_use]
    pub fn pop_injected(&self) -> Option<Vec<u8>> {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.epoch = q.epoch.wrapping_add(1);
        let f = q.frames.pop_front();
        q.popped = q.popped.saturating_add(u64::from(f.is_some()));
        f
    }

    /// Frames removed from the queue so far, by the responder and by [`NetvscLink::pop_injected`]. For
    /// reconciliation: frames accepted by `inject_frame` equal `popped` plus [`NetvscLink::queue_len`].
    #[must_use]
    pub fn popped(&self) -> u64 {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .popped
    }

    /// The oldest waiting frame and the epoch it was read at; pass the epoch to `pop_claimed`.
    fn front(&self) -> Option<(Vec<u8>, u64)> {
        let q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.frames.front().cloned().map(|f| (f, q.epoch))
    }

    /// Remove the front frame if no [`NetvscLink::pop_injected`] ran since `front` returned `epoch`. `false`
    /// means a reset took the frame (and possibly more) meanwhile: the caller must discard its copy, and the
    /// frame now at the front, which it never read, stays queued.
    fn pop_claimed(&self, epoch: u64) -> bool {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.epoch != epoch || q.frames.pop_front().is_none() {
            return false;
        }
        q.popped = q.popped.saturating_add(1);
        true
    }

    fn counters(&self) -> (u64, u64, u64) {
        let q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (q.queued, q.refused_full, q.refused_size)
    }
}

/// Why a guest data message yielded no frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// Under [`RNDIS_PACKET_HEADER`] bytes.
    Truncated,
    /// The message type was not [`RNDIS_PACKET_MSG`].
    NotPacketMsg,
    /// `msg_len` under the header or over the bytes read, or the data range outside the message or inside the header.
    BadLayout,
    /// The frame is under [`MIN_FRAME`] bytes.
    FrameTooShort,
    /// The frame is over [`MAX_FRAME`] bytes.
    FrameTooLong,
}

/// The Ethernet frame inside a RNDIS `PACKET_MSG` (`docs/netvsc-from-kernel-image.md` section 6): `msg_len @4`,
/// `data_offset @8` (from byte 8) and `data_len @0xc`. Per-packet information is ignored. Every offset is checked.
///
/// # Errors
/// [`DataError`] for every input that is not a `PACKET_MSG` holding a frame of [`MIN_FRAME`]..=[`MAX_FRAME`] bytes
/// wholly inside `msg_len`.
pub fn parse_rndis_data(msg: &[u8]) -> Result<&[u8], DataError> {
    if msg.len() < RNDIS_PACKET_HEADER {
        return Err(DataError::Truncated);
    }
    if u32_at(msg, 0) != Some(RNDIS_PACKET_MSG) {
        return Err(DataError::NotPacketMsg);
    }
    let field = |at| u32_at(msg, at).and_then(|v| usize::try_from(v).ok());
    let (Some(msg_len), Some(data_offset), Some(data_len)) = (field(4), field(8), field(0xc))
    else {
        return Err(DataError::Truncated);
    };
    if msg_len < RNDIS_PACKET_HEADER || msg_len > msg.len() {
        return Err(DataError::BadLayout);
    }
    // `data_offset` counts from byte 8; the data may not start inside the 44-byte header.
    let start = data_offset.checked_add(8).ok_or(DataError::BadLayout)?;
    let end = start.checked_add(data_len).ok_or(DataError::BadLayout)?;
    if start < RNDIS_PACKET_HEADER || end > msg_len {
        return Err(DataError::BadLayout);
    }
    if data_len < MIN_FRAME {
        return Err(DataError::FrameTooShort);
    }
    if data_len > MAX_FRAME {
        return Err(DataError::FrameTooLong);
    }
    Ok(&msg[start..end])
}

/// A RNDIS `PACKET_MSG` carrying `frame`, no out-of-band data and no per-packet information.
fn rndis_packet_msg(frame: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; RNDIS_PACKET_HEADER];
    le32(&mut m, 0, RNDIS_PACKET_MSG);
    le32(
        &mut m,
        4,
        u32::try_from(RNDIS_PACKET_HEADER + frame.len()).unwrap_or(u32::MAX),
    );
    // Data starts right after the header; the offset counts from byte 8.
    le32(
        &mut m,
        8,
        u32::try_from(RNDIS_PACKET_HEADER - 8).unwrap_or(0),
    );
    le32(&mut m, 0xc, u32::try_from(frame.len()).unwrap_or(0));
    m.extend_from_slice(frame);
    m
}

/// What the type-9 reader may take from one packet.
#[derive(Clone, Copy)]
struct ReadLimits {
    ranges: usize,
    bytes: usize,
    pages: usize,
}

const CONTROL_LIMITS: ReadLimits = ReadLimits {
    ranges: MAX_RANGES,
    bytes: MAX_RNDIS_REQUEST,
    pages: MAX_RANGE_PAGES,
};

const DATA_LIMITS: ReadLimits = ReadLimits {
    ranges: MAX_DATA_RANGES,
    bytes: MAX_DATA_MESSAGE,
    pages: MAX_DATA_RANGE_PAGES,
};

/// Answers the NVSP handshake, the RNDIS control requests and the data path; see the module notes.
#[derive(Debug, Default)]
pub struct NetvscResponder {
    stats: NetvscStats,
    shared: Option<Arc<Mutex<NetvscStats>>>,
    recv_gpadl: Option<u32>,
    send_gpadl: Option<u32>,
    /// The id (u16 at payload 8) of the last accepted `RECV_BUF`, echoed as the transfer-page set id.
    recv_set_id: u16,
    next_section: u32,
    /// Bit `n` is set while section `n` of the ring holds an answer the guest has not completed.
    in_flight: u32,
    /// (host transaction id of a type-7 packet, section it published, whether it carries a data frame), at most
    /// [`RECV_SECTION_RING`] entries.
    pending: Vec<(u64, u32, bool)>,
    /// Type-7 packets sent, for their transaction ids.
    host_txids: u64,
    /// Where the guest's frames go.
    sink: Option<Box<dyn FrameSink>>,
    link: NetvscLink,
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
        let mut s = self.stats;
        let (queued, refused_full, refused_size) = self.link.counters();
        s.inject_queued = queued;
        s.inject_refused_full = refused_full;
        s.inject_refused_size = refused_size;
        s
    }

    /// A responder whose sink and inbound queue are those of `link`.
    #[must_use]
    pub fn with_link(link: NetvscLink) -> Self {
        Self {
            link,
            ..Self::default()
        }
    }

    /// As [`NetvscResponder::with_link`], also publishing counters to `shared` after every packet and poll.
    #[must_use]
    pub fn with_link_and_stats(link: NetvscLink, shared: Arc<Mutex<NetvscStats>>) -> Self {
        Self {
            link,
            shared: Some(shared),
            ..Self::default()
        }
    }

    /// Hands every frame the guest sends to `sink` as well as to the link's default sink.
    #[must_use]
    pub fn with_sink(mut self, sink: Box<dyn FrameSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// The link of this responder (its default sink and its inbound queue).
    #[must_use]
    pub fn link(&self) -> &NetvscLink {
        &self.link
    }

    /// Queues a frame for the guest; see [`NetvscLink::inject_frame`].
    ///
    /// # Errors
    /// [`InjectRefused`] as for [`NetvscLink::inject_frame`].
    pub fn inject_frame(&self, frame: &[u8]) -> Result<(), InjectRefused> {
        self.link.inject_frame(frame)
    }

    /// A factory whose responders share `link` and publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_link(
        link: NetvscLink,
        shared: Arc<Mutex<NetvscStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(Self::with_link_and_stats(link.clone(), Arc::clone(&shared)))
        })
    }

    /// The GPADL of the accepted receive buffer, `None` before one or after an INIT or revoke.
    #[must_use]
    pub fn recv_gpadl(&self) -> Option<u32> {
        self.recv_gpadl
    }

    /// The GPADL of the send buffer the guest registered, `None` before one or after an INIT or revoke.
    #[must_use]
    pub fn send_gpadl(&self) -> Option<u32> {
        self.send_gpadl
    }

    /// Receive-buffer sections holding an answer the guest has not yet completed.
    #[must_use]
    pub fn sections_in_flight(&self) -> u32 {
        self.in_flight.count_ones()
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
                *guard = self.stats();
            }
        }
    }

    fn handle(&mut self, packet: &Packet, memory: Option<&mut ProbeMemory<'_>>) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        if packet.kind() == PacketKind::GpaDirect {
            // `rndis` counts its own outcome; without memory nothing can be read.
            return if let Some(memory) = memory {
                self.rndis(packet, memory)
            } else {
                bump(&mut self.stats.rndis_dropped);
                Vec::new()
            };
        }
        self.handle_other(packet, memory).into_iter().collect()
    }

    /// Forgets the receive buffer and every section in flight (INIT, a revoke, a refused or replaced RECV_BUF).
    fn reset_sections(&mut self) {
        self.recv_gpadl = None;
        self.next_section = 0;
        self.in_flight = 0;
        self.pending.clear();
    }

    /// A guest completion of one of this responder's type-7 packets frees its section. `status` is the status word of
    /// the guest's `{0x6c, status}` message, if the completion carried one.
    fn release(&mut self, txid: u64, status: Option<u32>) {
        if let Some(i) = self.pending.iter().position(|(t, _, _)| *t == txid) {
            let (_, section, data) = self.pending.swap_remove(i);
            self.in_flight &= !(1u32 << section);
            bump(&mut self.stats.completions_matched);
            if data {
                // The guest's own verdict on a frame we delivered: 1 is success. Which status values the guest
                // sends for which failure is from memory of the Linux driver: unconfirmed.
                if status == Some(1) {
                    bump(&mut self.stats.inject_completed_ok);
                } else {
                    bump(&mut self.stats.inject_completed_other);
                }
                self.stats.last_inject_status = status;
            }
        } else {
            bump(&mut self.stats.completions_unmatched);
        }
    }

    /// The next section of the ring the guest does not own, in rotation order; `None` if all of them are in flight.
    fn free_section(&self) -> Option<u32> {
        (0..RECV_SECTION_RING)
            .map(|i| self.next_section.wrapping_add(i) % RECV_SECTION_RING)
            .find(|s| self.in_flight & (1u32 << s) == 0)
    }

    /// `RECV_BUF`: validates the GPADL when memory access is available, replaces any earlier buffer and answers.
    fn on_recv_buf(&mut self, packet: &Packet, memory: Option<&ProbeMemory<'_>>) -> Option<Reply> {
        let payload = packet.payload();
        let txid = packet.transaction_id;
        let (Some(handle), Some(id)) = (u32_at(payload, 4), payload.get(8..10)) else {
            bump(&mut self.stats.dropped_length);
            return None;
        };
        self.stats.last_recv_gpadl = handle;
        self.reset_sections();
        // With memory access the GPADL must exist (for this channel, see `Host::poll_probes`) and hold the pages
        // the ring needs. Without it (`on_packet`) nothing can be checked here; `write_gpadl` still bounds
        // every write by the GPADL's own length.
        let usable = memory.is_none_or(|m| {
            m.gpadl_pfns(handle)
                .is_some_and(|pfns| pfns.len() >= RECV_RING_PAGES)
        });
        if !usable {
            bump(&mut self.stats.recv_buf_refused);
            return Some(completion(
                txid,
                &[(0, nvsp::SEND_RECV_BUF_COMPLETE), (4, NVSP_STATUS_FAIL)],
            ));
        }
        bump(&mut self.stats.recv_buf);
        self.recv_gpadl = Some(handle);
        self.recv_set_id = u16::from_le_bytes([id[0], id[1]]);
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

    fn handle_other(
        &mut self,
        packet: &Packet,
        mut memory: Option<&mut ProbeMemory<'_>>,
    ) -> Option<Reply> {
        match packet.kind() {
            PacketKind::Inband => {}
            PacketKind::GpaDirect => return None,
            PacketKind::Completion => {
                bump(&mut self.stats.guest_completions);
                let status = u32_at(packet.payload(), 4);
                self.release(packet.transaction_id, status);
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
                // A new session: whatever the guest registered before is forgotten.
                self.reset_sections();
                self.send_gpadl = None;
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
                // A frame placed in a send-buffer section: read and handed to the sink if it is well formed; either
                // way the packet is completed, if the guest asked for a completion.
                self.inband_data(packet, memory.as_deref_mut());
                if packet.completion_requested() {
                    bump(&mut self.stats.data_completed);
                    Some(completion(
                        txid,
                        &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
                    ))
                } else {
                    bump(&mut self.stats.completions_not_requested);
                    None
                }
            }
            nvsp::SEND_NDIS_VER => {
                bump(&mut self.stats.ndis_ver);
                None
            }
            nvsp::SEND_RECV_BUF => self.on_recv_buf(packet, memory.as_deref()),
            nvsp::SEND_SEND_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.send_buf);
                self.stats.last_send_gpadl = handle;
                self.send_gpadl = Some(handle);
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_SEND_BUF_COMPLETE),
                        (4, 1),
                        (8, SEND_SECTION_SIZE),
                    ],
                ))
            }
            nvsp::REVOKE_RECV_BUF => {
                // Whether the guest asks for a completion of a revoke is not in the note; none is sent.
                bump(&mut self.stats.revoke_recv_buf);
                self.reset_sections();
                None
            }
            nvsp::REVOKE_SEND_BUF => {
                bump(&mut self.stats.revoke_send_buf);
                self.send_gpadl = None;
                None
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
    fn read_request(
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
        limits: ReadLimits,
    ) -> Result<Vec<u8>, Reject> {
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
        if count == 0 || count > limits.ranges {
            return Err(Reject::Layout);
        }
        let mut pos = 0x18usize;
        let mut request = Vec::new();
        for _ in 0..count {
            let len = u32_at(b, pos).ok_or(Reject::Layout)?;
            let offset = u32_at(b, pos + 4).ok_or(Reject::Layout)?;
            let len = usize::try_from(len).map_err(|_| Reject::Layout)?;
            let offset = usize::try_from(offset).map_err(|_| Reject::Layout)?;
            if len == 0 || offset >= 4096 || request.len() + len > limits.bytes {
                return Err(Reject::Layout);
            }
            let pages = (offset + len).div_ceil(4096);
            let end = pos + 8 + 8 * pages;
            if pages > limits.pages || end > nvsp_at {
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
                let oid = u32_at(msg, 0xc)?;
                bump(&mut self.stats.rndis_query);
                self.stats.last_query_oid = oid;
                Some(Self::query_answer(msg, req_id, oid))
            }
            rndis::SET => {
                let oid = u32_at(msg, 0xc)?;
                bump(&mut self.stats.rndis_set);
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

    /// The `{0x6c, 1}` completion of a guest packet, if it asked for one.
    fn ack(packet: &Packet) -> Option<Reply> {
        packet.completion_requested().then(|| {
            completion(
                packet.transaction_id,
                &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
            )
        })
    }

    /// An error path: the reason counter was bumped by the caller; the guest's packet is still completed if it asked.
    fn fail(&mut self, ack: Option<Reply>) -> Vec<Reply> {
        if let Some(ack) = ack {
            bump(&mut self.stats.rndis_error_completed);
            vec![ack]
        } else {
            bump(&mut self.stats.rndis_dropped);
            Vec::new()
        }
    }

    /// One type-9 packet: read the request, build the answer, write it to the receive buffer, return the type-7 packet
    /// and the completion. Every outcome is counted exactly once: `rndis_answered`, `rndis_data_completed`,
    /// `completions_not_requested`, `rndis_error_completed` or `rndis_dropped`. A failure still completes the guest's
    /// packet (if it asked), so its send path does not fill up.
    fn rndis(&mut self, packet: &Packet, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let ack = Self::ack(packet);
        let nvsp = packet.payload();
        if u32_at(nvsp, 0) != Some(nvsp::SEND_RNDIS_PKT) || nvsp.len() < 12 {
            bump(&mut self.stats.rndis_bad_layout);
            return self.fail(ack);
        }
        // The NVSP message: channel type @4 (0 = data, 1 = control), the send-buffer index @8.
        let channel_type = u32_at(nvsp, 4).unwrap_or(u32::MAX);
        if channel_type == 0 {
            return self.data_gpa_direct(packet, memory, ack);
        }
        if channel_type != 1 {
            return if ack.is_some() {
                bump(&mut self.stats.rndis_data_completed);
                ack.into_iter().collect()
            } else {
                bump(&mut self.stats.completions_not_requested);
                Vec::new()
            };
        }
        let request = match Self::read_request(packet, memory, CONTROL_LIMITS) {
            Ok(r) => r,
            Err(Reject::Layout) => {
                bump(&mut self.stats.rndis_bad_layout);
                return self.fail(ack);
            }
            Err(Reject::Memory) => {
                bump(&mut self.stats.rndis_memory_errors);
                return self.fail(ack);
            }
        };
        let length = u32_at(&request, 4).and_then(|l| usize::try_from(l).ok());
        let Some(length) = length.filter(|l| (12..=request.len()).contains(l)) else {
            bump(&mut self.stats.rndis_bad_layout);
            return self.fail(ack);
        };
        let message = &request[..length];
        let Some(response) = self.respond(message) else {
            if ack.is_some() {
                bump(&mut self.stats.rndis_completed_only);
                bump(&mut self.stats.rndis_answered);
            } else {
                bump(&mut self.stats.completions_not_requested);
            }
            return ack.into_iter().collect();
        };
        let Some(handle) = self.recv_gpadl else {
            bump(&mut self.stats.rndis_memory_errors);
            return self.fail(ack);
        };
        let Some(section) = self.free_section() else {
            bump(&mut self.stats.rndis_no_section);
            return self.fail(ack);
        };
        let offset = section * RECV_SECTION_SIZE;
        if response.len() > RECV_SECTION_SIZE as usize
            || memory
                .write_gpadl(handle, offset as usize, &response)
                .is_err()
        {
            bump(&mut self.stats.rndis_memory_errors);
            return self.fail(ack);
        }
        let transfer = self.publish_section(section, response.len(), 1);
        bump(&mut self.stats.rndis_answered);
        let mut replies = vec![transfer];
        replies.extend(ack);
        replies
    }

    /// Marks `section` the guest's and returns the type-7 packet that publishes `len` bytes of it: set id the id of
    /// the accepted `RECV_BUF`, one range at the section, NVSP `SEND_RNDIS_PKT` of `channel_type` (1 control, 0 data).
    /// The section stays the guest's until it completes the packet.
    fn publish_section(&mut self, section: u32, len: usize, channel_type: u32) -> Reply {
        let offset = section * RECV_SECTION_SIZE;
        self.next_section = (section + 1) % RECV_SECTION_RING;
        let txid = HOST_TXID_BASE.wrapping_add(self.host_txids);
        self.host_txids = self.host_txids.wrapping_add(1);
        self.in_flight |= 1u32 << section;
        self.pending.push((txid, section, channel_type == 0));
        // Transfer-page packet payload: set id u16 @0, sender-owns u8 @2, range count u32 @4, one range
        // {byte count, byte offset} @8, then the NVSP message (data offset 4, i.e. 32 bytes into the packet).
        let mut payload = vec![0u8; 16 + NVSP_REPLY_LEN];
        payload[0..2].copy_from_slice(&self.recv_set_id.to_le_bytes());
        payload[2] = 1;
        le32(&mut payload, 4, 1);
        le32(&mut payload, 8, u32::try_from(len).unwrap_or(0));
        le32(&mut payload, 12, offset);
        le32(&mut payload, 16, nvsp::SEND_RNDIS_PKT);
        le32(&mut payload, 20, channel_type);
        le32(&mut payload, 24, u32::MAX);
        Reply {
            packet_type: 7,
            flags: 1,
            transaction_id: txid,
            payload,
        }
    }

    /// A data packet of any kind is done: the guest's completion, or the note that it asked for none.
    fn data_done(&mut self, ack: Option<Reply>) -> Vec<Reply> {
        if ack.is_some() {
            bump(&mut self.stats.rndis_data_completed);
        } else {
            bump(&mut self.stats.completions_not_requested);
        }
        ack.into_iter().collect()
    }

    /// Counts a data message that gave no frame.
    fn malformed(&mut self, why: DataError) {
        bump(&mut self.stats.data_malformed);
        bump(match why {
            DataError::Truncated | DataError::BadLayout => &mut self.stats.data_bad_layout,
            DataError::NotPacketMsg => &mut self.stats.data_not_packet_msg,
            DataError::FrameTooShort => &mut self.stats.data_frame_too_short,
            DataError::FrameTooLong => &mut self.stats.data_frame_too_long,
        });
    }

    /// A frame reaches the sinks.
    fn deliver(&mut self, frame: &[u8]) {
        bump(&mut self.stats.data_frames);
        self.stats.data_bytes = self
            .stats
            .data_bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
        self.link.sink.clone().on_frame(frame);
        if let Some(sink) = self.sink.as_mut() {
            sink.on_frame(frame);
        }
    }

    /// A type-9 packet of channel type 0: the RNDIS `PACKET_MSG` is in the ranges. Never answers with anything but the
    /// guest's completion; every outcome is counted once here and once as a completion.
    fn data_gpa_direct(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
        ack: Option<Reply>,
    ) -> Vec<Reply> {
        match Self::read_request(packet, memory, DATA_LIMITS) {
            Ok(message) => match parse_rndis_data(&message) {
                Ok(frame) => self.deliver(frame),
                Err(why) => self.malformed(why),
            },
            Err(Reject::Layout) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_bad_layout);
            }
            Err(Reject::Memory) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_unreadable);
            }
        }
        self.data_done(ack)
    }

    /// An inband `SEND_RNDIS_PKT`: `channel type @4`, `send-buffer section index @8`, `section size @0xc`. The message
    /// is read from the send buffer's GPADL if the section and size are inside it. Counts its own outcome; the caller
    /// completes the packet.
    fn inband_data(&mut self, packet: &Packet, memory: Option<&mut ProbeMemory<'_>>) {
        let payload = packet.payload();
        let (Some(channel_type), Some(index), Some(size)) =
            (u32_at(payload, 4), u32_at(payload, 8), u32_at(payload, 0xc))
        else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_bad_layout);
            return;
        };
        let (Some(memory), Some(handle)) = (memory, self.send_gpadl) else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_unreadable);
            return;
        };
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let sections = memory.gpadl_pfns(handle).map(|pfns| {
            pfns.len().saturating_mul(4096)
                / usize::try_from(SEND_SECTION_SIZE).unwrap_or(usize::MAX)
        });
        let section = usize::try_from(index).unwrap_or(usize::MAX);
        let at = section.checked_mul(usize::try_from(SEND_SECTION_SIZE).unwrap_or(0));
        // Channel type 0 only; index and size inside the section count and size the host advertised, the frame cap
        // and no smaller than a RNDIS header; every product checked.
        let ok = channel_type == 0
            && sections.is_some_and(|n| section < n)
            && at.is_some()
            && (RNDIS_PACKET_HEADER..=MAX_DATA_MESSAGE).contains(&size)
            && size <= usize::try_from(SEND_SECTION_SIZE).unwrap_or(0);
        let Some(at) = at.filter(|_| ok) else {
            bump(&mut self.stats.data_malformed);
            // An unknown send buffer is not the guest's doing.
            bump(if sections.is_none() {
                &mut self.stats.data_unreadable
            } else {
                &mut self.stats.data_bad_section
            });
            return;
        };
        let Ok(message) = memory.read_gpadl(handle, at, size) else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_unreadable);
            return;
        };
        match parse_rndis_data(&message) {
            Ok(frame) => self.deliver(frame),
            Err(why) => self.malformed(why),
        }
    }

    /// Writes queued frames into free receive sections and publishes each as a type-7 packet. A frame that finds no
    /// receive buffer or no free section stays queued and the poll is counted; at most
    /// [`MAX_REPLIES_PER_PACKET`] frames per poll.
    fn originate(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let mut replies = Vec::new();
        while replies.len() < MAX_REPLIES_PER_PACKET {
            let Some((frame, epoch)) = self.link.front() else {
                break;
            };
            let Some(handle) = self.recv_gpadl else {
                bump(&mut self.stats.inject_no_buffer);
                break;
            };
            let Some(section) = self.free_section() else {
                bump(&mut self.stats.inject_no_section);
                break;
            };
            let message = rndis_packet_msg(&frame);
            let offset = usize::try_from(section * RECV_SECTION_SIZE).unwrap_or(usize::MAX);
            // The queue holds only frames `inject_frame` accepted, which fit a section; checked again here.
            let fits = message.len() <= RECV_SECTION_SIZE as usize;
            if !self.link.pop_claimed(epoch) {
                // A reset took the frame between the read and now; publishing it would deliver a frame from
                // before the reset, and popping again would drop one nobody read.
                continue;
            }
            if !fits || memory.write_gpadl(handle, offset, &message).is_err() {
                bump(&mut self.stats.inject_write_errors);
                // A failing write (a receive buffer the guest unmapped, a spent budget) is not retried this poll.
                break;
            }
            bump(&mut self.stats.inject_published);
            replies.push(self.publish_section(section, message.len(), 0));
        }
        replies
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

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let replies = self.originate(memory);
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

        /// The guest's type-0xb `{0x6c, 1}` completion of a host packet.
        fn guest_completes(&mut self, host: &Reply) {
            let _ = self.r.on_packet(&packet(
                0xb,
                host.transaction_id,
                &msg(&[(0, 0x6c), (4, 1)])[..8],
            ));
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
            // The guest completes the type-7 packet, which frees its section. Changed (review finding #3): without
            // this the 17th request is refused; the test used to rotate over sections nobody had released.
            w.guest_completes(&replies[0]);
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
        // Changed (review finding #6): the data-channel completion is no longer counted in `rndis_completed_only` or
        // `rndis_answered` (it was `(2, 2, 0)`); it has its own counter.
        let s = w.r.stats();
        assert_eq!(
            (
                s.rndis_completed_only,
                s.rndis_answered,
                s.rndis_data_completed,
                s.rndis_dropped
            ),
            (1, 1, 1, 0)
        );
    }

    /// Exactly one reply: the type-0xb `{0x6c, 1}` completion of guest transaction `txid`.
    fn assert_completion_only(replies: &[Reply], txid: u64, what: &str) {
        assert_eq!(replies.len(), 1, "{what}: {replies:?}");
        let c = &replies[0];
        assert_eq!((c.packet_type, c.transaction_id), (0xb, txid), "{what}");
        assert_eq!(&c.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0], "{what}");
    }

    #[test]
    fn hostile_type_9_packets_are_completed_and_counted() {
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
        // Changed (review finding #4): an error is still completed with `{0x6c, 1}` (it was "no reply").
        for (name, p) in &cases {
            assert_completion_only(&w.send(p), 1, name);
        }
        // A RNDIS length larger than what the range holds, and one under 12.
        for bad in [0x1000u32, 11, 0] {
            let mut m = init.clone();
            m[4..8].copy_from_slice(&bad.to_le_bytes());
            assert!(w.mem.write(REQ_PFN * 4096, &m));
            let p = gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &ok_nvsp);
            assert_completion_only(&w.send(&p), 1, &format!("rndis length {bad:#x}"));
        }
        let s = w.r.stats();
        assert_eq!(s.rndis_error_completed, cases.len() as u64 + 3);
        assert_eq!((s.rndis_dropped, s.rndis_answered), (0, 0));
        assert_eq!(
            s.rndis_bad_layout + s.rndis_memory_errors,
            s.rndis_error_completed
        );
        assert!(
            s.rndis_memory_errors >= 1 && s.rndis_bad_layout >= 8,
            "{s:?}"
        );
    }

    #[test]
    fn without_a_receive_buffer_or_with_a_bad_one_the_answer_is_not_written_but_the_packet_is_completed()
     {
        // No RECV_BUF seen.
        let mut w = World::new();
        w.r = NetvscResponder::new();
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert_completion_only(&w.send(&p), 1, "no receive buffer");
        assert_eq!(w.r.stats().rndis_memory_errors, 1);
        // A RECV_BUF whose GPADL is unknown, or too small for the section.
        let mut w = World::new();
        let _ =
            w.r.on_packet(&packet(6, 2, &msg(&[(0, 0x65), (4, 0x99), (8, 0xcafe)])));
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert_completion_only(&w.send(&p), 1, "unknown gpadl");
        w.table.insert(0x99, vec![RECV_PFN0]);
        w.r.next_section = 1; // section 1 is at 1728, inside the one page
        assert_eq!(w.send(&p).len(), 2);
        w.r.next_section = 3; // section 3 is at 5184, past the one page
        assert_completion_only(&w.send(&p), 1, "past the one page");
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

    // ---- Review fixes ----

    fn flags0(mut p: Packet) -> Packet {
        p.flags = 0;
        p.bytes[6..8].copy_from_slice(&0u16.to_le_bytes());
        p
    }

    fn recv_buf_msg(handle: u32, id: u16) -> Vec<u8> {
        msg(&[(0, 0x65), (4, handle), (8, u32::from(id))])
    }

    fn status_of(r: &Reply) -> u32 {
        w32(&r.payload, 4)
    }

    /// Sends a RECV_BUF with memory access (so the GPADL is validated) and returns the reply.
    fn recv_buf(w: &mut World, txid: u64, handle: u32, id: u16) -> Reply {
        let p = packet(6, txid, &recv_buf_msg(handle, id));
        let mut replies = w.send(&p);
        assert_eq!(replies.len(), 1);
        replies.remove(0)
    }

    #[test]
    fn a_recv_buf_whose_gpadl_is_unknown_or_too_small_is_refused_and_forgets_the_old_buffer() {
        // Finding #1.
        let mut w = World::new();
        assert_eq!(w.r.recv_gpadl(), Some(RECV_HANDLE));
        // Unknown handle: status NVSP_STATUS_FAIL, the previous buffer is forgotten, nothing is written afterwards.
        let r = recv_buf(&mut w, 3, 0xbad, 0xcafe);
        assert_eq!((r.packet_type, r.transaction_id), (0xb, 3));
        assert_eq!(&r.payload[0..4], &0x66u32.to_le_bytes());
        assert_eq!(status_of(&r), NVSP_STATUS_FAIL);
        assert_ne!(NVSP_STATUS_FAIL, 1);
        assert_eq!(w32(&r.payload, 8), 0, "no sections");
        assert_eq!(w.r.recv_gpadl(), None);
        let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
        assert_completion_only(&w.send(&p), 1, "no buffer after a refused RECV_BUF");
        // One page short of the ring: refused; exactly the ring: accepted.
        assert_eq!(RECV_RING_PAGES, 7);
        for (handle, pages, ok) in [(0x71, 6usize, false), (0x72, 7, true), (0x73, 4096, true)] {
            let pfns: Vec<u64> = (0..pages as u64).map(|i| 0x3_0000 + i).collect();
            for p in &pfns {
                w.mem.map_page(*p);
            }
            w.table.insert(handle, pfns);
            let r = recv_buf(&mut w, 4, handle, 0xcafe);
            assert_eq!(status_of(&r) == 1, ok, "{pages} pages");
            assert_eq!(w.r.recv_gpadl(), ok.then_some(handle));
        }
        let s = w.r.stats();
        assert_eq!((s.recv_buf, s.recv_buf_refused), (3, 2));
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn a_second_recv_buf_replaces_the_first_and_its_id_is_echoed_as_the_set_id() {
        // Findings #1 (replacement) and #8.
        let mut w = World::new();
        let pfns: Vec<u64> = (0..8u64).map(|i| 0x5_0000 + i).collect();
        for p in &pfns {
            w.mem.map_page(*p);
        }
        w.table.insert(0x222, pfns);
        let r = recv_buf(&mut w, 9, 0x222, 0x1234);
        assert_eq!(status_of(&r), 1);
        let p = w.request(5, 0, &query(1, 0x0001_0106, &[]));
        let replies = w.send(&p);
        let t = &replies[0];
        assert_eq!(&t.payload[0..2], &0x1234u16.to_le_bytes(), "echoed id");
        // The answer went to the second buffer (page 0 at 0x5_0000), not the first (0x2000).
        assert_eq!(
            w.mem.read(0x5_0000 << 12, 4).unwrap()[0..4],
            0x8000_0004u32.to_le_bytes()
        );
        assert_eq!(w.mem.read(RECV_PFN0 << 12, 4).unwrap(), vec![0; 4]);
        // A different id on a later RECV_BUF is echoed from then on.
        w.guest_completes(&replies[0]);
        let _ = recv_buf(&mut w, 10, 0x222, 0x0042);
        let replies = w.send(&p);
        assert_eq!(&replies[0].payload[0..2], &0x0042u16.to_le_bytes());
    }

    #[test]
    fn a_send_buf_and_the_revokes_are_tracked_counted_and_unanswered() {
        // Finding #5.
        let mut w = World::new();
        let replies = w.send(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
        assert_eq!(replies.len(), 1);
        assert_eq!(w.r.send_gpadl(), Some(0x77));
        // Fill two sections, then revoke the receive buffer mid-stream.
        for i in 0..2 {
            let p = w.request(i, 0, &query(1, 0x0001_0106, &[]));
            assert_eq!(w.send(&p).len(), 2);
        }
        assert_eq!(w.r.sections_in_flight(), 2);
        assert!(
            w.send(&packet(6, 11, &msg(&[(0, 0x67), (4, 0xcafe)])))
                .is_empty()
        );
        assert_eq!((w.r.recv_gpadl(), w.r.sections_in_flight()), (None, 0));
        let p = w.request(2, 0, &query(1, 0x0001_0106, &[]));
        assert_completion_only(&w.send(&p), 2, "after REVOKE_RECV_BUF");
        assert!(w.send(&packet(6, 12, &msg(&[(0, 0x6a)]))).is_empty());
        assert_eq!(w.r.send_gpadl(), None);
        let s = w.r.stats();
        assert_eq!((s.revoke_recv_buf, s.revoke_send_buf), (1, 1));
        assert_eq!(s.dropped_other_type, 0, "no longer an unknown type");
        assert_eq!(s.accounted(), s.packets);
        // A new RECV_BUF after the revoke works again, starting at section 0.
        let r = recv_buf(&mut w, 13, RECV_HANDLE, 0xcafe);
        assert_eq!(status_of(&r), 1);
        let p = w.request(3, 0, &query(1, 0x0001_0106, &[]));
        let replies = w.send(&p);
        assert_eq!(w32(&replies[0].payload, 12), 0);
    }

    #[test]
    fn a_new_init_resets_the_session() {
        // Finding #5.
        let mut w = World::new();
        let _ = w.r.on_packet(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
        let p = w.request(1, 0, &query(1, 0x0001_0106, &[]));
        assert_eq!(w.send(&p).len(), 2);
        w.r.next_section = 5;
        assert_eq!(w.r.sections_in_flight(), 1);
        let replies = w.send(&packet(6, 20, &init(0x60001, 0x60001)));
        assert_eq!(replies.len(), 1);
        assert_eq!((w.r.recv_gpadl(), w.r.send_gpadl()), (None, None));
        assert_eq!((w.r.sections_in_flight(), w.r.next_section), (0, 0));
        assert_completion_only(&w.send(&p), 1, "no buffer after INIT");
        // The completion the guest still owes for the old type-7 packet matches nothing now.
        let before = w.r.stats().completions_unmatched;
        let _ =
            w.r.on_packet(&packet(0xb, HOST_TXID_BASE, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
        assert_eq!(w.r.stats().completions_unmatched, before + 1);
    }

    #[test]
    fn a_section_stays_the_guests_until_it_completes_the_type_7_packet() {
        // Finding #3, and the "more than 16 unconsumed replies" gap.
        let mut w = World::new();
        let mut sent = Vec::new();
        for i in 0..RECV_SECTION_RING {
            let p = w.request(u64::from(i), 0, &query(i, 0x0001_0106, &[]));
            let replies = w.send(&p);
            assert_eq!(replies.len(), 2, "request {i}");
            sent.push((replies[0].transaction_id, w32(&replies[0].payload, 12)));
        }
        let mut offsets: Vec<u32> = sent.iter().map(|s| s.1).collect();
        offsets.sort_unstable();
        offsets.dedup();
        assert_eq!(offsets.len(), 16, "sixteen distinct sections");
        let mut txids: Vec<u64> = sent.iter().map(|s| s.0).collect();
        txids.dedup();
        assert_eq!(txids.len(), 16, "distinct host transaction ids");
        assert_eq!(w.r.sections_in_flight(), 16);
        // The 17th is refused, counted, and its packet is completed; nothing in the buffer changes.
        let snapshot = w.mem.read(RECV_PFN0 << 12, 16).unwrap();
        let p = w.request(99, 0, &query(77, 0x0001_0107, &[]));
        assert_completion_only(&w.send(&p), 99, "no free section");
        assert_eq!(w.mem.read(RECV_PFN0 << 12, 16).unwrap(), snapshot);
        assert_eq!(w.r.stats().rndis_no_section, 1);
        // The guest completes the packet that holds section 5; the next answer takes exactly that section.
        let (txid, offset) = sent[5];
        let _ =
            w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
        assert_eq!(w.r.sections_in_flight(), 15);
        let replies = w.send(&p);
        assert_eq!(replies.len(), 2);
        assert_eq!(w32(&replies[0].payload, 12), offset);
        assert_ne!(replies[0].transaction_id, txid, "a fresh host txid");
        // A completion of an unknown id, or the same one twice, frees nothing.
        let unmatched = w.r.stats().completions_unmatched;
        for txid in [txid, 0xdead_beef, u64::MAX] {
            let _ =
                w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
        }
        assert_eq!(w.r.stats().completions_unmatched, unmatched + 3);
        assert_eq!(w.r.sections_in_flight(), 16);
        let s = w.r.stats();
        assert_eq!(s.accounted(), s.packets);
        assert_eq!(s.completions_matched, 1);
    }

    #[test]
    fn a_packet_without_the_completion_flag_gets_no_completion() {
        // Finding #7.
        let mut w = World::new();
        // A control request still gets its answer (the type-7 packet), without the completion.
        let p = flags0(w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000])));
        assert!(!p.completion_requested());
        let replies = w.send(&p);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].packet_type, 7);
        // HALT, a data-channel packet and an unparseable packet get nothing at all.
        let halt = flags0(w.request(2, 0, &rndis_req(3, 2, &[])));
        assert!(w.send(&halt).is_empty());
        assert!(
            w.mem
                .write(REQ_PFN * 4096, &rndis_req(2, 1, &[1, 0, 0x4000]))
        );
        let data = flags0(gpa_direct(
            3,
            &[(0x18, 0, &[REQ_PFN])],
            &msg(&[(0, 0x6b), (4, 0)]),
        ));
        assert!(w.send(&data).is_empty());
        let bad = flags0(gpa_direct(4, &[], &msg(&[(0, 0x6b), (4, 1)])));
        assert!(w.send(&bad).is_empty());
        // Inband data in a send-buffer section.
        let inband = flags0(packet(6, 5, &msg(&[(0, 0x6b), (4, 0), (8, 3), (12, 60)])));
        assert!(w.send(&inband).is_empty());
        let s = w.r.stats();
        assert_eq!((s.rndis_answered, s.completions_not_requested), (1, 3));
        assert_eq!((s.rndis_dropped, s.data_completed), (1, 0));
        assert_eq!(s.accounted(), s.packets);
        // The INIT-family messages are answered whatever the flags: the completion is their reply.
        let init_p = flags0(packet(6, 6, &init(0x60001, 0x60001)));
        assert_eq!(w.send(&init_p).len(), 1);
    }

    #[test]
    fn a_truncated_query_or_set_is_not_counted_as_one() {
        // Finding #10: the OID is read before the counter moves.
        let mut w = World::new();
        for kind in [4u32, 5] {
            let p = w.request(1, 0, &rndis_req(kind, 1, &[]));
            assert_eq!(w.send(&p).len(), 1, "completed only");
        }
        let s = w.r.stats();
        assert_eq!(
            (s.rndis_query, s.rndis_set, s.last_query_oid, s.last_set_oid),
            (0, 0, 0, 0)
        );
        assert_eq!(s.rndis_completed_only, 2);
        let p = w.request(2, 0, &query(2, 0x0001_0106, &[]));
        let _ = w.send(&p);
        assert_eq!(w.r.stats().rndis_query, 1);
    }

    #[test]
    fn errors_with_a_missing_completion_flag_are_dropped_not_completed() {
        // Finding #4, other side: no flag, no completion.
        let mut w = World::new();
        let p = flags0(gpa_direct(1, &[], &msg(&[(0, 0x6b), (4, 1)])));
        assert!(w.send(&p).is_empty());
        let s = w.r.stats();
        assert_eq!(
            (s.rndis_dropped, s.rndis_error_completed, s.rndis_bad_layout),
            (1, 0, 1)
        );
    }

    #[test]
    fn counters_stay_consistent_over_a_mixed_session() {
        let mut w = World::new();
        let mut sent = 1u64;
        let mut go = |w: &mut World, p: &Packet| {
            sent += 1;
            w.send(p)
        };
        let p = w.request(1, 0, &query(1, 0x0001_0106, &[]));
        let r = go(&mut w, &p);
        let t = r[0].clone();
        let _ = go(
            &mut w,
            &packet(0xb, t.transaction_id, &[0x6c, 0, 0, 0, 1, 0, 0, 0]),
        );
        let _ = go(&mut w, &packet(6, 2, &msg(&[(0, 0x67)])));
        let _ = go(&mut w, &p);
        let _ = go(&mut w, &packet(6, 3, &msg(&[(0, 0x6a)])));
        let _ = go(&mut w, &flags0(p.clone()));
        let s = w.r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.accounted(), sent);
    }

    // ---- Stage 3: the frame path ----

    const SEND_HANDLE: u32 = 0x5e0d;
    const SEND_PFN0: u64 = 0x1_0000;
    const SEND_PAGES: u64 = 255;
    /// Sections of a 255-page send buffer at 6144 bytes: `255 * 4096 / 6144`.
    const SEND_SECTIONS: usize = 170;
    const DATA_PFN: u64 = 0x200;

    /// A [`World`] whose guest also registered a send buffer, with a [`NetvscLink`] to read the sink and feed the queue.
    fn data_world() -> (World, NetvscLink) {
        let mut w = World::new();
        let link = NetvscLink::new();
        w.r = NetvscResponder::with_link(link.clone());
        let _ = w.r.on_packet(&packet(
            6,
            2,
            &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
        ));
        map(&mut w, SEND_PFN0, SEND_PAGES);
        w.table
            .insert(SEND_HANDLE, (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect());
        map(&mut w, DATA_PFN, 16);
        let r = w.send(&packet(6, 3, &msg(&[(0, 0x68), (4, SEND_HANDLE)])));
        assert_eq!(r.len(), 1);
        (w, link)
    }

    fn map(w: &mut World, first: u64, n: u64) {
        for p in first..first + n {
            w.mem.map_page(p);
        }
    }

    /// An Ethernet frame of `len` bytes: destination `02:00:00:00:00:<last>`, a source, the EtherType, a payload.
    fn eth(last: u8, ethertype: u16, len: usize) -> Vec<u8> {
        let mut f = vec![2, 0, 0, 0, 0, last, 2, 0x48, 0x57, 0, 0, 9];
        f.extend_from_slice(&ethertype.to_be_bytes());
        let mut i = 0u8;
        while f.len() < len {
            f.push(i);
            i = i.wrapping_add(7);
        }
        f.truncate(len);
        f
    }

    /// A RNDIS `PACKET_MSG` with `ppi` bytes of per-packet information between the header and the frame.
    fn rndis_data(frame: &[u8], ppi: usize) -> Vec<u8> {
        let mut m = vec![0u8; 44];
        m[0..4].copy_from_slice(&1u32.to_le_bytes());
        m[4..8].copy_from_slice(&((44 + ppi + frame.len()) as u32).to_le_bytes());
        m[8..12].copy_from_slice(&((36 + ppi) as u32).to_le_bytes());
        m[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        if ppi > 0 {
            m[0x1c..0x20].copy_from_slice(&36u32.to_le_bytes());
            m[0x20..0x24].copy_from_slice(&(ppi as u32).to_le_bytes());
        }
        m.extend(std::iter::repeat_n(0xee, ppi));
        m.extend_from_slice(frame);
        m
    }

    /// Puts `bytes` at byte `at` of the send buffer.
    fn put_send(w: &mut World, at: usize, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            let o = at + i;
            let gpa = (SEND_PFN0 + (o / 4096) as u64) * 4096 + (o % 4096) as u64;
            assert!(w.mem.write(gpa, &[*b]));
        }
    }

    fn put_section(w: &mut World, section: usize, bytes: &[u8]) {
        put_send(w, section * 6144, bytes);
    }

    fn inband_send(txid: u64, channel: u32, section: u32, size: u32) -> Packet {
        packet(
            6,
            txid,
            &msg(&[(0, 0x6b), (4, channel), (8, section), (12, size)]),
        )
    }

    #[test]
    fn a_frame_in_a_send_section_reaches_the_sink_with_its_macs_and_ethertype() {
        let (mut w, link) = data_world();
        let frame = eth(2, 0x88b5, 60);
        // Per-packet information between the header and the frame is ignored.
        for (i, ppi) in [0usize, 20, 40].into_iter().enumerate() {
            let m = rndis_data(&frame, ppi);
            put_section(&mut w, i, &m);
            let replies = w.send(&inband_send(0x70 + i as u64, 0, i as u32, m.len() as u32));
            assert_completion_only(&replies, 0x70 + i as u64, "inband data");
        }
        let sink = link.sink().snapshot();
        assert_eq!((sink.frames, sink.bytes), (3, 180));
        let want = FrameSummary {
            dst: [2, 0, 0, 0, 0, 2],
            src: [2, 0x48, 0x57, 0, 0, 9],
            ethertype: 0x88b5,
            len: 60,
        };
        assert_eq!(sink.recent, vec![want; 3]);
        let s = w.r.stats();
        assert_eq!((s.data_frames, s.data_bytes, s.data_completed), (3, 180, 3));
        assert_eq!((s.data_malformed, s.accounted()), (0, s.packets));
    }

    #[test]
    fn a_send_section_is_checked_against_the_buffer_the_guest_registered() {
        let (mut w, link) = data_world();
        let m = rndis_data(&eth(1, 0x0800, 60), 0);
        let size = m.len() as u32;
        put_section(&mut w, SEND_SECTIONS - 1, &m);
        // The last section is inside the buffer; the one after it, and a huge index, are not.
        let ok = w.send(&inband_send(1, 0, SEND_SECTIONS as u32 - 1, size));
        assert_completion_only(&ok, 1, "last section");
        assert_eq!(link.sink().snapshot().frames, 1);
        let mut bad = 0;
        for (i, (channel, section, size)) in [
            (0, SEND_SECTIONS as u32, size),
            (0, u32::MAX, size),
            (0, 0x8000_0000, size),
            (1, 0, size),
            (0xffff_ffff, 0, size),
            (0, 0, 0),
            (0, 0, 43),
            (0, 0, 6145),
            (0, 0, 0xffff),
            (0, 0, u32::MAX),
        ]
        .into_iter()
        .enumerate()
        {
            let replies = w.send(&inband_send(100 + i as u64, channel, section, size));
            assert_completion_only(&replies, 100 + i as u64, "bad section");
            bad += 1;
        }
        let s = w.r.stats();
        assert_eq!((s.data_frames, s.data_malformed), (1, bad));
        assert_eq!(s.data_bad_section, bad);
        assert_eq!(link.sink().snapshot().frames, 1);
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn malformed_rndis_data_is_counted_by_reason_and_completed() {
        let (mut w, link) = data_world();
        let good = rndis_data(&eth(1, 0x0806, 42), 0);
        let patch = |at: usize, v: u32| {
            let mut m = good.clone();
            m[at..at + 4].copy_from_slice(&v.to_le_bytes());
            m
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not a packet message", patch(0, 2)),
            ("msg_len under the header", patch(4, 43)),
            ("msg_len over the bytes", patch(4, 0x1_0000)),
            ("data offset wraps", patch(8, u32::MAX)),
            ("data length wraps", patch(0xc, u32::MAX)),
            ("data length past msg_len", patch(0xc, 43)),
            ("data inside the header", patch(8, 8)),
            (
                "frame of 13 bytes",
                rndis_data(&eth(1, 0x0806, 14)[..13], 0),
            ),
            ("frame of 0 bytes", rndis_data(&[], 0)),
            ("header only", good[..43].to_vec()),
        ];
        for (i, (name, m)) in cases.iter().enumerate() {
            put_section(&mut w, i, m);
            let replies = w.send(&inband_send(i as u64, 0, i as u32, m.len() as u32));
            assert_completion_only(&replies, i as u64, name);
        }
        assert_eq!(link.sink().snapshot().frames, 0);
        let s = w.r.stats();
        assert_eq!(s.data_malformed, cases.len() as u64);
        assert_eq!(s.data_not_packet_msg, 1);
        assert_eq!(s.data_frame_too_short, 2);
        // The 43-byte message is refused by its size (under a RNDIS header) before it is read: a section error.
        assert_eq!(s.data_bad_section, 1);
        assert_eq!(s.data_bad_layout, cases.len() as u64 - 1 - 2 - 1);
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn parse_rndis_data_returns_only_a_frame_wholly_inside_the_message() {
        let frame = eth(1, 0x86dd, 70);
        assert_eq!(parse_rndis_data(&rndis_data(&frame, 0)), Ok(&frame[..]));
        assert_eq!(parse_rndis_data(&rndis_data(&frame, 30)), Ok(&frame[..]));
        // Bytes after msg_len are not the frame's and not read.
        let mut m = rndis_data(&frame, 0);
        m.extend_from_slice(&[0xaa; 9]);
        assert_eq!(parse_rndis_data(&m), Ok(&frame[..]));
        assert_eq!(parse_rndis_data(&[]), Err(DataError::Truncated));
        assert_eq!(parse_rndis_data(&[1; 43]), Err(DataError::Truncated));
        assert_eq!(
            parse_rndis_data(&rndis_data(&eth(1, 1, 14), 0)).map(<[u8]>::len),
            Ok(14)
        );
        assert_eq!(
            parse_rndis_data(&rndis_data(&vec![0; 9014], 0)).map(<[u8]>::len),
            Ok(9014)
        );
        assert_eq!(
            parse_rndis_data(&rndis_data(&vec![0; 9015], 0)),
            Err(DataError::FrameTooLong)
        );
        // Over a small set of field values: no panic, and an answer is always a frame inside the message.
        for at in [0usize, 4, 8, 0xc] {
            for v in [
                0u32,
                1,
                7,
                8,
                35,
                36,
                37,
                43,
                44,
                45,
                100,
                0xffff,
                u32::MAX - 7,
                u32::MAX,
            ] {
                let mut m = rndis_data(&frame, 0);
                m[at..at + 4].copy_from_slice(&v.to_le_bytes());
                if let Ok(f) = parse_rndis_data(&m) {
                    let lo = f.as_ptr() as usize - m.as_ptr() as usize;
                    assert!(lo >= 44 && lo + f.len() <= m.len());
                    assert!((14..=9014).contains(&f.len()));
                }
            }
        }
    }

    #[test]
    fn inband_data_without_memory_or_a_send_buffer_is_completed_and_counted() {
        // No memory access: the packet is completed as before.
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&inband_send(5, 0, 0, 104));
        assert_completion_only(&replies, 5, "no memory");
        assert_eq!(
            (r.stats().data_unreadable, r.stats().data_completed),
            (1, 1)
        );
        // Memory, but no SEND_BUF yet.
        let mut w = World::new();
        let replies = w.send(&inband_send(6, 0, 0, 104));
        assert_completion_only(&replies, 6, "no send buffer");
        // A send buffer whose GPADL the host does not know.
        let _ = w.send(&packet(6, 7, &msg(&[(0, 0x68), (4, 0x4444)])));
        let replies = w.send(&inband_send(8, 0, 0, 104));
        assert_completion_only(&replies, 8, "unknown gpadl");
        let s = w.r.stats();
        assert_eq!((s.data_unreadable, s.data_frames), (2, 0));
        assert_eq!(s.accounted(), s.packets);
        // A revoke forgets the buffer.
        let (mut w, link) = data_world();
        let _ = w.send(&packet(6, 9, &msg(&[(0, 0x6a)])));
        let replies = w.send(&inband_send(10, 0, 0, 104));
        assert_completion_only(&replies, 10, "after the revoke");
        assert_eq!(link.sink().snapshot().frames, 0);
    }

    #[test]
    fn an_unbacked_send_page_is_unreadable_not_a_panic() {
        let (mut w, link) = data_world();
        let mut pfns: Vec<u64> = (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect();
        pfns[1] = 0x7fff_ffff; // never mapped
        pfns[3] = u64::MAX; // not an address
        w.table.insert(SEND_HANDLE, pfns);
        let m = rndis_data(&eth(1, 0x0800, 60), 0);
        // Section 0 is page 0 only; section 1 starts in page 1 (unbacked); section 2 starts at 12288, page 3.
        put_section(&mut w, 0, &m);
        for section in [0u32, 1, 2] {
            let replies = w.send(&inband_send(u64::from(section), 0, section, m.len() as u32));
            assert_completion_only(&replies, u64::from(section), "unbacked");
        }
        let s = w.r.stats();
        assert_eq!((s.data_frames, s.data_unreadable), (1, 2), "{s:?}");
        assert_eq!(link.sink().snapshot().frames, 1);
        assert_eq!(s.accounted(), s.packets);
    }

    /// A type-9 data packet: the RNDIS message at `offset` of `pfns[0]`, spread over `pfns`.
    fn data_gpa(txid: u64, len: usize, offset: usize, pfns: &[u64]) -> Packet {
        gpa_direct(
            txid,
            &[(len as u32, offset as u32, pfns)],
            &msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]),
        )
    }

    fn put_gpa(w: &mut World, pfns: &[u64], offset: usize, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            let o = offset + i;
            let gpa = pfns[o / 4096] * 4096 + (o % 4096) as u64;
            assert!(w.mem.write(gpa, &[*b]));
        }
    }

    #[test]
    fn a_frame_in_gpa_direct_ranges_reaches_the_sink() {
        let (mut w, link) = data_world();
        // The netvsc form: one range for the header, one for the frame.
        let frame = eth(3, 0x0806, 42);
        let m = rndis_data(&frame, 0);
        put_gpa(&mut w, &[DATA_PFN], 0x40, &m[..44]);
        put_gpa(&mut w, &[DATA_PFN + 1], 0x10, &m[44..]);
        let p = gpa_direct(
            0x30,
            &[
                (44, 0x40, &[DATA_PFN][..]),
                ((m.len() - 44) as u32, 0x10, &[DATA_PFN + 1][..]),
            ],
            &msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]),
        );
        assert_completion_only(&w.send(&p), 0x30, "two ranges");
        // The largest frame, over three pages in one range.
        let big = eth(4, 0x0800, 9014);
        let m = rndis_data(&big, 12);
        let pfns = [DATA_PFN + 4, DATA_PFN + 5, DATA_PFN + 6, DATA_PFN + 7];
        put_gpa(&mut w, &pfns, 0xf00, &m);
        assert_completion_only(
            &w.send(&data_gpa(0x31, m.len(), 0xf00, &pfns)),
            0x31,
            "9014",
        );
        let sink = link.sink().snapshot();
        assert_eq!((sink.frames, sink.bytes), (2, 42 + 9014));
        assert_eq!(
            (sink.recent[0].ethertype, sink.recent[1].ethertype),
            (0x0806, 0x0800)
        );
        assert_eq!(sink.recent[1].len, 9014);
        let s = w.r.stats();
        assert_eq!((s.data_frames, s.rndis_data_completed), (2, 2));
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn hostile_gpa_direct_data_is_completed_and_bounded() {
        let (mut w, link) = data_world();
        let nvsp = msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]);
        let good = rndis_data(&eth(1, 0x0800, 100), 0);
        put_gpa(&mut w, &[DATA_PFN], 0, &good);
        let one = |len: u32, off: u32, pfns: &[u64]| gpa_direct(1, &[(len, off, pfns)], &nvsp);
        let many = |n: usize| {
            gpa_direct(
                1,
                &vec![(good.len() as u32, 0u32, &[DATA_PFN][..]); n],
                &nvsp,
            )
        };
        let cases: Vec<(&str, Packet)> = vec![
            ("no ranges", gpa_direct(1, &[], &nvsp)),
            ("too many ranges", many(MAX_DATA_RANGES + 1)),
            ("zero length", one(0, 0, &[DATA_PFN])),
            ("offset 4096", one(100, 4096, &[DATA_PFN, DATA_PFN + 1])),
            ("offset wraps", one(100, u32::MAX, &[DATA_PFN])),
            ("length wraps", one(u32::MAX, 0, &[DATA_PFN])),
            (
                "over the 16 KiB cap",
                one((MAX_DATA_MESSAGE + 1) as u32, 0, &[DATA_PFN; 5]),
            ),
            (
                "more pages than a range may name",
                one(0x5001, 0, &[DATA_PFN; 6]),
            ),
            ("pfn array short", one(0x2000, 0xff0, &[DATA_PFN])),
            ("pfn unbacked", one(100, 0, &[0x7fff_ffff])),
            ("pfn not an address", one(100, 0, &[u64::MAX])),
            ("pfn shift wraps", one(100, 0, &[1 << 52])),
            (
                "nvsp too short",
                gpa_direct(1, &[(100, 0, &[DATA_PFN][..])], &[0x6b, 0, 0, 0]),
            ),
            ("message shorter than a header", one(20, 0, &[DATA_PFN])),
        ];
        for (name, p) in &cases {
            assert_completion_only(&w.send(p), 1, name);
        }
        let s = w.r.stats();
        assert_eq!(s.data_frames, 0, "{s:?}");
        assert_eq!(link.sink().snapshot().frames, 0);
        // The two "nvsp" cases are not data packets at all (the NVSP type decides), so they are layout errors of the
        // control layer; every other case is a data message that failed.
        assert_eq!(
            s.data_malformed + s.rndis_bad_layout,
            cases.len() as u64,
            "{s:?}"
        );
        // Twenty valid ranges of the same message: more reads than one call may make or a message over the cap.
        assert_completion_only(&w.send(&many(MAX_DATA_RANGES)), 1, "20 ranges");
        let s = w.r.stats();
        assert_eq!((s.rndis_dropped, s.rndis_answered), (0, 0));
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn data_packets_without_the_completion_flag_get_no_completion_but_are_read() {
        let (mut w, link) = data_world();
        let m = rndis_data(&eth(1, 0x0800, 60), 0);
        put_section(&mut w, 0, &m);
        assert!(
            w.send(&flags0(inband_send(1, 0, 0, m.len() as u32)))
                .is_empty()
        );
        put_gpa(&mut w, &[DATA_PFN], 0, &m);
        assert!(
            w.send(&flags0(data_gpa(2, m.len(), 0, &[DATA_PFN])))
                .is_empty()
        );
        assert_eq!(link.sink().snapshot().frames, 2);
        let s = w.r.stats();
        assert_eq!(s.completions_not_requested, 2);
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn the_default_sink_keeps_the_last_sixteen_frames_and_a_custom_sink_sees_every_frame() {
        #[derive(Debug)]
        struct Collect(Arc<Mutex<Vec<usize>>>);
        impl FrameSink for Collect {
            fn on_frame(&mut self, frame: &[u8]) {
                self.0.lock().unwrap().push(frame.len());
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (mut w, link) = data_world();
        w.r = NetvscResponder::with_link(link.clone())
            .with_sink(Box::new(Collect(Arc::clone(&seen))));
        let _ =
            w.r.on_packet(&packet(6, 2, &msg(&[(0, 0x68), (4, SEND_HANDLE)])));
        for i in 0..40usize {
            let m = rndis_data(&eth(i as u8, 0x88b5 + i as u16, 60 + i), 0);
            put_section(&mut w, i, &m);
            let _ = w.send(&inband_send(i as u64, 0, i as u32, m.len() as u32));
        }
        let sink = link.sink().snapshot();
        assert_eq!(sink.frames, 40);
        assert_eq!(sink.recent.len(), RECENT_FRAMES);
        let lens: Vec<usize> = sink.recent.iter().map(|f| f.len).collect();
        assert_eq!(lens, (24..40).map(|i| 60 + i).collect::<Vec<_>>());
        assert_eq!(sink.recent[0].ethertype, 0x88b5 + 24);
        assert_eq!(seen.lock().unwrap().len(), 40);
    }

    // ---- Stage 3: host to guest ----

    fn inject(link: &NetvscLink, frame: &[u8]) {
        link.inject_frame(frame).unwrap();
    }

    /// One poll of the responder with memory access.
    fn poll(w: &mut World) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
        w.r.on_poll(&mut pm)
    }

    fn guest_completes_with(w: &mut World, txid: u64, status: u8) {
        let _ =
            w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, status, 0, 0, 0]));
    }

    /// The bytes the type-7 packet `t` names in the receive buffer.
    fn published(w: &World, t: &Reply) -> Vec<u8> {
        assert_eq!((t.packet_type, t.flags), (7, 1));
        assert_eq!(&t.payload[0..2], &0xcafe_u16.to_le_bytes());
        assert_eq!(&t.payload[4..8], &1u32.to_le_bytes(), "one range");
        let len = w32(&t.payload, 8) as usize;
        let off = w32(&t.payload, 12) as usize;
        assert_eq!(w32(&t.payload, 16), 0x6b);
        assert_eq!(w32(&t.payload, 20), 0, "channel type: data");
        assert!(off % 1728 == 0 && len <= 1728);
        let pfns = &w.table[&RECV_HANDLE];
        (off..off + len)
            .map(|i| {
                w.mem
                    .read(pfns[i / 4096] * 4096 + (i % 4096) as u64, 1)
                    .unwrap()[0]
            })
            .collect()
    }

    #[test]
    fn inject_frame_refuses_what_cannot_be_delivered_and_counts_each_refusal() {
        let link = NetvscLink::new();
        assert_eq!(link.inject_frame(&[]), Err(InjectRefused::TooShort));
        assert_eq!(link.inject_frame(&[0; 13]), Err(InjectRefused::TooShort));
        assert_eq!(
            link.inject_frame(&vec![0; MAX_INJECT_FRAME + 1]),
            Err(InjectRefused::TooLong)
        );
        assert_eq!(MAX_INJECT_FRAME, 1684);
        assert_eq!(link.inject_frame(&[0; 14]), Ok(()));
        assert_eq!(link.inject_frame(&vec![0; MAX_INJECT_FRAME]), Ok(()));
        let r = NetvscResponder::with_link(link.clone());
        assert_eq!(
            r.inject_frame(&[0; 60]),
            Ok(()),
            "the responder's own method"
        );
        let s = r.stats();
        assert_eq!((s.inject_queued, s.inject_refused_size), (3, 3));
        assert_eq!(link.queue_len(), 3);
    }

    #[test]
    fn the_inject_queue_holds_sixty_four_frames_and_refuses_the_sixty_fifth() {
        let link = NetvscLink::new();
        for i in 0..MAX_INJECT_QUEUE {
            link.inject_frame(&eth(i as u8, 0x0800, 60)).unwrap();
        }
        for _ in 0..3 {
            assert_eq!(
                link.inject_frame(&eth(0xff, 0x0800, 60)),
                Err(InjectRefused::QueueFull)
            );
        }
        assert_eq!(link.queue_len(), 64);
        let r = NetvscResponder::with_link(link);
        let s = r.stats();
        assert_eq!((s.inject_queued, s.inject_refused_full), (64, 3));
    }

    #[test]
    fn a_reset_between_the_responders_read_and_pop_does_not_cost_the_next_frame() {
        let link = NetvscLink::new();
        link.inject_frame(&eth(1, 0x0800, 60)).unwrap();
        link.inject_frame(&eth(2, 0x0800, 60)).unwrap();
        let (read, epoch) = link.front().unwrap();
        assert_eq!(read, eth(1, 0x0800, 60));
        // The host's reset takes the first frame after the responder read it.
        assert_eq!(link.pop_injected(), Some(eth(1, 0x0800, 60)));
        // The responder's pop must not take the second frame, which it never read.
        assert!(!link.pop_claimed(epoch));
        assert_eq!(link.queue_len(), 1);
        let (next, epoch) = link.front().unwrap();
        assert_eq!(next, eth(2, 0x0800, 60));
        assert!(link.pop_claimed(epoch));
        assert!(!link.pop_claimed(epoch), "nothing left to claim");
        assert_eq!(link.popped(), 2);
        assert_eq!(link.counters().0, link.popped() + link.queue_len() as u64);
    }

    #[test]
    fn concurrent_responder_pops_and_resets_account_for_every_frame_exactly_once() {
        use std::sync::{Barrier, atomic::AtomicBool, atomic::Ordering};
        const N: usize = 3000;
        let link = NetvscLink::new();
        let barrier = Arc::new(Barrier::new(3));
        let done = Arc::new(AtomicBool::new(false));
        let tag = |f: &[u8]| usize::from(f[5]) | (usize::from(f[4]) << 8);
        let mk = |i: usize| {
            eth(i as u8, 0x0800, 60)
                .into_iter()
                .enumerate()
                .map(|(k, b)| match k {
                    4 => (i >> 8) as u8,
                    _ => b,
                })
                .collect::<Vec<u8>>()
        };
        let producer = {
            let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..N {
                    while link.inject_frame(&mk(i)).is_err() {
                        std::thread::yield_now();
                    }
                }
                done.store(true, Ordering::SeqCst);
            })
        };
        let responder = {
            let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let mut got = Vec::new();
                loop {
                    let finished = done.load(Ordering::SeqCst);
                    match link.front() {
                        Some((f, epoch)) => {
                            if link.pop_claimed(epoch) {
                                got.push(tag(&f));
                            }
                        }
                        None if finished => break,
                        None => std::thread::yield_now(),
                    }
                }
                got
            })
        };
        let reset = {
            let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let mut got = Vec::new();
                loop {
                    let finished = done.load(Ordering::SeqCst);
                    match link.pop_injected() {
                        Some(f) => got.push(tag(&f)),
                        None if finished => break,
                        None => std::thread::yield_now(),
                    }
                }
                got
            })
        };
        producer.join().unwrap();
        let mut all = responder.join().unwrap();
        all.extend(reset.join().unwrap());
        all.sort_unstable();
        // Every frame was taken by exactly one of the two, none lost and none twice.
        assert_eq!(all, (0..N).collect::<Vec<_>>());
        assert_eq!(link.popped(), N as u64);
        assert_eq!(link.queue_len(), 0);
    }

    #[test]
    fn an_injected_frame_is_wrapped_in_a_packet_msg_in_a_free_section_and_published() {
        let (mut w, link) = data_world();
        let frame = eth(7, 0x0806, 42);
        inject(&link, &frame);
        let replies = poll(&mut w);
        assert_eq!(replies.len(), 1);
        let m = published(&w, &replies[0]);
        assert_eq!(m.len(), 44 + 42);
        assert_eq!(parse_rndis_data(&m), Ok(&frame[..]));
        assert_eq!((w32(&m, 0x10), w32(&m, 0x1c), w32(&m, 0x20)), (0, 0, 0));
        assert_eq!(w32(&replies[0].payload, 12), 0, "first section");
        assert_eq!(w.r.sections_in_flight(), 1);
        assert_eq!(link.queue_len(), 0);
        // Nothing more to say until another frame comes.
        assert!(poll(&mut w).is_empty());
        let s = w.r.stats();
        assert_eq!((s.inject_published, s.inject_no_section), (1, 0));
        // The guest's completion frees the section and its status is recorded.
        guest_completes_with(&mut w, replies[0].transaction_id, 1);
        assert_eq!(w.r.sections_in_flight(), 0);
        let s = w.r.stats();
        assert_eq!(
            (
                s.inject_completed_ok,
                s.inject_completed_other,
                s.last_inject_status
            ),
            (1, 0, Some(1))
        );
        assert_eq!(s.accounted(), s.packets);
    }

    #[test]
    fn a_guest_completion_with_another_status_is_counted_as_such() {
        let (mut w, link) = data_world();
        inject(&link, &eth(7, 0x0806, 42));
        let t = poll(&mut w).remove(0);
        guest_completes_with(&mut w, t.transaction_id, 2);
        let s = w.r.stats();
        assert_eq!(
            (
                s.inject_completed_ok,
                s.inject_completed_other,
                s.last_inject_status
            ),
            (0, 1, Some(2))
        );
        // A completion too short for a status still frees the section.
        inject(&link, &eth(7, 0x0806, 42));
        let t = poll(&mut w).remove(0);
        let _ =
            w.r.on_packet(&packet(0xb, t.transaction_id, &[0x6c, 0, 0, 0]));
        assert_eq!(w.r.sections_in_flight(), 0);
        // (The harness pads a short payload to eight bytes, so the missing status reads as 0: not a success.)
        assert_eq!(w.r.stats().inject_completed_other, 2);
    }

    #[test]
    fn with_every_section_in_flight_a_frame_stays_queued_and_the_poll_is_counted() {
        let (mut w, link) = data_world();
        for i in 0..20u8 {
            inject(&link, &eth(i, 0x0800, 60 + usize::from(i)));
        }
        let first = poll(&mut w);
        assert_eq!(first.len(), RECV_SECTION_RING as usize);
        assert_eq!(w.r.sections_in_flight(), 16);
        assert_eq!(link.queue_len(), 4);
        let before = w.mem.read(RECV_PFN0 << 12, 64).unwrap();
        assert!(poll(&mut w).is_empty());
        assert_eq!(
            w.mem.read(RECV_PFN0 << 12, 64).unwrap(),
            before,
            "nothing overwritten"
        );
        // The first poll stopped at its sixteen replies; only the second found every section with the guest.
        assert_eq!(w.r.stats().inject_no_section, 1);
        // The guest completes the packet of section 5: the next frame (the 17th, in order) takes that section.
        let freed = first[5].clone();
        guest_completes_with(&mut w, freed.transaction_id, 1);
        let next = poll(&mut w);
        assert_eq!(next.len(), 1);
        assert_eq!(w32(&next[0].payload, 12), w32(&freed.payload, 12));
        let m = published(&w, &next[0]);
        assert_eq!(
            parse_rndis_data(&m).unwrap(),
            &eth(16, 0x0800, 76)[..],
            "FIFO order"
        );
        assert_eq!(link.queue_len(), 3);
        let s = w.r.stats();
        assert_eq!((s.inject_published, s.accounted()), (17, s.packets));
    }

    #[test]
    fn queued_frames_are_delivered_in_order_across_polls_as_the_guest_completes_them() {
        let (mut w, link) = data_world();
        let mut want = Vec::new();
        let mut got = Vec::new();
        for round in 0..12u8 {
            for k in 0..5u8 {
                let f = eth(round * 5 + k, 0x88b5, 60 + usize::from(k));
                if link.inject_frame(&f).is_ok() {
                    want.push(f);
                }
            }
            for t in poll(&mut w) {
                got.push(parse_rndis_data(&published(&w, &t)).unwrap().to_vec());
                guest_completes_with(&mut w, t.transaction_id, 1);
            }
        }
        assert_eq!(got, want);
        assert_eq!(want.len(), 60);
        assert_eq!(w.r.sections_in_flight(), 0);
    }

    #[test]
    fn no_receive_buffer_keeps_the_frame_queued_and_a_revoke_stops_delivery() {
        let (mut w, link) = data_world();
        w.r = NetvscResponder::with_link(link.clone());
        inject(&link, &eth(1, 0x0800, 60));
        assert!(poll(&mut w).is_empty());
        assert_eq!((link.queue_len(), w.r.stats().inject_no_buffer), (1, 1));
        let r = recv_buf(&mut w, 4, RECV_HANDLE, 0xcafe);
        assert_eq!(status_of(&r), 1);
        assert_eq!(poll(&mut w).len(), 1);
        // A revoke while a frame waits: it stays queued, nothing is written.
        inject(&link, &eth(2, 0x0800, 60));
        let _ = w.send(&packet(6, 5, &msg(&[(0, 0x67)])));
        assert_eq!(w.r.sections_in_flight(), 0);
        assert!(poll(&mut w).is_empty());
        assert_eq!(link.queue_len(), 1);
    }

    #[test]
    fn a_failed_write_drops_the_frame_without_leaking_the_section() {
        let (mut w, link) = data_world();
        // A receive buffer of seven pages, none mapped, replaces the real one.
        let pfns: Vec<u64> = (0..7u64).map(|i| 0x9_0000 + i).collect();
        w.table.insert(0x77, pfns);
        let r = recv_buf(&mut w, 4, 0x77, 0xcafe);
        assert_eq!(status_of(&r), 1);
        inject(&link, &eth(1, 0x0800, 60));
        inject(&link, &eth(2, 0x0800, 60));
        assert!(poll(&mut w).is_empty());
        let s = w.r.stats();
        assert_eq!((s.inject_write_errors, s.inject_published), (1, 0));
        assert_eq!(w.r.sections_in_flight(), 0, "no leak");
        assert_eq!(link.queue_len(), 1, "the poll stopped after the failure");
    }

    #[test]
    fn a_new_init_forgets_in_flight_frames_but_keeps_the_queue() {
        let (mut w, link) = data_world();
        inject(&link, &eth(1, 0x0800, 60));
        let t = poll(&mut w).remove(0);
        inject(&link, &eth(2, 0x0800, 60));
        let _ = w.send(&packet(6, 20, &init(0x60001, 0x60001)));
        assert_eq!(w.r.sections_in_flight(), 0);
        assert!(poll(&mut w).is_empty(), "no receive buffer after INIT");
        assert_eq!(link.queue_len(), 1);
        guest_completes_with(&mut w, t.transaction_id, 1);
        assert_eq!(w.r.stats().completions_unmatched, 1);
    }

    #[test]
    fn what_the_guest_sends_can_be_sent_back_as_a_received_frame() {
        let (mut w, link) = data_world();
        let frame = eth(5, 0x86dd, 90);
        let m = rndis_data(&frame, 20);
        put_section(&mut w, 9, &m);
        let _ = w.send(&inband_send(1, 0, 9, m.len() as u32));
        assert_eq!(link.sink().snapshot().recent.len(), 1);
        inject(&link, &frame);
        let t = poll(&mut w).remove(0);
        assert_eq!(parse_rndis_data(&published(&w, &t)), Ok(&frame[..]));
    }

    #[test]
    fn data_and_injection_garbage_never_panics_and_counters_stay_consistent() {
        let (mut w, link) = data_world();
        let mut seed = 0x0bad_5eed_1234_5678_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Some real data to find now and then.
        let m = rndis_data(&eth(1, 0x0800, 60), 0);
        for s in 0..SEND_SECTIONS {
            put_section(&mut w, s, &m);
        }
        let mut sent = 2u64; // the RECV_BUF and SEND_BUF `data_world` sent to its fresh responder
        let mut live: Vec<u64> = Vec::new();
        for _ in 0..4000 {
            match next() % 6 {
                0 | 1 => {
                    let size =
                        [m.len() as u32, 0, 44, 6144, 6145, next() as u32][(next() % 6) as usize];
                    let words = [
                        (0, 0x6b),
                        (4, (next() % 3) as u32),
                        (8, (next() % 400) as u32),
                        (12, size),
                    ];
                    let _ = w.send(&packet(6, next(), &msg(&words)));
                    sent += 1;
                }
                2 => {
                    let n = 40 + (next() % 200) as usize;
                    let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
                    bytes[0] = 9;
                    bytes[1] = 0;
                    if next() % 2 == 0 {
                        bytes[2] = 5;
                        bytes[3] = 0;
                        bytes[20..24].copy_from_slice(&((next() % 24) as u32).to_le_bytes());
                        bytes[40..44].copy_from_slice(&0x6bu32.to_le_bytes());
                        bytes[44..48].copy_from_slice(&0u32.to_le_bytes());
                        bytes[28..32].copy_from_slice(&((next() % 6000) as u32).to_le_bytes());
                        bytes[24..28].copy_from_slice(&((next() % 20000) as u32).to_le_bytes());
                        bytes[32..40].copy_from_slice(&(DATA_PFN + next() % 20).to_le_bytes());
                    }
                    let _ = w.send(&Packet::from_bytes(0, bytes).unwrap());
                    sent += 1;
                }
                3 => {
                    let n = (next() % 2000) as usize;
                    let f: Vec<u8> = (0..n).map(|_| next().to_le_bytes()[0]).collect();
                    let _ = link.inject_frame(&f);
                }
                4 => live.extend(poll(&mut w).into_iter().map(|t| t.transaction_id)),
                _ => {
                    // The guest completes a live packet, or a stranger.
                    let txid = if live.is_empty() || next() % 4 == 0 {
                        next()
                    } else {
                        let i = (next() % live.len() as u64) as usize;
                        live.swap_remove(i)
                    };
                    guest_completes_with(&mut w, txid, (next() % 4) as u8);
                    sent += 1;
                }
            }
            assert!(w.r.sections_in_flight() <= RECV_SECTION_RING);
            assert!(link.queue_len() <= MAX_INJECT_QUEUE);
        }
        let s = w.r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.accounted(), sent);
        assert!(s.data_frames > 0 && s.inject_published > 0, "{s:?}");
        assert_eq!(link.sink().snapshot().frames, s.data_frames);
    }

    // ---- Through a real `Host`: the GPADL scope ----

    mod host_scope {
        use super::*;
        use hvworker_vmbus::message::{self, InitiateContact, Offer, Open, gpadl_messages};
        use hvworker_vmbus::{Host, SparseMemory};

        const RING_HANDLE: u32 = 0xe100;
        const OWN_HANDLE: u32 = 0xe200;
        const OTHER_HANDLE: u32 = 0xe300;

        /// A guest that has opened the netvsc probe on a real `Host`, plus a GPADL of its own channel and one made for
        /// the host's other offer; `RECV_BUF` is sent for each handle in turn.
        #[test]
        fn a_recv_buf_naming_the_channels_ring_or_another_channels_gpadl_is_refused() {
            let mut host = Host::new(vec![Offer::new([0x39; 16], [0x11; 16], 1)]);
            let id = host.offer_probe(NETWORK_CLASS, [0x42; 16], "net");
            host.set_probe_responder(id, Box::new(NetvscResponder::new()));
            let mut mem = SparseMemory::new();
            let make =
                |host: &mut Host, mem: &mut SparseMemory, relid, handle, first: u64, n: u64| {
                    let pfns: Vec<u64> = (first..first + n).collect();
                    for p in &pfns {
                        mem.map_page(*p);
                    }
                    for m in gpadl_messages(relid, handle, &pfns).unwrap() {
                        host.handle(&m);
                    }
                };
            host.handle(
                &InitiateContact {
                    version: 5 << 16 | 3,
                    ..InitiateContact::default()
                }
                .to_message(),
            );
            host.handle(&message::request_offers());
            make(&mut host, &mut mem, id.0, RING_HANDLE, 0x8000, 16);
            make(&mut host, &mut mem, id.0, OWN_HANDLE, 0x9000, 8);
            make(&mut host, &mut mem, 1, OTHER_HANDLE, 0xa000, 8);
            let out = host.handle(
                &Open {
                    relid: id.0,
                    open_id: 7,
                    ring_gpadl: RING_HANDLE,
                    target_vcpu: 0,
                    downstream_offset: 8,
                    user_data: vec![0xab; 8],
                }
                .to_message(),
            );
            assert_eq!(out[0].payload, message::open_result(id.0, 7, 0));
            let (send, recv) = host.rings(id.0).unwrap();
            let mut results = Vec::new();
            for (txid, handle) in [(1, RING_HANDLE), (2, OTHER_HANDLE), (3, OWN_HANDLE)] {
                assert!(send.write_packet(&mut mem, 6, txid, 1, &recv_buf_msg(handle, 0xcafe)));
                assert_eq!(host.poll_probes(&mut mem), 1);
                let got = recv.read(&mut mem);
                assert_eq!(got.len(), 1);
                results.push(w32(&got[0], 20));
            }
            assert_eq!(results, [NVSP_STATUS_FAIL, NVSP_STATUS_FAIL, 1]);
        }

        /// An injected frame goes through a real `Host`: no guest packet asks for it, `poll_probes` runs the
        /// responder's `on_poll`, and the type-7 packet lands in the guest's receive ring with the frame in the buffer.
        #[test]
        fn an_injected_frame_reaches_the_guests_ring_through_a_real_host() {
            let mut host = Host::new(vec![Offer::new([0x39; 16], [0x11; 16], 1)]);
            let id = host.offer_probe(NETWORK_CLASS, [0x42; 16], "net");
            let link = NetvscLink::new();
            host.set_probe_responder(id, Box::new(NetvscResponder::with_link(link.clone())));
            let mut mem = SparseMemory::new();
            let make = |host: &mut Host, mem: &mut SparseMemory, handle, first: u64, n: u64| {
                let pfns: Vec<u64> = (first..first + n).collect();
                for p in &pfns {
                    mem.map_page(*p);
                }
                for m in gpadl_messages(id.0, handle, &pfns).unwrap() {
                    host.handle(&m);
                }
            };
            host.handle(
                &InitiateContact {
                    version: 5 << 16 | 3,
                    ..InitiateContact::default()
                }
                .to_message(),
            );
            host.handle(&message::request_offers());
            make(&mut host, &mut mem, RING_HANDLE, 0x8000, 16);
            make(&mut host, &mut mem, OWN_HANDLE, 0x9000, 8);
            host.handle(
                &Open {
                    relid: id.0,
                    open_id: 7,
                    ring_gpadl: RING_HANDLE,
                    target_vcpu: 0,
                    downstream_offset: 8,
                    user_data: vec![0xab; 8],
                }
                .to_message(),
            );
            let (send, recv) = host.rings(id.0).unwrap();
            let frame = eth(9, 0x0806, 42);
            link.inject_frame(&frame).unwrap();
            // No receive buffer yet: nothing is written and the frame waits.
            assert_eq!(host.poll_probes(&mut mem), 0);
            assert!(recv.read(&mut mem).is_empty());
            assert_eq!(link.queue_len(), 1);
            assert!(send.write_packet(&mut mem, 6, 1, 1, &recv_buf_msg(OWN_HANDLE, 0xcafe)));
            assert_eq!(host.poll_probes(&mut mem), 1);
            // The RECV_BUF completion, then the frame, in the same poll or the next.
            let mut got = recv.read(&mut mem);
            if got.len() < 2 {
                host.poll_probes(&mut mem);
                got.extend(recv.read(&mut mem));
            }
            assert_eq!(got.len(), 2, "{got:?}");
            let t = &got[1];
            assert_eq!(u16::from_le_bytes([t[0], t[1]]), 7, "a type-7 packet");
            let len = w32(t, 16 + 8) as usize;
            let off = w32(t, 16 + 12) as usize;
            let bytes = mem.read(0x9000 * 4096 + off as u64, len).unwrap();
            assert_eq!(parse_rndis_data(&bytes), Ok(&frame[..]));
            assert_eq!(link.queue_len(), 0);
            let stats = host.probe_stats(id).unwrap();
            assert!(stats.replies_sent >= 2, "{stats:?}");
        }
    }
}
