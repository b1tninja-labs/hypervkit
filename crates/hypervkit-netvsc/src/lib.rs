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
//! # Profiles
//!
//! [`NetProfile::LinuxObserved`] (the default) is everything above, byte for byte. [`NetProfile::WindowsShaped`]
//! (`NetvscResponder::with_profile`) adds what `docs/ghidra-netvsc-findings.md` says the Windows guest needs and the
//! Linux guest never asked for, all read from a decompile and **never run against a Windows guest**: `QUERY 0x10101`
//! (the supported list), `QUERY 0x01010102` (current address = permanent), `QUERY 0x1010e` and `0x01010103`, `SET
//! 0x01010103`, `KEEPALIVE` -> `0x80000008` (inferred), `RESET` -> `0x80000006` and type 9 -> `0x80000009` (layouts
//! inferred), `max_packets_per_message` 1, and a status of `0xC0010016` for an answer longer than the request's buffer.//!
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
//! **Windows additions** ([`NetProfile::WindowsShaped`] only, from `docs/ghidra-netvsc-datapath-findings.md`, never run
//! against a Windows guest). [`NetvscLink::set_link`] makes the responder publish a 20-byte `INDICATE_STATUS`
//! `{7, 0x14, 0x4001000b (connect) or 0x4001000c (disconnect), 0, 0}` through a receive section like any message (range
//! length exactly 20, slot aligned, channel type 1), before queued frames. A type-9 data packet whose NVSP section index
//! is not `0xffffffff` is a **hybrid** send: the message is the first `size` bytes of that send-buffer section followed
//! by the bytes of the ranges (index `0xffffffff` with size 0 is the all-ranges shape read before); a contradictory
//! index and size, a section outside the send buffer or a total over [`MAX_DATA_MESSAGE`] is refused and counted
//! (`data_hybrid_bad_shape`, `data_bad_section`, `data_unreadable`, `data_bad_layout`), the packet still completed.
//! `NetvscResponder::with_trailing_pad` appends zero bytes after the frame, counted by `MessageLength` and not by
//! `DataLength`; the effective pad is at least [`P5_MIN_TRAILING_PAD`] (0x24): from decompile; no Windows guest run,
//! `netvsc.sys` drops a message with fewer than 0x24 spare bytes after the data
//! (`docs/netvsc-validator-ghidra-2026-12-20.md` section 2, check V2). Under that profile a frame over
//! [`MAX_INJECT_FRAME_WINDOWS`] is refused by `inject_frame`.
//!
//! # Receive-buffer sections
//!
//! A section of the ring of [`RECV_SECTION_RING`] belongs to the guest from the moment its type-7 packet is published
//! until the guest completes that packet (type 0xb, the host's transaction id, `HOST_TXID_BASE` + n). The responder keeps
//! a bitmap of those sections and a map from transaction id to section; with every section in flight a control request
//! is refused (counted in [`NetvscStats::rndis_no_section`]), never overwritten. `INIT`, a revoke, and a `RECV_BUF` (any
//! outcome) reset the map. A `RECV_BUF` is accepted only if, with memory access, its GPADL exists and has at least
//! [`RECV_RING_PAGES`] pages; the lookup is scoped by the host to GPADLs of this channel other than its ring
//! (`hypervkit_vmbus::Host::poll_probes`). Otherwise it is answered with [`NVSP_STATUS_FAIL`].
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`NetvscStats`] of saturating `u64` counters; nothing the guest chooses grows it.
//! At most [`MAX_RANGES`] ranges of at most [`MAX_RANGE_PAGES`] pages and [`MAX_RNDIS_REQUEST`] bytes in all are read per
//! packet, at most two replies are returned per packet, and every memory operation is bounded by
//! [`hypervkit_vmbus::probe::ProbeMemory`]. No input panics.

#![allow(clippy::doc_markdown)] // VMBus, NVSP, RNDIS and the message names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

/// NVSP message types (`docs/netvsc-from-kernel-image.md` section 4).
pub mod nvsp;
/// RNDIS message types and OIDs (`docs/netvsc-from-kernel-image.md` section 6).
pub mod rndis;
mod stats;
pub use stats::NetvscStats;
mod sink;
pub use sink::{CountingSink, FrameSink, FrameSummary, SharedSink};
mod link;
pub use link::{InjectRefused, NetvscLink};
mod data;
pub use data::{DataError, parse_rndis_data};
mod messages;
mod responder;
pub use responder::NetvscResponder;
#[cfg(test)]
mod tests;

#[cfg(doc)]
use hypervkit_vmbus::probe::{MAX_REPLIES_PER_PACKET, ProbeMemory, ProbeResponder};

/// The synthetic network class `f8615163-df3e-46c5-913f-f2d2f965ed0e` as the mixed-endian bytes of an offer.
pub const NETWORK_CLASS: [u8; 16] = [
    0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65, 0xed, 0x0e,
];

/// The NVSP version this responder accepts (6.1).
pub const NVSP_VERSION_6_1: u32 = 0x0006_0001;
/// Bytes of every reply payload (the guest copies 40).
pub const NVSP_REPLY_LEN: usize = 40;
/// The most payload bytes (padding included) of one host packet that [`NetProfile::WindowsShaped`] sends. **Unconfirmed**:
/// `docs/ghidra-vmbkmcl-findings.md` F15 saw `VmbChannelInitSetMaximumPacketSize` called with `0x8008` at one of the two
/// netvsc channel set-up sites and could not read the argument at the other (confidence medium). The responder's own
/// packets are 40 bytes, so the guard never fires in practice; a longer reply is refused and counted in
/// [`NetvscStats::refused_oversize`].
pub const NETVSC_MAX_PACKET_UNCONFIRMED: usize = 0x8008;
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
/// The longest frame [`NetvscLink::inject_frame`] takes under [`NetProfile::WindowsShaped`]: a receive section minus the
/// RNDIS header minus [`P5_MIN_TRAILING_PAD`] (`1728 - 0x2c - 0x24` = 1648), so the message still fits the section.
/// From decompile; no Windows guest run.
pub const MAX_INJECT_FRAME_WINDOWS: usize = MAX_INJECT_FRAME - P5_MIN_TRAILING_PAD;
/// The smallest trailing pad of a [`NetProfile::WindowsShaped`] frame message: `DataOffset + DataLength <= MessageLength
/// - 0x2c` (check V2 of `docs/netvsc-validator-ghidra-2026-12-20.md`) with `DataOffset` 0x24 needs `0x24` spare bytes
/// after the data while `MessageLength` equals the range length. The effective pad is
/// `max(NetvscResponder::with_trailing_pad, P5_MIN_TRAILING_PAD)`. From decompile; no Windows guest run.
pub const P5_MIN_TRAILING_PAD: usize = RNDIS_PACKET_HEADER - 8;

/// NDIS `STATUS_BUFFER_TOO_SHORT` (`0xC0010016`): the status the Windows guest itself reports for a reply longer than
/// its buffer (`docs/ghidra-netvsc-findings.md` section 3.4). Used under [`NetProfile::WindowsShaped`] when an answer
/// would not fit the buffer length the request carries.
pub const STATUS_BUFFER_TOO_SHORT: u32 = 0xc001_0016;
/// `max_packets_per_message` of `INITIALIZE_C` under [`NetProfile::WindowsShaped`]: above 1 a Windows guest turns on
/// multi-packet sends, and the data path reads only the first packet of a message (M7). **Chosen.**
pub const RNDIS_MAX_PACKETS_WINDOWS: u32 = 1;

/// NDIS `STATUS_NOT_SUPPORTED`, from memory: **unconfirmed** (the guest reads no status of the answers it gets it for).
pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;

/// Which guest the responder is shaped for. The default keeps every byte the Linux guest verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetProfile {
    /// What was observed with the WSL2 Linux guest. Nothing is added to it.
    #[default]
    LinuxObserved,
    /// Shaped from the Ghidra reading of the Windows `netvsc.sys` (`docs/ghidra-netvsc-findings.md`; **no Windows guest
    /// has run**): a complete `OID_GEN_SUPPORTED_LIST` that lists only OIDs the responder answers (`0x10106`, `0x10107`,
    /// `0x10114`, `0x1010e`, `0x01010101`, `0x01010102`, `0x01010103`), the current address equal to the permanent one,
    /// `SET 0x01010103` accepted, `KEEPALIVE` answered with `0x80000008` (**inferred**: the type of the guest's request
    /// was not recoverable from the decompiler), `RESET` and direct-OID (type 9) requests answered (**inferred**
    /// layouts), `max_packets_per_message` 1, and every query reply held within the info-buffer length the request
    /// carries (longer answers get [`STATUS_BUFFER_TOO_SHORT`] and no info). `max_mdl_chain_length` stays 0 (no source
    /// for a value; a limit of 0 sends every multi-fragment packet through the guest's copy path, whether that path
    /// accepts 0 was not read). NVSP versions below 6.1 are still refused (the doc does not say how 6.0 and older differ
    /// in what the host sends, so serving them would not be honest).
    WindowsShaped,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le32(buf: &mut [u8], at: usize, v: u32) {
    if let Some(s) = buf.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}
