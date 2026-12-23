//! What the two ends of the synthetic network device agree on: the NVSP message types, the RNDIS messages and OIDs, the
//! class GUID and the framing of an Ethernet frame in an RNDIS `PACKET_MSG` (`docs/netvsc-from-kernel-image.md`). No I/O
//! and no side: `hypervkit-netvsp` is the host.

#![no_std]
#![allow(clippy::doc_markdown)] // NVSP, RNDIS and the message names are prose, not code

extern crate alloc;

mod data;
pub use data::{DataError, parse_rndis_data, rndis_packet_msg};
/// NVSP message types (`docs/netvsc-from-kernel-image.md` section 4).
pub mod nvsp;
/// RNDIS message types and OIDs (`docs/netvsc-from-kernel-image.md` section 6).
pub mod rndis;

/// The synthetic network class `f8615163-df3e-46c5-913f-f2d2f965ed0e` as the mixed-endian bytes of an offer.
pub const NETWORK_CLASS: [u8; 16] = [
    0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65, 0xed, 0x0e,
];

/// The NVSP version this responder accepts (6.1).
pub const NVSP_VERSION_6_1: u32 = 0x0006_0001;

/// Bytes of every reply payload (the guest copies 40).
pub const NVSP_REPLY_LEN: usize = 40;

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
