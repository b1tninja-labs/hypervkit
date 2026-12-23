//! Integration-component (IC) message codec: the 0x14-byte header, version negotiation, heartbeat, and the key-value
//! exchange (KVP) and guest-service messages. Pure byte slicing: no I/O, no ring, no partition.
//!
//! Source: ported from the C# reference codec `HyperWard.Guest/Ic` (`IcHeader.cs`, `IcNegotiation.cs`, `IcKvp.cs`,
//! `IcGuestService.cs`) in the `hyperward` repository, whose layouts were observed in the host DLLs `vmiccore.dll` and
//! `vmicvdev.dll` (`hyperward/docs/guest-service-re.md`). **Observed in binaries, not catalogue-backed**; the one
//! guest-side check is the recorded heartbeat reply header in the tests below.
//!
//! # Check against a real guest, and a correction
//!
//! The recorded bytes are the first 0x14 bytes of a heartbeat reply the Linux `hv_utils` driver sent (2026-12-18, after the
//! 16-byte ring descriptor and an 8-byte pipe header): `03 00 00 00 01 00 03 00 00 00 28 00 00 00 00 00 01 05 00 00`.
//! They decode with the C# layout as frame 3.0, type 1, message 3.0, payload size 0x28, status 0, transaction id 1, flags 5.
//!
//! - **Pipe header**: on the ring, Linux expects an 8-byte `vmbuspipe_hdr` (u32 flags = 1, u32 message size) before the
//!   IC header; this module does not write or read it, the transport does. Packets sent without it were still answered but
//!   the guest read them 8 bytes out of place, so an earlier version of these notes recorded a shifted header (frame 1.3,
//!   flags 3, bytes `10 00`) and drew three false disagreements from it. They are withdrawn.
//! - **Heartbeat payload size**: the C# `IcHeartbeat` says 16 bytes; the real reply says 0x28 (40): a u64 sequence number
//!   (the guest adds one) followed by 32 bytes not interpreted here. This module uses 40.
//! - **Reply flags**: 5 (bits 0 and 2), as the C# `IsReply` says; requests carry 3.
//!
//! # Two guests: [`IcProfile`]
//!
//! Everything above is what a **Linux** guest was seen to do. The Windows guest side was read, not run:
//! `docs/ghidra-icsvc-findings.md` is a read-only decompile of `icsvc.dll`, and **no Windows guest has run against this
//! codec**. Where Windows differs, the codec keeps both behaviours behind [`IcProfile`]: the plain functions
//! (`heartbeat::seq`, `ShutdownRequest::to_payload`, `timesync::negotiate_packet`, ...) are the
//! [`IcProfile::LinuxObserved`] ones and produce exactly the bytes the Linux observations pin; the `*_for` functions take a
//! profile, and [`IcProfile::WindowsShaped`] selects what the decompile says the Windows guest requires. Every Windows
//! claim in these modules is "confirmed by decompile" with a findings section number, never "observed".

// Every narrowing cast below follows a bounds check on the same value (key, value, chunk, version-list lengths).
#![allow(clippy::cast_possible_truncation)]

use std::fmt;

/// Why a packet or payload was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcError {
    /// Shorter than the layout needs.
    Truncated,
    /// Longer than [`MAX_PACKET`] or [`MAX_PAYLOAD`].
    TooLong,
    /// The header's payload size does not match the bytes present.
    SizeMismatch,
    /// A count, pool, type, key or value that the host would not send.
    Invalid,
    /// Frame or message versions are neither zero nor the negotiated pair.
    VersionMismatch,
    /// A negotiation reply whose two counts are zero: the guest found no common version (confirmed by decompile,
    /// `docs/ghidra-icsvc-findings.md` section 3: status 0 and an 8-byte all-zero payload, not an error status).
    NoCommonVersion,
    /// A request the host itself refuses to send because the negotiated message version is too low for it (the shutdown
    /// restart and hibernate flags, status `0x80070032` on the host; `docs/ic-host-side-ghidra-2026-12-20.md` section 4.3).
    Unsupported,
}

impl fmt::Display for IcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated IC message",
            Self::TooLong => "IC message too long",
            Self::SizeMismatch => "IC payload size does not match the packet",
            Self::Invalid => "invalid IC field",
            Self::VersionMismatch => "IC version does not match the negotiated pair",
            Self::NoCommonVersion => "the guest found no common IC version",
            Self::Unsupported => "the negotiated IC message version does not support the request",
        })
    }
}

impl std::error::Error for IcError {}

/// Size of the IC header.
pub const HEADER_SIZE: usize = 0x14;
/// Largest payload a request may carry. The Windows guest agrees: a read must satisfy `length - 0x14 <= 0x33ec`
/// (confirmed by decompile, `docs/ghidra-icsvc-findings.md` sections 3 and 10).
pub const MAX_PAYLOAD: usize = 0x33ec;
/// Largest whole packet (header plus payload) the reader accepts (0x3400; the same Windows bound, findings section 3).
pub const MAX_PACKET: usize = 0x3400;
/// Flags value requests are sent with.
pub const REQUEST_FLAGS: u8 = 3;
/// Flags value of a reply (bits 0 and 2); recorded from a real guest reply.
pub const REPLY_FLAGS: u8 = 5;
/// Message type of version negotiation.
pub const NEGOTIATE_TYPE: u16 = 0;

/// Which guest a `*_for` codec function is shaped for.
///
/// [`Self::LinuxObserved`] (the default) reproduces the bytes recorded from a real Linux guest (`docs/vmbus-observed.md`).
/// [`Self::WindowsShaped`] follows the decompile of the Windows guest's `icsvc.dll` (`docs/ghidra-icsvc-findings.md`);
/// **no Windows guest has run**, so it is "confirmed by decompile", not observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IcProfile {
    /// What a Linux `hv_utils` guest was seen to accept and send. The default: today's bytes.
    #[default]
    LinuxObserved,
    /// What the Windows guest's code requires (findings sections 3 to 6).
    WindowsShaped,
}

impl IcProfile {
    /// The frame and message versions the header of a **negotiation request** carries. Linux was observed answering a
    /// request with frame 1.0 and message 0.0; the Windows guest refuses a negotiation unless both are 0.0 (findings
    /// section 3; whether a Linux guest also accepts 0.0 was not observed, which is why this is a profile and not a change).
    #[must_use]
    pub const fn negotiate_header_versions(self) -> (IcVersion, IcVersion) {
        match self {
            Self::LinuxObserved => (IcVersion::new(1, 0), IcVersion::new(0, 0)),
            Self::WindowsShaped => (IcVersion::new(0, 0), IcVersion::new(0, 0)),
        }
    }
}

/// A version as negotiation carries it: u16 major, then u16 minor (wire u32 is `major | minor << 16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IcVersion {
    /// Major.
    pub major: u16,
    /// Minor.
    pub minor: u16,
}

impl IcVersion {
    /// Builds a version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// The u32 as stored on the wire.
    #[must_use]
    pub const fn to_wire(self) -> u32 {
        self.major as u32 | (self.minor as u32) << 16
    }

    /// Reads the wire form.
    #[must_use]
    pub const fn from_wire(v: u32) -> Self {
        Self {
            major: (v & 0xffff) as u16,
            minor: (v >> 16) as u16,
        }
    }
}

/// The framework and message versions two sides agreed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcVersions {
    /// Framework version.
    pub frame: IcVersion,
    /// Message version.
    pub message: IcVersion,
}

/// The 0x14-byte IC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcHeader {
    /// Framework version.
    pub frame: IcVersion,
    /// Message type (0 is negotiation).
    pub msg_type: u16,
    /// Message version.
    pub message: IcVersion,
    /// Bytes after the header.
    pub payload_size: u16,
    /// HRESULT-style status; zero on requests.
    pub status: u32,
    /// 8-bit counter pairing a reply with its request.
    pub transaction_id: u8,
    /// Flags; 3 on requests (see the module note on replies).
    pub flags: u8,
    /// Bytes 0x12..0x14; the C# codec writes zero and ignores them, a real guest reply carried zero.
    pub reserved: u16,
}

impl IcHeader {
    /// Builds a request header with the request flags and zero versions.
    #[must_use]
    pub const fn request(msg_type: u16, payload_size: u16, transaction_id: u8) -> Self {
        Self {
            frame: IcVersion::new(0, 0),
            msg_type,
            message: IcVersion::new(0, 0),
            payload_size,
            status: 0,
            transaction_id,
            flags: REQUEST_FLAGS,
            reserved: 0,
        }
    }

    /// Builds the header of a reply to `self`: the same versions, type and transaction id, flags 5 (the recorded reply
    /// flags), the given status and payload size. Unconfirmed: that a host-side reply to a guest-initiated request uses
    /// exactly these flags (a real Linux guest reply to a host request was recorded with 5).
    #[must_use]
    pub const fn reply(&self, payload_size: u16, status: u32) -> Self {
        Self {
            frame: self.frame,
            msg_type: self.msg_type,
            message: self.message,
            payload_size,
            status,
            transaction_id: self.transaction_id,
            flags: REPLY_FLAGS,
            reserved: 0,
        }
    }

    /// True when the flags mark a reply: bits 0 and 2 (a request carries 3; a real Linux reply carried 5).
    #[must_use]
    pub const fn is_reply(&self) -> bool {
        self.flags & 5 == 5
    }

    /// Serialises the header.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut b = [0u8; HEADER_SIZE];
        b[0..2].copy_from_slice(&self.frame.major.to_le_bytes());
        b[2..4].copy_from_slice(&self.frame.minor.to_le_bytes());
        b[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        b[6..8].copy_from_slice(&self.message.major.to_le_bytes());
        b[8..10].copy_from_slice(&self.message.minor.to_le_bytes());
        b[10..12].copy_from_slice(&self.payload_size.to_le_bytes());
        b[12..16].copy_from_slice(&self.status.to_le_bytes());
        b[16] = self.transaction_id;
        b[17] = self.flags;
        b[18..20].copy_from_slice(&self.reserved.to_le_bytes());
        b
    }

    /// Reads the header from the front of `bytes` without checking the payload size (for a partial capture).
    ///
    /// # Errors
    /// [`IcError::Truncated`] when fewer than [`HEADER_SIZE`] bytes are present.
    pub fn parse_prefix(bytes: &[u8]) -> Result<Self, IcError> {
        let b = bytes.get(..HEADER_SIZE).ok_or(IcError::Truncated)?;
        let u16at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Ok(Self {
            frame: IcVersion::new(u16at(0), u16at(2)),
            msg_type: u16at(4),
            message: IcVersion::new(u16at(6), u16at(8)),
            payload_size: u16at(10),
            status: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            transaction_id: b[16],
            flags: b[17],
            reserved: u16at(18),
        })
    }
}

/// Builds a whole packet (header then payload). The header's `payload_size` must equal the payload length.
///
/// # Errors
/// [`IcError::Invalid`] for an empty payload, [`IcError::TooLong`] above [`MAX_PAYLOAD`], [`IcError::SizeMismatch`]
/// when the header disagrees with the payload.
pub fn write_packet(header: &IcHeader, payload: &[u8]) -> Result<Vec<u8>, IcError> {
    if payload.is_empty() {
        return Err(IcError::Invalid);
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(IcError::TooLong);
    }
    if usize::from(header.payload_size) != payload.len() {
        return Err(IcError::SizeMismatch);
    }
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses a whole packet. Refuses a packet shorter than the header, longer than [`MAX_PACKET`], or whose payload size
/// plus [`HEADER_SIZE`] is not its length. When `negotiated` is given, a non-negotiation message whose versions are
/// neither all zero nor the agreed pair is refused.
///
/// # Errors
/// See [`IcError`].
pub fn parse_packet<'a>(
    packet: &'a [u8],
    negotiated: Option<&IcVersions>,
) -> Result<(IcHeader, &'a [u8]), IcError> {
    if packet.len() > MAX_PACKET {
        return Err(IcError::TooLong);
    }
    let h = IcHeader::parse_prefix(packet)?;
    if usize::from(h.payload_size) + HEADER_SIZE != packet.len() {
        return Err(IcError::SizeMismatch);
    }
    if let Some(agreed) = negotiated {
        if h.msg_type != NEGOTIATE_TYPE {
            let zero = h.frame == IcVersion::new(0, 0) && h.message == IcVersion::new(0, 0);
            if !zero && (h.frame != agreed.frame || h.message != agreed.message) {
                return Err(IcError::VersionMismatch);
            }
        }
    }
    Ok((h, &packet[HEADER_SIZE..]))
}

/// Highest message type the host's header validator accepts (`EpIcMsgValidateIcMsgHdr`: `type <= 8`; from decompile, no
/// Windows guest run: `docs/ic-host-side-ghidra-2026-12-20.md` section 2).
pub const HOST_MAX_MESSAGE_TYPE: u16 = 8;

/// As [`parse_packet`] with the host's header validator on top, for [`IcProfile::WindowsShaped`] (opt-in; from decompile,
/// no Windows guest run, `docs/ic-host-side-ghidra-2026-12-20.md` sections 2 and 6.5): the flags byte must be 1 to 5 and
/// the message type at most [`HOST_MAX_MESSAGE_TYPE`]; and, when `negotiated` is given, a non-negotiation message whose
/// frame and message versions are **both zero** is refused (the lenient parser takes it).
///
/// # Errors
/// As [`parse_packet`]; [`IcError::Invalid`] for flags outside 1 to 5 or a type above 8; [`IcError::VersionMismatch`] for
/// zero versions on a non-negotiation message once a pair is negotiated.
pub fn parse_packet_strict<'a>(
    packet: &'a [u8],
    negotiated: Option<&IcVersions>,
) -> Result<(IcHeader, &'a [u8]), IcError> {
    let (h, payload) = parse_packet(packet, negotiated)?;
    if !(1..=5).contains(&h.flags) || h.msg_type > HOST_MAX_MESSAGE_TYPE {
        return Err(IcError::Invalid);
    }
    if negotiated.is_some()
        && h.msg_type != NEGOTIATE_TYPE
        && h.frame == IcVersion::new(0, 0)
        && h.message == IcVersion::new(0, 0)
    {
        return Err(IcError::VersionMismatch);
    }
    Ok((h, payload))
}

/// The IC messages one read holds, back to back (`ICEndpoint::DispatchBuffer` loops over a read; from decompile, no Windows
/// guest run). Each item is one message: [`HEADER_SIZE`] plus the payload size its header declares. A tail that is shorter
/// than a header and all zero is ring padding and is dropped; any other tail (a header that does not fit, a declared size
/// past the end) is yielded **once, whole**, for the caller to refuse and count, and ends the iteration. Yields at most
/// `buf.len() / HEADER_SIZE + 1` items.
#[must_use]
pub const fn split_packets(buf: &[u8]) -> SplitPackets<'_> {
    SplitPackets { rest: buf }
}

/// The iterator of [`split_packets`].
#[derive(Clone, Debug)]
pub struct SplitPackets<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for SplitPackets<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.rest;
        if rest.is_empty() {
            return None;
        }
        if rest.len() < HEADER_SIZE {
            self.rest = &[];
            return if rest.iter().all(|&b| b == 0) {
                None
            } else {
                Some(rest)
            };
        }
        let size = HEADER_SIZE + usize::from(u16::from_le_bytes([rest[10], rest[11]]));
        if size > rest.len() {
            self.rest = &[];
            return Some(rest);
        }
        let (one, tail) = rest.split_at(size);
        self.rest = tail;
        Some(one)
    }
}

/// The heartbeat device class, as the mixed-endian bytes of 57164f39-9115-4e78-ab55-382f3bd5422d.
pub const HEARTBEAT_CLASS: [u8; 16] = [
    0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42, 0x2d,
];

/// The time-sync device class, as the mixed-endian bytes of 9527e630-d0ae-497b-adce-e80ab0175caf.
pub const TIMESYNC_CLASS: [u8; 16] = [
    0x30, 0xe6, 0x27, 0x95, 0xae, 0xd0, 0x7b, 0x49, 0xad, 0xce, 0xe8, 0x0a, 0xb0, 0x17, 0x5c, 0xaf,
];

/// The shutdown device class, as the mixed-endian bytes of 0e0b6031-5213-4934-818b-38d90ced39db: the value the Linux
/// `hv_utils` driver binds to. The hyperward note records it at index 3 of a GUID table in `vmiccore.dll` and lists the
/// other candidate, b6650ff7-33bc-4840-8048-e0676786f393, as unresolved (`guest-service-re.md`, H4); the guest kernel
/// decides, and a run shows whether it binds this one.
pub const SHUTDOWN_CLASS: [u8; 16] = [
    0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39, 0xdb,
];

/// The data-exchange (KVP) device class, as the mixed-endian bytes of a9a0f4e7-5a45-4d96-b827-8a841e8c03e6 (the value
/// the hyperward note found in `vmiccore.dll`'s table).
pub const KVP_CLASS: [u8; 16] = [
    0xe7, 0xf4, 0xa0, 0xa9, 0x45, 0x5a, 0x96, 0x4d, 0xb8, 0x27, 0x8a, 0x84, 0x1e, 0x8c, 0x03, 0xe6,
];

/// Version negotiation (message type 0). Request and reply share one payload layout: u16 framework count, u16 message
/// count, four reserved bytes, the framework versions, then the message versions.
pub mod negotiate;

/// Heartbeat (message type 1).
pub mod heartbeat;

/// Data exchange (KVP) messages the host sends: message type 2, fixed payload.
pub mod kvp;

/// Shutdown (message type 3). The Linux side is partly observed (the negotiation and a reply, `docs/vmbus-observed.md`);
/// the payload layout (reason code, timeout, flags, message) was first written from memory of public Linux headers and
/// is now **confirmed by decompile for Windows** (`docs/ghidra-icsvc-findings.md` section 6: 0x80c bytes, flags below 6,
/// UTF-16LE message, header-only reply). No Windows guest has run.
pub mod shutdown;

/// Guest service interface (file copy) messages the host sends: message type 7, first u32 is the operation, then 16
/// zero bytes. Job ids are the 16 wire bytes (a .NET `Guid` written with `TryWriteBytes` gives the same bytes).
pub mod guest_service;

/// Time synchronisation (message type 4): the negotiation request, the 22-byte Linux-observed sample, the 24-byte
/// Windows-shaped sample (confirmed by decompile, findings section 5) and a `ClockSource`. No Windows guest has run.
pub mod timesync;

/// Volume Shadow Copy (message type 5) requests the host sends: operations 2 to 8, sizes, version gates and timeouts (from decompile, no Windows guest run).
pub mod vss;

#[cfg(test)]
mod tests;
