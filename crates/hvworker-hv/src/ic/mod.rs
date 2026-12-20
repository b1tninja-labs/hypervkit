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
}

impl fmt::Display for IcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated IC message",
            Self::TooLong => "IC message too long",
            Self::SizeMismatch => "IC payload size does not match the packet",
            Self::Invalid => "invalid IC field",
            Self::VersionMismatch => "IC version does not match the negotiated pair",
        })
    }
}

impl std::error::Error for IcError {}

/// Size of the IC header.
pub const HEADER_SIZE: usize = 0x14;
/// Largest payload a request may carry.
pub const MAX_PAYLOAD: usize = 0x33ec;
/// Largest whole packet (header plus payload) the reader accepts.
pub const MAX_PACKET: usize = 0x3400;
/// Flags value requests are sent with.
pub const REQUEST_FLAGS: u8 = 3;
/// Flags value of a reply (bits 0 and 2); recorded from a real guest reply.
pub const REPLY_FLAGS: u8 = 5;
/// Message type of version negotiation.
pub const NEGOTIATE_TYPE: u16 = 0;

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

/// Version negotiation (message type 0). Request and reply share one payload layout: u16 framework count, u16 message
/// count, four reserved bytes, the framework versions, then the message versions.
pub mod negotiate;

/// Heartbeat (message type 1).
pub mod heartbeat;

/// Data exchange (KVP) messages the host sends: message type 2, fixed payload.
pub mod kvp;

/// Shutdown (message type 3). **Everything in this module is unconfirmed**: the recorded notes name the shutdown device
/// (`ICShutdownVdevDevice`) and nothing else about it, so the type number comes from the task statement and the payload
/// layout (reason code, timeout, flags, message) from memory of public Linux headers, not from a source read in this
/// project. Treat it as a plan to check against a guest, not as an observation.
pub mod shutdown;

/// Guest service interface (file copy) messages the host sends: message type 7, first u32 is the operation, then 16
/// zero bytes. Job ids are the 16 wire bytes (a .NET `Guid` written with `TryWriteBytes` gives the same bytes).
pub mod guest_service;

/// Time synchronisation (message type 4): the negotiation request, the 22-byte sample and a `ClockSource`. The sample bytes
/// are those the monitor has sent a real Linux guest; the field meanings and every Windows behaviour are unconfirmed (U3, U4).
pub mod timesync;

#[cfg(test)]
mod tests;
