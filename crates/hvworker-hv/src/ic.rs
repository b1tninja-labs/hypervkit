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
pub mod negotiate {
    use super::{IcError, IcVersion};

    /// Framework versions the host was seen to offer.
    pub const HOST_FRAME_VERSIONS: [IcVersion; 2] = [IcVersion::new(1, 0), IcVersion::new(3, 0)];
    /// Most versions in either list this codec reads or writes.
    pub const MAX_VERSIONS: usize = 64;

    /// Builds a negotiation payload.
    ///
    /// # Errors
    /// [`IcError::Invalid`] when either list is empty or longer than [`MAX_VERSIONS`].
    pub fn build(frame: &[IcVersion], message: &[IcVersion]) -> Result<Vec<u8>, IcError> {
        let ok = |l: &[IcVersion]| !l.is_empty() && l.len() <= MAX_VERSIONS;
        if !ok(frame) || !ok(message) {
            return Err(IcError::Invalid);
        }
        let mut out = Vec::with_capacity(8 + 4 * (frame.len() + message.len()));
        // Both lengths are at most 64, so the casts cannot truncate.
        out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        out.extend_from_slice(&(message.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        for v in frame.iter().chain(message) {
            out.extend_from_slice(&v.to_wire().to_le_bytes());
        }
        Ok(out)
    }

    /// Parses a negotiation payload into (framework versions, message versions).
    ///
    /// # Errors
    /// [`IcError::Truncated`] under 8 bytes; [`IcError::Invalid`] for a zero or oversized count or a length that
    /// disagrees with the counts.
    pub fn parse(payload: &[u8]) -> Result<(Vec<IcVersion>, Vec<IcVersion>), IcError> {
        if payload.len() < 8 {
            return Err(IcError::Truncated);
        }
        let frames = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
        let messages = usize::from(u16::from_le_bytes([payload[2], payload[3]]));
        if frames == 0
            || frames > MAX_VERSIONS
            || messages == 0
            || messages > MAX_VERSIONS
            || payload.len() != 8 + 4 * (frames + messages)
        {
            return Err(IcError::Invalid);
        }
        let mut all = payload[8..]
            .chunks_exact(4)
            .map(|c| IcVersion::from_wire(u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
        let frame: Vec<_> = all.by_ref().take(frames).collect();
        let message: Vec<_> = all.collect();
        Ok((frame, message))
    }

    /// Walks `ours` in order; the last entry `theirs` also offers wins (the host code was seen to do this, which gives
    /// the highest common version when the list ascends).
    #[must_use]
    pub fn pick(ours: &[IcVersion], theirs: &[IcVersion]) -> Option<IcVersion> {
        ours.iter().rev().find(|v| theirs.contains(v)).copied()
    }

    /// The numerically highest version both lists offer, whatever their order.
    #[must_use]
    pub fn pick_highest(ours: &[IcVersion], theirs: &[IcVersion]) -> Option<IcVersion> {
        ours.iter().filter(|v| theirs.contains(v)).max().copied()
    }
}

/// Heartbeat (message type 1).
pub mod heartbeat {
    use super::IcError;

    /// Message type.
    pub const MESSAGE_TYPE: u16 = 1;
    /// Payload size: 40 bytes per the recorded guest reply header. The C# codec says 16; see the module note.
    pub const PAYLOAD_SIZE: usize = 40;

    /// Builds a request payload: the sequence number, then zero bytes.
    #[must_use]
    pub fn build_request(seq: u64) -> [u8; PAYLOAD_SIZE] {
        let mut p = [0u8; PAYLOAD_SIZE];
        p[..8].copy_from_slice(&seq.to_le_bytes());
        p
    }

    /// Reads the sequence number of a payload.
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] unless the payload is [`PAYLOAD_SIZE`] bytes.
    pub fn seq(payload: &[u8]) -> Result<u64, IcError> {
        if payload.len() != PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&payload[..8]);
        Ok(u64::from_le_bytes(b))
    }

    /// True when `reply` carries `request_seq + 1` (the C# rule; the other bytes are not interpreted).
    #[must_use]
    pub fn is_valid_reply(request_seq: u64, reply: &[u8]) -> bool {
        seq(reply).is_ok_and(|s| s == request_seq.wrapping_add(1))
    }
}

/// Data exchange (KVP) messages the host sends: message type 2, fixed payload.
pub mod kvp {
    use super::IcError;

    /// Message type of every KVP message.
    pub const MESSAGE_TYPE: u16 = 2;
    /// Fixed payload size.
    pub const PAYLOAD_SIZE: usize = 0xa14;
    /// Key buffer size in bytes.
    pub const KEY_BYTES: usize = 0x200;
    /// Value buffer size in bytes.
    pub const VALUE_BYTES: usize = 0x800;
    /// Highest pool number plus one.
    pub const POOL_COUNT: u8 = 4;
    /// UTF-16 string value.
    pub const TYPE_STRING: u32 = 1;
    /// The other string type the validator accepts.
    pub const TYPE_EXPAND_STRING: u32 = 2;
    /// 32-bit unsigned integer, size 4.
    pub const TYPE_DWORD: u32 = 4;
    /// 64-bit unsigned integer, size 8.
    pub const TYPE_QWORD: u32 = 11;

    /// Operations seen host to guest.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Operation {
        /// Get a key (0). **Unconfirmed**: the number and the layout come from memory of public Linux headers; the
        /// operation was not seen in either direction in the recorded notes.
        Get,
        /// Set a key (1).
        Set,
        /// Delete a key (2).
        Delete,
        /// Ask for the item at an index (3).
        Enumerate,
        /// Any other value.
        Other(u8),
    }

    impl Operation {
        const fn from_u8(v: u8) -> Self {
            match v {
                0 => Self::Get,
                1 => Self::Set,
                2 => Self::Delete,
                3 => Self::Enumerate,
                o => Self::Other(o),
            }
        }
    }

    /// A parsed enumerate reply.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EnumerateReply {
        /// Item index.
        pub index: u32,
        /// Value type.
        pub value_type: u32,
        /// Key bytes (UTF-16LE, NUL-terminated).
        pub key: Vec<u8>,
        /// Value bytes.
        pub value: Vec<u8>,
    }

    /// The pools the host sets or deletes in (0 and 3).
    #[must_use]
    pub const fn is_settable_pool(pool: u8) -> bool {
        pool == 0 || pool == 3
    }

    fn is_nul_terminated_utf16(text: &[u8], max: usize) -> bool {
        if text.len() < 2 || text.len() > max || text.len() % 2 != 0 {
            return false;
        }
        let (body, term) = text.split_at(text.len() - 2);
        term == [0, 0] && body.chunks_exact(2).all(|c| c != [0, 0])
    }

    /// The host's validator: type 1 or 2 is an even-sized NUL-terminated UTF-16 string of 2 to 0x800 bytes with no
    /// earlier NUL; type 4 needs size 4; type 11 needs size 8; any other type is refused.
    #[must_use]
    pub fn is_valid_value(value_type: u32, value: &[u8]) -> bool {
        match value_type {
            TYPE_STRING | TYPE_EXPAND_STRING => is_nul_terminated_utf16(value, VALUE_BYTES),
            TYPE_DWORD => value.len() == 4,
            TYPE_QWORD => value.len() == 8,
            _ => false,
        }
    }

    /// A key is a NUL-terminated UTF-16 string of 4 to 0x200 bytes.
    #[must_use]
    pub fn is_valid_key(key: &[u8]) -> bool {
        key.len() >= 4 && is_nul_terminated_utf16(key, KEY_BYTES)
    }

    /// Encodes text as UTF-16LE with a terminating NUL.
    #[must_use]
    pub fn utf16z(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// Builds a set request: type +4, key size +8, value size +0xc, key +0x10, value +0x210.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a pool, key or value the host would not send.
    pub fn build_set(
        pool: u8,
        value_type: u32,
        key: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, IcError> {
        if !is_settable_pool(pool) || !is_valid_key(key) || !is_valid_value(value_type, value) {
            return Err(IcError::Invalid);
        }
        let mut p = vec![0u8; PAYLOAD_SIZE];
        p[0] = 1;
        p[1] = pool;
        p[4..8].copy_from_slice(&value_type.to_le_bytes());
        // Key and value sizes are validated above (at most 0x200 and 0x800).
        p[8..12].copy_from_slice(&(key.len() as u32).to_le_bytes());
        p[12..16].copy_from_slice(&(value.len() as u32).to_le_bytes());
        p[0x10..0x10 + key.len()].copy_from_slice(key);
        p[0x210..0x210 + value.len()].copy_from_slice(value);
        Ok(p)
    }

    /// Builds a delete request (key size at +4, key at +8; padding to the fixed size is an assumption of the C#).
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a pool or key the host would not send.
    pub fn build_delete(pool: u8, key: &[u8]) -> Result<Vec<u8>, IcError> {
        if !is_settable_pool(pool) || !is_valid_key(key) {
            return Err(IcError::Invalid);
        }
        let mut p = vec![0u8; PAYLOAD_SIZE];
        p[0] = 2;
        p[1] = pool;
        p[4..8].copy_from_slice(&(key.len() as u32).to_le_bytes());
        p[8..8 + key.len()].copy_from_slice(key);
        Ok(p)
    }

    /// Builds an enumerate request for the item at `index` (pools 0 to 3).
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a pool of 4 or more.
    pub fn build_enumerate(pool: u8, index: u32) -> Result<Vec<u8>, IcError> {
        if pool >= POOL_COUNT {
            return Err(IcError::Invalid);
        }
        let mut p = vec![0u8; PAYLOAD_SIZE];
        p[0] = 3;
        p[1] = pool;
        p[4..8].copy_from_slice(&index.to_le_bytes());
        Ok(p)
    }

    /// The operation and pool of a request.
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a pool of 4 or more.
    pub fn read_request_header(payload: &[u8]) -> Result<(Operation, u8), IcError> {
        if payload.len() != PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        if payload[1] >= POOL_COUNT {
            return Err(IcError::Invalid);
        }
        Ok((Operation::from_u8(payload[0]), payload[1]))
    }

    /// Parses an enumerate reply (index +4, type +8, key size +0xc, value size +0x10, key +0x14, value +0x214) and
    /// re-validates it as the host does. The status 0x80070103 in the packet header, not the payload, ends the list.
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] or [`IcError::Invalid`].
    pub fn parse_enumerate_reply(payload: &[u8]) -> Result<EnumerateReply, IcError> {
        if payload.len() != PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        let u32at = |i: usize| {
            u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]])
        };
        let key_size = u32at(0xc) as usize;
        let value_size = u32at(0x10) as usize;
        if !(4..=KEY_BYTES).contains(&key_size) || value_size > VALUE_BYTES {
            return Err(IcError::Invalid);
        }
        let value_type = u32at(8);
        let key = &payload[0x14..0x14 + key_size];
        let value = &payload[0x214..0x214 + value_size];
        if !is_valid_key(key) || !is_valid_value(value_type, value) {
            return Err(IcError::Invalid);
        }
        Ok(EnumerateReply {
            index: u32at(4),
            value_type,
            key: key.to_vec(),
            value: value.to_vec(),
        })
    }

    /// Status of the packet header when an enumeration has no item at the index (recorded: `0x80070103`).
    pub const STATUS_NO_MORE_ITEMS: u32 = 0x8007_0103;
    /// Status of a successful reply. Unconfirmed for KVP replies; zero is the status the recorded requests and the
    /// recorded heartbeat reply carry.
    pub const STATUS_OK: u32 = 0;
    /// Status this module returns for a malformed request. **Chosen here, not observed**: `E_INVALIDARG`.
    pub const STATUS_INVALID: u32 = 0x8007_0057;
    /// Status this module returns when a key is not present. **Chosen here, not observed**:
    /// `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`.
    pub const STATUS_NOT_FOUND: u32 = 0x8007_0490;

    /// A parsed set request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SetRequest {
        /// Pool number (0 to 3).
        pub pool: u8,
        /// Value type.
        pub value_type: u32,
        /// Key bytes (UTF-16LE, NUL-terminated).
        pub key: Vec<u8>,
        /// Value bytes.
        pub value: Vec<u8>,
    }

    /// Parses a set request (type +4, key size +8, value size +0xc, key +0x10, value +0x210) and validates key and
    /// value as the host does. The pool restriction of the host (0 and 3) is **not** applied here.
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a bad pool, key or value.
    pub fn parse_set(payload: &[u8]) -> Result<SetRequest, IcError> {
        let (op, pool) = read_request_header(payload)?;
        if op != Operation::Set {
            return Err(IcError::Invalid);
        }
        let u32at = |i: usize| {
            u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]])
        };
        let key_size = u32at(8) as usize;
        let value_size = u32at(0xc) as usize;
        if !(4..=KEY_BYTES).contains(&key_size) || value_size > VALUE_BYTES {
            return Err(IcError::Invalid);
        }
        let value_type = u32at(4);
        let key = &payload[0x10..0x10 + key_size];
        let value = &payload[0x210..0x210 + value_size];
        if !is_valid_key(key) || !is_valid_value(value_type, value) {
            return Err(IcError::Invalid);
        }
        Ok(SetRequest {
            pool,
            value_type,
            key: key.to_vec(),
            value: value.to_vec(),
        })
    }

    /// Parses a delete request (key size +4, key +8) or, **unconfirmed**, a get request laid out the same way, and
    /// returns the pool and key. `expect` is [`Operation::Delete`] or [`Operation::Get`].
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a wrong operation, bad
    /// pool or bad key.
    pub fn parse_key_only(payload: &[u8], expect: Operation) -> Result<(u8, Vec<u8>), IcError> {
        let (op, pool) = read_request_header(payload)?;
        if op != expect || !matches!(expect, Operation::Delete | Operation::Get) {
            return Err(IcError::Invalid);
        }
        let key_size =
            u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
        if !(4..=KEY_BYTES).contains(&key_size) {
            return Err(IcError::Invalid);
        }
        let key = &payload[8..8 + key_size];
        if !is_valid_key(key) {
            return Err(IcError::Invalid);
        }
        Ok((pool, key.to_vec()))
    }

    /// Builds a get request. **Unconfirmed**: operation 0, pool at +1, key size at +4, key at +8, the delete layout; no
    /// get message appears in the recorded notes.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a pool of 4 or more or a bad key.
    pub fn build_get(pool: u8, key: &[u8]) -> Result<Vec<u8>, IcError> {
        if pool >= POOL_COUNT || !is_valid_key(key) {
            return Err(IcError::Invalid);
        }
        let mut p = vec![0u8; PAYLOAD_SIZE];
        p[1] = pool;
        p[4..8].copy_from_slice(&(key.len() as u32).to_le_bytes());
        p[8..8 + key.len()].copy_from_slice(key);
        Ok(p)
    }

    /// Builds an enumerate reply payload (index +4, type +8, key size +0xc, value size +0x10, key +0x14, value
    /// +0x214: the recorded layout). Bytes 0..4 are zero; what the host-recorded guest reply puts there is not recorded.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a bad key or value.
    pub fn build_enumerate_reply(
        index: u32,
        value_type: u32,
        key: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, IcError> {
        if !is_valid_key(key) || !is_valid_value(value_type, value) {
            return Err(IcError::Invalid);
        }
        let mut p = vec![0u8; PAYLOAD_SIZE];
        p[4..8].copy_from_slice(&index.to_le_bytes());
        p[8..12].copy_from_slice(&value_type.to_le_bytes());
        p[12..16].copy_from_slice(&(key.len() as u32).to_le_bytes());
        p[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        p[0x14..0x14 + key.len()].copy_from_slice(key);
        p[0x214..0x214 + value.len()].copy_from_slice(value);
        Ok(p)
    }

    /// A reply the store produced: the status for the packet header and the fixed-size payload to send.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct KvpReply {
        /// Header status ([`STATUS_OK`], [`STATUS_NO_MORE_ITEMS`], ...).
        pub status: u32,
        /// Payload, always [`PAYLOAD_SIZE`] bytes.
        pub payload: Vec<u8>,
    }

    impl KvpReply {
        fn status_only(status: u32, request: &[u8]) -> Self {
            // Unconfirmed: a set, delete or error reply echoes the request payload (the zero-filled fixed size when the
            // request had another size) and carries its answer in the header status only.
            let payload = if request.len() == PAYLOAD_SIZE {
                request.to_vec()
            } else {
                vec![0u8; PAYLOAD_SIZE]
            };
            Self { status, payload }
        }
    }

    /// Most items one pool holds. A guest picks the keys, each up to [`KEY_BYTES`] plus [`VALUE_BYTES`] of value, so
    /// without a bound it could grow the host's store for ever; a set beyond this for a new key is refused as
    /// [`IcError::Invalid`] (replacing an existing key is always allowed). **Chosen here**, not observed.
    pub const MAX_ITEMS_PER_POOL: usize = 1024;

    /// One stored item: value type and value bytes.
    type Item = (u32, Vec<u8>);

    /// Host-side key-value pools: four maps from key bytes (UTF-16LE, NUL-terminated) to a typed value. Pure data; the
    /// wire layouts are in this module. Enumeration order is the sorted key order, **chosen here**, not observed.
    #[derive(Clone, Debug, Default)]
    pub struct KvpStore {
        pools: [std::collections::BTreeMap<Vec<u8>, Item>; POOL_COUNT as usize],
    }

    impl KvpStore {
        /// An empty store.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Inserts or replaces an item; returns true when the key was new.
        ///
        /// # Errors
        /// [`IcError::Invalid`] for a pool of 4 or more, a bad key or a bad value.
        pub fn set(
            &mut self,
            pool: u8,
            value_type: u32,
            key: &[u8],
            value: &[u8],
        ) -> Result<bool, IcError> {
            if pool >= POOL_COUNT || !is_valid_key(key) || !is_valid_value(value_type, value) {
                return Err(IcError::Invalid);
            }
            let items = &self.pools[usize::from(pool)];
            if items.len() >= MAX_ITEMS_PER_POOL && !items.contains_key(key) {
                return Err(IcError::Invalid);
            }
            Ok(self.pools[usize::from(pool)]
                .insert(key.to_vec(), (value_type, value.to_vec()))
                .is_none())
        }

        /// The item stored under `key`, if any.
        #[must_use]
        pub fn get(&self, pool: u8, key: &[u8]) -> Option<(u32, &[u8])> {
            self.pools
                .get(usize::from(pool))?
                .get(key)
                .map(|(t, v)| (*t, v.as_slice()))
        }

        /// Removes an item; true when it existed.
        pub fn delete(&mut self, pool: u8, key: &[u8]) -> bool {
            self.pools
                .get_mut(usize::from(pool))
                .is_some_and(|m| m.remove(key).is_some())
        }

        /// The item at `index` in key order.
        #[must_use]
        pub fn enumerate(&self, pool: u8, index: u32) -> Option<(&[u8], u32, &[u8])> {
            self.pools
                .get(usize::from(pool))?
                .iter()
                .nth(index as usize)
                .map(|(k, (t, v))| (k.as_slice(), *t, v.as_slice()))
        }

        /// Number of items in a pool (0 for a pool of 4 or more).
        #[must_use]
        pub fn len(&self, pool: u8) -> usize {
            self.pools
                .get(usize::from(pool))
                .map_or(0, std::collections::BTreeMap::len)
        }

        /// True when no pool holds an item.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.pools.iter().all(std::collections::BTreeMap::is_empty)
        }

        /// Applies one KVP request payload and returns the reply to send.
        ///
        /// The set, delete and enumerate layouts are the recorded host-to-guest ones; **that a guest-initiated request
        /// uses the same layouts is unconfirmed** (no guest-initiated KVP operation was recovered), as is the get
        /// request (see [`build_get`]). A get reply uses the enumerate reply layout with index 0. Statuses other than
        /// [`STATUS_NO_MORE_ITEMS`] are chosen here.
        pub fn handle_request(&mut self, payload: &[u8]) -> KvpReply {
            let Ok((op, pool)) = read_request_header(payload) else {
                return KvpReply::status_only(STATUS_INVALID, payload);
            };
            match op {
                Operation::Set => match parse_set(payload) {
                    Ok(r) => match self.set(r.pool, r.value_type, &r.key, &r.value) {
                        Ok(_) => KvpReply::status_only(STATUS_OK, payload),
                        Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
                    },
                    Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
                },
                Operation::Delete => match parse_key_only(payload, Operation::Delete) {
                    Ok((pool, key)) if self.delete(pool, &key) => {
                        KvpReply::status_only(STATUS_OK, payload)
                    }
                    Ok(_) => KvpReply::status_only(STATUS_NOT_FOUND, payload),
                    Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
                },
                Operation::Get => match parse_key_only(payload, Operation::Get) {
                    Ok((pool, key)) => match self.get(pool, &key) {
                        Some((t, v)) => build_enumerate_reply(0, t, &key, v).map_or_else(
                            |_| KvpReply::status_only(STATUS_INVALID, payload),
                            |p| KvpReply {
                                status: STATUS_OK,
                                payload: p,
                            },
                        ),
                        None => KvpReply::status_only(STATUS_NOT_FOUND, payload),
                    },
                    Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
                },
                Operation::Enumerate => {
                    let index =
                        u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    match self.enumerate(pool, index) {
                        Some((k, t, v)) => build_enumerate_reply(index, t, k, v).map_or_else(
                            |_| KvpReply::status_only(STATUS_INVALID, payload),
                            |p| KvpReply {
                                status: STATUS_OK,
                                payload: p,
                            },
                        ),
                        None => KvpReply::status_only(STATUS_NO_MORE_ITEMS, payload),
                    }
                }
                Operation::Other(_) => KvpReply::status_only(STATUS_INVALID, payload),
            }
        }

        /// Wraps [`Self::handle_request`] for a whole request packet: the reply header (same versions, type and
        /// transaction id, reply flags) followed by the reply payload.
        ///
        /// # Errors
        /// [`IcError`] when the packet does not parse, is not a KVP request, or is a reply.
        pub fn handle_packet(
            &mut self,
            packet: &[u8],
            negotiated: Option<&super::IcVersions>,
        ) -> Result<Vec<u8>, IcError> {
            let (h, payload) = super::parse_packet(packet, negotiated)?;
            if h.msg_type != MESSAGE_TYPE || h.is_reply() {
                return Err(IcError::Invalid);
            }
            let r = self.handle_request(payload);
            super::write_packet(&h.reply(PAYLOAD_SIZE as u16, r.status), &r.payload)
        }
    }
}

/// Shutdown (message type 3). **Everything in this module is unconfirmed**: the recorded notes name the shutdown device
/// (`ICShutdownVdevDevice`) and nothing else about it, so the type number comes from the task statement and the payload
/// layout (reason code, timeout, flags, message) from memory of public Linux headers, not from a source read in this
/// project. Treat it as a plan to check against a guest, not as an observation.
pub mod shutdown {
    use super::{IcError, IcHeader};

    /// Message type of shutdown. Unconfirmed.
    pub const MESSAGE_TYPE: u16 = 3;
    /// Bytes of the message field. Unconfirmed.
    pub const MESSAGE_BYTES: usize = 2048;
    /// Payload size: three u32 then the message field. Unconfirmed.
    pub const PAYLOAD_SIZE: usize = 12 + MESSAGE_BYTES;
    /// Flags bit 0: shut down even if applications object. Unconfirmed.
    pub const FLAG_FORCE: u32 = 1;
    /// Reply status for acceptance. Unconfirmed that a shutdown reply uses zero.
    pub const STATUS_OK: u32 = 0;
    /// Reply status for refusal. **Chosen here**: `E_FAIL`.
    pub const STATUS_FAIL: u32 = 0x8000_4005;

    /// What the host asks the guest to do. Layout (unconfirmed): reason code +0, timeout in seconds +4, flags +8,
    /// message +0xc (2048 bytes, UTF-8 and NUL-terminated here; the encoding is unconfirmed).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ShutdownRequest {
        /// Reason code (meaning of the values unconfirmed).
        pub reason_code: u32,
        /// Seconds the guest is given.
        pub timeout_seconds: u32,
        /// Flags; see [`FLAG_FORCE`].
        pub flags: u32,
        /// Text shown to the user, at most 2047 bytes.
        pub message: String,
    }

    impl ShutdownRequest {
        /// Serialises the payload.
        ///
        /// # Errors
        /// [`IcError::TooLong`] when the message needs more than 2047 bytes.
        pub fn to_payload(&self) -> Result<Vec<u8>, IcError> {
            let m = self.message.as_bytes();
            if m.len() >= MESSAGE_BYTES {
                return Err(IcError::TooLong);
            }
            let mut p = vec![0u8; PAYLOAD_SIZE];
            p[0..4].copy_from_slice(&self.reason_code.to_le_bytes());
            p[4..8].copy_from_slice(&self.timeout_seconds.to_le_bytes());
            p[8..12].copy_from_slice(&self.flags.to_le_bytes());
            p[12..12 + m.len()].copy_from_slice(m);
            Ok(p)
        }

        /// Whole request packet with the request header (zero versions; send them as negotiated if the peer demands).
        ///
        /// # Errors
        /// As [`Self::to_payload`].
        pub fn to_packet(&self, transaction_id: u8) -> Result<Vec<u8>, IcError> {
            let p = self.to_payload()?;
            super::write_packet(
                &IcHeader::request(MESSAGE_TYPE, PAYLOAD_SIZE as u16, transaction_id),
                &p,
            )
        }

        /// Reads a payload.
        ///
        /// # Errors
        /// [`IcError::SizeMismatch`] unless [`PAYLOAD_SIZE`] bytes; [`IcError::Invalid`] when the message is not
        /// NUL-terminated UTF-8.
        pub fn from_payload(payload: &[u8]) -> Result<Self, IcError> {
            if payload.len() != PAYLOAD_SIZE {
                return Err(IcError::SizeMismatch);
            }
            let u32at = |i: usize| {
                u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]])
            };
            let text = &payload[12..];
            let end = text.iter().position(|&b| b == 0).ok_or(IcError::Invalid)?;
            let message = std::str::from_utf8(&text[..end])
                .map_err(|_| IcError::Invalid)?
                .to_owned();
            Ok(Self {
                reason_code: u32at(0),
                timeout_seconds: u32at(4),
                flags: u32at(8),
                message,
            })
        }

        /// True when [`FLAG_FORCE`] is set.
        #[must_use]
        pub const fn is_forced(&self) -> bool {
            self.flags & FLAG_FORCE != 0
        }
    }

    /// The guest's answer: a status in the header. Unconfirmed that nothing else is carried.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ShutdownReply {
        /// Header status.
        pub status: u32,
    }

    impl ShutdownReply {
        /// A reply that accepts the request.
        #[must_use]
        pub const fn accepted() -> Self {
            Self { status: STATUS_OK }
        }

        /// True when the status is [`STATUS_OK`].
        #[must_use]
        pub const fn is_accepted(&self) -> bool {
            self.status == STATUS_OK
        }

        /// Reads a reply packet (flags must mark a reply, type must be [`MESSAGE_TYPE`]). The payload is not
        /// interpreted (unconfirmed what a guest puts there; a guest was not asked).
        ///
        /// # Errors
        /// [`IcError`] from [`super::parse_packet`], or [`IcError::Invalid`] for a request or another message type.
        pub fn from_packet(packet: &[u8]) -> Result<(IcHeader, Self), IcError> {
            let (h, _) = super::parse_packet(packet, None)?;
            if h.msg_type != MESSAGE_TYPE || !h.is_reply() {
                return Err(IcError::Invalid);
            }
            Ok((h, Self { status: h.status }))
        }

        /// Builds a reply packet to `request` (header and payload of the request packet): the request payload is
        /// echoed (unconfirmed convention), the status is this reply's.
        ///
        /// # Errors
        /// [`IcError`] when the request does not parse or is not a shutdown request.
        pub fn to_packet(&self, request_packet: &[u8]) -> Result<Vec<u8>, IcError> {
            let (h, payload) = super::parse_packet(request_packet, None)?;
            if h.msg_type != MESSAGE_TYPE || h.is_reply() {
                return Err(IcError::Invalid);
            }
            super::write_packet(&h.reply(h.payload_size, self.status), payload)
        }
    }
}

/// Guest service interface (file copy) messages the host sends: message type 7, first u32 is the operation, then 16
/// zero bytes. Job ids are the 16 wire bytes (a .NET `Guid` written with `TryWriteBytes` gives the same bytes).
pub mod guest_service {
    use super::IcError;

    /// Message type of every guest service request.
    pub const MESSAGE_TYPE: u16 = 7;
    /// Largest data chunk.
    pub const MAX_CHUNK: usize = 0x1800;
    /// Payload size of a start request.
    pub const START_SIZE: usize = 0x440;
    /// Payload size of a write request (fixed whatever the chunk length).
    pub const WRITE_SIZE: usize = 0x1838;
    /// Payload size of operations 2 and 3.
    pub const SHORT_SIZE: usize = 0x24;
    /// Longest path in UTF-16 units (the field holds 260, one is the terminator).
    pub const MAX_PATH_CHARS: usize = 259;

    /// Operation codes. 2 and 3 are unnamed in the source ("complete" and "cancel" are guesses).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Operation {
        /// Start a copy (0).
        Start,
        /// Write one chunk (1).
        Write,
        /// Operation 2.
        Op2,
        /// Operation 3.
        Op3,
    }

    fn write_path(field: &mut [u8], path: &str) -> Result<(), IcError> {
        let units: Vec<u16> = path.encode_utf16().collect();
        if units.len() > MAX_PATH_CHARS {
            return Err(IcError::Invalid);
        }
        for (dst, u) in field.chunks_exact_mut(2).zip(&units) {
            dst.copy_from_slice(&u.to_le_bytes());
        }
        Ok(())
    }

    /// Builds a start request: job +0x14, paths at +0x24 and +0x22c (520 bytes each), flags +0x434, size +0x438.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a path over [`MAX_PATH_CHARS`] UTF-16 units.
    pub fn build_start(
        job: [u8; 16],
        path1: &str,
        path2: &str,
        flags: u32,
        size: u64,
    ) -> Result<Vec<u8>, IcError> {
        let mut p = vec![0u8; START_SIZE];
        p[0x14..0x24].copy_from_slice(&job);
        write_path(&mut p[0x24..0x24 + 520], path1)?;
        write_path(&mut p[0x22c..0x22c + 520], path2)?;
        p[0x434..0x438].copy_from_slice(&flags.to_le_bytes());
        p[0x438..0x440].copy_from_slice(&size.to_le_bytes());
        Ok(p)
    }

    /// Builds a write request: job +0x14, offset +0x28, chunk length +0x30, chunk +0x34, padded to [`WRITE_SIZE`].
    ///
    /// # Errors
    /// [`IcError::TooLong`] for a chunk over [`MAX_CHUNK`].
    pub fn build_write(job: [u8; 16], offset: u64, chunk: &[u8]) -> Result<Vec<u8>, IcError> {
        if chunk.len() > MAX_CHUNK {
            return Err(IcError::TooLong);
        }
        let mut p = vec![0u8; WRITE_SIZE];
        p[0..4].copy_from_slice(&1u32.to_le_bytes());
        p[0x14..0x24].copy_from_slice(&job);
        p[0x28..0x30].copy_from_slice(&offset.to_le_bytes());
        p[0x30..0x34].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        p[0x34..0x34 + chunk.len()].copy_from_slice(chunk);
        Ok(p)
    }

    /// Builds operation 2 or 3 (operation, 16 zero bytes, the job id).
    ///
    /// # Errors
    /// [`IcError::Invalid`] for any other operation.
    pub fn build_short(op: Operation, job: [u8; 16]) -> Result<Vec<u8>, IcError> {
        let code: u32 = match op {
            Operation::Op2 => 2,
            Operation::Op3 => 3,
            _ => return Err(IcError::Invalid),
        };
        let mut p = vec![0u8; SHORT_SIZE];
        p[0..4].copy_from_slice(&code.to_le_bytes());
        p[0x14..0x24].copy_from_slice(&job);
        Ok(p)
    }

    /// The operation and job of a request payload.
    ///
    /// # Errors
    /// [`IcError::Truncated`] under [`SHORT_SIZE`]; [`IcError::Invalid`] for an unknown operation;
    /// [`IcError::SizeMismatch`] when the size is not the one that operation uses.
    pub fn read_operation(payload: &[u8]) -> Result<(Operation, [u8; 16]), IcError> {
        if payload.len() < SHORT_SIZE {
            return Err(IcError::Truncated);
        }
        let (op, expected) =
            match u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) {
                0 => (Operation::Start, START_SIZE),
                1 => (Operation::Write, WRITE_SIZE),
                2 => (Operation::Op2, SHORT_SIZE),
                3 => (Operation::Op3, SHORT_SIZE),
                _ => return Err(IcError::Invalid),
            };
        if payload.len() != expected {
            return Err(IcError::SizeMismatch);
        }
        let mut job = [0u8; 16];
        job.copy_from_slice(&payload[0x14..0x24]);
        Ok((op, job))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: IcVersion = IcVersion::new(1, 0);
    const V3: IcVersion = IcVersion::new(3, 0);
    const V4: IcVersion = IcVersion::new(4, 0);
    const V5: IcVersion = IcVersion::new(5, 0);

    /// Recorded: first 0x14 bytes of the Linux `hv_utils` heartbeat reply, after the ring descriptor and pipe header.
    const RECORDED: [u8; 20] = [
        3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 0x28, 0, 0, 0, 0, 0, 1, 5, 0, 0,
    ];

    #[test]
    fn recorded_heartbeat_reply_header_decodes() {
        let h = IcHeader::parse_prefix(&RECORDED).unwrap();
        assert_eq!(h.frame, IcVersion::new(3, 0));
        assert_eq!(h.msg_type, heartbeat::MESSAGE_TYPE);
        assert_eq!(h.message, IcVersion::new(3, 0));
        assert_eq!(usize::from(h.payload_size), heartbeat::PAYLOAD_SIZE);
        assert_eq!(h.status, 0);
        assert_eq!(h.transaction_id, 1);
        assert_eq!(h.flags, 5);
        assert_eq!(h.reserved, 0);
        assert_eq!(h.to_bytes(), RECORDED);
        assert!(h.is_reply());
    }

    #[test]
    fn recorded_header_plus_a_built_payload_parses_as_a_packet() {
        let h = IcHeader::parse_prefix(&RECORDED).unwrap();
        let mut packet = RECORDED.to_vec();
        packet.extend_from_slice(&heartbeat::build_request(8));
        let (parsed, payload) = parse_packet(&packet, None).unwrap();
        assert_eq!(parsed, h);
        assert_eq!(heartbeat::seq(payload).unwrap(), 8);
        // A header-only capture: prefix parse works, packet parse refuses.
        assert_eq!(parse_packet(&RECORDED, None), Err(IcError::SizeMismatch));
    }

    #[test]
    fn header_round_trips_and_has_the_documented_offsets() {
        let mut h = IcHeader::request(7, 3, 9);
        h.frame = IcVersion::new(3, 0);
        h.message = IcVersion::new(1, 2);
        h.status = 0x8007_0103;
        let b = h.to_bytes();
        assert_eq!(&b[0..12], &[3, 0, 0, 0, 7, 0, 1, 0, 2, 0, 3, 0]);
        assert_eq!(&b[12..16], &0x8007_0103u32.to_le_bytes());
        assert_eq!((b[16], b[17]), (9, 3));
        assert_eq!(IcHeader::parse_prefix(&b).unwrap(), h);
    }

    #[test]
    fn write_and_parse_packet_enforce_sizes() {
        let h = IcHeader::request(1, 3, 1);
        let packet = write_packet(&h, &[1, 2, 3]).unwrap();
        assert_eq!(packet.len(), HEADER_SIZE + 3);
        assert_eq!(parse_packet(&packet, None).unwrap().1, &[1, 2, 3]);
        assert_eq!(write_packet(&h, &[1, 2]), Err(IcError::SizeMismatch));
        assert_eq!(
            write_packet(&IcHeader::request(1, 0, 1), &[]),
            Err(IcError::Invalid)
        );
        let big = vec![0u8; MAX_PAYLOAD + 1];
        assert_eq!(
            write_packet(&IcHeader::request(1, 0, 1), &big),
            Err(IcError::TooLong)
        );
        assert_eq!(parse_packet(&packet[..10], None), Err(IcError::Truncated));
        assert_eq!(
            parse_packet(&packet[..packet.len() - 1], None),
            Err(IcError::SizeMismatch)
        );
        assert_eq!(
            parse_packet(&vec![0u8; MAX_PACKET + 1], None),
            Err(IcError::TooLong)
        );
    }

    #[test]
    fn negotiated_versions_are_enforced_except_for_negotiation() {
        let agreed = IcVersions {
            frame: V3,
            message: V4,
        };
        let mut h = IcHeader::request(1, 1, 1);
        assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
        h.frame = V3;
        h.message = V4;
        assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
        h.message = V5;
        assert_eq!(
            parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)),
            Err(IcError::VersionMismatch)
        );
        h.msg_type = NEGOTIATE_TYPE;
        assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
    }

    #[test]
    fn negotiation_round_trips_with_documented_layout() {
        let p = negotiate::build(&[V1, V3], &[V3, V4, V5]).unwrap();
        assert_eq!(p.len(), 8 + 4 * 5);
        assert_eq!(&p[..8], &[2, 0, 3, 0, 0, 0, 0, 0]);
        assert_eq!(&p[8..12], &[1, 0, 0, 0]);
        assert_eq!(&p[12..16], &[3, 0, 0, 0]);
        let (f, m) = negotiate::parse(&p).unwrap();
        assert_eq!(f, [V1, V3]);
        assert_eq!(m, [V3, V4, V5]);
        assert_eq!(IcVersion::new(1, 2).to_wire(), 0x0002_0001);
        assert_eq!(IcVersion::from_wire(0x0002_0001), IcVersion::new(1, 2));
    }

    #[test]
    fn negotiation_refuses_bad_counts_and_lengths() {
        assert_eq!(negotiate::build(&[], &[V1]), Err(IcError::Invalid));
        assert_eq!(negotiate::build(&[V1], &[V1; 65]), Err(IcError::Invalid));
        assert_eq!(negotiate::parse(&[0; 7]), Err(IcError::Truncated));
        let mut p = negotiate::build(&[V1], &[V3]).unwrap();
        assert!(negotiate::parse(&p[..p.len() - 1]).is_err());
        p[0] = 0;
        assert_eq!(negotiate::parse(&p), Err(IcError::Invalid));
    }

    #[test]
    fn pick_takes_the_last_common_entry_and_highest_is_order_independent() {
        assert_eq!(negotiate::pick(&[V1, V3, V5], &[V3, V4, V1]), Some(V3));
        assert_eq!(negotiate::pick(&[V1], &[V3]), None);
        assert_eq!(negotiate::pick(&[V5, V3], &[V3, V5]), Some(V3));
        assert_eq!(negotiate::pick_highest(&[V5, V3], &[V3, V5]), Some(V5));
    }

    #[test]
    fn heartbeat_request_and_reply() {
        let r = heartbeat::build_request(0x0102_0304_0506_0708);
        assert_eq!(r.len(), 40);
        assert_eq!(&r[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert!(heartbeat::is_valid_reply(10, &heartbeat::build_request(11)));
        assert!(!heartbeat::is_valid_reply(
            10,
            &heartbeat::build_request(10)
        ));
        assert!(!heartbeat::is_valid_reply(10, &[0; 16]));
        assert!(heartbeat::is_valid_reply(
            u64::MAX,
            &heartbeat::build_request(0)
        ));
    }

    fn le32(n: usize) -> [u8; 4] {
        u32::try_from(n).unwrap().to_le_bytes()
    }

    #[test]
    fn kvp_set_has_the_documented_layout() {
        let k = kvp::utf16z("Name");
        let v = kvp::utf16z("value");
        let p = kvp::build_set(0, kvp::TYPE_STRING, &k, &v).unwrap();
        assert_eq!(p.len(), kvp::PAYLOAD_SIZE);
        assert_eq!((p[0], p[1]), (1, 0));
        assert_eq!(&p[4..8], &1u32.to_le_bytes());
        assert_eq!(&p[8..12], &le32(k.len()));
        assert_eq!(&p[12..16], &le32(v.len()));
        assert_eq!(&p[0x10..0x10 + k.len()], &k[..]);
        assert_eq!(&p[0x210..0x210 + v.len()], &v[..]);
        assert_eq!(
            kvp::read_request_header(&p).unwrap(),
            (kvp::Operation::Set, 0)
        );
    }

    #[test]
    fn kvp_refuses_what_the_host_would_not_send() {
        let k = kvp::utf16z("K");
        let v = kvp::utf16z("v");
        assert_eq!(
            kvp::build_set(1, kvp::TYPE_STRING, &k, &v),
            Err(IcError::Invalid)
        );
        assert_eq!(kvp::build_set(0, 99, &k, &v), Err(IcError::Invalid));
        assert!(kvp::build_set(3, kvp::TYPE_DWORD, &k, &[1, 0, 0, 0]).is_ok());
        assert!(kvp::build_set(3, kvp::TYPE_DWORD, &k, &[1, 0]).is_err());
        assert!(kvp::build_set(3, kvp::TYPE_QWORD, &k, &[0; 8]).is_ok());
        assert!(kvp::is_valid_key(&k));
        assert!(!kvp::is_valid_key(&[0, 0]));
        assert!(
            !kvp::is_valid_key(&[b'a', 0, 0, 0, b'b', 0, 0, 0]),
            "early NUL"
        );
        assert!(!kvp::is_valid_key(&[b'a', 0, b'b', 0]), "no terminator");
        assert!(!kvp::is_valid_key(&[b'a', 0, 0]), "odd length");
        assert!(kvp::build_delete(2, &k).is_err());
        assert!(kvp::build_enumerate(4, 0).is_err());
        assert!(kvp::build_enumerate(3, 0).is_ok());
    }

    #[test]
    fn kvp_delete_and_enumerate_layouts() {
        let k = kvp::utf16z("Gone");
        let d = kvp::build_delete(3, &k).unwrap();
        assert_eq!((d[0], d[1]), (2, 3));
        assert_eq!(&d[4..8], &le32(k.len()));
        assert_eq!(&d[8..8 + k.len()], &k[..]);
        let e = kvp::build_enumerate(2, 0x11).unwrap();
        assert_eq!((e[0], e[1]), (3, 2));
        assert_eq!(&e[4..8], &0x11u32.to_le_bytes());
        assert_eq!(
            kvp::read_request_header(&e).unwrap(),
            (kvp::Operation::Enumerate, 2)
        );
        assert_eq!(
            kvp::read_request_header(&e[..10]),
            Err(IcError::SizeMismatch)
        );
        let mut bad = e.clone();
        bad[1] = 4;
        assert_eq!(kvp::read_request_header(&bad), Err(IcError::Invalid));
    }

    #[test]
    fn kvp_enumerate_reply_parses_and_revalidates() {
        let k = kvp::utf16z("Key");
        let v = kvp::utf16z("Val");
        let mut p = vec![0u8; kvp::PAYLOAD_SIZE];
        p[4..8].copy_from_slice(&5u32.to_le_bytes());
        p[8..12].copy_from_slice(&1u32.to_le_bytes());
        p[12..16].copy_from_slice(&le32(k.len()));
        p[16..20].copy_from_slice(&le32(v.len()));
        p[0x14..0x14 + k.len()].copy_from_slice(&k);
        p[0x214..0x214 + v.len()].copy_from_slice(&v);
        let r = kvp::parse_enumerate_reply(&p).unwrap();
        assert_eq!((r.index, r.value_type), (5, 1));
        assert_eq!(r.key, k);
        assert_eq!(r.value, v);
        p[8..12].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(kvp::parse_enumerate_reply(&p), Err(IcError::Invalid));
        p[8..12].copy_from_slice(&1u32.to_le_bytes());
        p[12..16].copy_from_slice(&0x201u32.to_le_bytes());
        assert_eq!(kvp::parse_enumerate_reply(&p), Err(IcError::Invalid));
        assert_eq!(
            kvp::parse_enumerate_reply(&p[..100]),
            Err(IcError::SizeMismatch)
        );
    }

    const JOB: [u8; 16] = *b"0123456789abcdef";

    #[test]
    fn guest_service_start_write_short_layouts() {
        let s =
            guest_service::build_start(JOB, "C:\\a", "D:\\b", 3, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(s.len(), guest_service::START_SIZE);
        assert_eq!(&s[0x14..0x24], &JOB);
        assert_eq!(&s[0x24..0x28], &[b'C', 0, b':', 0]);
        assert_eq!(&s[0x22c..0x230], &[b'D', 0, b':', 0]);
        assert_eq!(&s[0x434..0x438], &3u32.to_le_bytes());
        assert_eq!(&s[0x438..0x440], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(
            guest_service::read_operation(&s).unwrap(),
            (guest_service::Operation::Start, JOB)
        );

        let w = guest_service::build_write(JOB, 0x1000, &[9, 8, 7]).unwrap();
        assert_eq!(w.len(), guest_service::WRITE_SIZE);
        assert_eq!(&w[0x28..0x30], &0x1000u64.to_le_bytes());
        assert_eq!(&w[0x30..0x34], &3u32.to_le_bytes());
        assert_eq!(&w[0x34..0x37], &[9, 8, 7]);
        assert_eq!(
            guest_service::read_operation(&w).unwrap().0,
            guest_service::Operation::Write
        );

        let o = guest_service::build_short(guest_service::Operation::Op3, JOB).unwrap();
        assert_eq!(o.len(), guest_service::SHORT_SIZE);
        assert_eq!(
            guest_service::read_operation(&o).unwrap(),
            (guest_service::Operation::Op3, JOB)
        );
    }

    #[test]
    fn guest_service_refusals() {
        let long = "x".repeat(260);
        assert!(guest_service::build_start(JOB, &long, "", 0, 0).is_err());
        assert!(guest_service::build_start(JOB, &"x".repeat(259), "", 0, 0).is_ok());
        assert_eq!(
            guest_service::build_write(JOB, 0, &vec![0; guest_service::MAX_CHUNK + 1]),
            Err(IcError::TooLong)
        );
        assert!(guest_service::build_write(JOB, 0, &vec![0; guest_service::MAX_CHUNK]).is_ok());
        assert!(guest_service::build_short(guest_service::Operation::Start, JOB).is_err());
        let o = guest_service::build_short(guest_service::Operation::Op2, JOB).unwrap();
        let mut grown = o.clone();
        grown.push(0);
        assert_eq!(
            guest_service::read_operation(&grown),
            Err(IcError::SizeMismatch)
        );
        let mut unknown = o;
        unknown[0] = 9;
        assert_eq!(
            guest_service::read_operation(&unknown),
            Err(IcError::Invalid)
        );
        assert_eq!(
            guest_service::read_operation(&[0; 8]),
            Err(IcError::Truncated)
        );
    }

    // ---- KVP store and shutdown. Tests below check this module's own arithmetic and round trips, not recorded bytes,
    // except where a test says "recorded".

    #[test]
    fn recorded_no_more_items_status_and_reply_flags() {
        // Recorded: 0x80070103 ends an enumeration (notes, follow-up 5); reply flags 5 (recorded heartbeat reply).
        assert_eq!(kvp::STATUS_NO_MORE_ITEMS, 0x8007_0103);
        let req = IcHeader::request(kvp::MESSAGE_TYPE, 1, 7);
        let r = req.reply(0x28, 0);
        assert_eq!((r.flags, r.transaction_id, r.msg_type), (5, 7, 2));
        assert!(r.is_reply());
        assert_eq!(
            IcHeader::parse_prefix(&RECORDED).unwrap().flags,
            REPLY_FLAGS
        );
    }

    #[test]
    fn kvp_set_parses_back_what_build_set_wrote() {
        // Own arithmetic: round trip of the recorded set offsets.
        let k = kvp::utf16z("Name");
        let v = kvp::utf16z("value");
        let p = kvp::build_set(3, kvp::TYPE_STRING, &k, &v).unwrap();
        let r = kvp::parse_set(&p).unwrap();
        assert_eq!((r.pool, r.value_type, r.key, r.value), (3, 1, k.clone(), v));
        let mut bad = p.clone();
        bad[8..12].copy_from_slice(&0x201u32.to_le_bytes());
        assert_eq!(kvp::parse_set(&bad), Err(IcError::Invalid));
        assert_eq!(
            kvp::parse_set(&kvp::build_delete(0, &k).unwrap()),
            Err(IcError::Invalid)
        );
        assert_eq!(kvp::parse_set(&p[..20]), Err(IcError::SizeMismatch));
    }

    #[test]
    fn kvp_enumerate_reply_round_trips() {
        let k = kvp::utf16z("Key");
        let v = 7u32.to_le_bytes();
        let p = kvp::build_enumerate_reply(9, kvp::TYPE_DWORD, &k, &v).unwrap();
        assert_eq!(&p[4..8], &9u32.to_le_bytes());
        assert_eq!(&p[0x14..0x14 + k.len()], &k[..]);
        assert_eq!(&p[0x214..0x218], &v);
        let r = kvp::parse_enumerate_reply(&p).unwrap();
        assert_eq!(
            (r.index, r.value_type, r.key, r.value),
            (9, 4, k, v.to_vec())
        );
        assert!(kvp::build_enumerate_reply(0, 99, &kvp::utf16z("K"), &v).is_err());
    }

    #[test]
    fn kvp_store_set_get_delete_enumerate() {
        let mut s = kvp::KvpStore::new();
        assert!(s.is_empty());
        let (ka, kb) = (kvp::utf16z("a"), kvp::utf16z("b"));
        let (va, vb) = (kvp::utf16z("one"), kvp::utf16z("two"));
        assert_eq!(s.set(1, 1, &kb, &vb), Ok(true));
        assert_eq!(s.set(1, 1, &ka, &va), Ok(true));
        assert_eq!(s.set(1, 1, &ka, &vb), Ok(false), "replace");
        assert_eq!(s.set(4, 1, &ka, &va), Err(IcError::Invalid));
        assert_eq!(s.len(1), 2);
        assert_eq!(s.len(0), 0);
        assert_eq!(s.get(1, &ka), Some((1, &vb[..])));
        assert_eq!(s.get(0, &ka), None);
        // Sorted key order (chosen here): a then b.
        assert_eq!(s.enumerate(1, 0).map(|e| e.0.to_vec()), Some(ka.clone()));
        assert_eq!(s.enumerate(1, 1).map(|e| e.0.to_vec()), Some(kb.clone()));
        assert_eq!(s.enumerate(1, 2), None);
        assert!(s.delete(1, &ka));
        assert!(!s.delete(1, &ka));
        assert!(!s.delete(9, &ka));
        assert_eq!(s.len(1), 1);
    }

    #[test]
    fn kvp_store_handles_requests_into_replies() {
        let mut s = kvp::KvpStore::new();
        let k = kvp::utf16z("Key");
        let v = kvp::utf16z("Val");
        let set = kvp::build_set(3, kvp::TYPE_STRING, &k, &v).unwrap();
        let r = s.handle_request(&set);
        assert_eq!(
            (r.status, r.payload.len()),
            (kvp::STATUS_OK, kvp::PAYLOAD_SIZE)
        );
        assert_eq!(s.get(3, &k), Some((1, &v[..])));

        let en = s.handle_request(&kvp::build_enumerate(3, 0).unwrap());
        assert_eq!(en.status, kvp::STATUS_OK);
        let parsed = kvp::parse_enumerate_reply(&en.payload).unwrap();
        assert_eq!(
            (parsed.index, parsed.key, parsed.value),
            (0, k.clone(), v.clone())
        );
        let end = s.handle_request(&kvp::build_enumerate(3, 1).unwrap());
        assert_eq!(end.status, kvp::STATUS_NO_MORE_ITEMS);

        let get = s.handle_request(&kvp::build_get(3, &k).unwrap());
        assert_eq!(get.status, kvp::STATUS_OK);
        assert_eq!(kvp::parse_enumerate_reply(&get.payload).unwrap().value, v);
        let miss = s.handle_request(&kvp::build_get(3, &kvp::utf16z("Nope")).unwrap());
        assert_eq!(miss.status, kvp::STATUS_NOT_FOUND);

        let del = s.handle_request(&kvp::build_delete(3, &k).unwrap());
        assert_eq!(del.status, kvp::STATUS_OK);
        let again = s.handle_request(&kvp::build_delete(3, &k).unwrap());
        assert_eq!(again.status, kvp::STATUS_NOT_FOUND);
        assert!(s.is_empty());

        assert_eq!(s.handle_request(&[1, 2, 3]).status, kvp::STATUS_INVALID);
        let mut unk = vec![0u8; kvp::PAYLOAD_SIZE];
        unk[0] = 77;
        assert_eq!(s.handle_request(&unk).status, kvp::STATUS_INVALID);
    }

    #[test]
    fn kvp_store_packet_reply_carries_header_fields() {
        let mut s = kvp::KvpStore::new();
        let payload = kvp::build_enumerate(0, 0).unwrap();
        let h = IcHeader::request(kvp::MESSAGE_TYPE, kvp::PAYLOAD_SIZE as u16, 42);
        let packet = write_packet(&h, &payload).unwrap();
        let reply = s.handle_packet(&packet, None).unwrap();
        let (rh, rp) = parse_packet(&reply, None).unwrap();
        assert!(rh.is_reply());
        assert_eq!(
            (rh.transaction_id, rh.status),
            (42, kvp::STATUS_NO_MORE_ITEMS)
        );
        assert_eq!(rp.len(), kvp::PAYLOAD_SIZE);
        // A reply is not a request.
        assert_eq!(s.handle_packet(&reply, None), Err(IcError::Invalid));
        let hb = write_packet(&IcHeader::request(1, 1, 1), &[0]).unwrap();
        assert_eq!(s.handle_packet(&hb, None), Err(IcError::Invalid));
    }

    #[test]
    fn shutdown_request_round_trips_unconfirmed_layout() {
        // Own arithmetic on an unconfirmed layout: 3 u32 then 2048 message bytes.
        assert_eq!(shutdown::PAYLOAD_SIZE, 12 + 2048);
        let r = shutdown::ShutdownRequest {
            reason_code: 5,
            timeout_seconds: 30,
            flags: shutdown::FLAG_FORCE,
            message: "bye".into(),
        };
        let p = r.to_payload().unwrap();
        assert_eq!(&p[..12], &[5, 0, 0, 0, 30, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&p[12..16], b"bye\0");
        let back = shutdown::ShutdownRequest::from_payload(&p).unwrap();
        assert_eq!(back, r);
        assert!(back.is_forced());
        let long = shutdown::ShutdownRequest {
            message: "x".repeat(2048),
            ..r.clone()
        };
        assert_eq!(long.to_payload(), Err(IcError::TooLong));
        assert!(shutdown::ShutdownRequest::from_payload(&p[..20]).is_err());
        let mut unterminated = p.clone();
        unterminated[12..].fill(b'x');
        assert_eq!(
            shutdown::ShutdownRequest::from_payload(&unterminated),
            Err(IcError::Invalid)
        );
    }

    #[test]
    fn shutdown_reply_packet_pairs_with_the_request() {
        let r = shutdown::ShutdownRequest {
            reason_code: 0,
            timeout_seconds: 0,
            flags: 0,
            message: String::new(),
        };
        let req = r.to_packet(3).unwrap();
        let (h, _) = parse_packet(&req, None).unwrap();
        assert_eq!((h.msg_type, h.flags, h.transaction_id), (3, 3, 3));
        let reply = shutdown::ShutdownReply::accepted().to_packet(&req).unwrap();
        let (rh, got) = shutdown::ShutdownReply::from_packet(&reply).unwrap();
        assert!(got.is_accepted());
        assert_eq!((rh.transaction_id, rh.flags), (3, 5));
        let failed = shutdown::ShutdownReply {
            status: shutdown::STATUS_FAIL,
        }
        .to_packet(&req)
        .unwrap();
        assert!(
            !shutdown::ShutdownReply::from_packet(&failed)
                .unwrap()
                .1
                .is_accepted()
        );
        // A request is not a reply, and a reply cannot be replied to.
        assert_eq!(
            shutdown::ShutdownReply::from_packet(&req),
            Err(IcError::Invalid)
        );
        assert_eq!(
            shutdown::ShutdownReply::accepted().to_packet(&reply),
            Err(IcError::Invalid)
        );
    }
}
