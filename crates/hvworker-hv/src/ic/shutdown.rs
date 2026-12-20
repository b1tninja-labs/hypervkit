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
