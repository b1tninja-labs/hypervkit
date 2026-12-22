use super::{IcError, IcHeader, IcProfile, IcVersion, IcVersions};

/// Message type of shutdown (handler registered for type 3: confirmed by decompile, findings section 6).
pub const MESSAGE_TYPE: u16 = 3;
/// Bytes of the message field (0x800; confirmed by decompile for Windows, findings section 6).
pub const MESSAGE_BYTES: usize = 2048;
/// Payload size: three u32 then the message field, 0x80c (the Windows guest's minimum; findings section 6).
pub const PAYLOAD_SIZE: usize = 12 + MESSAGE_BYTES;
/// Flags bit 0: shut down even if applications object (confirmed by decompile for Windows, findings section 6).
pub const FLAG_FORCE: u32 = 1;
/// Flags bit 1: restart after shutdown (confirmed by decompile for Windows, `docs/ghidra-icsvc-findings.md` section 6).
pub const FLAG_RESTART: u32 = 2;
/// Flags bit 2: hibernate instead (confirmed by decompile for Windows, findings section 6; the guest refuses it with
/// `0x80070032` when hibernation is not available).
pub const FLAG_HIBERNATE: u32 = 4;
/// The Windows guest refuses any request with `flags` at or above this value (findings section 6: `flags < 6`).
pub const WINDOWS_FLAGS_LIMIT: u32 = 6;
/// UTF-16 code units the message field holds under the Windows profile, terminator included (0x800 bytes).
pub const MESSAGE_UNITS: usize = MESSAGE_BYTES / 2;
/// Reply status for acceptance (a Windows guest sends 0 on success, findings section 6; the Linux guest was seen to).
pub const STATUS_OK: u32 = 0;
/// Reply status for refusal. **Chosen here**: `E_FAIL`.
pub const STATUS_FAIL: u32 = 0x8000_4005;

/// The reason code the host always sends (`ICShutdownParent::Execute`, from decompile, no Windows guest run:
/// `docs/ic-host-side-ghidra-2026-12-20.md` section 4.3).
pub const HOST_REASON_CODE: u32 = 0x8000_0000;
/// The timeout the host always sends: 0 seconds (same source).
pub const HOST_TIMEOUT_SECONDS: u32 = 0;
/// The status the host gives a request it refuses to send because the negotiated version is too low
/// (`ERROR_NOT_SUPPORTED`, `0x80070032`; same source).
pub const STATUS_NOT_SUPPORTED: u32 = 0x8007_0032;
/// What the host's transaction layer makes of a reply status that is not zero and not negative (`E_FAIL`, `0x80004005`:
/// "Invalid transaction status code"; same source).
pub const STATUS_HOST_INVALID: u32 = 0x8000_4005;
/// Lowest negotiated message version that allows [`FLAG_RESTART`]: 3.1 (same source).
pub const RESTART_MIN_VERSION: IcVersion = IcVersion::new(3, 1);
/// Lowest negotiated message version that allows [`FLAG_HIBERNATE`]: 3.2 (same source).
pub const HIBERNATE_MIN_VERSION: IcVersion = IcVersion::new(3, 2);

/// What the host's transaction layer makes of a reply `status` (`MsgTransactRequest`, from decompile, no Windows guest
/// run): 0 stays 0, a negative status (high bit set) is passed through as the HRESULT, any other non-zero status becomes
/// [`STATUS_HOST_INVALID`].
#[must_use]
pub const fn host_reply_status(status: u32) -> u32 {
    if status == 0 || status & 0x8000_0000 != 0 {
        status
    } else {
        STATUS_HOST_INVALID
    }
}

/// The status the host answers a request with before sending anything when `flags` needs a higher message version than
/// `negotiated`: [`STATUS_NOT_SUPPORTED`] for restart below 3.1 or hibernate below 3.2, else `None`.
#[must_use]
pub fn version_gate_status(flags: u32, negotiated: IcVersion) -> Option<u32> {
    let refused = (flags & FLAG_RESTART != 0 && negotiated < RESTART_MIN_VERSION)
        || (flags & FLAG_HIBERNATE != 0 && negotiated < HIBERNATE_MIN_VERSION);
    refused.then_some(STATUS_NOT_SUPPORTED)
}

/// What the host asks the guest to do. Layout (confirmed by decompile for Windows, findings section 6): reason code +0
/// (passed as `dwReason`), timeout in seconds +4, flags +8, message +0xc (2048 bytes). [`Self::to_payload`] writes the
/// message as UTF-8 (the Linux-observed profile; a Windows guest reads UTF-16LE, see [`Self::to_payload_for`]). No
/// Windows guest has run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownRequest {
    /// Reason code (passed unchanged as the Windows `dwReason`).
    pub reason_code: u32,
    /// Seconds the guest is given.
    pub timeout_seconds: u32,
    /// Flags; see [`FLAG_FORCE`].
    pub flags: u32,
    /// Text shown to the user, at most 2047 bytes.
    pub message: String,
}

impl ShutdownRequest {
    /// The request the host builds: [`HOST_REASON_CODE`] and [`HOST_TIMEOUT_SECONDS`] are constants of the host, only the
    /// message and the flags vary (from decompile, no Windows guest run).
    #[must_use]
    pub fn host_default(message: impl Into<String>, flags: u32) -> Self {
        Self {
            reason_code: HOST_REASON_CODE,
            timeout_seconds: HOST_TIMEOUT_SECONDS,
            flags,
            message: message.into(),
        }
    }

    /// As [`Self::to_packet_for`] for a host that refuses what the negotiated message version does not allow: restart
    /// needs 3.1 and hibernate 3.2 ([`version_gate_status`]); below that nothing is sent. Linux is not gated.
    ///
    /// # Errors
    /// [`IcError::Unsupported`] when the host would answer `0x80070032`; otherwise as [`Self::to_packet_for`].
    pub fn to_packet_gated(
        &self,
        profile: IcProfile,
        versions: Option<&IcVersions>,
        transaction_id: u8,
    ) -> Result<Vec<u8>, IcError> {
        if profile == IcProfile::WindowsShaped {
            if let Some(v) = versions {
                if version_gate_status(self.flags, v.message).is_some() {
                    return Err(IcError::Unsupported);
                }
            }
        }
        self.to_packet_for(profile, versions, transaction_id)
    }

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

    /// Serialises the payload for `profile`. [`IcProfile::LinuxObserved`] is [`Self::to_payload`] (UTF-8, any flags).
    /// [`IcProfile::WindowsShaped`] writes the message as NUL-terminated **UTF-16LE** (the guest passes it to the wide
    /// `InitiateSystemShutdownExW`) and refuses `flags >= 6` (findings section 6).
    ///
    /// # Errors
    /// [`IcError::TooLong`] when the message needs more than the field (1023 UTF-16 units under Windows);
    /// [`IcError::Invalid`] for Windows flags of [`WINDOWS_FLAGS_LIMIT`] or more.
    pub fn to_payload_for(&self, profile: IcProfile) -> Result<Vec<u8>, IcError> {
        match profile {
            IcProfile::LinuxObserved => self.to_payload(),
            IcProfile::WindowsShaped => {
                if self.flags >= WINDOWS_FLAGS_LIMIT {
                    return Err(IcError::Invalid);
                }
                let units: Vec<u16> = self.message.encode_utf16().collect();
                if units.len() >= MESSAGE_UNITS {
                    return Err(IcError::TooLong);
                }
                let mut p = vec![0u8; PAYLOAD_SIZE];
                p[0..4].copy_from_slice(&self.reason_code.to_le_bytes());
                p[4..8].copy_from_slice(&self.timeout_seconds.to_le_bytes());
                p[8..12].copy_from_slice(&self.flags.to_le_bytes());
                for (i, u) in units.iter().enumerate() {
                    p[12 + 2 * i..14 + 2 * i].copy_from_slice(&u.to_le_bytes());
                }
                Ok(p)
            }
        }
    }

    /// Whole request packet for `profile` carrying the negotiated `versions`. The Windows guest drops a request whose
    /// header versions are not exactly the negotiated pair (findings section 3), so [`IcProfile::WindowsShaped`] needs
    /// `Some(versions)`; Linux accepts either (zero when `None`, as [`Self::to_packet`]).
    ///
    /// # Errors
    /// As [`Self::to_payload_for`]; [`IcError::VersionMismatch`] for Windows without versions.
    pub fn to_packet_for(
        &self,
        profile: IcProfile,
        versions: Option<&IcVersions>,
        transaction_id: u8,
    ) -> Result<Vec<u8>, IcError> {
        if profile == IcProfile::WindowsShaped && versions.is_none() {
            return Err(IcError::VersionMismatch);
        }
        let p = self.to_payload_for(profile)?;
        let mut header = IcHeader::request(MESSAGE_TYPE, PAYLOAD_SIZE as u16, transaction_id);
        if let Some(v) = versions {
            header.frame = v.frame;
            header.message = v.message;
        }
        super::write_packet(&header, &p)
    }

    /// Reads a payload for `profile`. Windows: exactly [`PAYLOAD_SIZE`] bytes, `flags < 6`, a UTF-16LE message ending in
    /// a NUL unit.
    ///
    /// # Errors
    /// [`IcError::SizeMismatch`] unless [`PAYLOAD_SIZE`] bytes; [`IcError::Invalid`] for a message without a terminator
    /// or not valid for the profile's encoding, or Windows flags of 6 or more.
    pub fn from_payload_for(profile: IcProfile, payload: &[u8]) -> Result<Self, IcError> {
        if profile == IcProfile::LinuxObserved {
            return Self::from_payload(payload);
        }
        if payload.len() != PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        let u32at = |i: usize| {
            u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]])
        };
        if u32at(8) >= WINDOWS_FLAGS_LIMIT {
            return Err(IcError::Invalid);
        }
        let units: Vec<u16> = payload[12..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = units.iter().position(|&u| u == 0).ok_or(IcError::Invalid)?;
        let message = String::from_utf16(&units[..end]).map_err(|_| IcError::Invalid)?;
        Ok(Self {
            reason_code: u32at(0),
            timeout_seconds: u32at(4),
            flags: u32at(8),
            message,
        })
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

    /// True when [`FLAG_RESTART`] is set.
    #[must_use]
    pub const fn is_restart(&self) -> bool {
        self.flags & FLAG_RESTART != 0
    }

    /// True when [`FLAG_HIBERNATE`] is set.
    #[must_use]
    pub const fn is_hibernate(&self) -> bool {
        self.flags & FLAG_HIBERNATE != 0
    }

    /// True when [`FLAG_FORCE`] is set.
    #[must_use]
    pub const fn is_forced(&self) -> bool {
        self.flags & FLAG_FORCE != 0
    }
}

/// The guest's answer: a status in the header. The Windows guest carries nothing else: payload size 0, status 0 or a Win32
/// error as `0x8007xxxx`, sent after the shutdown call returned (confirmed by decompile, findings section 6); the Linux
/// guest echoed the 2060-byte request payload. [`Self::from_packet`] reads both.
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

    /// Builds the reply `profile`'s guest sends to `request_packet`: Linux echoes the payload ([`Self::to_packet`]);
    /// Windows sends the header only (payload size 0) with this status.
    ///
    /// # Errors
    /// As [`Self::to_packet`].
    pub fn to_packet_for(
        &self,
        profile: IcProfile,
        request_packet: &[u8],
    ) -> Result<Vec<u8>, IcError> {
        if profile == IcProfile::LinuxObserved {
            return self.to_packet(request_packet);
        }
        let (h, _) = super::parse_packet(request_packet, None)?;
        if h.msg_type != MESSAGE_TYPE || h.is_reply() {
            return Err(IcError::Invalid);
        }
        Ok(h.reply(0, self.status).to_bytes().to_vec())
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
