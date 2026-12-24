//! VMBus channel messages as byte slices: builders for both directions and parsers for what each side receives.
//!
//! A channel message is a u32 type at +0, four unread bytes, and the body from +8. Builders return the message
//! (the payload of an `HvPostMessage` or of a SynIC slot); wrap it with [`crate::HvMessage::channel`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// Protocol versions the Windows host accepts (`vmbusr.sys`), as `major << 16 | minor`.
pub const SUPPORTED_VERSIONS: [u32; 11] = [
    6 << 16,
    5 << 16 | 3,
    5 << 16 | 2,
    5 << 16 | 1,
    5 << 16,
    4 << 16 | 1,
    4 << 16,
    3 << 16,
    2 << 16 | 4,
    1 << 16 | 1,
    13,
];

/// Status in a GPADL_CREATED for a GPADL whose ranges did not parse. The host's choice; not observed.
pub const GPADL_FAILED: u32 = u32::MAX;

/// Status in an OPEN_RESULT for an OPEN the host refused because it already tracks `MAX_CHANNELS` (in `hypervkit-vmbus`) channels. The
/// host's choice; not observed.
pub const OPEN_REFUSED: u32 = u32::MAX;

/// Channel message type numbers.
pub mod kind {
    /// Host to guest: offer.
    pub const OFFER: u32 = 1;
    /// Host to guest: rescind.
    pub const RESCIND: u32 = 2;
    /// Guest to host: request offers.
    pub const REQUEST_OFFERS: u32 = 3;
    /// Host to guest: all offers delivered.
    pub const ALL_OFFERS_DELIVERED: u32 = 4;
    /// Guest to host: open channel.
    pub const OPEN: u32 = 5;
    /// Host to guest: open result.
    pub const OPEN_RESULT: u32 = 6;
    /// Guest to host: close channel.
    pub const CLOSE: u32 = 7;
    /// Guest to host: GPADL header.
    pub const GPADL_HEADER: u32 = 8;
    /// Guest to host: GPADL body.
    pub const GPADL_BODY: u32 = 9;
    /// Host to guest: GPADL created.
    pub const GPADL_CREATED: u32 = 10;
    /// Guest to host: GPADL teardown.
    pub const GPADL_TEARDOWN: u32 = 11;
    /// Host to guest: GPADL torn down.
    pub const GPADL_TORNDOWN: u32 = 12;
    /// Guest to host: relid released.
    pub const RELID_RELEASED: u32 = 13;
    /// Guest to host: initiate contact.
    pub const INITIATE_CONTACT: u32 = 14;
    /// Host to guest: version response.
    pub const VERSION_RESPONSE: u32 = 15;
    /// Guest to host: unload.
    pub const UNLOAD: u32 = 16;
    /// Host to guest: unload response.
    pub const UNLOAD_RESPONSE: u32 = 17;
    /// Guest to host: Hyper-V socket connect request (from decompile, `docs/ghidra-vmbus-guest-findings.md` section 4).
    pub const HVSOCK_CONNECT_REQUEST: u32 = 21;
    /// Host to guest: Hyper-V socket connect result (from decompile, same section).
    pub const HVSOCK_CONNECT_RESULT: u32 = 23;
}

/// Offer flag: pipe mode (from decompile, `docs/ghidra-vmbus-guest-findings.md` section 3; the pipe user-data dword is
/// the caller's).
pub const OFFER_FLAG_PIPE_MODE: u16 = 0x0010;
/// Offer flag: the guest routes the offer to the Hyper-V socket provider instead of making a child device (from
/// decompile, section 3; high confidence that it is the gate, the Linux name of the bit is from memory).
pub const OFFER_FLAG_HVSOCK_PROVIDER: u16 = 0x2000;

/// Total size of a Hyper-V socket connect request.
pub const HVSOCK_CONNECT_REQUEST_SIZE: usize = 0x38;
/// Size of a connect request below version 5.2, where the third GUID is zero (`[unc]`: the guest builds 0x38 at every
/// version; that a host may accept 0x30 is this crate's tolerance, not an observation).
pub const HVSOCK_CONNECT_REQUEST_MIN_SIZE: usize = 0x28 + 8;
/// Minimum (and built) size of a Hyper-V socket connect result.
pub const HVSOCK_CONNECT_RESULT_SIZE: usize = 0x2c;
/// Versions above this carry the third GUID of a connect request (5.1, `major << 16 | minor`).
pub const HVSOCK_THIRD_GUID_AFTER: u32 = 5 << 16 | 1;

/// Why a Hyper-V socket message did not parse or build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvsockError {
    /// The type at +0 is not the expected one.
    WrongType {
        /// The type found.
        found: u32,
    },
    /// Fewer bytes than the layout needs.
    TooShort {
        /// Bytes needed.
        need: usize,
        /// Bytes present.
        got: usize,
    },
    /// A connect request at or below 5.1 carries a non-zero third GUID.
    ThirdGuidNotZero,
    /// More user-data bytes than the 120 an offer holds.
    UserDataTooLong {
        /// Bytes given.
        got: usize,
    },
}

impl fmt::Display for HvsockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType { found } => write!(f, "message type {found} is not the expected one"),
            Self::TooShort { need, got } => write!(f, "{got} bytes where {need} are needed"),
            Self::ThirdGuidNotZero => f.write_str("third GUID is not zero at version 5.1 or below"),
            Self::UserDataTooLong { got } => {
                write!(f, "{got} user-data bytes; an offer holds {USER_DATA_SIZE}")
            }
        }
    }
}

impl core::error::Error for HvsockError {}

fn guid_at(m: &[u8], at: usize) -> Option<[u8; 16]> {
    m.get(at..at + 16)?.try_into().ok()
}

/// A Hyper-V socket connect request (type 21, guest to host), from decompile of the guest `vmbus.sys` (section 4 of
/// `docs/ghidra-vmbus-guest-findings.md`; sizes, offsets and the version rule high confidence). Which GUID is the
/// endpoint id and which the service id is **not** stated by the binary, so the fields are named by offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvsockConnectRequest {
    /// GUID at +0x08.
    pub guid_08: [u8; 16],
    /// GUID at +0x18.
    pub guid_18: [u8; 16],
    /// GUID at +0x28: sent only above version 5.1, otherwise zero. Its meaning is open.
    pub guid_28: [u8; 16],
}

impl HvsockConnectRequest {
    /// The 0x38-byte message the guest builds for a connection negotiated at `version` (`major << 16 | minor`): at 5.1
    /// or below the third GUID is written as zero whatever `guid_28` holds.
    #[must_use]
    pub fn to_message(&self, version: u32) -> Vec<u8> {
        let mut m = vec![0u8; HVSOCK_CONNECT_REQUEST_SIZE];
        m[0..4].copy_from_slice(&kind::HVSOCK_CONNECT_REQUEST.to_le_bytes());
        m[0x08..0x18].copy_from_slice(&self.guid_08);
        m[0x18..0x28].copy_from_slice(&self.guid_18);
        if version > HVSOCK_THIRD_GUID_AFTER {
            m[0x28..0x38].copy_from_slice(&self.guid_28);
        }
        m
    }

    /// Parses a request received on a connection negotiated at `version`. Above 5.1 it needs 0x38 bytes. At or below
    /// 5.1 it needs 0x30 (`[unc]` tolerance) and the third GUID, if present, must be zero. Bytes past 0x38 are
    /// ignored.
    ///
    /// # Errors
    /// [`HvsockError`] for another type, a short message, or a non-zero third GUID at 5.1 or below.
    pub fn parse(m: &[u8], version: u32) -> Result<Self, HvsockError> {
        let found = message_kind(m).ok_or(HvsockError::TooShort {
            need: HVSOCK_CONNECT_REQUEST_MIN_SIZE,
            got: m.len(),
        })?;
        if found != kind::HVSOCK_CONNECT_REQUEST {
            return Err(HvsockError::WrongType { found });
        }
        let above = version > HVSOCK_THIRD_GUID_AFTER;
        let need = if above {
            HVSOCK_CONNECT_REQUEST_SIZE
        } else {
            HVSOCK_CONNECT_REQUEST_MIN_SIZE
        };
        let short = HvsockError::TooShort { need, got: m.len() };
        if m.len() < need {
            return Err(short);
        }
        let guid_08 = guid_at(m, 0x08).ok_or(short)?;
        let guid_18 = guid_at(m, 0x18).ok_or(short)?;
        let guid_28 = if above {
            guid_at(m, 0x28).ok_or(short)?
        } else {
            let third = guid_at(m, 0x28).unwrap_or([0; 16]);
            if third != [0; 16] {
                return Err(HvsockError::ThirdGuidNotZero);
            }
            third
        };
        Ok(Self {
            guid_08,
            guid_18,
            guid_28,
        })
    }
}

/// A Hyper-V socket connect result (type 23, host to guest, at least 0x2c bytes), from decompile (section 4): GUID at
/// +0x08, GUID at +0x18 (the pair of the request, inferred from the callback shape: medium), u32 status at +0x28.
/// Status values are not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvsockConnectResult {
    /// GUID at +0x08.
    pub guid_08: [u8; 16],
    /// GUID at +0x18.
    pub guid_18: [u8; 16],
    /// Status at +0x28; 0 is taken as success (`[unc]`).
    pub status: u32,
}

impl HvsockConnectResult {
    /// The 0x2c-byte message.
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        let mut m = vec![0u8; HVSOCK_CONNECT_RESULT_SIZE];
        m[0..4].copy_from_slice(&kind::HVSOCK_CONNECT_RESULT.to_le_bytes());
        m[0x08..0x18].copy_from_slice(&self.guid_08);
        m[0x18..0x28].copy_from_slice(&self.guid_18);
        m[0x28..0x2c].copy_from_slice(&self.status.to_le_bytes());
        m
    }

    /// Parses a result of at least 0x2c bytes.
    ///
    /// # Errors
    /// [`HvsockError::WrongType`] or [`HvsockError::TooShort`].
    pub fn parse(m: &[u8]) -> Result<Self, HvsockError> {
        let short = HvsockError::TooShort {
            need: HVSOCK_CONNECT_RESULT_SIZE,
            got: m.len(),
        };
        let found = message_kind(m).ok_or(short)?;
        if found != kind::HVSOCK_CONNECT_RESULT {
            return Err(HvsockError::WrongType { found });
        }
        Ok(Self {
            guid_08: guid_at(m, 0x08).ok_or(short)?,
            guid_18: guid_at(m, 0x18).ok_or(short)?,
            status: u32_at(m, 0x28).ok_or(short)?,
        })
    }
}

/// Total size of an offer message.
pub const OFFER_SIZE: usize = 0xc4;
/// Total size of an initiate-contact message.
pub const INITIATE_CONTACT_SIZE: usize = 0x28;
/// Total size of an open message.
pub const OPEN_SIZE: usize = 0x9c;
/// Size of the user-data area of an offer or an open.
pub const USER_DATA_SIZE: usize = 120;
/// Offset of the first page frame number in a GPADL header (after one range's byte count and byte offset).
pub const GPADL_HEADER_PFNS: usize = 0x1c;
/// Offset of the page frame numbers in a GPADL body.
pub const GPADL_BODY_PFNS: usize = 0x10;

/// A message of `kind` with `body` from +8; the four bytes at +4 are zero.
#[must_use]
pub fn channel_message(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + body.len());
    m.extend_from_slice(&kind.to_le_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(body);
    m
}

/// The message type at +0, if the message has one.
#[must_use]
pub fn message_kind(message: &[u8]) -> Option<u32> {
    u32_at(message, 0)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// Fields of INITIATE_CONTACT (0x28 bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitiateContact {
    /// Requested version, `major << 16 | minor`, at +8.
    pub version: u32,
    /// Target vCPU at +0xC.
    pub target_vcpu: u32,
    /// Interrupt page below version 3.0, at +0x10 (a u64 there; its high half overlaps the feature flags).
    pub interrupt_page: u32,
    /// Feature flags at +0x14.
    pub feature_flags: u32,
    /// First monitor page at +0x18.
    pub monitor_page1: u64,
    /// Second monitor page at +0x20.
    pub monitor_page2: u64,
}

impl InitiateContact {
    /// The 0x28-byte message.
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        let mut body = [0u8; INITIATE_CONTACT_SIZE - 8];
        body[0..4].copy_from_slice(&self.version.to_le_bytes());
        body[4..8].copy_from_slice(&self.target_vcpu.to_le_bytes());
        body[8..12].copy_from_slice(&self.interrupt_page.to_le_bytes());
        body[12..16].copy_from_slice(&self.feature_flags.to_le_bytes());
        body[16..24].copy_from_slice(&self.monitor_page1.to_le_bytes());
        body[24..32].copy_from_slice(&self.monitor_page2.to_le_bytes());
        channel_message(kind::INITIATE_CONTACT, &body)
    }

    fn parse(m: &[u8]) -> Option<Self> {
        Some(Self {
            version: u32_at(m, 8)?,
            target_vcpu: u32_at(m, 0xc)?,
            interrupt_page: u32_at(m, 0x10)?,
            feature_flags: u32_at(m, 0x14)?,
            monitor_page1: u64_at(m, 0x18)?,
            monitor_page2: u64_at(m, 0x20)?,
        })
    }
}

/// VERSION_RESPONSE: accepted byte at +8, connection state byte at +9, message connection id at +0xC, feature flags at
/// +0x14.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionResponse {
    /// Whether the host accepted the version.
    pub accepted: bool,
    /// Connection state at +9. From version 2.4 the Windows guest goes on only if it is 0
    /// (`docs/ghidra-vmbus-guest-findings.md` section 2).
    pub connection_state: u8,
    /// Message connection id at +0xC (1 in the prototype).
    pub message_connection_id: u32,
    /// Feature flags at +0x14.
    pub feature_flags: u32,
}

impl VersionResponse {
    /// The prototype's response: connection id 1, no feature flags.
    #[must_use]
    pub fn new(accepted: bool) -> Self {
        Self {
            accepted,
            connection_state: 0,
            message_connection_id: 1,
            feature_flags: 0,
        }
    }

    /// The 0x18-byte message.
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        let mut body = [0u8; 16];
        body[0] = u8::from(self.accepted);
        body[1] = self.connection_state;
        body[4..8].copy_from_slice(&self.message_connection_id.to_le_bytes());
        body[12..16].copy_from_slice(&self.feature_flags.to_le_bytes());
        channel_message(kind::VERSION_RESPONSE, &body)
    }

    fn parse(m: &[u8]) -> Option<Self> {
        Some(Self {
            accepted: *m.get(8)? != 0,
            connection_state: *m.get(9)?,
            message_connection_id: u32_at(m, 0xc)?,
            feature_flags: u32_at(m, 0x14)?,
        })
    }
}

/// OFFER (0xc4 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Device class GUID, mixed-endian bytes, at +8.
    pub class: [u8; 16],
    /// Device instance GUID at +0x18.
    pub instance: [u8; 16],
    /// Flags u16 at +0x38.
    pub flags: u16,
    /// User data at +0x3C.
    pub user_data: [u8; USER_DATA_SIZE],
    /// Sub-channel index u16 at +0xb4.
    pub sub_channel_index: u16,
    /// Child relid at +0xb8.
    pub relid: u32,
    /// Monitor id at +0xbc (0xff when no monitor is allocated).
    pub monitor_id: u8,
    /// Monitor-allocated bit 0 of +0xbd.
    pub monitor_allocated: bool,
    /// Dedicated-interrupt bit 0 of +0xbe.
    pub dedicated_interrupt: bool,
    /// Connection id at +0xc0.
    pub connection_id: u32,
}

impl Offer {
    /// The prototype's offer: no monitor (id 0xff), a dedicated interrupt, connection id `0x10 + relid`.
    #[must_use]
    pub fn new(class: [u8; 16], instance: [u8; 16], relid: u32) -> Self {
        Self {
            class,
            instance,
            flags: 0,
            user_data: [0; USER_DATA_SIZE],
            sub_channel_index: 0,
            relid,
            monitor_id: 0xff,
            monitor_allocated: false,
            dedicated_interrupt: true,
            connection_id: 0x10_u32.saturating_add(relid),
        }
    }

    /// A pipe-mode offer for a child device: flag `0x10` alone (no provider flag), so the guest makes a PnP child and a
    /// pipe client such as `icsvcext` can enumerate it (`docs/ghidra-vmbuspipe-findings.md`, U15). `user_data` is copied
    /// to the start of the 120-byte user-data area and the rest is zero; the guest's match is on its first 16 bytes. A
    /// monitor-less dedicated-interrupt channel as in [`Offer::new`].
    ///
    /// # Errors
    /// [`HvsockError::UserDataTooLong`] for more than 120 bytes.
    pub fn pipe_mode(
        class: [u8; 16],
        instance: [u8; 16],
        relid: u32,
        user_data: &[u8],
    ) -> Result<Self, HvsockError> {
        if user_data.len() > USER_DATA_SIZE {
            return Err(HvsockError::UserDataTooLong {
                got: user_data.len(),
            });
        }
        let mut offer = Self::new(class, instance, relid);
        offer.flags = OFFER_FLAG_PIPE_MODE;
        offer.user_data[..user_data.len()].copy_from_slice(user_data);
        Ok(offer)
    }

    /// A Hyper-V socket offer: pipe mode and the provider-routing flag set (`0x2010`, from decompile), a monitor-less
    /// dedicated-interrupt channel as in [`Offer::new`]. `user_data` is copied to the start of the 120-byte user-data
    /// area and the rest is zero: **its layout is `[unc]`** (base A or B, `docs/ghidra-vmbus-guest-findings.md`
    /// section 3.1) and this builder does not invent one; the caller supplies the bytes, including any pipe-mode dword.
    ///
    /// # Errors
    /// [`HvsockError::UserDataTooLong`] for more than 120 bytes.
    pub fn hvsock_pipe(
        class: [u8; 16],
        instance: [u8; 16],
        relid: u32,
        user_data: &[u8],
    ) -> Result<Self, HvsockError> {
        if user_data.len() > USER_DATA_SIZE {
            return Err(HvsockError::UserDataTooLong {
                got: user_data.len(),
            });
        }
        let mut offer = Self::new(class, instance, relid);
        offer.flags = OFFER_FLAG_PIPE_MODE | OFFER_FLAG_HVSOCK_PROVIDER;
        offer.user_data[..user_data.len()].copy_from_slice(user_data);
        Ok(offer)
    }

    /// The 0xc4-byte message.
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        let mut m = vec![0u8; OFFER_SIZE];
        m[0..4].copy_from_slice(&kind::OFFER.to_le_bytes());
        m[0x08..0x18].copy_from_slice(&self.class);
        m[0x18..0x28].copy_from_slice(&self.instance);
        m[0x38..0x3a].copy_from_slice(&self.flags.to_le_bytes());
        m[0x3c..0x3c + USER_DATA_SIZE].copy_from_slice(&self.user_data);
        m[0xb4..0xb6].copy_from_slice(&self.sub_channel_index.to_le_bytes());
        m[0xb8..0xbc].copy_from_slice(&self.relid.to_le_bytes());
        m[0xbc] = self.monitor_id;
        m[0xbd] = u8::from(self.monitor_allocated);
        m[0xbe] = u8::from(self.dedicated_interrupt);
        m[0xc0..0xc4].copy_from_slice(&self.connection_id.to_le_bytes());
        m
    }

    fn parse(m: &[u8]) -> Option<Self> {
        if m.len() < OFFER_SIZE {
            return None;
        }
        Some(Self {
            class: m[0x08..0x18].try_into().ok()?,
            instance: m[0x18..0x28].try_into().ok()?,
            flags: u16_at(m, 0x38)?,
            user_data: m[0x3c..0x3c + USER_DATA_SIZE].try_into().ok()?,
            sub_channel_index: u16_at(m, 0xb4)?,
            relid: u32_at(m, 0xb8)?,
            monitor_id: m[0xbc],
            monitor_allocated: m[0xbd] & 1 != 0,
            dedicated_interrupt: m[0xbe] & 1 != 0,
            connection_id: u32_at(m, 0xc0)?,
        })
    }
}

/// OPEN (0x9c bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    /// Relid at +8.
    pub relid: u32,
    /// Open id at +0xC.
    pub open_id: u32,
    /// Ring GPADL handle at +0x10.
    pub ring_gpadl: u32,
    /// Target vCPU at +0x14.
    pub target_vcpu: u32,
    /// Downstream ring offset (send pages + 1, in pages) at +0x18.
    pub downstream_offset: u32,
    /// User data at +0x1C, as many bytes as the message carried (up to 120).
    pub user_data: Vec<u8>,
}

impl Open {
    /// The 0x9c-byte message; `user_data` is truncated or zero-padded to 120 bytes.
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        let mut m = vec![0u8; OPEN_SIZE];
        m[0..4].copy_from_slice(&kind::OPEN.to_le_bytes());
        m[8..12].copy_from_slice(&self.relid.to_le_bytes());
        m[0xc..0x10].copy_from_slice(&self.open_id.to_le_bytes());
        m[0x10..0x14].copy_from_slice(&self.ring_gpadl.to_le_bytes());
        m[0x14..0x18].copy_from_slice(&self.target_vcpu.to_le_bytes());
        m[0x18..0x1c].copy_from_slice(&self.downstream_offset.to_le_bytes());
        let n = self.user_data.len().min(USER_DATA_SIZE);
        m[0x1c..0x1c + n].copy_from_slice(&self.user_data[..n]);
        m
    }

    fn parse(m: &[u8]) -> Option<Self> {
        Some(Self {
            relid: u32_at(m, 8)?,
            open_id: u32_at(m, 0xc)?,
            ring_gpadl: u32_at(m, 0x10)?,
            target_vcpu: u32_at(m, 0x14)?,
            downstream_offset: u32_at(m, 0x18)?,
            user_data: m
                .get(0x1c..)
                .unwrap_or_default()
                .iter()
                .copied()
                .take(USER_DATA_SIZE)
                .collect(),
        })
    }
}

/// OPEN_RESULT: relid +8, open id +0xC, status +0x10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenResult {
    /// Relid.
    pub relid: u32,
    /// Open id echoed from the open.
    pub open_id: u32,
    /// Status, 0 for success.
    pub status: u32,
}

/// GPADL_HEADER: relid +8, gpadl +0xC, range length u16 +0x10, range count u16 +0x12, ranges from +0x14.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpadlHeader {
    /// Relid.
    pub relid: u32,
    /// GPADL handle.
    pub gpadl: u32,
    /// Total length in bytes of all ranges, across this message and any bodies.
    pub range_len: u16,
    /// Number of ranges.
    pub range_count: u16,
    /// The range bytes this message carries (from +0x14 to the end).
    pub data: Vec<u8>,
}

/// GPADL_BODY: message number +8, gpadl +0xC, range bytes from +0x10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpadlBody {
    /// Message number at +8 (not in `vmbus-observed.md`; the Linux layout).
    pub msg_number: u32,
    /// GPADL handle.
    pub gpadl: u32,
    /// Continuation of the range bytes.
    pub data: Vec<u8>,
}

/// GPADL_CREATED: relid +8, gpadl +0xC, status +0x10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpadlCreated {
    /// Relid.
    pub relid: u32,
    /// GPADL handle.
    pub gpadl: u32,
    /// Status, 0 for success.
    pub status: u32,
}

/// A message the guest sends, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestMessage {
    /// Type 14.
    InitiateContact(InitiateContact),
    /// Type 3.
    RequestOffers,
    /// Type 5.
    Open(Open),
    /// Type 7, relid at +8.
    Close {
        /// Relid.
        relid: u32,
    },
    /// Type 8.
    GpadlHeader(GpadlHeader),
    /// Type 9.
    GpadlBody(GpadlBody),
    /// Type 11, relid +8, gpadl +0xC.
    GpadlTeardown {
        /// Relid.
        relid: u32,
        /// GPADL handle.
        gpadl: u32,
    },
    /// Type 13, relid at +8.
    RelIdReleased {
        /// Relid.
        relid: u32,
    },
    /// Type 16.
    Unload,
    /// Any other type.
    Other(u32),
}

impl GuestMessage {
    /// Parses a guest message; `None` if it is too short for its type.
    #[must_use]
    pub fn parse(m: &[u8]) -> Option<Self> {
        Some(match message_kind(m)? {
            kind::INITIATE_CONTACT => Self::InitiateContact(InitiateContact::parse(m)?),
            kind::REQUEST_OFFERS => Self::RequestOffers,
            kind::OPEN => Self::Open(Open::parse(m)?),
            kind::CLOSE => Self::Close {
                relid: u32_at(m, 8)?,
            },
            kind::GPADL_HEADER => Self::GpadlHeader(GpadlHeader {
                relid: u32_at(m, 8)?,
                gpadl: u32_at(m, 0xc)?,
                range_len: u16_at(m, 0x10)?,
                range_count: u16_at(m, 0x12)?,
                data: m.get(0x14..)?.to_vec(),
            }),
            kind::GPADL_BODY => Self::GpadlBody(GpadlBody {
                msg_number: u32_at(m, 8)?,
                gpadl: u32_at(m, 0xc)?,
                data: m.get(GPADL_BODY_PFNS..)?.to_vec(),
            }),
            kind::GPADL_TEARDOWN => Self::GpadlTeardown {
                relid: u32_at(m, 8)?,
                gpadl: u32_at(m, 0xc)?,
            },
            kind::RELID_RELEASED => Self::RelIdReleased {
                relid: u32_at(m, 8)?,
            },
            kind::UNLOAD => Self::Unload,
            other => Self::Other(other),
        })
    }

    /// The wire message for this value (`Other` becomes a bare header).
    #[must_use]
    pub fn to_message(&self) -> Vec<u8> {
        match self {
            Self::InitiateContact(c) => c.to_message(),
            Self::RequestOffers => request_offers(),
            Self::Open(o) => o.to_message(),
            Self::Close { relid } => close(*relid),
            Self::GpadlHeader(h) => {
                gpadl_header(h.relid, h.gpadl, h.range_len, h.range_count, &h.data)
            }
            Self::GpadlBody(b) => gpadl_body(b.msg_number, b.gpadl, &b.data),
            Self::GpadlTeardown { relid, gpadl } => gpadl_teardown(*relid, *gpadl),
            Self::RelIdReleased { relid } => {
                channel_message(kind::RELID_RELEASED, &relid.to_le_bytes())
            }
            Self::Unload => unload(),
            Self::Other(k) => channel_message(*k, &[]),
        }
    }
}

/// A message the host sends, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMessage {
    /// Type 1.
    Offer(Box<Offer>),
    /// Type 2, relid at +8.
    Rescind {
        /// Relid.
        relid: u32,
    },
    /// Type 4.
    AllOffersDelivered,
    /// Type 6.
    OpenResult(OpenResult),
    /// Type 10.
    GpadlCreated(GpadlCreated),
    /// Type 12, gpadl at +8.
    GpadlTorndown {
        /// GPADL handle.
        gpadl: u32,
    },
    /// Type 15.
    VersionResponse(VersionResponse),
    /// Type 17.
    UnloadResponse,
    /// Any other type.
    Other(u32),
}

impl HostMessage {
    /// Parses a host message; `None` if it is too short for its type.
    #[must_use]
    pub fn parse(m: &[u8]) -> Option<Self> {
        Some(match message_kind(m)? {
            kind::OFFER => Self::Offer(Box::new(Offer::parse(m)?)),
            kind::RESCIND => Self::Rescind {
                relid: u32_at(m, 8)?,
            },
            kind::ALL_OFFERS_DELIVERED => Self::AllOffersDelivered,
            kind::OPEN_RESULT => Self::OpenResult(OpenResult {
                relid: u32_at(m, 8)?,
                open_id: u32_at(m, 0xc)?,
                status: u32_at(m, 0x10)?,
            }),
            kind::GPADL_CREATED => Self::GpadlCreated(GpadlCreated {
                relid: u32_at(m, 8)?,
                gpadl: u32_at(m, 0xc)?,
                status: u32_at(m, 0x10)?,
            }),
            kind::GPADL_TORNDOWN => Self::GpadlTorndown {
                gpadl: u32_at(m, 8)?,
            },
            kind::VERSION_RESPONSE => Self::VersionResponse(VersionResponse::parse(m)?),
            kind::UNLOAD_RESPONSE => Self::UnloadResponse,
            other => Self::Other(other),
        })
    }
}

/// REQUEST_OFFERS (type 3, no body).
#[must_use]
pub fn request_offers() -> Vec<u8> {
    channel_message(kind::REQUEST_OFFERS, &[])
}

/// ALL_OFFERS_DELIVERED (type 4, no body).
#[must_use]
pub fn all_offers_delivered() -> Vec<u8> {
    channel_message(kind::ALL_OFFERS_DELIVERED, &[])
}

/// RESCIND (type 2): relid at +8.
#[must_use]
pub fn rescind(relid: u32) -> Vec<u8> {
    channel_message(kind::RESCIND, &relid.to_le_bytes())
}

/// CLOSE (type 7): relid at +8.
#[must_use]
pub fn close(relid: u32) -> Vec<u8> {
    channel_message(kind::CLOSE, &relid.to_le_bytes())
}

/// UNLOAD (type 16, no body).
#[must_use]
pub fn unload() -> Vec<u8> {
    channel_message(kind::UNLOAD, &[])
}

/// UNLOAD_RESPONSE (type 17, no body).
#[must_use]
pub fn unload_response() -> Vec<u8> {
    channel_message(kind::UNLOAD_RESPONSE, &[])
}

/// OPEN_RESULT (type 6): relid +8, open id +0xC, status +0x10.
#[must_use]
pub fn open_result(relid: u32, open_id: u32, status: u32) -> Vec<u8> {
    let mut body = [0u8; 12];
    body[0..4].copy_from_slice(&relid.to_le_bytes());
    body[4..8].copy_from_slice(&open_id.to_le_bytes());
    body[8..12].copy_from_slice(&status.to_le_bytes());
    channel_message(kind::OPEN_RESULT, &body)
}

/// GPADL_CREATED (type 10): relid +8, gpadl +0xC, status +0x10.
#[must_use]
pub fn gpadl_created(relid: u32, gpadl: u32, status: u32) -> Vec<u8> {
    let mut body = [0u8; 12];
    body[0..4].copy_from_slice(&relid.to_le_bytes());
    body[4..8].copy_from_slice(&gpadl.to_le_bytes());
    body[8..12].copy_from_slice(&status.to_le_bytes());
    channel_message(kind::GPADL_CREATED, &body)
}

/// GPADL_TEARDOWN (type 11): relid +8, gpadl +0xC.
#[must_use]
pub fn gpadl_teardown(relid: u32, gpadl: u32) -> Vec<u8> {
    let mut body = [0u8; 8];
    body[0..4].copy_from_slice(&relid.to_le_bytes());
    body[4..8].copy_from_slice(&gpadl.to_le_bytes());
    channel_message(kind::GPADL_TEARDOWN, &body)
}

/// GPADL_TORNDOWN (type 12): gpadl at +8.
#[must_use]
pub fn gpadl_torndown(gpadl: u32) -> Vec<u8> {
    channel_message(kind::GPADL_TORNDOWN, &gpadl.to_le_bytes())
}

/// GPADL_HEADER (type 8) with the first `data` bytes of the ranges.
#[must_use]
pub fn gpadl_header(
    relid: u32,
    gpadl: u32,
    range_len: u16,
    range_count: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(12 + data.len());
    body.extend_from_slice(&relid.to_le_bytes());
    body.extend_from_slice(&gpadl.to_le_bytes());
    body.extend_from_slice(&range_len.to_le_bytes());
    body.extend_from_slice(&range_count.to_le_bytes());
    body.extend_from_slice(data);
    channel_message(kind::GPADL_HEADER, &body)
}

/// GPADL_BODY (type 9): message number +8, gpadl +0xC, range bytes from +0x10.
#[must_use]
pub fn gpadl_body(msg_number: u32, gpadl: u32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + data.len());
    body.extend_from_slice(&msg_number.to_le_bytes());
    body.extend_from_slice(&gpadl.to_le_bytes());
    body.extend_from_slice(data);
    channel_message(kind::GPADL_BODY, &body)
}

/// The header and body messages of a one-range GPADL over `pfns` (byte count `pfns * 4096`, byte offset 0), each
/// within a SynIC slot's 240 bytes. `None` if the range is longer than a u16 length can describe.
#[must_use]
pub fn gpadl_messages(relid: u32, gpadl: u32, pfns: &[u64]) -> Option<Vec<Vec<u8>>> {
    let byte_count = u32::try_from(pfns.len().checked_mul(4096)?).ok()?;
    let mut range = Vec::with_capacity(8 + pfns.len() * 8);
    range.extend_from_slice(&byte_count.to_le_bytes());
    range.extend_from_slice(&0u32.to_le_bytes());
    for pfn in pfns {
        range.extend_from_slice(&pfn.to_le_bytes());
    }
    let range_len = u16::try_from(range.len()).ok()?;
    let first = range.len().min((crate::synic::MAX_PAYLOAD - 0x14) / 8 * 8);
    let mut out = vec![gpadl_header(relid, gpadl, range_len, 1, &range[..first])];
    for (number, chunk) in
        (1..).zip(range[first..].chunks((crate::synic::MAX_PAYLOAD - GPADL_BODY_PFNS) / 8 * 8))
    {
        out.push(gpadl_body(number, gpadl, chunk));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASS: [u8; 16] = [
        0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42,
        0x2d,
    ];

    #[test]
    fn version_response_matches_the_prototype() {
        let m = VersionResponse::new(true).to_message();
        assert_eq!(m.len(), 0x18);
        assert_eq!(m[0..4], 15u32.to_le_bytes());
        assert_eq!(m[4..8], [0; 4]);
        assert_eq!(m[8], 1);
        assert_eq!(m[12..16], 1u32.to_le_bytes());
        assert_eq!(m[0x14..0x18], [0; 4]);
        assert_eq!(VersionResponse::new(false).to_message()[8], 0);
    }

    #[test]
    fn pipe_mode_offer_sets_flag_0x10_alone_and_the_user_data_prefix() {
        let o = Offer::pipe_mode(CLASS, [3; 16], 5, &[0xab; 16]).unwrap();
        assert_eq!(o.flags, OFFER_FLAG_PIPE_MODE);
        let m = o.to_message();
        assert_eq!(m[0x38..0x3a], [0x10, 0]);
        assert_eq!(m[0x3c..0x4c], [0xab; 16]);
        assert!(m[0x4c..0xb4].iter().all(|b| *b == 0));
        // Exactly 120 bytes fit; 121 are refused and no offer is built.
        assert!(Offer::pipe_mode(CLASS, [3; 16], 5, &[1; 120]).is_ok());
        assert_eq!(
            Offer::pipe_mode(CLASS, [3; 16], 5, &[1; 121]),
            Err(HvsockError::UserDataTooLong { got: 121 })
        );
    }

    #[test]
    fn offer_has_the_0xc4_layout() {
        let m = Offer::new(CLASS, [0x11; 16], 1).to_message();
        assert_eq!(m.len(), 0xc4);
        assert_eq!(m[0..4], 1u32.to_le_bytes());
        assert_eq!(m[8..0x18], CLASS);
        assert_eq!(m[0x18..0x28], [0x11; 16]);
        assert_eq!(m[0xb8..0xbc], 1u32.to_le_bytes());
        assert_eq!(m[0xbc], 0xff);
        assert_eq!(m[0xbd], 0);
        assert_eq!(m[0xbe], 1);
        assert_eq!(m[0xc0..0xc4], 0x11u32.to_le_bytes());
        assert!(m[0x28..0xb8].iter().all(|b| *b == 0));
        let mut o = Offer::new(CLASS, [2; 16], 7);
        o.flags = 0x0102;
        o.user_data[0] = 9;
        o.user_data[119] = 8;
        o.sub_channel_index = 3;
        o.monitor_allocated = true;
        o.monitor_id = 5;
        let m = o.to_message();
        assert_eq!(m[0x38..0x3a], [2, 1]);
        assert_eq!(m[0x3c], 9);
        assert_eq!(m[0x3c + 119], 8);
        assert_eq!(m[0xb4], 3);
        assert_eq!(m[0xbd], 1);
        assert_eq!(
            HostMessage::parse(&m),
            Some(HostMessage::Offer(Box::new(o)))
        );
    }

    #[test]
    fn simple_messages_have_their_offsets() {
        assert_eq!(request_offers(), [3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(all_offers_delivered(), [4, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(unload(), [16, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(unload_response(), [17, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(rescind(9), [2, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!(close(9), [7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0]);
        let gc = gpadl_created(1, 0xe, 0);
        assert_eq!(gc.len(), 0x14);
        assert_eq!(gc[8..12], 1u32.to_le_bytes());
        assert_eq!(gc[12..16], 0xeu32.to_le_bytes());
        assert_eq!(gc[16..20], [0; 4]);
        let or = open_result(1, 0x1234, 0);
        assert_eq!(or.len(), 0x14);
        assert_eq!(or[0..4], 6u32.to_le_bytes());
        assert_eq!(or[8..12], 1u32.to_le_bytes());
        assert_eq!(or[12..16], 0x1234u32.to_le_bytes());
        assert_eq!(gpadl_torndown(5), [12, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]);
    }

    #[test]
    fn initiate_contact_has_the_0x28_layout() {
        let c = InitiateContact {
            version: 5 << 16 | 3,
            target_vcpu: 2,
            interrupt_page: 0,
            feature_flags: 0x10,
            monitor_page1: 0x1111,
            monitor_page2: 0x2222,
        };
        let m = c.to_message();
        assert_eq!(m.len(), 0x28);
        assert_eq!(m[0], 14);
        assert_eq!(m[8..12], 0x0005_0003u32.to_le_bytes());
        assert_eq!(m[0xc], 2);
        assert_eq!(m[0x14], 0x10);
        assert_eq!(m[0x18..0x20], 0x1111u64.to_le_bytes());
        assert_eq!(m[0x20..0x28], 0x2222u64.to_le_bytes());
        assert_eq!(
            GuestMessage::parse(&m),
            Some(GuestMessage::InitiateContact(c))
        );
    }

    #[test]
    fn open_round_trips() {
        let o = Open {
            relid: 1,
            open_id: 0x77,
            ring_gpadl: 0xe0001,
            target_vcpu: 0,
            downstream_offset: 4,
            user_data: vec![5; 120],
        };
        let m = o.to_message();
        assert_eq!(m.len(), 0x9c);
        assert_eq!(m[0x10..0x14], 0xe0001u32.to_le_bytes());
        assert_eq!(m[0x18], 4);
        assert_eq!(m[0x1c], 5);
        let GuestMessage::Open(parsed) = GuestMessage::parse(&m).unwrap() else {
            panic!("not an open");
        };
        assert_eq!(parsed.user_data.len(), 120);
        assert_eq!(parsed.downstream_offset, 4);
        assert!(GuestMessage::parse(&m[..0x10]).is_none());
    }

    #[test]
    fn gpadl_messages_split_across_header_and_bodies() {
        let pfns: Vec<u64> = (0x100..0x100 + 60).collect();
        let msgs = gpadl_messages(1, 0xe, &pfns).unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].len(), 0x14 + 216);
        assert_eq!(msgs[1].len(), 0x10 + 224);
        assert_eq!(msgs[2].len(), 0x10 + 48);
        let GuestMessage::GpadlHeader(h) = GuestMessage::parse(&msgs[0]).unwrap() else {
            panic!("not a header");
        };
        assert_eq!(h.range_len, 8 + 60 * 8);
        assert_eq!(h.range_count, 1);
        assert_eq!(h.data[0..4], (60u32 * 4096).to_le_bytes());
        assert_eq!(h.data[8..16], 0x100u64.to_le_bytes());
        assert!(msgs.iter().all(|m| m.len() <= crate::synic::MAX_PAYLOAD));
        let mut total = h.data.len();
        for m in &msgs[1..] {
            let GuestMessage::GpadlBody(b) = GuestMessage::parse(m).unwrap() else {
                panic!("not a body");
            };
            assert_eq!(b.gpadl, 0xe);
            total += b.data.len();
        }
        assert_eq!(total, 8 + 60 * 8);
        // The prototype's single header: the first pfn sits at +0x1c.
        assert_eq!(msgs[0][0x1c..0x24], 0x100u64.to_le_bytes());
    }

    #[test]
    fn short_messages_do_not_parse() {
        assert!(GuestMessage::parse(&[]).is_none());
        assert!(GuestMessage::parse(&[8, 0, 0, 0, 0, 0, 0, 0, 1]).is_none());
        assert!(HostMessage::parse(&[10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]).is_none());
        assert!(HostMessage::parse(&[1, 0, 0, 0]).is_none());
        assert_eq!(
            HostMessage::parse(&[99, 0, 0, 0]),
            Some(HostMessage::Other(99))
        );
    }

    #[test]
    fn host_messages_parse() {
        assert_eq!(
            HostMessage::parse(&gpadl_created(1, 2, 0)),
            Some(HostMessage::GpadlCreated(GpadlCreated {
                relid: 1,
                gpadl: 2,
                status: 0
            }))
        );
        assert_eq!(
            HostMessage::parse(&open_result(1, 2, 3)),
            Some(HostMessage::OpenResult(OpenResult {
                relid: 1,
                open_id: 2,
                status: 3
            }))
        );
        assert_eq!(
            HostMessage::parse(&rescind(4)),
            Some(HostMessage::Rescind { relid: 4 })
        );
        assert_eq!(
            HostMessage::parse(&gpadl_torndown(6)),
            Some(HostMessage::GpadlTorndown { gpadl: 6 })
        );
        assert_eq!(
            HostMessage::parse(&VersionResponse::new(true).to_message()),
            Some(HostMessage::VersionResponse(VersionResponse::new(true)))
        );
    }
}
