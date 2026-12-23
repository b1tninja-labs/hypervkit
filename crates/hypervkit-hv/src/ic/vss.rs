//! Volume Shadow Copy (VSS) integration-component messages the **host** sends (message type 5), as a pure bounded codec.
//!
//! Source: `docs/ic-host-side-ghidra-2026-12-20.md` section 4.5 (the `ICVssParent::SendRqst*` functions of `vmicvdev.dll`)
//! and section 3 (the version lists). **Everything here is from decompile; no Windows guest has run.** The table in the
//! doc is checked against the constants below by `tests/vss_codec.rs` (`include_str!` of the doc).
//!
//! # Layout used
//!
//! The first payload byte is the operation. Sizes in the doc are taken as **payload** sizes (the bytes after the 0x14-byte
//! IC header), the same reading `guest_service` uses for its offsets; the doc does not say it in words, so this is an
//! unconfirmed reading (the LUN array fits it exactly: `(0x1874 - 0x14) / 0x18 = 260` entries).
//!
//! # Unconfirmed, and what this module does about it
//!
//! - The config word `0x100` that selects the 5.0/4.0 list is not decoded in the doc: [`vss::host_versions`] takes a plain
//!   `legacy` flag and does not name the word.
//! - Operations 0, 1 and anything above 8 are unnamed: strict decode refuses them ([`IcError::Invalid`]), lenient decode
//!   reports [`IcError::Unsupported`].
//! - The meaning of the u32 values at `+8` and `+0xc`, the 0x18-byte LUN entry contents and the second array of auto
//!   recover at 6.0 and up are opaque here and carried verbatim.
//! - Reserved bytes (1 to 7, and the unused tail of a request) are written as zero; a strict request decode requires
//!   zero there. That is this codec's choice, not a host fact. Reply contents are never checked beyond their size.
//! - Whether a reply echoes the operation in byte 0 is not in the doc: `Reply::Short::first_byte` is exposed, not checked.
//! - The status for a version below the minimum is `0x80070032` only for operation 2 (the doc says so); for the other
//!   operations the doc gives the minimum but not the status, so `Gate::Refused` carries `None`.

use std::time::Duration;

use super::negotiate::{self, HOST_FRAME_VERSIONS};
use super::{IcError, IcHeader, IcProfile, IcVersion, IcVersions, write_packet};

/// IC message type of VSS (feature index 5; the host header validator accepts types up to 8).
pub const MESSAGE_TYPE: u16 = 5;
/// Framework versions the host offers (1.0 and 3.0, doc section 2).
pub const FRAME_VERSIONS: [IcVersion; 2] = HOST_FRAME_VERSIONS;
/// Message versions of the list selected by the `0x100` config word: **5.0 then 4.0**. With the "last match wins" rule a
/// guest offering both gets 4.0.
pub const VERSIONS_LEGACY: [IcVersion; 2] = [IcVersion::new(5, 0), IcVersion::new(4, 0)];
/// Message versions of the other list: 5.0, 6.0, 7.0.
pub const VERSIONS_CURRENT: [IcVersion; 3] = [
    IcVersion::new(5, 0),
    IcVersion::new(6, 0),
    IcVersion::new(7, 0),
];

/// Payload size of the short requests and replies (operations 2, 3, 4 and 6).
pub const SHORT_SIZE: usize = 0x20;
/// Payload size of the freeze request, and of the auto-recover request at message version 5.x.
pub const FREEZE_SIZE: usize = 0x1874;
/// Payload size of the auto-recover request at message version 6.0 and higher.
pub const AUTO_RECOVER_SIZE: usize = 0x30d4;
/// Payload size of the query-guest-cluster-information request and reply at message version 6.x.
pub const QUERY_SIZE_V6: usize = 0x1c90;
/// The same at message version 7.0 and higher.
pub const QUERY_SIZE_V7: usize = 0x1c98;
/// Offset of the u32 LUN count.
pub const LUN_COUNT_OFFSET: usize = 0x10;
/// Offset of the first LUN entry.
pub const LUN_OFFSET: usize = 0x14;
/// Size of one LUN entry.
pub const LUN_ENTRY_SIZE: usize = 0x18;
/// Most LUN entries the first array holds: `(0x1874 - 0x14) / 0x18`.
pub const MAX_LUNS: usize = (FREEZE_SIZE - LUN_OFFSET) / LUN_ENTRY_SIZE;
/// Offset of the second array of auto recover at 6.0 and higher.
pub const SECOND_ARRAY_OFFSET: usize = FREEZE_SIZE;
/// Size of that second array.
pub const SECOND_ARRAY_SIZE: usize = AUTO_RECOVER_SIZE - SECOND_ARRAY_OFFSET;

/// `ERROR_NOT_SUPPORTED`: the host's answer for check-hot-backup below 5.0 (doc section 4.5).
pub const STATUS_NOT_SUPPORTED: u32 = 0x8007_0032;
/// `E_FAIL`: the host's result for a check-hot-backup reply whose u32 at `+8` is not below [`HOT_BACKUP_LIMIT`].
pub const STATUS_HOT_BACKUP_REFUSED: u32 = 0x8000_4005;
/// The check-hot-backup reply value must be below this.
pub const HOT_BACKUP_LIMIT: u32 = 7;

/// A VSS operation (byte 0 of the payload). Operations 0 and 1 are not named in the doc and are not represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    /// 2: check hot backup support.
    CheckHotBackup,
    /// 3: get direct-mapped devices info.
    GetDirectMappedDevicesInfo,
    /// 4: backup complete.
    BackupComplete,
    /// 5: freeze applications.
    Freeze,
    /// 6: thaw applications.
    Thaw,
    /// 7: auto recover.
    AutoRecover,
    /// 8: query guest cluster information.
    QueryGuestClusterInformation,
}

impl Operation {
    /// All operations, in code order.
    pub const ALL: [Self; 7] = [
        Self::CheckHotBackup,
        Self::GetDirectMappedDevicesInfo,
        Self::BackupComplete,
        Self::Freeze,
        Self::Thaw,
        Self::AutoRecover,
        Self::QueryGuestClusterInformation,
    ];

    /// The byte on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::CheckHotBackup => 2,
            Self::GetDirectMappedDevicesInfo => 3,
            Self::BackupComplete => 4,
            Self::Freeze => 5,
            Self::Thaw => 6,
            Self::AutoRecover => 7,
            Self::QueryGuestClusterInformation => 8,
        }
    }

    /// The operation for a wire byte; `None` for 0, 1 and above 8.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            2 => Self::CheckHotBackup,
            3 => Self::GetDirectMappedDevicesInfo,
            4 => Self::BackupComplete,
            5 => Self::Freeze,
            6 => Self::Thaw,
            7 => Self::AutoRecover,
            8 => Self::QueryGuestClusterInformation,
            _ => return None,
        })
    }

    /// The decompiled host function name, as the doc's table gives it.
    #[must_use]
    pub const fn host_function(self) -> &'static str {
        match self {
            Self::CheckHotBackup => "SendRqstCheckHotBackupSupport",
            Self::GetDirectMappedDevicesInfo => "SendRqstGetDirectMappedDevicesInfo",
            Self::BackupComplete => "SendRqstBackupComplete",
            Self::Freeze => "SendRqstFreezeApplications",
            Self::Thaw => "SendRqstThawApplications",
            Self::AutoRecover => "SendRqstAutoRecover",
            Self::QueryGuestClusterInformation => "SendRqstQueryGuestClusterInformation",
        }
    }

    /// Lowest negotiated message version the host sends the operation at (`0.0` where the doc says none is checked).
    #[must_use]
    pub const fn min_version(self) -> IcVersion {
        match self {
            Self::GetDirectMappedDevicesInfo => IcVersion::new(0, 0),
            Self::BackupComplete => IcVersion::new(4, 0),
            Self::CheckHotBackup | Self::Freeze | Self::Thaw | Self::AutoRecover => {
                IcVersion::new(5, 0)
            }
            Self::QueryGuestClusterInformation => IcVersion::new(6, 0),
        }
    }

    /// How long the host waits for the reply; `None` is infinite (backup complete).
    #[must_use]
    pub const fn timeout(self) -> Option<Duration> {
        match self {
            Self::BackupComplete => None,
            Self::Freeze => Some(Duration::from_secs(1200)),
            Self::AutoRecover => Some(Duration::from_secs(600)),
            _ => Some(Duration::from_secs(60)),
        }
    }

    /// True when the host passes a response buffer (and so reads a reply payload); false for freeze and auto recover.
    #[must_use]
    pub const fn has_reply_payload(self) -> bool {
        !matches!(self, Self::Freeze | Self::AutoRecover)
    }
}

/// What the host does with `op` at a negotiated message version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The request is sent.
    Send,
    /// Nothing is sent and the call succeeds (backup complete below 4.0).
    SilentSuccess,
    /// Nothing is sent and the call fails; `status` is the HRESULT where the doc gives one (only operation 2).
    Refused {
        /// The status, when known.
        status: Option<u32>,
    },
}

/// The version gate of `op` at `negotiated` (doc section 4.5, "Min message version").
#[must_use]
pub fn gate(op: Operation, negotiated: IcVersion) -> Gate {
    if negotiated >= op.min_version() {
        return Gate::Send;
    }
    match op {
        Operation::BackupComplete => Gate::SilentSuccess,
        Operation::CheckHotBackup => Gate::Refused {
            status: Some(STATUS_NOT_SUPPORTED),
        },
        _ => Gate::Refused { status: None },
    }
}

/// Payload size of the request for `op` at `negotiated`, or `None` when the gate does not send it.
#[must_use]
pub fn request_size(op: Operation, negotiated: IcVersion) -> Option<usize> {
    if gate(op, negotiated) != Gate::Send {
        return None;
    }
    Some(match op {
        Operation::CheckHotBackup
        | Operation::GetDirectMappedDevicesInfo
        | Operation::BackupComplete
        | Operation::Thaw => SHORT_SIZE,
        Operation::Freeze => FREEZE_SIZE,
        Operation::AutoRecover => {
            if negotiated.major >= 6 {
                AUTO_RECOVER_SIZE
            } else {
                FREEZE_SIZE
            }
        }
        Operation::QueryGuestClusterInformation => {
            if negotiated.major >= 7 {
                QUERY_SIZE_V7
            } else {
                QUERY_SIZE_V6
            }
        }
    })
}

/// Payload size of the reply buffer for `op` at `negotiated`: `None` when the host reads no reply payload or does not send.
#[must_use]
pub fn reply_size(op: Operation, negotiated: IcVersion) -> Option<usize> {
    if !op.has_reply_payload() || gate(op, negotiated) != Gate::Send {
        return None;
    }
    Some(match op {
        Operation::QueryGuestClusterInformation => request_size(op, negotiated)?,
        _ => SHORT_SIZE,
    })
}

/// The message versions the host offers: the 5.0/4.0 list when `legacy` (the doc ties it to config word `0x100`, which is
/// not decoded), else 5.0/6.0/7.0.
#[must_use]
pub fn host_versions(legacy: bool) -> &'static [IcVersion] {
    if legacy {
        &VERSIONS_LEGACY
    } else {
        &VERSIONS_CURRENT
    }
}

/// A whole VSS negotiation request packet: the host's frame list and its message list.
///
/// # Errors
/// As [`negotiate::request_packet`].
pub fn negotiation_request(
    profile: IcProfile,
    legacy: bool,
    transaction_id: u8,
) -> Result<Vec<u8>, IcError> {
    negotiate::request_packet(
        profile,
        &FRAME_VERSIONS,
        host_versions(legacy),
        transaction_id,
    )
}

/// How hard a decode checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Reserved and unused bytes must be zero, an unknown operation is [`IcError::Invalid`], a reply payload for an
    /// operation without a reply buffer must be empty.
    Strict,
    /// Reserved and unused bytes are ignored, an unknown operation is [`IcError::Unsupported`], a reply payload for an
    /// operation without a reply buffer is dropped (the host does the same), a query reply may be shorter than its buffer.
    Lenient,
}

/// A LUN list as freeze and auto recover carry it: two opaque u32 values at `+8` and `+0xc`, a count at `+0x10`, entries
/// of [`LUN_ENTRY_SIZE`] bytes from `+0x14`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LunList {
    /// u32 at `+8` (meaning not decoded).
    pub word_8: u32,
    /// u32 at `+0xc` (meaning not decoded).
    pub word_c: u32,
    /// Opaque entries, at most [`MAX_LUNS`].
    pub luns: Vec<[u8; LUN_ENTRY_SIZE]>,
}

/// A request the host sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Operation 2.
    CheckHotBackup,
    /// Operation 3, with the u32 at `+8`.
    GetDirectMappedDevicesInfo {
        /// u32 at `+8` (meaning not decoded).
        word_8: u32,
    },
    /// Operation 4, with the u32 at `+8`.
    BackupComplete {
        /// u32 at `+8` (meaning not decoded).
        word_8: u32,
    },
    /// Operation 5.
    Freeze(LunList),
    /// Operation 6.
    Thaw,
    /// Operation 7. `second_array` is empty or [`SECOND_ARRAY_SIZE`] bytes; it exists only at message version 6.0 and up,
    /// and empty encodes as zeros.
    AutoRecover {
        /// The first array, as freeze.
        list: LunList,
        /// The second array at `+0x1874` (opaque), 6.0 and up only.
        second_array: Vec<u8>,
    },
    /// Operation 8.
    QueryGuestClusterInformation,
}

impl Request {
    /// The operation of the request.
    #[must_use]
    pub const fn operation(&self) -> Operation {
        match self {
            Self::CheckHotBackup => Operation::CheckHotBackup,
            Self::GetDirectMappedDevicesInfo { .. } => Operation::GetDirectMappedDevicesInfo,
            Self::BackupComplete { .. } => Operation::BackupComplete,
            Self::Freeze(_) => Operation::Freeze,
            Self::Thaw => Operation::Thaw,
            Self::AutoRecover { .. } => Operation::AutoRecover,
            Self::QueryGuestClusterInformation => Operation::QueryGuestClusterInformation,
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn encode_list(buf: &mut [u8], list: &LunList) -> Result<(), IcError> {
    if list.luns.len() > MAX_LUNS {
        return Err(IcError::TooLong);
    }
    buf[8..12].copy_from_slice(&list.word_8.to_le_bytes());
    buf[12..16].copy_from_slice(&list.word_c.to_le_bytes());
    // At most MAX_LUNS (260) entries, so the count fits.
    buf[LUN_COUNT_OFFSET..LUN_COUNT_OFFSET + 4]
        .copy_from_slice(&(list.luns.len() as u32).to_le_bytes());
    for (i, lun) in list.luns.iter().enumerate() {
        let at = LUN_OFFSET + i * LUN_ENTRY_SIZE;
        buf[at..at + LUN_ENTRY_SIZE].copy_from_slice(lun);
    }
    Ok(())
}

/// Encodes a request payload for `negotiated`.
///
/// # Errors
/// [`IcError::Unsupported`] when the version gate does not send the operation; [`IcError::TooLong`] for more than
/// [`MAX_LUNS`] entries; [`IcError::Invalid`] for a second array of the wrong length or one below message version 6.0.
pub fn encode_request(req: &Request, negotiated: IcVersion) -> Result<Vec<u8>, IcError> {
    let op = req.operation();
    let size = request_size(op, negotiated).ok_or(IcError::Unsupported)?;
    let mut p = vec![0u8; size];
    p[0] = op.code();
    match req {
        Request::CheckHotBackup | Request::Thaw | Request::QueryGuestClusterInformation => {}
        Request::GetDirectMappedDevicesInfo { word_8 } | Request::BackupComplete { word_8 } => {
            p[8..12].copy_from_slice(&word_8.to_le_bytes());
        }
        Request::Freeze(list) => encode_list(&mut p, list)?,
        Request::AutoRecover { list, second_array } => {
            encode_list(&mut p, list)?;
            if size == AUTO_RECOVER_SIZE {
                match second_array.len() {
                    0 => {}
                    SECOND_ARRAY_SIZE => p[SECOND_ARRAY_OFFSET..].copy_from_slice(second_array),
                    _ => return Err(IcError::Invalid),
                }
            } else if !second_array.is_empty() {
                return Err(IcError::Invalid);
            }
        }
    }
    Ok(p)
}

fn decode_list(p: &[u8], mode: Mode) -> Result<LunList, IcError> {
    let count = u32_at(p, LUN_COUNT_OFFSET) as usize;
    if count > MAX_LUNS {
        return Err(IcError::Invalid);
    }
    let end = LUN_OFFSET + count * LUN_ENTRY_SIZE;
    if mode == Mode::Strict && !all_zero(&p[end..FREEZE_SIZE]) {
        return Err(IcError::Invalid);
    }
    let luns = p[LUN_OFFSET..end]
        .chunks_exact(LUN_ENTRY_SIZE)
        .map(|c| {
            let mut e = [0u8; LUN_ENTRY_SIZE];
            e.copy_from_slice(c);
            e
        })
        .collect();
    Ok(LunList {
        word_8: u32_at(p, 8),
        word_c: u32_at(p, 12),
        luns,
    })
}

/// Decodes a request payload sent at `negotiated`. The length must be exactly the size for the operation and version.
///
/// # Errors
/// [`IcError::Truncated`] for an empty payload; [`IcError::Invalid`] (strict) or [`IcError::Unsupported`] (lenient) for an
/// unknown operation; [`IcError::Unsupported`] when the gate would not send the operation; [`IcError::SizeMismatch`] for
/// a wrong length; [`IcError::Invalid`] for a count above [`MAX_LUNS`] and, in strict mode, for nonzero reserved or unused bytes.
pub fn decode_request(
    payload: &[u8],
    negotiated: IcVersion,
    mode: Mode,
) -> Result<Request, IcError> {
    let code = *payload.first().ok_or(IcError::Truncated)?;
    let Some(op) = Operation::from_code(code) else {
        return Err(match mode {
            Mode::Strict => IcError::Invalid,
            Mode::Lenient => IcError::Unsupported,
        });
    };
    let size = request_size(op, negotiated).ok_or(IcError::Unsupported)?;
    if payload.len() != size {
        return Err(IcError::SizeMismatch);
    }
    let strict = mode == Mode::Strict;
    if strict && !all_zero(&payload[1..8]) {
        return Err(IcError::Invalid);
    }
    // The bytes a short request does not use, from `used` to the end.
    let unused_ok = |used: usize| !strict || all_zero(&payload[used..]);
    Ok(match op {
        Operation::CheckHotBackup | Operation::Thaw => {
            if !unused_ok(8) {
                return Err(IcError::Invalid);
            }
            if op == Operation::Thaw {
                Request::Thaw
            } else {
                Request::CheckHotBackup
            }
        }
        Operation::GetDirectMappedDevicesInfo | Operation::BackupComplete => {
            if !unused_ok(12) {
                return Err(IcError::Invalid);
            }
            let word_8 = u32_at(payload, 8);
            if op == Operation::BackupComplete {
                Request::BackupComplete { word_8 }
            } else {
                Request::GetDirectMappedDevicesInfo { word_8 }
            }
        }
        Operation::QueryGuestClusterInformation => {
            if !unused_ok(8) {
                return Err(IcError::Invalid);
            }
            Request::QueryGuestClusterInformation
        }
        Operation::Freeze => Request::Freeze(decode_list(payload, mode)?),
        Operation::AutoRecover => Request::AutoRecover {
            list: decode_list(payload, mode)?,
            second_array: if size == AUTO_RECOVER_SIZE {
                payload[SECOND_ARRAY_OFFSET..].to_vec()
            } else {
                Vec::new()
            },
        },
    })
}

/// A decoded reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// No reply payload is read (freeze, auto recover).
    None,
    /// A short reply of [`SHORT_SIZE`] bytes: byte 0 and the u32 at `+8` (operations 2, 3, 4 and 6).
    Short {
        /// Byte 0 (whether it echoes the operation is not in the doc; not checked).
        first_byte: u8,
        /// u32 at `+8`.
        value: u32,
    },
    /// The cluster-information buffer (opaque).
    Cluster(Vec<u8>),
}

impl Reply {
    /// The status the host makes of a check-hot-backup reply: [`STATUS_HOT_BACKUP_REFUSED`] unless the value is below
    /// [`HOT_BACKUP_LIMIT`]. `None` for any other reply.
    #[must_use]
    pub const fn hot_backup_status(&self) -> Option<u32> {
        match self {
            Self::Short { value, .. } => Some(if *value < HOT_BACKUP_LIMIT {
                0
            } else {
                STATUS_HOT_BACKUP_REFUSED
            }),
            _ => None,
        }
    }
}

/// Decodes the reply payload of `op` at `negotiated`. Content is never checked beyond the size.
///
/// # Errors
/// [`IcError::Unsupported`] when the gate would not send `op`; [`IcError::Truncated`] for an empty payload where one is
/// read; [`IcError::SizeMismatch`] for a wrong length (a query reply may be shorter in lenient mode, never longer);
/// [`IcError::Invalid`] in strict mode for a payload where none is read.
pub fn decode_reply(
    op: Operation,
    negotiated: IcVersion,
    payload: &[u8],
    mode: Mode,
) -> Result<Reply, IcError> {
    if gate(op, negotiated) != Gate::Send {
        return Err(IcError::Unsupported);
    }
    let Some(size) = reply_size(op, negotiated) else {
        return if mode == Mode::Strict && !payload.is_empty() {
            Err(IcError::Invalid)
        } else {
            Ok(Reply::None)
        };
    };
    if payload.is_empty() {
        return Err(IcError::Truncated);
    }
    if op == Operation::QueryGuestClusterInformation {
        let ok = match mode {
            Mode::Strict => payload.len() == size,
            Mode::Lenient => payload.len() <= size,
        };
        return if ok {
            Ok(Reply::Cluster(payload.to_vec()))
        } else {
            Err(IcError::SizeMismatch)
        };
    }
    if payload.len() != size {
        return Err(IcError::SizeMismatch);
    }
    Ok(Reply::Short {
        first_byte: payload[0],
        value: u32_at(payload, 8),
    })
}

/// Builds the whole request packet: the IC header (type 5, request flags, the negotiated frame and message versions)
/// and the encoded payload.
///
/// # Errors
/// As [`encode_request`] and [`write_packet`].
pub fn request_packet(
    req: &Request,
    negotiated: &IcVersions,
    transaction_id: u8,
) -> Result<Vec<u8>, IcError> {
    let payload = encode_request(req, negotiated.message)?;
    // Every size is below 0x3400, so it fits a u16.
    let size = u16::try_from(payload.len()).map_err(|_| IcError::TooLong)?;
    let mut h = IcHeader::request(MESSAGE_TYPE, size, transaction_id);
    h.frame = negotiated.frame;
    h.message = negotiated.message;
    write_packet(&h, &payload)
}
