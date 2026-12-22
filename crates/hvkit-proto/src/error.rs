//! Errors of the message layer, and the error codes a reply carries.

use std::fmt;

use crate::frame::FrameError;
use crate::json::JsonError;
use crate::limits::MAX_ECHO;

/// Error codes, with hyperward's numbers (`OpCatalog`'s `ErrorCode`, read 2026-12-21 from `docs/policy.md` by another
/// session; `Internal` 99 is not adopted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// 0, success. Never carried by an error reply.
    Ok,
    /// 1.
    InvalidArgument,
    /// 2.
    NotFound,
    /// 3.
    PolicyDenied,
    /// 4.
    AccessDenied,
    /// 5.
    BackendFailure,
    /// 6.
    NotImplemented,
    /// 7.
    Timeout,
    /// 8.
    Disconnected,
    /// 9.
    InvalidState,
    /// 10.
    AlreadyExists,
    /// 11.
    ApprovalRequired,
}

impl ErrorCode {
    /// Every code, in numeric order.
    pub const ALL: [ErrorCode; 12] = [
        Self::Ok,
        Self::InvalidArgument,
        Self::NotFound,
        Self::PolicyDenied,
        Self::AccessDenied,
        Self::BackendFailure,
        Self::NotImplemented,
        Self::Timeout,
        Self::Disconnected,
        Self::InvalidState,
        Self::AlreadyExists,
        Self::ApprovalRequired,
    ];

    /// The number on the wire.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::InvalidArgument => 1,
            Self::NotFound => 2,
            Self::PolicyDenied => 3,
            Self::AccessDenied => 4,
            Self::BackendFailure => 5,
            Self::NotImplemented => 6,
            Self::Timeout => 7,
            Self::Disconnected => 8,
            Self::InvalidState => 9,
            Self::AlreadyExists => 10,
            Self::ApprovalRequired => 11,
        }
    }

    /// The code numbered `n`.
    #[must_use]
    pub fn from_number(n: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|c| u64::from(c.number()) == n)
    }

    /// The name used in the P2 reply text (`INVALID_STATE` and so on).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::NotFound => "NOT_FOUND",
            Self::PolicyDenied => "POLICY_DENIED",
            Self::AccessDenied => "ACCESS_DENIED",
            Self::BackendFailure => "BACKEND_FAILURE",
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::Timeout => "TIMEOUT",
            Self::Disconnected => "DISCONNECTED",
            Self::InvalidState => "INVALID_STATE",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::ApprovalRequired => "APPROVAL_REQUIRED",
        }
    }

    /// The code with this name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// Cut a name copied from a received text to [`MAX_ECHO`] characters, so an error never repeats an unbounded string.
#[must_use]
pub fn echo(s: &str) -> String {
    s.chars().take(MAX_ECHO).collect()
}

/// Why a message, a request or a handshake was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// The text is not acceptable JSON.
    Json(JsonError),
    /// The framing is broken.
    Frame(FrameError),
    /// A value that must be an object is not.
    NotObject,
    /// A required member is absent.
    Missing(&'static str),
    /// A member the message does not define. The name is cut to [`MAX_ECHO`] characters.
    UnknownMember(String),
    /// A member of the wrong JSON type. The name is the schema's.
    WrongType(String),
    /// A member of the right type outside its bounds or its set of values.
    OutOfRange(String),
    /// The `op` names no operation. The name is cut to [`MAX_ECHO`] characters.
    UnknownOp(String),
    /// More than one of `op`, `event` and `ok` is present, or none.
    UnknownKind,
    /// A frame arrived on a channel that may not carry it.
    WrongChannel,
    /// The peer offers or chose a protocol version this build does not speak.
    WrongVersion(u64),
    /// The token is wrong or malformed.
    BadToken,
    /// The first message of the session was not the one the handshake needs, or came twice.
    OutOfOrder,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "{e}"),
            Self::Frame(e) => write!(f, "{e}"),
            Self::NotObject => f.write_str("not an object"),
            Self::Missing(m) => write!(f, "missing member `{m}`"),
            Self::UnknownMember(m) => write!(f, "unknown member `{m}`"),
            Self::WrongType(m) => write!(f, "member `{m}` has the wrong type"),
            Self::OutOfRange(m) => write!(f, "member `{m}` is out of range"),
            Self::UnknownOp(m) => write!(f, "unknown operation `{m}`"),
            Self::UnknownKind => f.write_str("not exactly one of op, event and ok"),
            Self::WrongChannel => f.write_str("message on the wrong channel"),
            Self::WrongVersion(n) => write!(f, "protocol version {n} is not spoken here"),
            Self::BadToken => f.write_str("bad token"),
            Self::OutOfOrder => f.write_str("message out of order"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<JsonError> for ProtoError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

impl From<FrameError> for ProtoError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl ProtoError {
    /// The code a reply to the offending request carries.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::BadToken => ErrorCode::PolicyDenied,
            Self::UnknownOp(_) => ErrorCode::NotFound,
            Self::OutOfOrder => ErrorCode::InvalidState,
            _ => ErrorCode::InvalidArgument,
        }
    }
}
