//! The P2 frame codec: channels multiplexed over the one pipe pair between the supervisor and a worker.
//!
//! ```text
//! u32 length (little-endian, counts everything after itself: 1 + payload)  |  u8 channel  |  payload
//! ```
//!
//! The payload is at most [`MAX_PAYLOAD`] bytes (the control-line cap, 64 KiB). The length convention (little-endian,
//! the field counts the bytes after itself) is that of `hypervkit_guestlink::frame` (P3); the rest differs on purpose:
//! P2 has one channel byte and no type byte, because the channel says what the payload is
//! (`hvworker/docs/hypervkit-design.md` section 5.2). A frame of the other layout is not accepted by this reader.
//!
//! Every violation is fatal: after an error a [`FrameReader`] stays failed and returns the same error, because a peer
//! that breaks the framing has lost its place in the stream and the pipe is to be closed.

use std::fmt;

use crate::limits::MAX_LINE;

/// Bytes before the payload: length and channel.
pub const HEADER_LEN: usize = 5;
/// The largest payload either side accepts.
pub const MAX_PAYLOAD: usize = MAX_LINE;
/// Most bytes a [`FrameReader`] holds that have not yet been returned as frames: two maximum frames.
pub const MAX_BUFFERED: usize = 2 * (HEADER_LEN + MAX_PAYLOAD);

/// A channel of the P2 pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Channel {
    /// One UTF-8 JSON object per frame: requests, replies and events.
    Control = 0,
    /// Console bytes, worker to supervisor.
    ConsoleOut = 1,
    /// Console bytes, supervisor to worker.
    ConsoleIn = 2,
    /// Reserved: display. Nothing feeds it yet.
    Display = 3,
    /// Reserved: input. Nothing feeds it yet.
    Input = 4,
    /// The guest-agent carrier (design question Q7, default: a channel).
    Guest = 5,
}

impl Channel {
    /// Every channel, in numeric order.
    pub const ALL: [Channel; 6] = [
        Channel::Control,
        Channel::ConsoleOut,
        Channel::ConsoleIn,
        Channel::Display,
        Channel::Input,
        Channel::Guest,
    ];

    /// The channel numbered `n`, if there is one.
    #[must_use]
    pub fn from_u8(n: u8) -> Option<Self> {
        Self::ALL.get(usize::from(n)).copied()
    }

    /// The channel's number on the wire.
    #[must_use]
    pub fn number(self) -> u8 {
        self as u8
    }
}

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The channel.
    pub channel: Channel,
    /// The payload.
    pub payload: Vec<u8>,
}

/// A frame that cannot be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The payload is larger than [`MAX_PAYLOAD`].
    TooLarge(usize),
    /// The length field is 0 (no room for the channel byte) or implies a payload above [`MAX_PAYLOAD`].
    BadLength(u32),
    /// The channel byte names no channel.
    UnknownChannel(u8),
    /// A push would leave more than [`MAX_BUFFERED`] bytes held; the value is the size it would have had.
    BufferFull(usize),
    /// The stream ended inside a frame.
    Truncated,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "payload of {n} bytes exceeds {MAX_PAYLOAD}"),
            Self::BadLength(n) => write!(f, "bad frame length {n}"),
            Self::UnknownChannel(n) => write!(f, "unknown channel {n}"),
            Self::BufferFull(n) => write!(f, "{n} buffered bytes exceed {MAX_BUFFERED}"),
            Self::Truncated => f.write_str("stream ended inside a frame"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Encode a frame.
///
/// # Errors
/// [`FrameError::TooLarge`] when `payload` is longer than [`MAX_PAYLOAD`].
pub fn encode(channel: Channel, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let length =
        u32::try_from(1 + payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&length.to_le_bytes());
    out.push(channel.number());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reassembles frames from a byte stream, however it is cut. Holds at most [`MAX_BUFFERED`] bytes that have not been
/// returned as frames. A bad length or an unknown channel is reported as soon as those bytes have arrived, without
/// waiting for the payload.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    /// Start of the unread bytes in `buf`.
    off: usize,
    failed: Option<FrameError>,
}

impl FrameReader {
    /// An empty reader.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held that do not yet make a frame.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len() - self.off
    }

    fn fail(&mut self, e: FrameError) -> FrameError {
        self.failed = Some(e);
        self.buf = Vec::new();
        self.off = 0;
        e
    }

    /// Add bytes from the stream.
    ///
    /// # Errors
    /// [`FrameError::BufferFull`] when [`Self::pending`] plus `bytes` would exceed [`MAX_BUFFERED`] (exactly
    /// `MAX_BUFFERED` is accepted); the reader is then failed and the error repeats on every later call.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let total = self.pending().saturating_add(bytes.len());
        if total > MAX_BUFFERED {
            return Err(self.fail(FrameError::BufferFull(total)));
        }
        if self.off > 0 {
            self.buf.drain(..self.off);
            self.off = 0;
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The next whole frame, `Ok(None)` when more bytes are needed.
    ///
    /// # Errors
    /// [`FrameError::BadLength`] or [`FrameError::UnknownChannel`] for a header that breaks the rules, or the error
    /// a push failed with. The error repeats on every later call and the buffer is dropped.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let b = &self.buf[self.off..];
        if b.len() < 4 {
            return Ok(None);
        }
        let length = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let payload_len = match usize::try_from(length) {
            Ok(l) if l >= 1 && l - 1 <= MAX_PAYLOAD => l - 1,
            _ => return Err(self.fail(FrameError::BadLength(length))),
        };
        let Some(&number) = b.get(4) else {
            return Ok(None);
        };
        let Some(channel) = Channel::from_u8(number) else {
            return Err(self.fail(FrameError::UnknownChannel(number)));
        };
        let total = HEADER_LEN + payload_len;
        if b.len() < total {
            return Ok(None);
        }
        let payload = b[HEADER_LEN..total].to_vec();
        self.off += total;
        if self.off == self.buf.len() {
            self.buf.clear();
            self.off = 0;
        }
        Ok(Some(Frame { channel, payload }))
    }

    /// The stream has ended.
    ///
    /// # Errors
    /// [`FrameError::Truncated`] when bytes of an unfinished frame were held (they are dropped), or the error the
    /// reader had already failed with.
    pub fn finish(&mut self) -> Result<(), FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let pending = self.pending();
        self.buf = Vec::new();
        self.off = 0;
        if pending == 0 {
            Ok(())
        } else {
            Err(FrameError::Truncated)
        }
    }
}
