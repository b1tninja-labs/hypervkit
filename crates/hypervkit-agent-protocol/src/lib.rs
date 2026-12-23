//! hyperward's guest frame protocol, read from `src/HyperWard.Guest/Protocol.cs` (read-only, 2026-12-19): the byte
//! layout the guest agents and `GuestClient` speak over any stream.
//!
//! A frame is little-endian `u32 length | u8 type | u32 channel | payload`, where `length` counts everything after
//! itself (`5 + payload.len()`), so a frame is `9 + payload.len()` bytes. A payload is at most [`MAX_PAYLOAD`] bytes
//! (1 MiB). Control payloads are UTF-8 JSON, data payloads raw bytes. Guest output is untrusted data.
//!
//! This crate only frames bytes. It is the stream above the link, not part of the Hyper-V socket layer, and it
//! knows nothing about what a type means beyond the constants below. `no_std`; the host's end of the link is
//! `hypervkit-guestlink`.

#![no_std]

#[cfg_attr(test, macro_use)]
extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Bytes before the payload: length, type, channel.
pub const HEADER_LEN: usize = 9;
/// The largest payload either side accepts.
pub const MAX_PAYLOAD: usize = 1 << 20;
/// Most bytes a [`FrameReader`] holds that have not yet been returned as frames: two maximum frames, so a caller
/// that drains after each read of at most one maximum frame never reaches it (the host's choice).
pub const MAX_BUFFERED: usize = 2 * (HEADER_LEN + MAX_PAYLOAD);

/// Agent to host, channel 0, on connect: Hello (JSON).
pub const TYPE_HELLO: u8 = 0x01;
/// Host to agent: Start (JSON).
pub const TYPE_START: u8 = 0x10;
/// Agent to host: Started (JSON).
pub const TYPE_STARTED: u8 = 0x11;
/// Host to agent: stdin bytes; an empty payload closes stdin.
pub const TYPE_STDIN: u8 = 0x12;
/// Agent to host: stdout bytes.
pub const TYPE_STDOUT: u8 = 0x13;
/// Agent to host: stderr bytes.
pub const TYPE_STDERR: u8 = 0x14;
/// Agent to host: Exit (JSON), after all output.
pub const TYPE_EXIT: u8 = 0x15;
/// Host to agent: terminal resize.
pub const TYPE_RESIZE: u8 = 0x16;
/// Host to agent: terminate the process.
pub const TYPE_KILL: u8 = 0x17;
/// Agent to host: Error (JSON).
pub const TYPE_ERROR: u8 = 0x1F;

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The type byte.
    pub kind: u8,
    /// The channel (one process, numbered by the host).
    pub channel: u32,
    /// The payload.
    pub payload: Vec<u8>,
}

/// A frame that cannot be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The payload is larger than [`MAX_PAYLOAD`].
    TooLarge(usize),
    /// The length field is below 5 or implies a payload above [`MAX_PAYLOAD`].
    BadLength(u32),
    /// A push would leave more than [`MAX_BUFFERED`] bytes held; the carried value is the size it would have had.
    BufferFull(usize),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "payload of {n} bytes exceeds {MAX_PAYLOAD}"),
            Self::BadLength(n) => write!(f, "bad frame length {n}"),
            Self::BufferFull(n) => write!(f, "{n} buffered bytes exceed {MAX_BUFFERED}"),
        }
    }
}

impl core::error::Error for FrameError {}

/// Encode a frame.
///
/// # Errors
/// [`FrameError::TooLarge`] when `payload` is longer than [`MAX_PAYLOAD`].
pub fn encode(kind: u8, channel: u32, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let length =
        u32::try_from(5 + payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&length.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&channel.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reassembles frames from a byte stream, however it is cut. Holds at most [`MAX_BUFFERED`] bytes that have not
/// been returned as frames; a push past that fails. After an error it stays failed. Reading advances an offset and
/// the consumed prefix is dropped once per push, so draining many small frames is linear.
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

    /// Add bytes from the stream.
    ///
    /// # Errors
    /// [`FrameError::BufferFull`] when [`Self::pending`] plus `bytes` would exceed [`MAX_BUFFERED`] (exactly
    /// `MAX_BUFFERED` is accepted); the reader is then failed, the buffer dropped, and the error repeats on every
    /// later call. After an earlier failure the error is returned again and nothing is added.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let total = self.pending().saturating_add(bytes.len());
        if total > MAX_BUFFERED {
            let e = FrameError::BufferFull(total);
            self.failed = Some(e);
            self.buf = Vec::new();
            self.off = 0;
            return Err(e);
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
    /// [`FrameError::BadLength`] when the length field is below 5 or implies more than [`MAX_PAYLOAD`] bytes of
    /// payload, or the [`FrameError::BufferFull`] a push failed with; the error repeats on every later call and the
    /// buffer is dropped.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let b = &self.buf[self.off..];
        if b.len() < HEADER_LEN {
            return Ok(None);
        }
        let length = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let payload_len = match usize::try_from(length) {
            Ok(l) if l >= 5 && l - 5 <= MAX_PAYLOAD => l - 5,
            _ => {
                let e = FrameError::BadLength(length);
                self.failed = Some(e);
                self.buf = Vec::new();
                self.off = 0;
                return Err(e);
            }
        };
        let total = HEADER_LEN + payload_len;
        if b.len() < total {
            return Ok(None);
        }
        let kind = b[4];
        let channel = u32::from_le_bytes([b[5], b[6], b[7], b[8]]);
        let payload = b[HEADER_LEN..total].to_vec();
        self.off += total;
        if self.off == self.buf.len() {
            self.buf.clear();
            self.off = 0;
        }
        Ok(Some(Frame {
            kind,
            channel,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests;
