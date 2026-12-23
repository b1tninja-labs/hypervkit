//! Splits a byte stream into lines, however the stream is cut, holding at most [`MAX_LINE`] bytes.

use std::fmt;

use crate::ndjson::limits::MAX_LINE;

/// A line that cannot be returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The line is longer than [`MAX_LINE`]. The rest of it is discarded and reading resumes after its `\n`.
    TooLong,
    /// The stream ended inside a line.
    Truncated,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "line longer than {MAX_LINE} bytes"),
            Self::Truncated => f.write_str("stream ended inside a line"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Reassembles lines. It keeps no queue of finished lines: each call takes at most one from the caller's bytes.
#[derive(Debug, Default)]
pub struct LineReader {
    partial: Vec<u8>,
    discarding: bool,
}

impl LineReader {
    /// An empty reader.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume bytes from the front of `input` up to the end of one line. Returns `None` when `input` is used up
    /// without completing one. An overlong line is reported once, as soon as it passes the bound.
    pub fn next_line(&mut self, input: &mut &[u8]) -> Option<Result<Vec<u8>, FrameError>> {
        loop {
            let newline = input.iter().position(|&b| b == b'\n');
            let taken = newline.unwrap_or(input.len());
            let head = &input[..taken];
            *input = &input[newline.map_or(taken, |at| at + 1)..];
            if self.discarding {
                newline?;
                self.discarding = false;
                continue;
            }
            if self.partial.len() + head.len() > MAX_LINE {
                self.partial = Vec::new();
                self.discarding = newline.is_none();
                return Some(Err(FrameError::TooLong));
            }
            self.partial.extend_from_slice(head);
            newline?;
            return Some(Ok(std::mem::take(&mut self.partial)));
        }
    }

    /// The stream has ended.
    ///
    /// # Errors
    /// [`FrameError::Truncated`] when bytes of an unfinished line were held; they are dropped.
    pub fn finish(&mut self) -> Result<(), FrameError> {
        let partial = std::mem::take(&mut self.partial);
        self.discarding = false;
        if partial.is_empty() {
            Ok(())
        } else {
            Err(FrameError::Truncated)
        }
    }
}
