//! `--serial-stdin`: the host's standard input as the guest's COM1 receive line (`docs/console-attach-2026-12-20.md`).
//!
//! Plain logic over `std::io::Read` and a [`SerialSink`], so that nothing here needs a console or a partition:
//!
//! - [`EscapeFilter`] takes the bytes apart. `Ctrl-]` (0x1D) is the escape: `Ctrl-]` then `.` ends the run, `Ctrl-]`
//!   `Ctrl-]` sends one 0x1D, and `Ctrl-]` before any other byte sends both (the prefix is eaten only when it makes a command).
//! - [`pump`] reads until the input ends or the escape asks to quit, and hands the bytes to the sink in small pieces, holding
//!   back while the guest has much input it has not taken (for at most [`MAX_HOLD`] per piece, after which the bytes are sent
//!   anyway and the UART drops what does not fit, counting it).
//!
//! Nothing is translated: a terminal's Enter arrives as `\r` in raw mode and a pipe's bytes are what the pipe holds. Echo is
//! the guest's job.

use std::io::Read;
use std::time::{Duration, Instant};

/// The escape byte, `Ctrl-]`.
pub const ESCAPE: u8 = 0x1D;
/// After [`ESCAPE`]: end the run.
pub const QUIT: u8 = b'.';
/// What a console read of nothing stands for (see [`ZeroRead::CtrlZ`]).
const CTRL_Z: u8 = 0x1A;
/// Held back while the guest has more than this many bytes it has not taken.
pub const HIGH_WATER: usize = 2048;
/// The longest one piece is held back.
pub const MAX_HOLD: Duration = Duration::from_millis(250);
/// The largest piece handed to the sink at once.
pub const PIECE: usize = 256;
/// Console reads of nothing in a row after which the input is taken to be gone (so that a dead handle cannot spin).
const MAX_ZERO_READS: u32 = 64;

/// The escape sequence's state: whether the last byte was an [`ESCAPE`] not yet acted on.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EscapeFilter {
    escaped: bool,
}

impl EscapeFilter {
    /// Appends to `out` what `input` sends to the guest. Returns true when the quit sequence was seen: `out` then holds what
    /// came before it, and the rest of `input` is discarded.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
        for &byte in input {
            if std::mem::take(&mut self.escaped) {
                match byte {
                    QUIT => return true,
                    ESCAPE => out.push(ESCAPE),
                    other => out.extend_from_slice(&[ESCAPE, other]),
                }
            } else if byte == ESCAPE {
                self.escaped = true;
            } else {
                out.push(byte);
            }
        }
        false
    }

    /// At the end of the input: a lone escape still held is sent.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.escaped) {
            out.push(ESCAPE);
        }
    }
}

/// Where the guest's input goes.
pub trait SerialSink {
    /// Queues bytes for the guest; an empty slice only asks the other side to look again.
    fn push(&self, bytes: &[u8]);
    /// Bytes pushed that the guest has not taken yet.
    fn pending(&self) -> usize;
}

impl SerialSink for hypervkit_monitor::SerialInput {
    fn push(&self, bytes: &[u8]) {
        Self::push(self, bytes);
    }

    fn pending(&self) -> usize {
        Self::pending(self)
    }
}

/// What a read of zero bytes means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroRead {
    /// A pipe or a file: the input has ended.
    Eof,
    /// A console in raw mode: the standard library reads Ctrl-Z as an end of input (unconfirmed here: from the documented
    /// behaviour of its Windows console reads), so it is sent to the guest as 0x1A and reading goes on.
    CtrlZ,
}

/// Why [`pump`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum PumpEnd {
    /// The input ended. The guest goes on.
    Eof,
    /// The quit sequence.
    Quit,
    /// Reading failed; the text is the error's.
    Failed(String),
}

fn deliver(sink: &impl SerialSink, bytes: &[u8], wait: &mut impl FnMut()) {
    for piece in bytes.chunks(PIECE) {
        let held_from = Instant::now();
        while sink.pending() > HIGH_WATER && held_from.elapsed() < MAX_HOLD {
            sink.push(&[]);
            wait();
        }
        sink.push(piece);
    }
}

/// Reads `input` to its end, or to the quit sequence, and delivers to `sink`. `wait` is what one holding step does (a short
/// sleep in the program).
pub fn pump(
    mut input: impl Read,
    zero: ZeroRead,
    sink: &impl SerialSink,
    mut wait: impl FnMut(),
) -> PumpEnd {
    let mut filter = EscapeFilter::default();
    let mut buffer = [0u8; 1024];
    let mut out = Vec::with_capacity(buffer.len() + 1);
    let mut zeros = 0u32;
    loop {
        out.clear();
        let quit = match input.read(&mut buffer) {
            Ok(0) if zero == ZeroRead::CtrlZ && zeros < MAX_ZERO_READS => {
                zeros += 1;
                filter.feed(&[CTRL_Z], &mut out)
            }
            Ok(0) => {
                filter.finish(&mut out);
                deliver(sink, &out, &mut wait);
                return PumpEnd::Eof;
            }
            Ok(n) => {
                zeros = 0;
                filter.feed(&buffer[..n], &mut out)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return PumpEnd::Failed(e.to_string()),
        };
        deliver(sink, &out, &mut wait);
        if quit {
            return PumpEnd::Quit;
        }
    }
}

#[cfg(test)]
mod tests;
