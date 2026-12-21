//! Live console output: the serial port's (and the virtio console's) bytes handed to a [`ConsoleFollow`] sink while a run is
//! in progress, instead of only in the report after [`crate::Vm::run`] returns.
//!
//! The monitor owns a [`FollowPump`]. Once per pass of its loop (and once more when the processors have stopped) it shows
//! the pump what the devices hold; the pump forwards the bytes added since its last look, in order, each stream once.
//! Nothing here changes what the devices keep: [`crate::Uart16550::MAX_OUTPUT`] still caps the serial buffer and
//! `RunReport::serial_dropped` still counts what it refused. Bytes the cap refused are not followed either (the pump reads
//! the kept buffer); the sink is told once, with [`ConsoleFollow::note`], when that first happens.
//!
//! Guest bytes are untrusted. [`TerminalFollow`] is the sink for a terminal and passes only printable ASCII, `\n`, `\r`
//! and `\t` (see [`sanitise`]), so a guest cannot send the person's terminal an escape sequence. The one exception is asked for:
//! [`TerminalFollow::with_terminal_control`], for an interactive serial terminal, filters the serial stream through
//! [`terminal::TerminalFilter`], an allowlist of line editing, cursor, erase and colour controls.

use std::fmt::{self, Write as _};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::Clock;

pub mod terminal;
use terminal::TerminalFilter;

/// Which device a chunk of followed output came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// The 16550 serial port at `0x3f8`.
    Serial,
    /// The virtio console (`/dev/hvc0`).
    Console,
}

/// Where followed output goes. The monitor calls it from its own thread, in order, so a slow sink slows the guest.
pub trait ConsoleFollow: Send {
    /// New bytes from `stream`, exactly as the guest wrote them (unsanitised), never empty.
    fn chunk(&mut self, stream: Stream, bytes: &[u8]);

    /// A line from the host about the stream itself (a cap was reached), not guest data.
    fn note(&mut self, _text: &str) {}

    /// The run is over: put back whatever the stream left set.
    fn finish(&mut self) {}
}

/// A shareable sink for [`crate::VmConfig::follow`]: cloning shares the one sink.
#[derive(Clone)]
pub struct FollowHandle(Arc<Mutex<dyn ConsoleFollow>>);

impl FollowHandle {
    /// Wraps `sink`.
    pub fn new(sink: impl ConsoleFollow + 'static) -> Self {
        Self(Arc::new(Mutex::new(sink)))
    }

    /// Calls [`ConsoleFollow::finish`]; for the program, once the run has ended.
    pub fn finish(&self) {
        self.with(|s| s.finish());
    }

    fn with(&self, f: impl FnOnce(&mut dyn ConsoleFollow)) {
        // A sink that panicked earlier stays silent rather than taking the monitor down with it.
        if let Ok(mut sink) = self.0.lock() {
            f(&mut *sink);
        }
    }
}

impl fmt::Debug for FollowHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FollowHandle")
    }
}

/// What the monitor keeps: the sink and how much of each stream it has already been given.
#[derive(Debug)]
pub struct FollowPump {
    sink: FollowHandle,
    serial_seen: usize,
    console_seen: usize,
    cap_noted: bool,
}

impl FollowPump {
    /// A pump that has forwarded nothing yet.
    #[must_use]
    pub fn new(sink: FollowHandle) -> Self {
        Self {
            sink,
            serial_seen: 0,
            console_seen: 0,
            cap_noted: false,
        }
    }

    /// Forwards what `serial` and `console` hold beyond what was forwarded before. Both are the devices' whole buffers
    /// (append-only); `serial_dropped` is the count of bytes the serial buffer refused for being full.
    pub fn pump(&mut self, serial: &[u8], serial_dropped: u64, console: &[u8]) {
        if let Some(new) = serial.get(self.serial_seen..).filter(|n| !n.is_empty()) {
            self.sink.with(|s| s.chunk(Stream::Serial, new));
            self.serial_seen = serial.len();
        }
        if let Some(new) = console.get(self.console_seen..).filter(|n| !n.is_empty()) {
            self.sink.with(|s| s.chunk(Stream::Console, new));
            self.console_seen = console.len();
        }
        if serial_dropped > 0 && !self.cap_noted {
            self.cap_noted = true;
            self.sink.with(|s| {
                s.note("serial output passed its cap; later bytes are counted but no longer shown");
            });
        }
    }
}

/// Replaces every byte a terminal could act on. Printable ASCII (`0x20..=0x7e`), `\n`, `\r` and `\t` pass; every other
/// byte (the other C0 controls including ESC `0x1b` and NUL, DEL `0x7f`, the C1 range and everything from `0x80` up,
/// which is also where a UTF-8 or 8-bit CSI would hide) becomes `.`. The output is as long as the input.
#[must_use]
pub fn sanitise(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|&b| sanitise_byte(b)).collect()
}

/// [`sanitise`] for one byte.
#[must_use]
pub fn sanitise_byte(byte: u8) -> u8 {
    match byte {
        b'\n' | b'\r' | b'\t' | 0x20..=0x7e => byte,
        _ => b'.',
    }
}

/// A [`ConsoleFollow`] that writes sanitised text to a writer (the person's terminal), flushing after each chunk.
///
/// A line start is after `\n`. With `timestamps`, each line begins `[  1.234] `, the seconds since this sink was made by
/// the injected clock. Console lines additionally begin `hvc0: `, so that the two streams can be told apart; a line of one
/// stream still open when the other speaks is ended with a newline first. Write errors are ignored (a closed pipe must not
/// stop the guest).
pub struct TerminalFollow<W: Write + Send> {
    out: W,
    clock: Arc<dyn Clock>,
    origin: Duration,
    timestamps: bool,
    /// The stream whose line is open (no `\n` yet), if any.
    open: Option<Stream>,
    /// Set when the serial stream is an interactive terminal's.
    terminal: Option<TerminalFilter>,
}

impl<W: Write + Send> TerminalFollow<W> {
    /// A sink writing to `out`. `clock` is read once now (the origin of the timestamps) and then once per line.
    pub fn new(out: W, clock: Arc<dyn Clock>, timestamps: bool) -> Self {
        let origin = clock.now();
        Self {
            out,
            clock,
            origin,
            timestamps,
            open: None,
            terminal: None,
        }
    }

    /// With `on`, the serial stream keeps the controls of [`TerminalFilter`] and gets no timestamps; the console stream is
    /// filtered as before. Only for a person's interactive terminal.
    #[must_use]
    pub fn with_terminal_control(mut self, on: bool) -> Self {
        self.terminal = on.then(TerminalFilter::default);
        self
    }

    /// The writer, for a test to read back.
    pub fn into_inner(self) -> W {
        self.out
    }

    fn prefix(&self, stream: Stream) -> String {
        let mut text = String::new();
        if self.timestamps {
            let t = self.clock.now().saturating_sub(self.origin);
            let _ = write!(text, "[{:>3}.{:03}] ", t.as_secs(), t.subsec_millis());
        }
        if stream == Stream::Console {
            text.push_str("hvc0: ");
        }
        text
    }
}

impl<W: Write + Send> ConsoleFollow for TerminalFollow<W> {
    fn chunk(&mut self, stream: Stream, bytes: &[u8]) {
        let mut buf: Vec<u8> = Vec::with_capacity(bytes.len() + 32);
        if self.open.is_some_and(|open| open != stream) {
            buf.push(b'\n');
            self.open = None;
        }
        if let Some(filter) = &mut self.terminal {
            if stream == Stream::Serial {
                let start = buf.len();
                filter.feed(bytes, &mut buf);
                if let Some(&last) = buf[start..].last() {
                    self.open = (last != b'\n').then_some(stream);
                }
                let _ = self.out.write_all(&buf);
                let _ = self.out.flush();
                return;
            }
            filter.plain(&mut buf);
        }
        for &byte in bytes {
            if self.open.is_none() {
                buf.extend_from_slice(self.prefix(stream).as_bytes());
                self.open = Some(stream);
            }
            buf.push(sanitise_byte(byte));
            if byte == b'\n' {
                self.open = None;
            }
        }
        let _ = self.out.write_all(&buf);
        let _ = self.out.flush();
    }

    fn note(&mut self, text: &str) {
        if let Some(filter) = &mut self.terminal {
            let mut plain = Vec::new();
            filter.plain(&mut plain);
            let _ = self.out.write_all(&plain);
        }
        let lead = if self.open.take().is_some() { "\n" } else { "" };
        let _ = writeln!(self.out, "{lead}[hvworker: {}]", sanitise_text(text));
        let _ = self.out.flush();
    }

    fn finish(&mut self) {
        if let Some(filter) = &mut self.terminal {
            let mut reset = Vec::new();
            filter.reset(&mut reset);
            let _ = self.out.write_all(&reset);
            let _ = self.out.flush();
        }
    }
}

fn sanitise_text(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
