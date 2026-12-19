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
//! and `\t` (see [`sanitise`]), so a guest cannot send the person's terminal an escape sequence.

use std::fmt::{self, Write as _};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::Clock;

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
}

/// A shareable sink for [`crate::VmConfig::follow`]: cloning shares the one sink.
#[derive(Clone)]
pub struct FollowHandle(Arc<Mutex<dyn ConsoleFollow>>);

impl FollowHandle {
    /// Wraps `sink`.
    pub fn new(sink: impl ConsoleFollow + 'static) -> Self {
        Self(Arc::new(Mutex::new(sink)))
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
        }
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
        let lead = if self.open.take().is_some() { "\n" } else { "" };
        let _ = writeln!(self.out, "{lead}[hvworker: {}]", sanitise_text(text));
        let _ = self.out.flush();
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
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    /// A writer the test can read while the sink owns it.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Records chunks, to see what the pump forwards.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Chunks>>, Arc<Mutex<Vec<String>>>);

    type Chunks = Vec<(Stream, Vec<u8>)>;

    impl ConsoleFollow for Capture {
        fn chunk(&mut self, stream: Stream, bytes: &[u8]) {
            self.0.lock().unwrap().push((stream, bytes.to_vec()));
        }
        fn note(&mut self, text: &str) {
            self.1.lock().unwrap().push(text.to_owned());
        }
    }

    #[test]
    fn the_sanitiser_keeps_exactly_the_safe_bytes_for_every_byte_value() {
        for value in 0..=255u8 {
            let out = sanitise_byte(value);
            let safe = matches!(value, b'\n' | b'\r' | b'\t' | 0x20..=0x7e);
            if safe {
                assert_eq!(out, value, "{value:#04x}");
            } else {
                assert_eq!(out, b'.', "{value:#04x}");
            }
            // Nothing a terminal acts on survives: no control byte but the three, nothing from 0x7f up.
            assert!(
                out == b'\n' || out == b'\r' || out == b'\t' || (0x20..=0x7e).contains(&out),
                "{value:#04x}"
            );
        }
        let all: Vec<u8> = (0..=255).collect();
        let out = sanitise(&all);
        assert_eq!(out.len(), 256);
        assert!(!out.contains(&0x1b) && !out.contains(&0x7f) && !out.contains(&0x9b));
    }

    #[test]
    fn an_escape_sequence_reaches_the_terminal_as_plain_text() {
        let clock = Arc::new(ManualClock::new());
        let shared = Shared::default();
        let mut sink = TerminalFollow::new(shared.clone(), clock, false);
        sink.chunk(
            Stream::Serial,
            b"a\x1b[2J\x1b]0;x\x07b\x9b31m\xe2\x82\xac\n",
        );
        let text = shared.text();
        assert!(!text.contains('\x1b') && !text.contains('\x07'));
        assert_eq!(text, "a.[2J.]0;x.b.31m...\n");
    }

    #[test]
    fn each_line_is_stamped_with_the_injected_clocks_elapsed_time() {
        let clock = Arc::new(ManualClock::new());
        clock.advance(Duration::from_secs(100)); // the origin is when the sink is made, not clock zero
        let shared = Shared::default();
        let mut sink = TerminalFollow::new(shared.clone(), clock.clone(), true);
        clock.advance(Duration::from_millis(1234));
        sink.chunk(Stream::Serial, b"first\nsec");
        clock.advance(Duration::from_millis(2000));
        sink.chunk(Stream::Serial, b"ond\r\n\nthird");
        // A partial line is stamped when it opens, not when it ends; an empty line is stamped too.
        assert_eq!(
            shared.text(),
            "[  1.234] first\n[  1.234] second\r\n[  3.234] \n[  3.234] third"
        );
    }

    #[test]
    fn without_timestamps_the_text_is_unchanged() {
        let shared = Shared::default();
        let mut sink = TerminalFollow::new(shared.clone(), Arc::new(ManualClock::new()), false);
        sink.chunk(Stream::Serial, b"one\ntwo\n");
        assert_eq!(shared.text(), "one\ntwo\n");
    }

    #[test]
    fn the_two_streams_do_not_share_a_line() {
        let shared = Shared::default();
        let mut sink = TerminalFollow::new(shared.clone(), Arc::new(ManualClock::new()), false);
        sink.chunk(Stream::Serial, b"boot");
        sink.chunk(Stream::Console, b"hello\n");
        sink.chunk(Stream::Serial, b"done\n");
        assert_eq!(shared.text(), "boot\nhvc0: hello\ndone\n");
    }

    #[test]
    fn a_note_ends_an_open_line_and_is_sanitised() {
        let shared = Shared::default();
        let mut sink = TerminalFollow::new(shared.clone(), Arc::new(ManualClock::new()), false);
        sink.chunk(Stream::Serial, b"x");
        sink.note("cap\x1b");
        assert_eq!(shared.text(), "x\n[hvworker: cap.]\n");
    }

    #[test]
    fn the_pump_forwards_new_bytes_in_order_across_a_chunk_boundary() {
        let capture = Capture::default();
        let mut pump = FollowPump::new(FollowHandle::new(capture.clone()));
        pump.pump(b"", 0, b"");
        pump.pump(b"abc", 0, b"");
        pump.pump(b"abc", 0, b""); // nothing new, nothing sent
        pump.pump(b"abcdef", 0, b"hv");
        pump.pump(b"abcdef", 0, b"hvc");
        assert_eq!(
            *capture.0.lock().unwrap(),
            [
                (Stream::Serial, b"abc".to_vec()),
                (Stream::Serial, b"def".to_vec()),
                (Stream::Console, b"hv".to_vec()),
                (Stream::Console, b"c".to_vec()),
            ]
        );
        assert!(capture.1.lock().unwrap().is_empty());
    }

    #[test]
    fn a_line_split_across_pumps_is_stamped_once() {
        let clock = Arc::new(ManualClock::new());
        let shared = Shared::default();
        let sink = TerminalFollow::new(shared.clone(), clock.clone(), true);
        let mut pump = FollowPump::new(FollowHandle::new(sink));
        pump.pump(b"Linux ver", 0, b"");
        clock.advance(Duration::from_secs(5));
        pump.pump(b"Linux version 6\n", 0, b"");
        assert_eq!(shared.text(), "[  0.000] Linux version 6\n");
    }

    #[test]
    fn the_cap_is_noted_once_and_the_pump_never_reads_past_what_was_kept() {
        let capture = Capture::default();
        let mut pump = FollowPump::new(FollowHandle::new(capture.clone()));
        pump.pump(b"kept", 0, b"");
        pump.pump(b"kept", 10, b"");
        pump.pump(b"kept", 20, b"");
        assert_eq!(capture.0.lock().unwrap().len(), 1);
        assert_eq!(capture.1.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_uart_cap_and_counters_are_unchanged_by_following() {
        // The pump only reads: the device keeps its first MAX_OUTPUT bytes and counts the rest as before.
        let mut uart = crate::Uart16550::new();
        let capture = Capture::default();
        let mut pump = FollowPump::new(FollowHandle::new(capture.clone()));
        for i in 0..crate::Uart16550::MAX_OUTPUT + 10 {
            uart.write(0, u8::try_from(i % 251).unwrap());
            if i % 100_000 == 0 {
                pump.pump(uart.output(), uart.dropped(), b"");
            }
        }
        pump.pump(uart.output(), uart.dropped(), b"");
        assert_eq!(uart.output().len(), crate::Uart16550::MAX_OUTPUT);
        assert_eq!(uart.dropped(), 10);
        let followed: usize = capture.0.lock().unwrap().iter().map(|(_, c)| c.len()).sum();
        assert_eq!(followed, crate::Uart16550::MAX_OUTPUT);
        assert_eq!(capture.1.lock().unwrap().len(), 1);
    }
}
