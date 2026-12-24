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
    assert_eq!(shared.text(), "x\n[hypervkit: cap.]\n");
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

#[test]
fn terminal_control_applies_to_the_serial_stream_only_and_finish_puts_it_back() {
    let shared = Shared::default();
    let mut sink = TerminalFollow::new(shared.clone(), Arc::new(ManualClock::new()), true)
        .with_terminal_control(true);
    sink.chunk(Stream::Serial, b"ab\x08\x1b[3");
    sink.chunk(Stream::Serial, b"1mred\x1b]0;t\x07");
    sink.chunk(Stream::Console, b"\x1b[2J\n");
    sink.chunk(Stream::Serial, b"\x1b[?25l");
    sink.finish();
    assert_eq!(
        shared.text(),
        "ab\x08\x1b[31mred\n\x1b[0m[  0.000] hvc0: .[2J\n\x1b[?25l\x1b[?25h"
    );
}

#[test]
fn finish_writes_nothing_without_terminal_control() {
    let shared = Shared::default();
    let sink = TerminalFollow::new(shared.clone(), Arc::new(ManualClock::new()), false)
        .with_terminal_control(false);
    let handle = FollowHandle::new(sink);
    handle.finish();
    assert_eq!(shared.text(), "");
}
