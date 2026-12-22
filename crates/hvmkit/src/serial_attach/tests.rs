use super::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

fn filtered(parts: &[&[u8]]) -> (Vec<u8>, bool) {
    let mut filter = EscapeFilter::default();
    let mut out = Vec::new();
    for part in parts {
        if filter.feed(part, &mut out) {
            return (out, true);
        }
    }
    filter.finish(&mut out);
    (out, false)
}

#[test]
fn ordinary_bytes_pass_unchanged_including_control_bytes_and_high_bytes() {
    let all: Vec<u8> = (0..=255u8).filter(|&b| b != ESCAPE).collect();
    assert_eq!(filtered(&[&all]), (all.clone(), false));
}

#[test]
fn escape_then_dot_quits_keeping_what_came_before_and_dropping_the_rest() {
    assert_eq!(filtered(&[b"ls\r\x1d.more"]), (b"ls\r".to_vec(), true));
}

#[test]
fn the_quit_sequence_is_seen_across_two_reads() {
    assert_eq!(filtered(&[b"a\x1d", b".b"]), (b"a".to_vec(), true));
}

#[test]
fn escape_twice_sends_one_escape_and_does_not_quit() {
    assert_eq!(filtered(&[b"\x1d\x1d."]), (vec![ESCAPE, b'.'], false));
}

#[test]
fn escape_before_anything_else_sends_both() {
    assert_eq!(filtered(&[b"\x1dq"]), (vec![ESCAPE, b'q'], false));
}

#[test]
fn a_lone_escape_at_the_end_is_sent() {
    assert_eq!(filtered(&[b"x\x1d"]), (vec![b'x', ESCAPE], false));
}

#[test]
fn a_dot_alone_is_just_a_dot() {
    assert_eq!(filtered(&[b"a.b"]), (b"a.b".to_vec(), false));
}

/// Keeps what was pushed; `pending` is scripted and then stays at its last value.
#[derive(Default)]
struct Sink {
    got: RefCell<Vec<u8>>,
    pieces: RefCell<Vec<usize>>,
    wakes: Cell<usize>,
    pending: RefCell<VecDeque<usize>>,
    last: Cell<usize>,
}

impl SerialSink for Sink {
    fn push(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.wakes.set(self.wakes.get() + 1);
        } else {
            self.got.borrow_mut().extend_from_slice(bytes);
            self.pieces.borrow_mut().push(bytes.len());
        }
    }

    fn pending(&self) -> usize {
        if let Some(n) = self.pending.borrow_mut().pop_front() {
            self.last.set(n);
        }
        self.last.get()
    }
}

/// A reader that returns the scripted reads, then ends.
struct Script(VecDeque<std::io::Result<Vec<u8>>>);

impl Script {
    fn new(reads: impl IntoIterator<Item = std::io::Result<Vec<u8>>>) -> Self {
        Self(reads.into_iter().collect())
    }
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.pop_front() {
            None => Ok(0),
            Some(Err(e)) => Err(e),
            Some(Ok(bytes)) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
        }
    }
}

#[test]
fn a_pipe_delivers_its_bytes_in_order_and_its_end_is_eof() {
    let sink = Sink::default();
    let data: Vec<u8> = (0..700u32)
        .map(|n| b'a' + u8::try_from(n % 26).unwrap())
        .collect();
    let end = pump(
        std::io::Cursor::new(data.clone()),
        ZeroRead::Eof,
        &sink,
        || {},
    );
    assert_eq!(end, PumpEnd::Eof);
    assert_eq!(*sink.got.borrow(), data);
    assert!(
        sink.pieces.borrow().iter().all(|&n| n <= PIECE),
        "{:?}",
        sink.pieces
    );
}

#[test]
fn the_quit_sequence_ends_the_pump_and_nothing_after_it_is_read() {
    let sink = Sink::default();
    let script = Script::new([Ok(b"hi\x1d.".to_vec()), Ok(b"never".to_vec())]);
    assert_eq!(pump(script, ZeroRead::Eof, &sink, || {}), PumpEnd::Quit);
    assert_eq!(*sink.got.borrow(), b"hi");
}

#[test]
fn a_console_read_of_nothing_is_ctrl_z_and_reading_goes_on() {
    let sink = Sink::default();
    let script = Script::new([Ok(vec![]), Ok(b"a".to_vec()), Ok(b"\x1d.".to_vec())]);
    assert_eq!(pump(script, ZeroRead::CtrlZ, &sink, || {}), PumpEnd::Quit);
    assert_eq!(*sink.got.borrow(), [0x1A, b'a']);
}

#[test]
fn a_console_that_only_reads_nothing_is_given_up_after_a_bound() {
    let sink = Sink::default();
    assert_eq!(
        pump(Script::new([]), ZeroRead::CtrlZ, &sink, || {}),
        PumpEnd::Eof
    );
    assert_eq!(sink.got.borrow().len(), 64);
}

#[test]
fn a_read_error_is_reported_and_an_interrupted_read_is_retried() {
    let sink = Sink::default();
    let script = Script::new([
        Err(std::io::ErrorKind::Interrupted.into()),
        Ok(b"ok".to_vec()),
        Err(std::io::Error::other("broken")),
    ]);
    assert_eq!(
        pump(script, ZeroRead::Eof, &sink, || {}),
        PumpEnd::Failed("broken".to_owned())
    );
    assert_eq!(*sink.got.borrow(), b"ok");
}

#[test]
fn a_full_guest_holds_the_producer_until_it_drains() {
    let sink = Sink::default();
    sink.pending
        .borrow_mut()
        .extend([HIGH_WATER + 1, HIGH_WATER + 1, 0]);
    let waits = Cell::new(0);
    pump(
        std::io::Cursor::new(b"abc".to_vec()),
        ZeroRead::Eof,
        &sink,
        || {
            waits.set(waits.get() + 1);
        },
    );
    assert_eq!(waits.get(), 2);
    assert_eq!(
        sink.wakes.get(),
        2,
        "each wait asks the monitor to look again"
    );
    assert_eq!(*sink.got.borrow(), b"abc");
}

#[test]
fn a_guest_that_never_drains_is_waited_for_only_so_long() {
    let sink = Sink::default();
    sink.pending.borrow_mut().push_back(HIGH_WATER + 1);
    let started = Instant::now();
    pump(
        std::io::Cursor::new(b"abc".to_vec()),
        ZeroRead::Eof,
        &sink,
        || {
            std::thread::sleep(Duration::from_millis(5));
        },
    );
    assert!(started.elapsed() >= MAX_HOLD);
    assert_eq!(
        *sink.got.borrow(),
        b"abc",
        "sent anyway: the UART counts what it drops"
    );
}
