//! The bounds that need a look inside: saturation and the event rate.

use super::*;
use crate::ndjson::fake::Fake;
use crate::ndjson::limits::{MAX_LINE, MAX_SCROLLBACK, MAX_VIEWER_QUEUE, MAX_VIEWERS};

fn fake() -> Fake {
    let mut f = Fake::new(Config {
        token: Token::new("t"),
        build: "test".into(),
        caps: vec![Capability::Shutdown, Capability::Console],
    });
    f.call(r#"{"id":0,"op":"hello","proto":1,"token":"t"}"#);
    f
}

const START: &str = r#"{"id":1,"op":"start","vm":{"kernel":"k","cpus":1,"mem_mib":64}}"#;

#[test]
fn every_counter_stays_at_the_top() {
    let mut f = fake();
    f.worker.counters = Counters {
        lines_too_long: u64::MAX,
        lines_refused: u64::MAX,
        events_dropped: u64::MAX,
        grace_clamped: u64::MAX,
        shutdown_timeouts: u64::MAX,
    };
    f.worker.console.counters = ConsoleCounters {
        scrollback_dropped: u64::MAX,
        viewers_refused: u64::MAX,
        viewers_dropped: u64::MAX,
        viewer_bytes_dropped: u64::MAX,
    };
    let (counters, console) = (f.worker.counters, f.worker.console.counters);
    f.send(&vec![b' '; MAX_LINE + 1]);
    f.send(b"\n");
    f.call("nonsense");
    for _ in 0..=MAX_VIEWERS {
        f.call(r#"{"id":2,"op":"console_attach"}"#);
    }
    f.guest_writes(&vec![0; MAX_SCROLLBACK + MAX_VIEWER_QUEUE]);
    f.guest_obeys_shutdown = false;
    f.call(START);
    f.call(r#"{"id":3,"op":"stop","mode":"graceful","grace_ms":999999}"#);
    for _ in 0..=MAX_PENDING_EVENTS + MAX_EVENTS_PER_SECOND {
        f.worker.event(vec![("event", Value::str("x"))]);
    }
    f.advance(MAX_SHUTDOWN_WAIT_MS);
    assert_eq!(f.worker.counters, counters);
    assert_eq!(f.worker.console.counters, console);
}

#[test]
fn events_are_limited_in_any_second_and_the_overflow_is_counted() {
    let mut f = fake();
    let extra = 5;
    for n in 0..MAX_PENDING_EVENTS + extra {
        f.worker.event(vec![("event", Value::uint(n as u64))]);
    }
    assert_eq!(f.worker.counters.events_dropped, extra as u64);
    let first = f.advance(0);
    assert_eq!(first.len(), MAX_EVENTS_PER_SECOND);
    // The oldest went; the newest are kept.
    assert_eq!(first[0], format!(r#"{{"event":{extra}}}"#));
    f.call(START);
    assert_eq!(f.advance(999), Vec::<String>::new());
    assert_eq!(f.advance(1), vec![r#"{"event":"state","state":"running"}"#]);
}

#[test]
fn the_token_is_not_in_any_debug_text() {
    let secret = "s3cr3t-token";
    let mut worker = Worker::new(Config {
        token: Token::new(secret),
        build: String::new(),
        caps: Vec::new(),
    });
    let request = Request {
        id: 1,
        op: Op::Hello {
            proto: 1,
            token: secret.into(),
        },
    };
    let line = format!("{}\n", request.to_line());
    let out = worker.input(&mut line.as_bytes(), 0);
    let text = format!("{worker:?}{request:?}{out:?}");
    assert!(!text.contains(secret), "{text}");
}

#[test]
fn a_start_that_fails_after_a_force_still_ends_the_worker() {
    let mut worker = Worker::new(Config {
        token: Token::new("t"),
        build: String::new(),
        caps: Vec::new(),
    });
    let mut feed = |line: &str| worker.input(&mut format!("{line}\n").as_bytes(), 0);
    feed(r#"{"id":0,"op":"hello","proto":1,"token":"t"}"#);
    feed(START);
    let out = feed(r#"{"id":2,"op":"stop","mode":"force"}"#);
    assert_eq!(out.actions, vec![Action::ForceStop]);
    worker.started(Err("no kernel"), 0);
    assert_eq!(worker.state_name(), "stopped");
}
