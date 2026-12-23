//! Whole sessions against the fake worker.

use hypervkit_protocol::ndjson::fake::{Fake, values};
use hypervkit_protocol::ndjson::json::Value;
use hypervkit_protocol::ndjson::limits::{
    MAX_LINE, MAX_SCROLLBACK, MAX_SHUTDOWN_WAIT_MS, MAX_VIEWER_QUEUE, MAX_VIEWERS,
};
use hypervkit_protocol::ndjson::{Action, Capability, Config, Token};

fn config() -> Config {
    Config {
        token: Token::new("secret"),
        build: "test".into(),
        caps: vec![Capability::Shutdown, Capability::Console],
    }
}

const HELLO: &str = r#"{"id":1,"op":"hello","proto":1,"token":"secret"}"#;
const START: &str = r#"{"id":2,"op":"start","vm":{"kernel":"wsl","cpus":2,"mem_mib":256}}"#;
const STOP: &str = r#"{"id":3,"op":"stop","mode":"graceful"}"#;
const FORCE: &str = r#"{"id":4,"op":"stop","mode":"force"}"#;

fn open() -> Fake {
    let mut f = Fake::new(config());
    f.call(HELLO);
    f
}

fn running() -> Fake {
    let mut f = open();
    f.call(START);
    f
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) => s.clone(),
        other => other.map_or_else(|| "absent".into(), Value::to_text),
    }
}

fn code(v: &Value) -> String {
    v.get("error")
        .map_or_else(|| "ok".into(), |e| text(e, "code"))
}

fn stat(f: &mut Fake, name: &str) -> String {
    let replies = f.call(r#"{"id":99,"op":"stats"}"#);
    text(replies[0].get("stats").unwrap(), name)
}

#[test]
fn a_whole_run() {
    let mut f = Fake::new(config());
    assert_eq!(
        f.worker.greeting(),
        r#"{"event":"hello","proto":[1],"worker":"hvmkit","build":"test"}"#
    );
    assert_eq!(
        f.call(HELLO)[0].to_text(),
        r#"{"id":1,"ok":true,"proto":1,"caps":["shutdown","console"]}"#
    );
    let started = f.call(START);
    assert_eq!(text(&started[0], "state"), "starting");
    assert_eq!(text(&started[1], "state"), "running");
    f.advance(5);
    let status = &f.call(r#"{"id":5,"op":"status"}"#)[0];
    assert_eq!(text(status, "state"), "running");
    assert_eq!(text(status, "elapsed_ms"), "5");
    let stop = f.call(STOP);
    assert_eq!(code(&stop[0]), "ok");
    assert_eq!(text(&stop[1], "reason"), "shutdown_requested");
    assert_eq!(
        stop[2].to_text(),
        r#"{"event":"state","state":"stopped","ending":"guest_powered_off","exit_code":0}"#
    );
    assert_eq!(code(&f.call(START)[0]), "INVALID_STATE");
}

#[test]
fn anything_but_a_good_hello_closes_the_channel() {
    for (line, want) in [
        (
            r#"{"id":1,"op":"hello","proto":1,"token":"wrong!"}"#,
            "POLICY_DENIED",
        ),
        (
            r#"{"id":1,"op":"hello","proto":2,"token":"wrong!"}"#,
            "POLICY_DENIED",
        ),
        (
            r#"{"id":1,"op":"hello","proto":2,"token":"secret"}"#,
            "INVALID_ARGUMENT",
        ),
        (START, "INVALID_STATE"),
        ("junk", "INVALID_ARGUMENT"),
    ] {
        let mut f = Fake::new(config());
        let replies = f.call(line);
        assert_eq!(replies.len(), 1, "{line}");
        assert_eq!(code(&replies[0]), want, "{line}");
        assert!(f.closed);
        assert_eq!(f.call(HELLO), Vec::new(), "nothing after a close");
        assert_eq!(f.actions, Vec::new());
    }
    let mut f = Fake::new(config());
    let replies = values(&f.send(&vec![b'a'; MAX_LINE + 1]));
    assert_eq!(code(&replies[0]), "INVALID_ARGUMENT");
    assert!(f.closed);
}

#[test]
fn an_empty_configured_token_matches_nothing() {
    let mut f = Fake::new(Config {
        token: Token::new(""),
        ..config()
    });
    let replies = f.call(r#"{"id":1,"op":"hello","proto":1,"token":""}"#);
    assert_eq!(code(&replies[0]), "POLICY_DENIED");
}

#[test]
fn after_hello_bad_lines_are_answered_and_the_session_goes_on() {
    let mut f = open();
    let mut bytes = vec![b'a'; MAX_LINE + 1];
    bytes.extend_from_slice(b"\n\n{\"id\":8,\"op\":\"reboot\"}\n");
    let replies = values(&f.send(&bytes));
    assert_eq!(replies.len(), 3);
    assert_eq!(text(&replies[0], "id"), "null");
    assert_eq!(text(&replies[2], "id"), "8");
    assert!(replies.iter().all(|r| code(r) == "INVALID_ARGUMENT"));
    assert_eq!(
        code(&f.call(r#"{"id":9,"op":"pause"}"#)[0]),
        "NOT_IMPLEMENTED"
    );
    assert_eq!(code(&f.call(HELLO)[0]), "INVALID_STATE");
    assert_eq!(stat(&mut f, "lines_too_long"), "1");
    assert_eq!(stat(&mut f, "lines_refused"), "2");
    assert!(!f.closed);
}

#[test]
fn a_session_arriving_one_byte_at_a_time_is_the_same_session() {
    let stream = format!("{HELLO}\n{START}\n{STOP}\n");
    let whole = Fake::new(config()).send(stream.as_bytes());
    let mut f = Fake::new(config());
    let split: Vec<_> = stream.bytes().flat_map(|b| f.send(&[b])).collect();
    assert_eq!(whole.len(), 6);
    assert_eq!(whole, split);
}

#[test]
fn a_stop_with_no_machine_is_refused() {
    let mut f = open();
    assert_eq!(code(&f.call(STOP)[0]), "INVALID_STATE");
    assert_eq!(code(&f.call(FORCE)[0]), "INVALID_STATE");
    assert_eq!(f.actions, Vec::new());
}

#[test]
fn a_guest_that_ignores_the_request_is_forced_after_thirty_seconds() {
    let mut f = running();
    f.guest_obeys_shutdown = false;
    let stop = f.call(r#"{"id":3,"op":"stop","mode":"graceful","grace_ms":600000}"#);
    assert_eq!(text(&stop[0], "grace_ms"), MAX_SHUTDOWN_WAIT_MS.to_string());
    assert_eq!(f.advance(MAX_SHUTDOWN_WAIT_MS - 1), Vec::<String>::new());
    assert_eq!(f.worker.state_name(), "stopping");
    let lines = values(&f.advance(1));
    assert_eq!(text(&lines[0], "ending"), "forced");
    assert_eq!(f.actions.last(), Some(&Action::ForceStop));
    assert_eq!(stat(&mut f, "shutdown_timeouts"), "1");
    assert_eq!(stat(&mut f, "grace_clamped"), "1");
}

#[test]
fn a_report_only_stop_never_forces() {
    let mut f = running();
    f.guest_obeys_shutdown = false;
    f.call(r#"{"id":3,"op":"stop","mode":"graceful","grace_ms":10,"then":"report"}"#);
    let lines = values(&f.advance(10));
    assert_eq!(text(&lines[0], "state"), "running");
    assert_eq!(text(&lines[0], "reason"), "shutdown_timeout");
    assert!(!f.actions.contains(&Action::ForceStop));
}

#[test]
fn force_ends_a_run_at_once_even_while_waiting() {
    let mut f = running();
    f.guest_obeys_shutdown = false;
    f.call(STOP);
    let replies = f.call(FORCE);
    assert_eq!(code(&replies[0]), "ok");
    assert_eq!(f.worker.state_name(), "stopped");
}

#[test]
fn there_is_no_maximum_lifetime() {
    let mut f = running();
    assert_eq!(f.advance(u64::MAX), Vec::<String>::new());
    assert_eq!(f.worker.state_name(), "running");
}

#[test]
fn a_failed_start_is_reported_and_final() {
    let mut f = open();
    f.start_error = Some("no kernel".into());
    let lines = f.call(START);
    assert_eq!(text(&lines[1], "ending"), "failed");
    assert_eq!(text(&lines[1], "reason"), "no kernel");
    assert_eq!(code(&f.call(START)[0]), "INVALID_STATE");
}

#[test]
fn a_lost_supervisor_stops_the_machine() {
    let mut f = running();
    f.hang_up();
    assert_eq!(f.actions.last(), Some(&Action::RequestShutdown));
    assert_eq!(f.worker.state_name(), "stopped");

    // A guest that does not answer is forced, also when an earlier stop only asked for a report.
    let report = r#"{"id":3,"op":"stop","mode":"graceful","then":"report"}"#;
    for first in [None, Some(report)] {
        let mut f = running();
        f.guest_obeys_shutdown = false;
        if let Some(line) = first {
            f.call(line);
        }
        f.hang_up();
        f.advance(MAX_SHUTDOWN_WAIT_MS);
        assert_eq!(f.actions.last(), Some(&Action::ForceStop), "{first:?}");
        assert_eq!(f.worker.state_name(), "stopped");
    }
}

#[test]
fn closing_a_viewer_leaves_the_machine_running() {
    let mut f = running();
    f.call(r#"{"id":5,"op":"console_attach"}"#);
    let detach = r#"{"id":6,"op":"console_detach","viewer":1}"#;
    assert_eq!(code(&f.call(detach)[0]), "ok");
    assert_eq!(code(&f.call(detach)[0]), "NOT_FOUND");
    assert_eq!(f.worker.state_name(), "running");
}

fn attach(f: &mut Fake, extra: &str) -> Value {
    f.call(&format!(r#"{{"id":5,"op":"console_attach"{extra}}}"#))
        .remove(0)
}

#[test]
fn a_fifth_viewer_is_refused_and_counted() {
    let mut f = running();
    for _ in 0..MAX_VIEWERS {
        assert_eq!(code(&attach(&mut f, "")), "ok");
    }
    assert_eq!(code(&attach(&mut f, "")), "INVALID_STATE");
    assert_eq!(stat(&mut f, "viewers_refused"), "1");
}

#[test]
fn the_scrollback_is_bounded_and_replay_says_what_is_missing() {
    let mut f = running();
    f.guest_writes(b"old");
    f.guest_writes(&vec![b'x'; MAX_SCROLLBACK - 1]);
    let a = attach(&mut f, r#","replay":true"#);
    assert_eq!(text(&a, "replayed"), MAX_SCROLLBACK.to_string());
    assert_eq!(text(&a, "dropped_before"), "2");
    assert_eq!(stat(&mut f, "scrollback_dropped"), "2");
    assert_eq!(f.worker.console_read(1, 2), Some(b"dx".to_vec()));
    let b = attach(&mut f, r#","replay":true,"max_replay_bytes":1"#);
    assert_eq!(text(&b, "replayed"), "1");
    assert_eq!(f.worker.console_read(2, 10), Some(b"x".to_vec()));
}

#[test]
fn replay_overwritten_before_it_is_read_is_counted() {
    let mut f = running();
    f.guest_writes(&vec![b'a'; MAX_SCROLLBACK]);
    attach(&mut f, r#","replay":true"#);
    f.guest_writes(b"bcd");
    assert_eq!(f.worker.console_read(1, 1), Some(b"a".to_vec()));
    assert_eq!(stat(&mut f, "viewer_bytes_dropped"), "3");
}

#[test]
fn a_viewer_that_does_not_read_is_dropped_and_a_reading_one_is_not() {
    let mut f = running();
    attach(&mut f, "");
    attach(&mut f, "");
    assert_eq!(
        f.guest_writes(&vec![b'a'; MAX_VIEWER_QUEUE]),
        Vec::<String>::new()
    );
    let read = f.worker.console_read(2, usize::MAX);
    assert_eq!(read.map(|b| b.len()), Some(MAX_VIEWER_QUEUE));
    let lines = values(&f.guest_writes(b"b"));
    assert_eq!(
        lines[0].to_text(),
        r#"{"event":"console_dropped","viewer":1}"#
    );
    assert_eq!(f.worker.console_read(1, 1), None);
    assert_eq!(f.worker.console_read(2, 9), Some(b"b".to_vec()));
    assert_eq!(stat(&mut f, "console_dropped"), "1");
    assert_eq!(
        stat(&mut f, "viewer_bytes_dropped"),
        (MAX_VIEWER_QUEUE + 1).to_string()
    );
}

#[test]
fn a_worker_without_a_capability_refuses_what_needs_it() {
    let mut f = Fake::new(Config {
        caps: Vec::new(),
        ..config()
    });
    f.call(HELLO);
    assert_eq!(code(&attach(&mut f, "")), "NOT_IMPLEMENTED");
    f.call(START);
    assert_eq!(code(&f.call(STOP)[0]), "NOT_IMPLEMENTED");
    f.hang_up();
    assert_eq!(f.actions.last(), Some(&Action::ForceStop));
}
