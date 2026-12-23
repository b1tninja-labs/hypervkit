//! The audit writer and its in-memory sink.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use hypervkit_broker::audit::{AuditSink, AuditWriter, MemorySink, Phase, Record};
use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::json::{self, Value};
use hypervkit_protocol::limits::{
    AUDIT_RESERVE_BYTES, BAD_REQUESTS_PER_MINUTE, MAX_AUDIT_RECORD, MAX_AUDIT_STRING,
    MAX_LIMITER_CALLERS, MAX_MEMORY_SINK_BYTES,
};

fn writer() -> (AuditWriter, MemorySink) {
    let sink = MemorySink::new();
    (AuditWriter::new(Box::new(sink.clone())), sink)
}

fn parse(line: &str) -> Value {
    json::parse(line.as_bytes()).expect("every line is one JSON object")
}

fn get<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k)
}

#[test]
fn a_record_is_one_json_object_with_a_counting_seq() {
    let (mut w, sink) = writer();
    let mut r = Record::new(Phase::Outcome, 7, "alice", "S-1-5-21-1", "vm_power");
    r.vm = Some("vm-1");
    r.code = Some(ErrorCode::InvalidState);
    r.approval_id = Some("AB12-CD34");
    assert_eq!(w.write(&r, 1234), Ok(1));
    assert_eq!(w.write(&r, 1235), Ok(2));
    let lines = sink.lines();
    assert_eq!(lines.len(), 2);
    let v = parse(&lines[0]);
    assert_eq!(get(&v, "ts_ms"), Some(&Value::uint(1234)));
    assert_eq!(get(&v, "seq"), Some(&Value::uint(1)));
    assert_eq!(get(&v, "phase"), Some(&Value::str("outcome")));
    assert_eq!(get(&v, "rid"), Some(&Value::uint(7)));
    assert_eq!(get(&v, "op"), Some(&Value::str("vm_power")));
    assert_eq!(get(&v, "vm"), Some(&Value::str("vm-1")));
    assert_eq!(get(&v, "code"), Some(&Value::uint(9)));
    assert_eq!(get(&v, "outcome"), Some(&Value::str("INVALID_STATE")));
    assert_eq!(get(&v, "approval_id"), Some(&Value::str("AB12-CD34")));
    assert_eq!(get(&v, "suppressed"), None);
    assert_eq!(get(&parse(&lines[1]), "seq"), Some(&Value::uint(2)));
}

#[test]
fn only_a_known_operation_is_copied_and_the_hint_is_cleaned() {
    let (mut w, sink) = writer();
    let mut r = Record::new(Phase::Outcome, 1, "a", "S-1", "rm -rf \"/\"\n");
    r.op_hint = Some("rm -rf \"/\"\n\u{1b}[31m and a very long tail that goes on and on");
    w.write(&r, 0).unwrap();
    let v = parse(&sink.lines()[0]);
    assert_eq!(get(&v, "op"), Some(&Value::str("?")));
    let Some(Value::Str(hint)) = get(&v, "op_hint") else {
        panic!()
    };
    assert!(hint.ends_with('~'), "cut hints are marked");
    assert_eq!(w.counters().strings_cut, 1, "and counted");
    assert!(hint.len() <= 33);
    assert!(hint.chars().all(|c| c.is_ascii_graphic() || c == ' '));
    // `connect` is the one non-table word, and a known op carries no hint.
    let mut r = Record::new(Phase::Outcome, 2, "a", "S-1", "connect");
    r.op_hint = Some("ignored");
    w.write(&r, 0).unwrap();
    let mut r = Record::new(Phase::Outcome, 3, "a", "S-1", "list_vms");
    r.op_hint = Some("ignored");
    w.write(&r, 0).unwrap();
    let lines = sink.lines();
    assert_eq!(get(&parse(&lines[1]), "op"), Some(&Value::str("connect")));
    assert_eq!(get(&parse(&lines[2]), "op_hint"), None);
}

#[test]
fn ids_are_kept_only_when_they_look_like_ids() {
    let (mut w, sink) = writer();
    for vm in [
        "vm-12",
        "a.b_c-D",
        "has space",
        "quote\"",
        &"x".repeat(65),
        "",
    ] {
        let mut r = Record::new(Phase::Started, 1, "a", "S-1", "vm_power");
        r.vm = Some(vm);
        w.write(&r, 0).unwrap();
    }
    let vms: Vec<Value> = sink
        .lines()
        .iter()
        .map(|l| get(&parse(l), "vm").cloned().unwrap())
        .collect();
    assert_eq!(w.counters().ids_unwritable, 4);
    assert_eq!(vms[0], Value::str("vm-12"));
    assert_eq!(vms[1], Value::str("a.b_c-D"));
    for v in &vms[2..] {
        assert_eq!(v, &Value::str("?"));
    }
}

#[test]
fn every_string_is_cut_cleaned_and_counted_and_the_worst_record_fits() {
    let (mut w, sink) = writer();
    let long = "é\"\\\n\t".repeat(MAX_AUDIT_STRING);
    let mut r = Record::new(Phase::Approval, u64::MAX, &long, &long, "vm_power");
    r.vm = Some(&long);
    r.code = Some(ErrorCode::ApprovalRequired);
    r.approval_id = Some(&long);
    r.event = Some(&long);
    r.approver = Some(&long);
    r.approver_sid = Some(&long);
    r.op_hint = Some(&long);
    w.write(&r, u64::MAX).unwrap();
    let line = &sink.lines()[0];
    assert!(line.len() <= MAX_AUDIT_RECORD, "{} bytes", line.len());
    assert!(line.len() < MAX_AUDIT_RECORD / 2);
    let v = parse(line);
    for k in [
        "caller",
        "sid",
        "approval_id",
        "event",
        "approver",
        "approver_sid",
    ] {
        let Some(Value::Str(s)) = get(&v, k) else {
            panic!("{k}")
        };
        assert_eq!(s.len(), MAX_AUDIT_STRING, "{k}");
        assert!(s.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{k}");
    }
    assert_eq!(w.counters().strings_cut, 6);
}

#[test]
fn a_failed_write_is_counted_and_does_not_consume_a_seq() {
    let (mut w, sink) = writer();
    let r = Record::new(Phase::Started, 1, "a", "S-1", "vm_power");
    assert_eq!(w.write(&r, 0), Ok(1));
    sink.set_fail(true);
    assert!(w.write(&r, 0).is_err());
    assert!(w.write(&r, 0).is_err());
    assert_eq!(w.counters().write_failures, 2);
    assert_eq!(w.seq(), 1);
    sink.set_fail(false);
    assert_eq!(w.write(&r, 0), Ok(2), "no gap in seq");
    assert_eq!(sink.lines().len(), 2);
}

#[test]
fn the_memory_sink_is_bounded_like_a_full_volume() {
    let mut sink = MemorySink::new();
    let line = "x".repeat(1023);
    let fits = MAX_MEMORY_SINK_BYTES / 1024;
    for _ in 0..fits {
        sink.append(&line).unwrap();
    }
    assert!(sink.append(&line).is_err());
    assert!(sink.append(&line).is_err());
    assert_eq!(sink.refused_full(), 2);
    assert_eq!(sink.lines().len(), fits);
    // The writer sees that as a failed write, so the operation it guards is refused.
    let mut w = AuditWriter::new(Box::new(sink));
    assert!(
        w.write(&Record::new(Phase::Started, 1, "a", "S-1", "vm_power"), 0)
            .is_err()
    );
}

#[test]
fn records_about_nothing_granted_are_limited_per_caller() {
    let (mut w, sink) = writer();
    let bad = |sid: &'static str| Record::new(Phase::Outcome, 1, "a", sid, "?");
    for _ in 0..BAD_REQUESTS_PER_MINUTE + 10 {
        w.write_bad_request(&bad("S-1-A"), 0);
    }
    assert_eq!(sink.lines().len(), BAD_REQUESTS_PER_MINUTE as usize);
    assert_eq!(w.counters().suppressed, 10);
    // Another caller is not affected.
    w.write_bad_request(&bad("S-1-B"), 0);
    assert_eq!(sink.lines().len(), BAD_REQUESTS_PER_MINUTE as usize + 1);
    // One second refills one record, and it says how many were dropped.
    w.write_bad_request(&bad("S-1-A"), 1_000);
    let lines = sink.lines();
    let last = parse(lines.last().unwrap());
    assert_eq!(lines.len(), BAD_REQUESTS_PER_MINUTE as usize + 2);
    assert_eq!(get(&last, "suppressed"), Some(&Value::uint(10)));
    w.write_bad_request(&bad("S-1-A"), 1_000);
    assert_eq!(w.counters().suppressed, 11);
    // A refused-and-granted request is never limited: `write` keeps every record.
    for _ in 0..BAD_REQUESTS_PER_MINUTE * 2 {
        w.write(
            &Record::new(Phase::Outcome, 1, "a", "S-1-A", "vm_kill"),
            1_000,
        )
        .unwrap();
    }
    // A long silence refills only to the burst.
    for _ in 0..BAD_REQUESTS_PER_MINUTE + 5 {
        w.write_bad_request(&bad("S-1-C"), 0);
    }
    let before = w.counters().suppressed;
    for _ in 0..BAD_REQUESTS_PER_MINUTE + 5 {
        w.write_bad_request(&bad("S-1-C"), 10_000_000);
    }
    assert_eq!(w.counters().suppressed - before, 5);
}

#[test]
fn the_limiter_tracks_a_bounded_number_of_callers() {
    let (mut w, sink) = writer();
    for i in 0..MAX_LIMITER_CALLERS {
        let sid = format!("S-1-9-{i}");
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", &sid, "?"), 0);
    }
    assert_eq!(sink.lines().len(), MAX_LIMITER_CALLERS);
    w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?"), 0);
    assert_eq!(
        sink.lines().len(),
        MAX_LIMITER_CALLERS,
        "a caller past the table is over its allowance"
    );
    assert_eq!(w.counters().suppressed, 1);
    w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", "S-1-9-0", "?"), 0);
    assert_eq!(
        sink.lines().len(),
        MAX_LIMITER_CALLERS + 1,
        "a tracked caller still has its allowance"
    );
}

#[test]
fn an_idle_caller_is_forgotten_so_the_limiter_never_goes_blind() {
    let (mut w, sink) = writer();
    for i in 0..MAX_LIMITER_CALLERS {
        let sid = format!("S-1-9-{i}");
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", &sid, "?"), 0);
    }
    // Every slot is busy at once: the newcomer is counted as refused, and the table says so.
    w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?"), 0);
    assert_eq!(w.counters().limiter_full, 1);
    assert_eq!(sink.lines().len(), MAX_LIMITER_CALLERS);
    // A minute later every earlier caller has its whole allowance back and owes nothing, so a slot is reused.
    w.write_bad_request(
        &Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?"),
        61_000,
    );
    assert_eq!(sink.lines().len(), MAX_LIMITER_CALLERS + 1);
    assert_eq!(w.counters().limiter_full, 1);
    // And it did not give the newcomer more than one allowance.
    for _ in 0..BAD_REQUESTS_PER_MINUTE {
        w.write_bad_request(
            &Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?"),
            61_000,
        );
    }
    assert!(w.counters().suppressed >= 1);
}

#[test]
fn a_debt_does_not_pin_a_slot_and_is_not_lost() {
    let (mut w, sink) = writer();
    for _ in 0..=BAD_REQUESTS_PER_MINUTE {
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", "S-1-9-loud", "?"), 0);
    }
    for i in 0..MAX_LIMITER_CALLERS - 1 {
        let sid = format!("S-1-9-{i}");
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", &sid, "?"), 600_000);
    }
    // The loud caller has long since refilled but still owes one dropped record. Its slot is reused for a newcomer
    // instead of staying pinned, and the debt moves to the shared count.
    w.write_bad_request(
        &Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?"),
        600_000,
    );
    assert_eq!(w.counters().limiter_full, 0);
    let line = sink.lines().pop().unwrap();
    assert_eq!(
        get(&parse(&line), "suppressed_other"),
        Some(&Value::uint(1))
    );
    // It is said once.
    let ok = Record::new(Phase::Outcome, 2, "a", "S-1-9-elsewhere", "list_vms");
    w.write(&ok, 600_001).unwrap();
    assert_eq!(
        get(&parse(&sink.lines().pop().unwrap()), "suppressed_other"),
        None
    );
}

#[test]
fn a_caller_with_no_slot_is_counted_in_the_next_record_of_anyone() {
    let (mut w, sink) = writer();
    for i in 0..MAX_LIMITER_CALLERS {
        let sid = format!("S-1-9-{i}");
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", &sid, "?"), 0);
    }
    for _ in 0..3 {
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", "S-1-9-none", "?"), 0);
    }
    let ok = Record::new(Phase::Outcome, 2, "a", "S-1-9-elsewhere", "list_vms");
    w.write(&ok, 1).unwrap();
    assert_eq!(
        get(&parse(&sink.lines().pop().unwrap()), "suppressed_other"),
        Some(&Value::uint(3))
    );
}

#[test]
fn a_record_lost_to_a_failed_write_is_said_on_the_callers_next_record() {
    let (mut w, sink) = writer();
    let sid = "S-1-9-flaky";
    sink.set_fail(true);
    w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", sid, "?"), 0);
    sink.set_fail(false);
    let ok = Record::new(Phase::Outcome, 2, "a", sid, "list_vms");
    w.write(&ok, 1).unwrap();
    assert_eq!(
        get(&parse(&sink.lines().pop().unwrap()), "suppressed"),
        Some(&Value::uint(1))
    );
}

/// A sink whose free space the test sets.
struct Roomy {
    free: Rc<Cell<usize>>,
    lines: Rc<RefCell<Vec<String>>>,
}

impl AuditSink for Roomy {
    fn append(&mut self, line: &str) -> Result<(), hypervkit_broker::audit::AuditError> {
        self.lines.borrow_mut().push(line.to_owned());
        Ok(())
    }
    fn free_bytes(&self) -> Option<usize> {
        Some(self.free.get())
    }
}

#[test]
fn a_record_lost_to_the_reserve_is_said_on_the_next_record() {
    let free = Rc::new(Cell::new(0));
    let lines = Rc::new(RefCell::new(Vec::new()));
    let mut w = AuditWriter::new(Box::new(Roomy {
        free: free.clone(),
        lines: lines.clone(),
    }));
    let sid = "S-1-9-reader";
    assert!(
        w.write_routine(&Record::new(Phase::Outcome, 1, "a", sid, "list_vms"), 0)
            .is_err()
    );
    assert_eq!(w.counters().reserve_refused, 1);
    // The reserve is what is left after the largest record: one byte short is refused, the exact size is enough.
    free.set(AUDIT_RESERVE_BYTES + MAX_AUDIT_RECORD - 1);
    assert!(
        w.write_routine(&Record::new(Phase::Outcome, 1, "a", sid, "list_vms"), 0)
            .is_err()
    );
    assert_eq!(w.counters().reserve_refused, 2);
    free.set(AUDIT_RESERVE_BYTES + MAX_AUDIT_RECORD);
    // The earlier losses are said.
    w.write_routine(&Record::new(Phase::Outcome, 2, "a", sid, "list_vms"), 1)
        .unwrap();
    let last = lines.borrow().last().cloned().unwrap();
    assert!(last.contains("\"suppressed_other\":2"), "{last}");
}

#[test]
fn the_dropped_notice_rides_on_the_next_record_of_any_kind() {
    let (mut w, sink) = writer();
    let sid = "S-1-9-flood";
    for _ in 0..BAD_REQUESTS_PER_MINUTE + 5 {
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", sid, "?"), 0);
    }
    // The caller then sends a valid request, which is written by the plain `write`.
    let ok = Record::new(Phase::Outcome, 2, "a", sid, "list_vms");
    w.write(&ok, 1).unwrap();
    let v = parse(&sink.lines().pop().unwrap());
    assert_eq!(get(&v, "suppressed"), Some(&Value::uint(5)));
    // It is said once.
    w.write(&ok, 2).unwrap();
    let v = parse(&sink.lines().pop().unwrap());
    assert_eq!(get(&v, "suppressed"), None);
}

#[test]
fn a_clock_that_goes_back_does_not_stall_the_limiter() {
    let (mut w, sink) = writer();
    let sid = "S-1-9-clock";
    let bad = |w: &mut AuditWriter, now: u64| {
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", sid, "?"), now);
    };
    // A time far in the future (a bad host clock), the allowance spent there...
    for _ in 0..=BAD_REQUESTS_PER_MINUTE {
        bad(&mut w, u64::MAX);
    }
    let written = sink.lines().len();
    // ...then the clock is right again. The bucket is empty, and it refills with the real time, one a second.
    bad(&mut w, 1_000);
    assert_eq!(sink.lines().len(), written, "still empty just after");
    bad(&mut w, 62_000);
    assert_eq!(sink.lines().len(), written + 1, "refilled with real time");
}

#[test]
fn slots_set_in_a_future_time_are_reusable_once_the_clock_is_right() {
    let (mut w, sink) = writer();
    for i in 0..MAX_LIMITER_CALLERS {
        let sid = format!("S-1-9-{i}");
        w.write_bad_request(&Record::new(Phase::Outcome, 1, "a", &sid, "?"), u64::MAX);
    }
    // The clock is right again: every slot has spent a token, so none is full yet, and a newcomer is refused.
    let newcomer = Record::new(Phase::Outcome, 1, "a", "S-1-9-new", "?");
    w.write_bad_request(&newcomer, 1_000);
    assert_eq!(w.counters().limiter_full, 1);
    // Two seconds on, the slots have their allowance back, by the real time, and one is reused.
    let before = sink.lines().len();
    w.write_bad_request(&newcomer, 3_000);
    assert_eq!(w.counters().limiter_full, 1);
    assert_eq!(sink.lines().len(), before + 1);
}
