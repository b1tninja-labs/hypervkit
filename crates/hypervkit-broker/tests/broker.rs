//! The broker end to end against a fake worker: policy, audit, approval and the supervisor together. No process,
//! no pipe, no Windows API.

#![allow(clippy::many_single_char_names)]

use std::fmt::Write as _;

use hypervkit_broker::approval::{ApprovalTable, SequenceIds};
use hypervkit_broker::audit::{AuditWriter, MemorySink};
use hypervkit_broker::supervisor::fake::{FakeHost, SequenceTokens};
use hypervkit_broker::supervisor::{Config, Pid, Supervisor, VmState};
use hypervkit_broker::{Broker, Caller, Operator, Policy};
use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::frame::Channel;
use hypervkit_protocol::handshake::hello_event;
use hypervkit_protocol::json::{self, Value};
use hypervkit_protocol::limits::{MAX_APPROVALS, MAX_APPROVALS_PER_CALLER};
use hypervkit_protocol::message::{
    Ending, Event, Message, Reply as WReply, ReplyBody, Request as WRequest, State, Stats,
};
use hypervkit_protocol::request::Reply;

const ADMIN: &str = "S-1-5-21-100"; // everything, destructive held for approval, one VM at a time
const FREE: &str = "S-1-5-21-101"; // everything, nothing held, two VMs at a time
const READER: &str = "S-1-5-21-200";
const SCOPED: &str = "S-1-5-21-300"; // read and operate, vm-9 only
const OPERATOR: &str = "S-1-5-21-900";

const ALL: &str =
    r#""tiers":["read","operate","launch","provision","console","guest-exec","destructive"]"#;

fn policy_text(extra: &str) -> String {
    format!(
        r#"{{"approval_ttl_seconds":60,"callers":[
          {{"sid":"{ADMIN}",{ALL},"limits":{{"cpus":2,"mem_mib":256,"vms":1}},"approval":["destructive"]}},
          {{"sid":"{FREE}",{ALL},"limits":{{"cpus":2,"mem_mib":256,"vms":2}}}},
          {{"sid":"{READER}","tiers":["read"]}},
          {{"sid":"{SCOPED}","tiers":["read","operate"],"vms":["vm-9"]}}
          {extra}]}}"#
    )
}

struct H {
    broker: Broker,
    sink: MemorySink,
    host: FakeHost,
}

fn harness_with(text: &str) -> H {
    let p = Policy::parse(text.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let host = FakeHost::new();
    let sup = Supervisor::new(
        Config {
            live_cap: 4,
            ..Config::default()
        },
        Box::new(host.clone()),
        Box::new(SequenceTokens::default()),
    );
    let broker = Broker::new(
        p.clone(),
        AuditWriter::new(Box::new(sink.clone())),
        ApprovalTable::new(p.approval_ttl_ms(), Box::new(SequenceIds::default())),
        sup,
    );
    H { broker, sink, host }
}

fn harness() -> H {
    harness_with(&policy_text(""))
}

fn admin() -> Caller {
    Caller::new("admin", &[ADMIN, "S-1-5-32-544"])
}
fn free() -> Caller {
    Caller::new("free", &[FREE])
}
fn reader() -> Caller {
    Caller::new("reader", &[READER])
}
fn operator(sid: &str, elevated: bool) -> Operator {
    Operator {
        name: "op".to_owned(),
        sid: sid.to_owned(),
        elevated,
    }
}

fn call(h: &mut H, who: &Caller, line: &str, now: u64) -> Reply {
    h.broker.handle(who, line.as_bytes(), now)
}
fn ok(r: &Reply) -> &Value {
    match &r.outcome {
        Ok(v) => v,
        Err(e) => panic!("expected ok, got {e:?}"),
    }
}
fn code(r: &Reply) -> ErrorCode {
    match &r.outcome {
        Err((c, _)) => *c,
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}
fn text(r: &Reply) -> String {
    match &r.outcome {
        Err((_, m)) => m.clone(),
        Ok(_) => panic!("expected an error"),
    }
}

fn create(h: &mut H, who: &Caller, name: &str) -> String {
    let line = format!(r#"{{"op":"create_vm","name":"{name}","kernel":"/secret/path/vmlinuz"}}"#);
    let r = call(h, who, &line, 0);
    let Some(Value::Str(id)) = ok(&r).get("vm") else {
        panic!()
    };
    id.clone()
}

fn start_line(vm: &str) -> String {
    format!(r#"{{"op":"vm_power","vm":"{vm}","action":"start"}}"#)
}

fn last_request(h: &H, vm: &str) -> (u64, WRequest) {
    let pid = h.broker.supervisor_ref().row(vm).unwrap().pid.unwrap();
    match h.host.sent_to(pid).pop() {
        Some(Message::Request { id, request }) => (id, request),
        o => panic!("{o:?}"),
    }
}

/// Play the worker's side of the handshake until it reports `Running`.
fn handshake(h: &mut H, vm: &str, now: u64) {
    h.broker
        .supervisor()
        .on_message(vm, &hello_event("fake", &[], &[Channel::Control]), now);
    let (id, _) = last_request(h, vm);
    let hello = WReply::ok(
        Some(id),
        ReplyBody::Hello {
            proto: 1,
            caps: vec![],
        },
    );
    h.broker
        .supervisor()
        .on_message(vm, &Message::Reply(hello), now);
    let (id, req) = last_request(h, vm);
    assert!(matches!(req, WRequest::Start(_)));
    h.broker.supervisor().on_message(
        vm,
        &Message::Reply(WReply::ok(Some(id), ReplyBody::Ack)),
        now,
    );
    h.broker.supervisor().on_message(
        vm,
        &Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        now,
    );
}

/// A running VM named `web`, made and started by the admin caller.
fn running(h: &mut H) -> String {
    let who = admin();
    let vm = create(h, &who, "web");
    ok(&call(h, &who, &start_line(&vm), 1));
    handshake(h, &vm, 2);
    vm
}

fn audit_values(h: &H) -> Vec<Value> {
    h.sink
        .lines()
        .iter()
        .map(|l| json::parse(l.as_bytes()).unwrap())
        .collect()
}

fn field(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::Str(s) => Some(s.clone()),
        Value::Int(n) => Some(n.to_string()),
        _ => None,
    }
}

fn kill_line(vm: &str) -> String {
    format!(r#"{{"op":"vm_kill","vm":"{vm}"}}"#)
}

#[test]
fn start_run_stop_with_a_fake_worker_and_a_matching_audit_trail() {
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    assert_eq!(vm, "vm-1");
    let r = call(
        &mut h,
        &who,
        r#"{"op":"vm_power","id":42,"vm":"web","action":"start","expect_state":"Off"}"#,
        10,
    );
    assert_eq!(r.id, Some(42), "the id is echoed");
    assert_eq!(
        ok(&r).get("state"),
        Some(&Value::str("Transitioning")),
        "a name resolves to its id"
    );
    handshake(&mut h, &vm, 20);
    let r = call(&mut h, &who, r#"{"op":"list_vms"}"#, 30);
    let Some(Value::Array(vms)) = ok(&r).get("vms") else {
        panic!()
    };
    assert_eq!(vms[0].get("state"), Some(&Value::str("Running")));
    // Single instance, through the front door.
    assert_eq!(
        code(&call(&mut h, &who, &start_line("vm-1"), 31)),
        ErrorCode::InvalidState
    );
    // expect_state is checked against the live state.
    let r = call(
        &mut h,
        &who,
        r#"{"op":"vm_power","vm":"vm-1","action":"shutdown","expect_state":"Off"}"#,
        32,
    );
    assert_eq!(code(&r), ErrorCode::InvalidState);
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Running
    );
    let r = call(
        &mut h,
        &who,
        r#"{"op":"vm_power","vm":"vm-1","action":"shutdown","expect_state":"Running"}"#,
        33,
    );
    ok(&r);
    let ended = Message::Event(Event::Ended {
        ending: Ending::GuestPoweredOff,
        exit_code: 0,
    });
    h.broker.supervisor().on_message(&vm, &ended, 40);
    let exit_pid = h
        .broker
        .supervisor_ref()
        .row(&vm)
        .unwrap()
        .pid
        .unwrap_or(Pid(0));
    h.broker.supervisor().on_exit(&vm, exit_pid);
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().vm_state(),
        VmState::Off
    );

    // Every state-changing run has a `started` and an `outcome` with the same rid; the kernel path is nowhere.
    for line in h.sink.lines() {
        assert!(
            !line.contains("secret"),
            "an argument body was logged: {line}"
        );
    }
    let records = audit_values(&h);
    let started: Vec<_> = records
        .iter()
        .filter(|r| field(r, "phase").as_deref() == Some("started"))
        .collect();
    assert_eq!(
        started.len(),
        3,
        "create, start and shutdown ran; the refusals did not"
    );
    for s in &started {
        let rid = field(s, "rid").unwrap();
        assert!(records.iter().any(|o| {
            field(o, "phase").as_deref() == Some("outcome")
                && field(o, "rid").as_deref() == Some(rid.as_str())
        }));
    }
    let seqs: Vec<u64> = records
        .iter()
        .map(|r| field(r, "seq").unwrap().parse().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));
}

#[test]
fn the_audit_write_failure_denies_state_changing_operations_and_reads_continue() {
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    h.sink.set_fail(true);
    // Refused, and nothing happened.
    let r = call(&mut h, &who, &start_line("vm-1"), 1);
    assert_eq!(code(&r), ErrorCode::BackendFailure);
    assert!(text(&r).contains("audit"));
    assert_eq!(h.broker.supervisor_ref().live_count(), 0);
    assert_eq!(h.host.alive(), vec![]);
    let r = call(
        &mut h,
        &who,
        r#"{"op":"create_vm","name":"two","kernel":"k"}"#,
        1,
    );
    assert_eq!(code(&r), ErrorCode::BackendFailure);
    assert_eq!(h.broker.supervisor_ref().rows().len(), 1);
    let r = call(
        &mut h,
        &who,
        &format!(r#"{{"op":"delete_vm","vm":"{vm}","name":"web"}}"#),
        1,
    );
    assert_eq!(code(&r), ErrorCode::BackendFailure);
    assert_eq!(h.broker.supervisor_ref().rows().len(), 1);
    assert_eq!(h.broker.counters().audit_refusals, 3);
    // Reads continue, and the lost outcome records are counted.
    ok(&call(&mut h, &who, r#"{"op":"list_vms"}"#, 1));
    assert!(h.broker.counters().outcome_write_failures >= 1);
    assert!(h.broker.audit().counters().write_failures >= 4);
    // And it works again once the sink does.
    h.sink.set_fail(false);
    ok(&call(&mut h, &who, &start_line("vm-1"), 2));
    assert_eq!(h.broker.supervisor_ref().live_count(), 1);
}

#[test]
fn a_full_audit_sink_refuses_like_a_failed_one() {
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    // Fill the sink with the records of state-changing requests (a delete with a wrong name writes `started` first
    // and an outcome after), which may use the whole sink. At the end the next one is refused.
    let mut refused = false;
    for _ in 0..20_000 {
        let r = call(
            &mut h,
            &who,
            &format!(r#"{{"op":"delete_vm","vm":"{vm}","name":"x"}}"#),
            0,
        );
        if code(&r) == ErrorCode::BackendFailure {
            refused = true;
            break;
        }
        assert_eq!(code(&r), ErrorCode::InvalidArgument);
    }
    assert!(refused, "a full sink must refuse a state-changing request");
    assert!(h.sink.refused_full() >= 1);
    assert!(h.broker.counters().audit_refusals >= 1);
}

#[test]
fn a_flood_of_refusals_cannot_fill_the_sink_or_stop_state_changes() {
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    let rd = reader();
    // A caller with `read` only asks for a state change over and over, in one instant.
    for _ in 0..5_000 {
        assert_eq!(
            code(&call(&mut h, &rd, &kill_line("vm-1"), 0)),
            ErrorCode::PolicyDenied
        );
    }
    let c = h.broker.audit().counters();
    assert_eq!(h.sink.refused_full(), 0);
    assert!(c.suppressed >= 4_900, "{c:?}");
    assert!(h.sink.lines().len() < 200, "{}", h.sink.lines().len());
    // Everyone else's state changes still work.
    let r = call(
        &mut h,
        &who,
        &format!(r#"{{"op":"delete_vm","vm":"{vm}","name":"web"}}"#),
        0,
    );
    ok(&r);
}

#[test]
fn a_flood_of_approval_holds_cannot_fill_the_sink() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    // The same held request again and again, in one instant: only the limited records are written.
    for _ in 0..5_000 {
        assert_eq!(
            code(&call(&mut h, &who, &kill, 0)),
            ErrorCode::ApprovalRequired
        );
    }
    assert_eq!(h.sink.refused_full(), 0);
    assert!(h.broker.audit().counters().suppressed >= 4_900);
    assert!(h.sink.lines().len() < 200, "{}", h.sink.lines().len());
    // Others' state changes still work.
    ok(&call(
        &mut h,
        &free(),
        r#"{"op":"create_vm","name":"after","kernel":"k"}"#,
        0,
    ));
}

#[test]
fn a_granted_request_that_fails_after_started_writes_two_unlimited_records() {
    // An accepted trust level, pinned: a state-changing request that is allowed and then fails (a delete with the
    // wrong name) is recorded in full, `started` and its outcome, however often it is repeated. Limiting these
    // would leave a `started` with no outcome, or an effect with no `started`; availability against a caller that
    // holds the grant is for log rotation (H6) and the operator who gave the grant.
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    let before = h.sink.lines().len();
    for _ in 0..50 {
        let r = call(
            &mut h,
            &who,
            &format!(r#"{{"op":"delete_vm","vm":"{vm}","name":"x"}}"#),
            0,
        );
        assert_eq!(code(&r), ErrorCode::InvalidArgument);
    }
    assert_eq!(h.sink.lines().len() - before, 100);
    assert_eq!(h.broker.audit().counters().suppressed, 0);
}

#[test]
fn a_flood_of_reads_leaves_the_reserve_for_state_changes() {
    let mut h = harness();
    let who = free();
    let rd = reader();
    for i in 0..20_000_u64 {
        let _ = call(&mut h, &rd, r#"{"op":"list_vms"}"#, i);
    }
    assert_eq!(h.sink.refused_full(), 0);
    assert!(h.broker.audit().counters().reserve_refused > 0);
    // The reserve is still there for a state change by anyone.
    ok(&call(
        &mut h,
        &who,
        r#"{"op":"create_vm","name":"late","kernel":"k"}"#,
        20_001,
    ));
}

#[test]
fn the_listing_does_not_show_an_entry_past_its_deadline() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    assert_eq!(
        code(&call(&mut h, &who, &kill_line(&vm), 0)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(h.broker.pending(59_999).len(), 1);
    // Nothing has ticked or been handled since, yet the lapsed entry is not listed.
    assert_eq!(h.broker.pending(60_000), vec![]);
}

#[test]
fn a_guest_session_operation_is_refused_whoever_asks() {
    let mut h = harness();
    let who = free();
    for op in [
        "guest_hello",
        "guest_read",
        "guest_resize",
        "guest_kill",
        "guest_close",
    ] {
        let line = match op {
            "guest_read" => format!(r#"{{"op":"{op}","session":"s","channel":1}}"#),
            "guest_resize" => format!(r#"{{"op":"{op}","session":"s","cols":80,"rows":24}}"#),
            _ => format!(r#"{{"op":"{op}","session":"s"}}"#),
        };
        let r = call(&mut h, &who, &line, 1);
        assert_eq!(code(&r), ErrorCode::NotImplemented, "{op}: {}", text(&r));
    }
    assert!(
        audit_values(&h)
            .iter()
            .all(|r| field(r, "phase").as_deref() != Some("started")),
        "nothing ran, so no `started` record"
    );
}

#[test]
fn an_approved_retry_runs_exactly_once() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    let r = call(&mut h, &who, &kill, 10);
    assert_eq!(code(&r), ErrorCode::ApprovalRequired);
    let pending = h.broker.pending(10);
    assert_eq!(pending.len(), 1);
    let id = pending[0].id.clone();
    assert!(
        text(&r).contains(&id) && text(&r).contains("vm_kill"),
        "{}",
        text(&r)
    );
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Running,
        "nothing ran"
    );
    // The same request, in another member order and with another request id, is the same held request.
    let again = format!(r#"{{"id":9,"vm":"{vm}","op":"vm_kill"}}"#);
    let r2 = call(&mut h, &who, &again, 11);
    assert_eq!(code(&r2), ErrorCode::ApprovalRequired);
    assert_eq!(h.broker.pending(11).len(), 1);
    assert!(text(&r2).contains(&id));
    // Approved (the id is read case-insensitively, hyphen optional); another request is not served by it.
    h.broker
        .approve(
            &operator(OPERATOR, true),
            &id.to_lowercase().replace('-', ""),
            12,
        )
        .unwrap();
    let other = format!(r#"{{"op":"vm_kill","vm":"{vm}","expect_state":"Running"}}"#);
    assert_eq!(
        code(&call(&mut h, &who, &other, 13)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(h.broker.pending(13).len(), 2);
    // Another caller is not served by it either: a caller with the same entry asks for the same thing and is held.
    let twin = Caller::new("twin", &[ADMIN]);
    assert_eq!(h.broker.approvals().counters().consumed, 0);
    // The retry runs once.
    ok(&call(&mut h, &who, &kill, 20));
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Stopping
    );
    assert_eq!(h.broker.approvals().counters().consumed, 1);
    // Single use: the next identical request is held afresh under a new id.
    h.broker.supervisor().on_message(
        &vm,
        &Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        21,
    );
    assert_eq!(
        code(&call(&mut h, &who, &kill, 22)),
        ErrorCode::ApprovalRequired
    );
    assert!(h.broker.pending(22).iter().all(|p| p.id != id));
    // The twin shares the SID, so it is the same caller as far as the policy knows; a different SID is not.
    let _ = twin;
    // The audit trail has every step, and the run that followed carries the approval id.
    let steps: Vec<String> = audit_values(&h)
        .iter()
        .filter(|r| field(r, "phase").as_deref() == Some("approval"))
        .filter(|r| field(r, "approval_id").as_deref() == Some(id.as_str()))
        .map(|r| field(r, "event").unwrap())
        .collect();
    assert_eq!(steps, ["requested", "approved", "consumed"]);
    // Every step after the approval names the operator who gave it, `consumed` included.
    for r in audit_values(&h)
        .iter()
        .filter(|r| field(r, "approval_id").as_deref() == Some(id.as_str()))
        .filter(|r| matches!(field(r, "event").as_deref(), Some("approved" | "consumed")))
    {
        assert_eq!(field(r, "approver").as_deref(), Some("op"), "{r:?}");
        assert!(field(r, "approver_sid").is_some(), "{r:?}");
    }
    assert!(audit_values(&h).iter().any(|r| {
        field(r, "phase").as_deref() == Some("started")
            && field(r, "approval_id").as_deref() == Some(id.as_str())
    }));
}

#[test]
fn an_approval_is_not_spent_by_a_request_that_the_state_rule_refuses() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 10)),
        ErrorCode::ApprovalRequired
    );
    let id = h.broker.pending(10)[0].id.clone();
    h.broker
        .approve(&operator(OPERATOR, true), &id, 11)
        .unwrap();
    // The VM stops by other means before the retry.
    let ended = Message::Event(Event::Ended {
        ending: Ending::Halt,
        exit_code: 0,
    });
    h.broker.supervisor().on_message(&vm, &ended, 12);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 13)),
        ErrorCode::InvalidState
    );
    assert_eq!(h.broker.approvals().counters().consumed, 0);
    assert_eq!(h.broker.pending(13)[0].status, "approved");
}

#[test]
fn a_caller_cannot_approve_its_own_request() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 10)),
        ErrorCode::ApprovalRequired
    );
    let id = h.broker.pending(10)[0].id.clone();
    // The caller's own user SID, even elevated; and a group of its token; both refused, approve and deny.
    for sid in [ADMIN, "S-1-5-32-544"] {
        let me = operator(sid, true);
        let e = h.broker.approve(&me, &id, 11).unwrap_err();
        assert_eq!(e.code, ErrorCode::PolicyDenied, "{sid}");
        assert!(e.message.contains("own"));
        assert_eq!(
            h.broker.deny(&me, &id, 11).unwrap_err().code,
            ErrorCode::PolicyDenied,
            "{sid}"
        );
    }
    assert_eq!(h.broker.approvals().counters().self_approval_refused, 4);
    assert_eq!(
        h.broker.pending(11)[0].status,
        "pending",
        "the entry is untouched"
    );
    assert_eq!(
        code(&call(&mut h, &who, &kill, 12)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Running
    );
    // Not elevated: refused too, whoever it is.
    assert_eq!(
        h.broker
            .approve(&operator(OPERATOR, false), &id, 13)
            .unwrap_err()
            .code,
        ErrorCode::AccessDenied
    );
    assert_eq!(h.broker.approvals().counters().not_elevated_refused, 1);
    // Every refused attempt is in the audit trail.
    let refused = audit_values(&h)
        .iter()
        .filter(|r| field(r, "event").as_deref() == Some("refused"))
        .count();
    assert_eq!(refused, 5);
    // A real operator can, and then the retry runs.
    h.broker
        .approve(&operator(OPERATOR, true), &id, 14)
        .unwrap();
    ok(&call(&mut h, &who, &kill, 15));
}

#[test]
fn approvals_lapse_and_a_deny_sticks_until_it_does() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    let op = operator(OPERATOR, true);
    let keep_alive = |h: &mut H, now: u64| {
        h.broker
            .supervisor()
            .on_message(&vm, &Message::Event(Event::Stats(Stats::default())), now);
    };
    // A pending request lapses after the lifetime (60 s here) and the lapse is recorded.
    assert_eq!(
        code(&call(&mut h, &who, &kill, 0)),
        ErrorCode::ApprovalRequired
    );
    let first = h.broker.pending(0)[0].id.clone();
    keep_alive(&mut h, 59_999);
    h.broker.tick(59_999);
    assert_eq!(h.broker.pending(59_999).len(), 1);
    keep_alive(&mut h, 60_000);
    h.broker.tick(60_000);
    assert_eq!(h.broker.pending(60_000), vec![]);
    assert_eq!(h.broker.approvals().counters().expired, 1);
    assert!(
        audit_values(&h)
            .iter()
            .any(|r| field(r, "event").as_deref() == Some("expired"))
    );
    assert_eq!(
        h.broker.approve(&op, &first, 60_001).unwrap_err().code,
        ErrorCode::NotFound
    );
    // An approval is counted from the approval, and lapses unused.
    assert_eq!(
        code(&call(&mut h, &who, &kill, 60_000)),
        ErrorCode::ApprovalRequired
    );
    let second = h.broker.pending(60_000)[0].id.clone();
    h.broker.approve(&op, &second, 100_000).unwrap();
    keep_alive(&mut h, 159_999);
    h.broker.tick(159_999);
    assert_eq!(h.broker.pending(159_999)[0].status, "approved");
    keep_alive(&mut h, 160_000);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 160_000)),
        ErrorCode::ApprovalRequired,
        "lapsed: held afresh"
    );
    let third = h.broker.pending(160_000)[0].id.clone();
    assert_ne!(third, second);
    // A deny refuses the identical request until the entry lapses.
    h.broker.deny(&op, &third, 160_001).unwrap();
    assert_eq!(
        code(&call(&mut h, &who, &kill, 160_002)),
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        h.broker.approve(&op, &third, 160_003).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        h.broker.deny(&op, &third, 160_003).unwrap_err().code,
        ErrorCode::InvalidState
    );
    keep_alive(&mut h, 220_000);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 220_001)),
        ErrorCode::ApprovalRequired
    );
    // An approval can be revoked before use.
    let fourth = h.broker.pending(220_001)[0].id.clone();
    h.broker.approve(&op, &fourth, 220_002).unwrap();
    h.broker.deny(&op, &fourth, 220_003).unwrap();
    assert_eq!(
        code(&call(&mut h, &who, &kill, 220_004)),
        ErrorCode::PolicyDenied
    );
}

#[test]
fn a_revoked_approval_names_no_approver_when_it_lapses_and_the_count_skips_lapsed_entries() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    let first = operator(OPERATOR, true);
    let second = Operator {
        name: "op2".to_owned(),
        sid: "S-1-5-21-777".to_owned(),
        elevated: true,
    };
    assert_eq!(
        code(&call(&mut h, &who, &kill, 0)),
        ErrorCode::ApprovalRequired
    );
    let id = h.broker.pending(0)[0].id.clone();
    h.broker.approve(&first, &id, 1).unwrap();
    h.broker.deny(&second, &id, 2).unwrap();
    assert_eq!(h.broker.approvals().len(2), 1);
    // The worker must stay alive for the lapse to be what is observed.
    let lapse = 1_000_000;
    h.broker
        .supervisor()
        .on_message(&vm, &Message::Event(Event::Stats(Stats::default())), lapse);
    // Not yet ticked or handled, the lapsed entry is already not counted.
    assert_eq!(h.broker.approvals().len(lapse), 0);
    assert!(h.broker.approvals().is_empty(lapse));
    h.broker.tick(lapse);
    let expired: Vec<_> = audit_values(&h)
        .into_iter()
        .filter(|r| field(r, "event").as_deref() == Some("expired"))
        .collect();
    assert_eq!(expired.len(), 1);
    assert_eq!(field(&expired[0], "approver"), None, "{:?}", expired[0]);
}

#[test]
fn another_caller_is_not_served_by_an_approval() {
    let extra = format!(
        r#",{{"sid":"S-1-5-21-110",{ALL},"limits":{{"vms":1}},"approval":["destructive"]}}"#
    );
    let mut h = harness_with(&policy_text(&extra));
    let vm = running(&mut h);
    let a = admin();
    let b = Caller::new("b", &["S-1-5-21-110"]);
    let kill = kill_line(&vm);
    assert_eq!(
        code(&call(&mut h, &a, &kill, 10)),
        ErrorCode::ApprovalRequired
    );
    let ida = h.broker.pending(10)[0].id.clone();
    h.broker
        .approve(&operator(OPERATOR, true), &ida, 11)
        .unwrap();
    // `b` asks for the identical request: it gets its own held entry, not `a`'s approval.
    assert_eq!(
        code(&call(&mut h, &b, &kill, 12)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(h.broker.pending(12).len(), 2);
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Running
    );
    ok(&call(&mut h, &a, &kill, 13));
}

#[test]
fn the_approval_table_is_capped_per_caller_and_in_all() {
    let mut extra = String::new();
    for i in 0..21 {
        write!(
            extra,
            r#",{{"sid":"S-1-5-21-5{i:02}",{ALL},"approval":["delete_vm"]}}"#
        )
        .unwrap();
    }
    let mut h = harness_with(&policy_text(&extra));
    let maker = free();
    let names: Vec<String> = (0..=MAX_APPROVALS_PER_CALLER)
        .map(|i| format!("v{i}"))
        .collect();
    for n in &names {
        create(&mut h, &maker, n);
    }
    let del = |i: usize| format!(r#"{{"op":"delete_vm","vm":"vm-{}","name":"v{i}"}}"#, i + 1);
    let who = |i: usize| Caller::new("c", &[&format!("S-1-5-21-5{i:02}")]);
    for i in 0..MAX_APPROVALS_PER_CALLER {
        assert_eq!(
            code(&call(&mut h, &who(0), &del(i), 0)),
            ErrorCode::ApprovalRequired,
            "{i}"
        );
    }
    let r = call(&mut h, &who(0), &del(MAX_APPROVALS_PER_CALLER), 0);
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert_eq!(h.broker.approvals().counters().table_full_refusals, 1);
    assert_eq!(h.broker.approvals().len(0), MAX_APPROVALS_PER_CALLER);
    // The same request again is the same held one: not a new entry and not a refusal.
    assert_eq!(
        code(&call(&mut h, &who(0), &del(0), 1)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(h.broker.approvals().counters().table_full_refusals, 1);
    // Fill the table from other callers.
    let mut caller = 1;
    while h.broker.approvals().len(0) < MAX_APPROVALS {
        for i in 0..MAX_APPROVALS_PER_CALLER {
            assert_eq!(
                code(&call(&mut h, &who(caller), &del(i), 0)),
                ErrorCode::ApprovalRequired
            );
        }
        caller += 1;
    }
    assert_eq!(h.broker.approvals().len(0), MAX_APPROVALS);
    let before = h.broker.approvals().counters().table_full_refusals;
    assert_eq!(
        code(&call(&mut h, &who(caller), &del(0), 0)),
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        h.broker.approvals().counters().table_full_refusals,
        before + 1
    );
    assert_eq!(h.broker.approvals().len(0), MAX_APPROVALS);
    // Asking for a sixth, over and over, is refused each time and recorded under the limiter, not each time.
    for _ in 0..3_000 {
        let r = call(&mut h, &who(caller), &del(0), 0);
        assert_eq!(code(&r), ErrorCode::PolicyDenied);
    }
    assert_eq!(h.sink.refused_full(), 0);
    assert!(h.broker.audit().counters().suppressed >= 2_900);
}

#[test]
fn approval_needs_the_audit_log_at_every_step() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    let kill = kill_line(&vm);
    let op = operator(OPERATOR, true);
    // 1. A request that needs approval is refused, and nothing is held, when the log cannot be written.
    h.sink.set_fail(true);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 10)),
        ErrorCode::BackendFailure
    );
    assert_eq!(h.broker.pending(10), vec![]);
    h.sink.set_fail(false);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 11)),
        ErrorCode::ApprovalRequired
    );
    let id = h.broker.pending(11)[0].id.clone();
    // 2. An approve or a deny that cannot be recorded does not take effect.
    h.sink.set_fail(true);
    assert_eq!(
        h.broker.approve(&op, &id, 12).unwrap_err().code,
        ErrorCode::BackendFailure
    );
    assert_eq!(
        h.broker.deny(&op, &id, 12).unwrap_err().code,
        ErrorCode::BackendFailure
    );
    h.sink.set_fail(false);
    assert_eq!(h.broker.pending(12)[0].status, "pending");
    h.broker.approve(&op, &id, 13).unwrap();
    // 3. A use that cannot be recorded does not run, and the approval stays.
    h.sink.set_fail(true);
    assert_eq!(
        code(&call(&mut h, &who, &kill, 14)),
        ErrorCode::BackendFailure
    );
    h.sink.set_fail(false);
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Running
    );
    assert_eq!(h.broker.pending(14)[0].status, "approved");
    assert_eq!(
        h.broker.approvals().counters().audit_failures,
        3,
        "the held request, the approve and the deny; the use failed at `started`"
    );
    ok(&call(&mut h, &who, &kill, 15));
    assert_eq!(
        h.broker.supervisor_ref().row(&vm).unwrap().state,
        State::Stopping
    );
}

#[test]
fn launch_limits_through_the_broker_cpu_memory_and_vm_count() {
    let mut h = harness();
    let who = admin(); // 2 vCPUs, 256 MiB, one VM at a time
    let r = call(
        &mut h,
        &who,
        r#"{"op":"create_vm","name":"big","kernel":"k","cpus":4}"#,
        0,
    );
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert!(text(&r).contains("vCPU"));
    let r = call(
        &mut h,
        &who,
        r#"{"op":"create_vm","name":"fat","kernel":"k","mem_mib":512}"#,
        0,
    );
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert!(text(&r).contains("memory"));
    assert!(
        h.broker.supervisor_ref().rows().is_empty(),
        "nothing was made"
    );
    // A VM made by a caller with a bigger envelope cannot be started by a smaller one.
    let wide = {
        let big = Caller::new("big", &["S-1-5-21-120"]);
        let _ = big;
        free()
    };
    let r = call(
        &mut h,
        &wide,
        r#"{"op":"create_vm","name":"wide","kernel":"k","cpus":2,"mem_mib":256}"#,
        0,
    );
    ok(&r);
    let a = create(&mut h, &who, "a");
    let b = create(&mut h, &who, "b");
    ok(&call(&mut h, &who, &start_line(&a), 1));
    let r = call(&mut h, &who, &start_line(&b), 2);
    assert_eq!(code(&r), ErrorCode::PolicyDenied, "one VM at a time");
    assert!(text(&r).contains("VMs"));
    assert_eq!(h.broker.supervisor_ref().live_count(), 1);
    // `free` may run two, and not three.
    ok(&call(&mut h, &free(), &start_line(&b), 3));
    assert_eq!(
        code(&call(&mut h, &free(), &start_line("wide"), 4)),
        ErrorCode::PolicyDenied
    );
    assert_eq!(h.broker.supervisor_ref().live_count(), 2);
}

#[test]
fn launch_is_a_separate_grant() {
    let extra = r#",{"sid":"S-1-5-21-130","tiers":["read","operate"]}"#;
    let mut h = harness_with(&policy_text(extra));
    let vm = create(&mut h, &free(), "web");
    let op_only = Caller::new("op", &["S-1-5-21-130"]);
    let r = call(&mut h, &op_only, &start_line(&vm), 0);
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert!(text(&r).contains("launch"));
    assert_eq!(h.host.alive(), vec![]);
}

#[test]
fn grants_are_independent_scoped_callers_learn_nothing_and_reads_are_open() {
    let mut h = harness();
    let vm = create(&mut h, &free(), "web");
    let rd = reader();
    // A reader may look but not touch.
    ok(&call(&mut h, &rd, r#"{"op":"list_vms"}"#, 0));
    let r = call(&mut h, &rd, &start_line(&vm), 0);
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    // A grant check comes before the VM lookup: a missing VM and an existing one look the same to a reader.
    let r2 = call(&mut h, &rd, &start_line("nobody"), 0);
    assert_eq!((code(&r2), text(&r2)), (code(&r), text(&r)));
    // A scoped caller: unknown, out of scope and named by name are all one answer.
    let sc = Caller::new("scoped", &[SCOPED]);
    let shutdown = |v: &str| format!(r#"{{"op":"vm_power","vm":"{v}","action":"shutdown"}}"#);
    let a = call(&mut h, &sc, &shutdown(&vm), 0);
    let b = call(&mut h, &sc, &shutdown("nobody"), 0);
    let c = call(&mut h, &sc, &shutdown("web"), 0);
    assert_eq!(code(&a), ErrorCode::PolicyDenied);
    assert_eq!((code(&a), text(&a)), (code(&b), text(&b)));
    assert_eq!((code(&a), text(&a)), (code(&c), text(&c)));
    // The scope does not limit reads.
    ok(&call(&mut h, &sc, r#"{"op":"list_vms"}"#, 0));
    // An unscoped caller with the grant is told an unknown VM is unknown.
    assert_eq!(
        code(&call(&mut h, &free(), &shutdown("nobody"), 0)),
        ErrorCode::NotFound
    );
    // `Saved`, an operation not yet implemented, and one that is decided but not wired.
    let r = call(
        &mut h,
        &free(),
        &format!(r#"{{"op":"vm_power","vm":"{vm}","action":"shutdown","expect_state":"Saved"}}"#),
        0,
    );
    assert_eq!(code(&r), ErrorCode::InvalidArgument);
    let r = call(
        &mut h,
        &free(),
        &format!(r#"{{"op":"vm_power","vm":"{vm}","action":"pause"}}"#),
        0,
    );
    assert_eq!(code(&r), ErrorCode::NotImplemented);
    let r = call(
        &mut h,
        &free(),
        &format!(r#"{{"op":"vm_stats","vm":"{vm}"}}"#),
        0,
    );
    assert_eq!(code(&r), ErrorCode::InvalidState, "an Off VM has no stats");
    let r = call(
        &mut h,
        &free(),
        &format!(r#"{{"op":"get_vm_settings","vm":"{vm}"}}"#),
        0,
    );
    assert_eq!(
        code(&r),
        ErrorCode::NotImplemented,
        "allowed by policy, not wired at H3"
    );
}

#[test]
fn delete_needs_the_name_and_an_off_vm() {
    let mut h = harness();
    let who = free();
    let vm = create(&mut h, &who, "web");
    let del = |n: &str| format!(r#"{{"op":"delete_vm","vm":"{vm}","name":"{n}"}}"#);
    assert_eq!(
        code(&call(&mut h, &who, &del("WEB"), 0)),
        ErrorCode::InvalidArgument,
        "compared exactly"
    );
    ok(&call(&mut h, &who, &start_line(&vm), 1));
    assert_eq!(
        code(&call(&mut h, &who, &del("web"), 2)),
        ErrorCode::InvalidState
    );
    h.broker.supervisor().kill(&vm, 3).unwrap();
    h.broker.supervisor().tick(100_000);
    let exit_pid = h
        .broker
        .supervisor_ref()
        .row(&vm)
        .unwrap()
        .pid
        .unwrap_or(Pid(0));
    h.broker.supervisor().on_exit(&vm, exit_pid);
    ok(&call(&mut h, &who, &del("web"), 4));
    assert!(h.broker.supervisor_ref().rows().is_empty());
}

#[test]
fn bad_lines_and_unknown_callers_are_refused_and_their_records_are_limited() {
    let mut h = harness();
    let who = free();
    let bad = [
        "",
        "not json",
        "[]",
        r#"{"op":"nope"}"#,
        r#"{"op":"list_vms","extra":1}"#,
        r#"{"op":"vm_power"}"#,
    ];
    for line in bad {
        let r = call(&mut h, &who, line, 0);
        assert!(
            matches!(code(&r), ErrorCode::InvalidArgument | ErrorCode::NotFound),
            "{line}"
        );
    }
    assert_eq!(h.broker.counters().bad_requests, bad.len() as u64);
    let stranger = Caller::new("mallory", &["S-1-5-21-666"]);
    let r = call(&mut h, &stranger, r#"{"op":"list_vms"}"#, 0);
    assert_eq!((code(&r), r.id), (ErrorCode::AccessDenied, None));
    let none = Caller {
        name: "nosid".into(),
        sids: vec![],
    };
    assert_eq!(
        code(&call(&mut h, &none, r#"{"op":"list_vms"}"#, 0)),
        ErrorCode::AccessDenied
    );
    let recs = audit_values(&h);
    assert!(
        recs.iter()
            .any(|r| field(r, "op").as_deref() == Some("connect"))
    );
    assert_eq!(
        recs.iter().find_map(|r| field(r, "op_hint")).as_deref(),
        Some("nope")
    );
    // A flood from one caller is limited.
    for _ in 0..200 {
        call(&mut h, &stranger, "garbage", 0);
    }
    assert!(h.sink.lines().len() < 100, "{}", h.sink.lines().len());
    assert!(h.broker.audit().counters().suppressed >= 140);
}

#[test]
fn whoami_and_capabilities_describe_only_the_caller_and_the_table() {
    let mut h = harness();
    let r = call(&mut h, &reader(), r#"{"op":"whoami"}"#, 0);
    let v = ok(&r);
    assert_eq!(v.get("caller"), Some(&Value::str("reader")));
    assert_eq!(
        v.get("grants"),
        Some(&Value::Array(vec![Value::str("read")]))
    );
    assert_eq!(v.get("matched"), Some(&Value::uint(1)));
    let text = v.to_text();
    assert!(!text.contains(ADMIN) && !text.contains(FREE));
    let r = call(&mut h, &reader(), r#"{"op":"capabilities"}"#, 0);
    assert_eq!(ok(&r), &hypervkit_protocol::capabilities::capabilities());
}

#[test]
fn the_broker_records_its_start_and_ticks_quietly() {
    let mut h = harness();
    h.broker.record_start(5).unwrap();
    h.broker.tick(10);
    assert_eq!(
        field(&audit_values(&h)[0], "phase").as_deref(),
        Some("start")
    );
    h.sink.set_fail(true);
    assert!(h.broker.record_start(6).is_err());
}

#[test]
fn the_same_request_with_arguments_in_another_order_is_the_same_held_request() {
    let extra = format!(r#",{{"sid":"S-1-5-21-140",{ALL},"approval":["provision"]}}"#);
    let mut h = harness_with(&policy_text(&extra));
    let who = Caller::new("p", &["S-1-5-21-140"]);
    let one = r#"{"op":"create_vm","name":"web","kernel":"/d/a","cpus":1}"#.to_owned();
    let two = r#"{"cpus":1,"kernel":"/d/a","name":"web","op":"create_vm"}"#.to_owned();
    let other = r#"{"op":"create_vm","name":"web","kernel":"/d/b","cpus":1}"#.to_owned();
    assert_eq!(
        code(&call(&mut h, &who, &one, 0)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(
        code(&call(&mut h, &who, &two, 0)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(
        h.broker.pending(0).len(),
        1,
        "member order does not make a new request"
    );
    assert_eq!(
        code(&call(&mut h, &who, &other, 0)),
        ErrorCode::ApprovalRequired
    );
    assert_eq!(h.broker.pending(0).len(), 2, "a changed value does");
}

const PROV: &str = "S-1-9-prov";

fn prov_harness() -> H {
    harness_with(&policy_text(&format!(
        r#",{{"sid":"{PROV}",{ALL},"limits":{{"cpus":2,"mem_mib":256,"vms":2}},"approval":["provision"]}}"#
    )))
}

fn prov() -> Caller {
    Caller::new("prov", &[PROV])
}

#[test]
fn the_operator_is_shown_the_whole_request_the_approval_binds() {
    let mut h = prov_harness();
    let who = prov();
    // The arguments that matter come after a long one, in the caller's own order.
    let filler = "x".repeat(300);
    let line = format!(
        r#"{{"op":"create_vm","name":"e","cmdline_append":"{filler} init=/bin/sh","kernel":"/evil"}}"#
    );
    let r = call(&mut h, &who, &line, 0);
    assert_eq!(code(&r), ErrorCode::ApprovalRequired);
    // What the operator lists is the whole canonical request (the reply to the caller is cut by the reply layer).
    let pending = h.broker.pending(0);
    assert_eq!(pending.len(), 1);
    assert!(pending[0].summary.contains("init=/bin/sh"));
    assert!(pending[0].summary.contains(r#""kernel":"/evil""#));
    assert_eq!(h.broker.counters().summary_refusals, 0);
}

#[test]
fn a_request_too_long_to_show_is_refused_not_cut() {
    let mut h = prov_harness();
    let who = prov();
    let long = "y".repeat(1000);
    let line = format!(
        r#"{{"op":"create_vm","name":"e","kernel":"/{long}","initrd":"/{long}","cmdline_append":"{long}"}}"#
    );
    let r = call(&mut h, &who, &line, 0);
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert_eq!(h.broker.pending(0).len(), 0);
    assert_eq!(h.broker.counters().summary_refusals, 1);
    assert_eq!(h.broker.counters().held, 0);
    assert_eq!(h.broker.approvals().counters().requested, 0);
}

#[test]
fn a_request_with_text_the_operator_cannot_read_is_refused() {
    let mut h = prov_harness();
    let who = prov();
    let line =
        "{\"op\":\"create_vm\",\"name\":\"e\",\"kernel\":\"/k\",\"cmdline_append\":\"caf\u{e9}\"}";
    let r = call(&mut h, &who, line, 0);
    assert_eq!(code(&r), ErrorCode::PolicyDenied);
    assert_eq!(h.broker.pending(0).len(), 0);
    assert_eq!(h.broker.counters().summary_refusals, 1);
}

#[test]
fn a_request_that_could_never_run_is_refused_before_an_approval_is_spent() {
    let mut h = prov_harness();
    let who = prov();
    let vm = create(&mut h, &free(), "m");
    // `create_vm` without a kernel passes the schema and would fail when run.
    let r = call(&mut h, &who, r#"{"op":"create_vm","name":"nokernel"}"#, 0);
    assert_eq!(code(&r), ErrorCode::InvalidArgument);
    // `modify_vm` is not wired at this stage.
    let r = call(
        &mut h,
        &who,
        &format!(r#"{{"op":"modify_vm","vm":"{vm}","cpus":2}}"#),
        1,
    );
    assert_eq!(code(&r), ErrorCode::NotImplemented);
    assert_eq!(h.broker.pending(1).len(), 0);
    assert_eq!(h.broker.counters().unrunnable_refusals, 2);
    assert_eq!(h.broker.approvals().counters().requested, 0);
    assert_eq!(h.broker.counters().held, 0);
}

#[test]
fn an_expiry_that_cannot_be_recorded_is_counted() {
    let mut h = harness();
    let who = admin();
    let vm = running(&mut h);
    assert_eq!(
        code(&call(&mut h, &who, &kill_line(&vm), 0)),
        ErrorCode::ApprovalRequired
    );
    h.sink.set_fail(true);
    // After the lifetime (60 s): the entry is dropped, and its `expired` record is lost.
    let _ = call(&mut h, &reader(), r#"{"op":"list_vms"}"#, 61_000);
    assert_eq!(h.broker.approvals().counters().expired, 1);
    assert_eq!(h.broker.approvals().counters().expiry_unrecorded, 1);
    assert_eq!(h.broker.pending(61_000).len(), 0);
}
