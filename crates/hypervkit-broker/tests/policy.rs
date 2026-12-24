//! The policy engine: the table test of grant by operation by state by caller, the merge of entries, the file.

use hypervkit_broker::policy::{
    ApprovalRule, Caller, Context, Decision, Denial, Effective, Entry, GrantSet, Limits, Lookup,
    Policy, PolicyError, Reason, decide,
};
use hypervkit_broker::supervisor::VmState;
use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::json::Value;
use hypervkit_protocol::limits::{MAX_CALLER_SIDS, MAX_POLICY_ENTRIES, MAX_SCOPE_VMS};
use hypervkit_protocol::ops::{self, Grant, OPS};
use hypervkit_protocol::request::Request;

const VM: &str = "vm-1";

fn request(op: &str, action: Option<&str>, expect: Option<VmState>) -> Request {
    let info = ops::find(op).unwrap();
    let mut args = Vec::new();
    if let Some(a) = action {
        args.push(("action".to_owned(), Value::str(a)));
    }
    if op == "create_vm" {
        args.push(("name".to_owned(), Value::str("n")));
    }
    Request {
        id: None,
        op: info,
        vm: info.names_vm.then(|| VM.to_owned()),
        expect_state: expect.map(|s| s.name().to_owned()),
        args,
    }
}

fn eff(grants: GrantSet, vms: Option<&[&str]>) -> Effective {
    Effective {
        grants,
        vms: vms.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
        limits: Limits::APPROVED,
        approval: vec![],
        matched: 1,
    }
}

/// The grants an operation needs, written out from section 8 of the design (and hyperward's policy table for the
/// disk operations), independently of `OPS`.
fn needs(op: &str, action: Option<&str>) -> Vec<Grant> {
    match op {
        "whoami" | "capabilities" | "guest_hello" | "guest_read" | "guest_resize"
        | "guest_kill" | "guest_close" => vec![],
        "audit_tail"
        | "list_vms"
        | "subscribe"
        | "get_vm_settings"
        | "list_vm_disks"
        | "vm_stats"
        | "worker_list"
        | "definition_validate" => vec![Grant::Read],
        "vm_power" if action == Some("start") => vec![Grant::Operate, Grant::Launch],
        "vm_power" => vec![Grant::Operate],
        "create_vm" | "modify_vm" | "attach_vm_disk" | "detach_vm_disk" => vec![Grant::Provision],
        "console_attach" | "console_detach" => vec![Grant::Console],
        "console_write" | "guest_open" | "guest_start" | "guest_write" => vec![Grant::GuestExec],
        "vm_kill" | "delete_vm" => vec![Grant::Destructive],
        other => panic!("{other} is not in the design's table; classify it"),
    }
}

/// The states an operation applies in, written out independently of the engine.
fn states_ok(op: &str, action: Option<&str>, s: VmState) -> bool {
    use VmState::{Off, Paused, Running, Transitioning};
    match (op, action) {
        ("vm_power", Some("start"))
        | ("modify_vm" | "attach_vm_disk" | "detach_vm_disk" | "delete_vm", _) => s == Off,
        ("vm_power", Some("shutdown")) | ("guest_open", _) => s == Running,
        ("vm_kill" | "console_attach" | "console_write" | "vm_stats", _) => {
            matches!(s, Running | Paused | Transitioning)
        }
        _ => true,
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    NoGrants,
    ReadOnly,
    ExactlyNeeded,
    NeededAndRead,
    AllButOne(usize),
    ScopedOut,
    ScopedIn,
}

fn caller_for(kind: Kind, needed: &[Grant]) -> Effective {
    match kind {
        Kind::NoGrants => eff(GrantSet::none(), None),
        Kind::ReadOnly => eff(GrantSet::read_only(), None),
        Kind::ExactlyNeeded => eff(
            needed.iter().fold(GrantSet::none(), |s, g| s.with(*g)),
            None,
        ),
        Kind::NeededAndRead => eff(
            needed.iter().fold(GrantSet::read_only(), |s, g| s.with(*g)),
            None,
        ),
        Kind::AllButOne(i) => {
            // Everything except needed[i]: grants are independent, so `all` minus one is still refused.
            let mut set = GrantSet::none();
            for g in [
                Grant::Read,
                Grant::Operate,
                Grant::Launch,
                Grant::Provision,
                Grant::Console,
                Grant::GuestExec,
                Grant::Destructive,
            ] {
                if g != needed[i] {
                    set = set.with(g);
                }
            }
            eff(set, None)
        }
        Kind::ScopedOut => eff(GrantSet::all(), Some(&["vm-other"])),
        Kind::ScopedIn => eff(GrantSet::all(), Some(&[VM])),
    }
}

fn denial(code: ErrorCode, reason: Reason) -> Decision {
    Decision::Deny(Denial { code, reason })
}

/// What the table says must happen.
fn expected(
    op: &str,
    action: Option<&str>,
    e: &Effective,
    state: Option<VmState>,
    expect: Option<VmState>,
) -> Decision {
    let info = ops::find(op).unwrap();
    let need = needs(op, action);
    if need.is_empty() {
        // The five guest-session operations have no grant: they are refused outright until stage H9 has sessions.
        return if op.starts_with("guest_") {
            denial(ErrorCode::NotImplemented, Reason::NotImplemented)
        } else {
            Decision::Allow
        };
    }
    for g in &need {
        if !e.grants.contains(*g) {
            return denial(ErrorCode::PolicyDenied, Reason::MissingGrant(*g));
        }
    }
    if need != [Grant::Read] {
        if let Some(scope) = &e.vms {
            if !info.names_vm || !scope.iter().any(|v| v == VM) {
                return denial(ErrorCode::PolicyDenied, Reason::OutOfScope);
            }
        }
    }
    if expect == Some(VmState::Saved) {
        return denial(ErrorCode::InvalidArgument, Reason::SavedNotSupported);
    }
    if op == "vm_power"
        && ["turn_off", "save", "pause", "resume", "reset"].contains(&action.unwrap())
    {
        return denial(ErrorCode::NotImplemented, Reason::NotImplemented);
    }
    if info.names_vm {
        let reads = e.grants.contains(Grant::Read);
        let Some(actual) = state else {
            return if reads {
                denial(ErrorCode::NotFound, Reason::UnknownVm)
            } else {
                denial(ErrorCode::InvalidState, Reason::Hidden)
            };
        };
        let shown = reads.then_some(actual);
        if !reads && (expect.is_some_and(|x| x != actual) || !states_ok(op, action, actual)) {
            return denial(ErrorCode::InvalidState, Reason::Hidden);
        }
        if expect.is_some_and(|x| x != actual) {
            return denial(
                ErrorCode::InvalidState,
                Reason::StateMismatch { actual: shown },
            );
        }
        if !states_ok(op, action, actual) {
            return denial(
                ErrorCode::InvalidState,
                Reason::WrongState { actual: shown },
            );
        }
    }
    Decision::Allow
}

#[test]
fn grant_by_operation_by_state_by_caller_every_cell() {
    // Every operation in OPS is in the design's table (a new one must be classified here).
    for o in OPS {
        let actions: &[Option<&str>] = if o.op == "vm_power" {
            &[
                Some("start"),
                Some("shutdown"),
                Some("turn_off"),
                Some("save"),
                Some("pause"),
                Some("resume"),
                Some("reset"),
            ]
        } else {
            &[None]
        };
        for action in actions {
            let granted: Vec<Option<Grant>> = vec![o.grant];
            let need = needs(o.op, *action);
            assert_eq!(granted[0].is_some(), !need.is_empty(), "{}", o.op);
            if let Some(g) = o.grant {
                assert_eq!(need[0], g, "{}: table row and design disagree", o.op);
            }
        }
    }
    let states = [
        Some(VmState::Running),
        Some(VmState::Off),
        Some(VmState::Paused),
        Some(VmState::Transitioning),
        None,
    ];
    let mut cells = 0_u32;
    for o in OPS {
        let actions: &[Option<&str>] = if o.op == "vm_power" {
            &[
                Some("start"),
                Some("shutdown"),
                Some("turn_off"),
                Some("save"),
                Some("pause"),
                Some("resume"),
                Some("reset"),
            ]
        } else {
            &[None]
        };
        let expects: Vec<Option<VmState>> = if o.expect_state {
            std::iter::once(None)
                .chain(VmState::ALL.into_iter().map(Some))
                .collect()
        } else {
            vec![None]
        };
        for action in actions {
            let need = needs(o.op, *action);
            let mut kinds = vec![
                Kind::NoGrants,
                Kind::ReadOnly,
                Kind::ExactlyNeeded,
                Kind::NeededAndRead,
                Kind::ScopedOut,
                Kind::ScopedIn,
            ];
            kinds.extend((0..need.len()).map(Kind::AllButOne));
            for kind in kinds {
                let e = caller_for(kind, &need);
                for state in states {
                    for expect in &expects {
                        let req = request(o.op, *action, *expect);
                        let ctx = Context {
                            vm_state: state,
                            vm_spec: Some((1, 64)),
                            live_vms: 0,
                        };
                        let want = expected(o.op, *action, &e, state, *expect);
                        let got = decide(&e, &req, &ctx);
                        assert_eq!(
                            got, want,
                            "op {} action {:?} caller {:?} state {:?} expect {:?}",
                            o.op, action, kind, state, expect
                        );
                        cells += 1;
                    }
                }
            }
        }
    }
    assert!(cells > 3000, "only {cells} cells");
}

#[test]
fn the_start_row_is_the_single_instance_rule_at_the_engine() {
    let e = eff(GrantSet::all(), None);
    for (state, ok) in [
        (VmState::Off, true),
        (VmState::Running, false),
        (VmState::Transitioning, false),
        (VmState::Paused, false),
    ] {
        let ctx = Context {
            vm_state: Some(state),
            vm_spec: Some((1, 64)),
            live_vms: 0,
        };
        let got = decide(&e, &request("vm_power", Some("start"), None), &ctx);
        assert_eq!(got == Decision::Allow, ok, "{state:?}");
    }
}

#[test]
fn a_caller_without_read_is_not_told_the_actual_state() {
    let e = eff(GrantSet::none().with(Grant::Operate), None);
    let ctx = Context {
        vm_state: Some(VmState::Running),
        vm_spec: None,
        live_vms: 0,
    };
    let Decision::Deny(d) = decide(
        &e,
        &request("vm_power", Some("shutdown"), Some(VmState::Off)),
        &ctx,
    ) else {
        panic!()
    };
    assert_eq!(d.reason, Reason::Hidden);
    assert!(!d.reason.text().contains("Running"));
    // The three ways to be refused look the same: an unknown VM, a state that is not the expected one, and a state
    // the operation does not apply in. Only the caller's own success tells more.
    let answer = |state: Option<VmState>, expect: Option<VmState>, action: &str| {
        let ctx = Context {
            vm_state: state,
            vm_spec: None,
            live_vms: 0,
        };
        decide(&e, &request("vm_power", Some(action), expect), &ctx)
    };
    let unknown = answer(None, None, "shutdown");
    let mismatch = answer(Some(VmState::Running), Some(VmState::Off), "shutdown");
    let wrong = answer(Some(VmState::Off), None, "shutdown");
    assert_eq!(unknown, mismatch);
    assert_eq!(mismatch, wrong);
    let e = eff(GrantSet::read_only().with(Grant::Operate), None);
    let Decision::Deny(d) = decide(
        &e,
        &request("vm_power", Some("shutdown"), Some(VmState::Off)),
        &ctx,
    ) else {
        panic!()
    };
    assert!(d.reason.text().contains("Running"));
}

#[test]
fn launch_limits_cpu_memory_and_vm_count() {
    let mut e = eff(
        GrantSet::read_only()
            .with(Grant::Operate)
            .with(Grant::Launch),
        None,
    );
    e.limits = Limits {
        max_cpus: 2,
        max_mem_mib: 256,
        max_vms: 1,
    };
    let req = request("vm_power", Some("start"), None);
    let case = |e: &Effective, cpus: u32, mem: u32, live: usize| {
        decide(
            e,
            &req,
            &Context {
                vm_state: Some(VmState::Off),
                vm_spec: Some((cpus, mem)),
                live_vms: live,
            },
        )
    };
    assert_eq!(
        case(&e, 2, 256, 0),
        Decision::Allow,
        "the envelope itself is allowed"
    );
    assert_eq!(
        case(&e, 3, 256, 0),
        denial(ErrorCode::PolicyDenied, Reason::LimitCpus)
    );
    assert_eq!(
        case(&e, 2, 257, 0),
        denial(ErrorCode::PolicyDenied, Reason::LimitMemory)
    );
    assert_eq!(
        case(&e, 2, 256, 1),
        denial(ErrorCode::PolicyDenied, Reason::LimitVms)
    );
    assert_eq!(
        case(&e, 2, 256, 5),
        denial(ErrorCode::PolicyDenied, Reason::LimitVms)
    );
    // CPU is checked before memory before count.
    assert_eq!(
        case(&e, 3, 257, 1),
        denial(ErrorCode::PolicyDenied, Reason::LimitCpus)
    );
    assert_eq!(
        case(&e, 1, 257, 1),
        denial(ErrorCode::PolicyDenied, Reason::LimitMemory)
    );
    // Without `launch`, a start is refused whatever the limits are; with it but not `operate`, too.
    let no_launch = eff(GrantSet::none().with(Grant::Operate), None);
    let ctx = Context {
        vm_state: Some(VmState::Off),
        vm_spec: Some((1, 64)),
        live_vms: 0,
    };
    assert_eq!(
        decide(&no_launch, &req, &ctx),
        denial(ErrorCode::PolicyDenied, Reason::MissingGrant(Grant::Launch))
    );
    let no_operate = eff(GrantSet::none().with(Grant::Launch), None);
    assert_eq!(
        decide(&no_operate, &req, &ctx),
        denial(
            ErrorCode::PolicyDenied,
            Reason::MissingGrant(Grant::Operate)
        )
    );
    // A larger envelope is a larger entry, and more VMs need a larger count.
    e.limits = Limits {
        max_cpus: 4,
        max_mem_mib: 1024,
        max_vms: 2,
    };
    assert_eq!(case(&e, 4, 1024, 1), Decision::Allow);
    assert_eq!(
        case(&e, 4, 1024, 2),
        denial(ErrorCode::PolicyDenied, Reason::LimitVms)
    );
    // A definition the engine cannot see is refused, not waved through.
    let unknown = Context {
        vm_state: Some(VmState::Off),
        vm_spec: None,
        live_vms: 0,
    };
    assert_eq!(
        decide(&e, &req, &unknown),
        denial(ErrorCode::PolicyDenied, Reason::LimitCpus)
    );
}

#[test]
fn definition_limits_apply_to_create_and_modify_including_the_defaults() {
    let mut e = eff(GrantSet::none().with(Grant::Provision), None);
    let create = |extra: Vec<(&str, u64)>| {
        let mut r = request("create_vm", None, None);
        r.args.extend(
            extra
                .into_iter()
                .map(|(k, v)| (k.to_owned(), Value::uint(v))),
        );
        r
    };
    let ctx = Context::default();
    assert_eq!(
        decide(&e, &create(vec![]), &ctx),
        Decision::Allow,
        "the defaults fit the envelope"
    );
    assert_eq!(
        decide(&e, &create(vec![("cpus", 3)]), &ctx),
        denial(ErrorCode::PolicyDenied, Reason::LimitCpus)
    );
    assert_eq!(
        decide(&e, &create(vec![("mem_mib", 512)]), &ctx),
        denial(ErrorCode::PolicyDenied, Reason::LimitMemory)
    );
    e.limits.max_mem_mib = 128;
    assert_eq!(
        decide(&e, &create(vec![]), &ctx),
        denial(ErrorCode::PolicyDenied, Reason::LimitMemory),
        "the default memory is checked too"
    );
    let modify = |extra: Vec<(&str, u64)>| {
        let mut r = request("modify_vm", None, None);
        r.args.extend(
            extra
                .into_iter()
                .map(|(k, v)| (k.to_owned(), Value::uint(v))),
        );
        r
    };
    let off = Context {
        vm_state: Some(VmState::Off),
        ..Context::default()
    };
    assert_eq!(
        decide(&e, &modify(vec![]), &off),
        Decision::Allow,
        "a patch that names nothing asks for nothing"
    );
    assert_eq!(
        decide(&e, &modify(vec![("mem_mib", 129)]), &off),
        denial(ErrorCode::PolicyDenied, Reason::LimitMemory)
    );
}

fn entry(sid: &str, tiers: &[Grant]) -> Entry {
    let mut e = Entry::new(sid);
    e.grants = tiers.iter().fold(GrantSet::none(), |s, g| s.with(*g));
    e
}

#[test]
fn entries_intersect_and_order_does_not_matter() {
    let mut user = entry(
        "S-1-5-21-1",
        &[
            Grant::Read,
            Grant::Operate,
            Grant::Launch,
            Grant::Destructive,
        ],
    );
    user.vms = Some(vec!["vm-1".into(), "vm-2".into()]);
    user.limits = Limits {
        max_cpus: 4,
        max_mem_mib: 1024,
        max_vms: 3,
    };
    user.approval = vec![ApprovalRule::Grant(Grant::Destructive)];
    let mut group = entry(
        "S-1-5-32-9",
        &[Grant::Read, Grant::Operate, Grant::Provision],
    );
    group.vms = Some(vec!["vm-2".into(), "vm-3".into()]);
    group.limits = Limits {
        max_cpus: 8,
        max_mem_mib: 512,
        max_vms: 2,
    };
    group.approval = vec![ApprovalRule::Op("create_vm")];
    let open = entry("S-1-1-0", &[Grant::Read, Grant::Operate, Grant::Launch]);
    let caller = Caller::new("alice", &["S-1-5-21-1", "S-1-5-32-9", "S-1-1-0"]);
    let mut seen = Vec::new();
    for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
        let all = [user.clone(), group.clone(), open.clone()];
        let p = Policy::new(order.iter().map(|i| all[*i].clone()).collect(), 300).unwrap();
        let Lookup::Found(e) = p.lookup(&caller) else {
            panic!()
        };
        seen.push(e);
    }
    let e = &seen[0];
    assert_eq!(e.matched, 3);
    assert_eq!(
        e.grants.names(),
        vec!["read", "operate"],
        "a grant needs every entry"
    );
    assert_eq!(
        e.vms.as_deref(),
        Some(&["vm-2".to_owned()][..]),
        "scopes intersect; an unscoped entry does not widen"
    );
    assert_eq!(
        e.limits,
        Limits {
            max_cpus: 2,
            max_mem_mib: 256,
            max_vms: 1
        },
        "each limit is the smallest"
    );
    assert_eq!(e.approval.len(), 2, "approval is the union");
    for other in &seen {
        assert_eq!(other.grants, e.grants);
        assert_eq!(other.vms, e.vms);
        assert_eq!(other.limits, e.limits);
    }
    // A group can only narrow: the broad entry listed first changes nothing.
    let p = Policy::new(vec![open, user], 300).unwrap();
    let Lookup::Found(e) = p.lookup(&Caller::new("a", &["S-1-5-21-1", "S-1-1-0"])) else {
        panic!()
    };
    assert!(!e.grants.contains(Grant::Destructive));
}

#[test]
fn a_caller_with_no_entry_or_too_many_sids_gets_nothing() {
    let p = Policy::new(vec![entry("S-1-5-21-1", &[Grant::Read])], 300).unwrap();
    assert_eq!(
        p.lookup(&Caller::new("bob", &["S-1-5-21-2"])),
        Lookup::NoEntry
    );
    assert_eq!(
        p.lookup(&Caller {
            name: "x".into(),
            sids: vec![]
        }),
        Lookup::NoEntry
    );
    let mut sids: Vec<String> = (0..MAX_CALLER_SIDS).map(|i| format!("S-1-5-{i}")).collect();
    sids.push("S-1-5-21-1".to_owned());
    assert!(sids.len() > MAX_CALLER_SIDS);
    // The matching SID is past the cap, so the intersection could be incomplete: refuse.
    assert_eq!(
        p.lookup(&Caller {
            name: "x".into(),
            sids
        }),
        Lookup::TooManySids
    );
    let mut at_cap: Vec<String> = (0..MAX_CALLER_SIDS - 1)
        .map(|i| format!("S-1-5-{i}"))
        .collect();
    at_cap.push("S-1-5-21-1".to_owned());
    assert!(matches!(
        p.lookup(&Caller {
            name: "x".into(),
            sids: at_cap
        }),
        Lookup::Found(_)
    ));
}

#[test]
fn an_entry_with_no_tiers_is_read_only_and_an_empty_list_is_nothing() {
    let p = Policy::parse(br#"{"callers":[{"sid":"S-1-5-21-1"},{"sid":"S-1-5-21-2","tiers":[]}]}"#)
        .unwrap();
    let Lookup::Found(a) = p.lookup(&Caller::new("a", &["S-1-5-21-1"])) else {
        panic!()
    };
    assert_eq!(a.grants, GrantSet::read_only());
    assert_eq!(
        a.limits,
        Limits::APPROVED,
        "the default is the approved envelope"
    );
    let Lookup::Found(b) = p.lookup(&Caller::new("b", &["S-1-5-21-2"])) else {
        panic!()
    };
    assert_eq!(
        b.grants,
        GrantSet::none(),
        "the list is exact when it is given"
    );
}

#[test]
fn the_policy_file() {
    let good = br#"{
      "approval_ttl_seconds": 60,
      "callers": [
        {"sid":"S-1-5-21-1","tiers":["read","operate","launch","guest-exec","guest_exec"],
         "vms":["vm-1"],"limits":{"cpus":2,"mem_mib":256,"vms":1},"approval":["destructive","vm_power"]}
      ]}"#;
    let p = Policy::parse(good).unwrap();
    assert_eq!(p.approval_ttl_ms(), 60_000);
    let e = &p.entries()[0];
    assert_eq!(
        e.grants.names(),
        vec!["read", "operate", "launch", "guest-exec"]
    );
    assert_eq!(
        e.approval,
        vec![
            ApprovalRule::Grant(Grant::Destructive),
            ApprovalRule::Op("vm_power")
        ]
    );
    assert_eq!(Policy::parse(b"{}").unwrap().approval_ttl_ms(), 300_000);

    let bad: &[(&str, &[u8])] = &[
        ("not an object", b"[]"),
        ("unknown top member", br#"{"audit_file":"x"}"#),
        ("hyperward's copy_paths", br#"{"copy_paths":[]}"#),
        (
            "unknown entry member",
            br#"{"callers":[{"sid":"S-1-1","switches":["x"]}]}"#,
        ),
        (
            "a TPM limit (in scope, not in the MVP, stage not yet chosen)",
            br#"{"callers":[{"sid":"S-1-1","limits":{"allow_tpm":1}}]}"#,
        ),
        ("missing sid", br#"{"callers":[{"tiers":["read"]}]}"#),
        ("a name for a SID", br#"{"callers":[{"sid":"alice"}]}"#),
        (
            "unknown tier",
            br#"{"callers":[{"sid":"S-1-1","tiers":["root"]}]}"#,
        ),
        (
            "tiers not a list",
            br#"{"callers":[{"sid":"S-1-1","tiers":"read"}]}"#,
        ),
        (
            "approval on read",
            br#"{"callers":[{"sid":"S-1-1","approval":["read"]}]}"#,
        ),
        (
            "approval on a read operation",
            br#"{"callers":[{"sid":"S-1-1","approval":["list_vms"]}]}"#,
        ),
        (
            "approval on a guest operation",
            br#"{"callers":[{"sid":"S-1-1","approval":["guest_start"]}]}"#,
        ),
        (
            "approval on an unknown word",
            br#"{"callers":[{"sid":"S-1-1","approval":["delet_vm"]}]}"#,
        ),
        ("ttl too small", br#"{"approval_ttl_seconds":9}"#),
        ("ttl too large", br#"{"approval_ttl_seconds":3601}"#),
        (
            "zero cpus",
            br#"{"callers":[{"sid":"S-1-1","limits":{"cpus":0}}]}"#,
        ),
        (
            "memory too small",
            br#"{"callers":[{"sid":"S-1-1","limits":{"mem_mib":15}}]}"#,
        ),
        (
            "vm count past the table",
            br#"{"callers":[{"sid":"S-1-1","limits":{"vms":65}}]}"#,
        ),
        (
            "a negative limit",
            br#"{"callers":[{"sid":"S-1-1","limits":{"cpus":-1}}]}"#,
        ),
        (
            "a VM id with a slash",
            br#"{"callers":[{"sid":"S-1-1","vms":["a/b"]}]}"#,
        ),
        ("duplicate key", br#"{"callers":[],"callers":[]}"#),
    ];
    for (what, text) in bad {
        assert!(Policy::parse(text).is_err(), "{what} was accepted");
    }
    assert!(matches!(
        Policy::parse(br#"{"x":1}"#),
        Err(PolicyError::Unknown(_))
    ));
}

#[test]
fn the_caps_of_a_policy_are_refused_past_the_cap_and_accepted_at_it() {
    let entries = |n: usize| {
        (0..n)
            .map(|i| Entry::new(&format!("S-1-5-{i}")))
            .collect::<Vec<_>>()
    };
    assert!(Policy::new(entries(MAX_POLICY_ENTRIES), 300).is_ok());
    assert_eq!(
        Policy::new(entries(MAX_POLICY_ENTRIES + 1), 300),
        Err(PolicyError::TooMany("callers"))
    );
    let text = |n: usize| {
        let items: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"sid":"S-1-5-{i}"}}"#))
            .collect();
        format!(r#"{{"callers":[{}]}}"#, items.join(","))
    };
    assert!(Policy::parse(text(MAX_POLICY_ENTRIES).as_bytes()).is_ok());
    assert_eq!(
        Policy::parse(text(MAX_POLICY_ENTRIES + 1).as_bytes()),
        Err(PolicyError::TooMany("callers"))
    );
    let scoped = |n: usize| {
        let mut e = Entry::new("S-1-1");
        e.vms = Some((0..n).map(|i| format!("vm-{i}")).collect());
        Policy::new(vec![e], 300)
    };
    assert!(scoped(MAX_SCOPE_VMS).is_ok());
    assert_eq!(scoped(MAX_SCOPE_VMS + 1), Err(PolicyError::TooMany("vms")));
    let mut e = Entry::new("S-1-1");
    e.approval =
        vec![ApprovalRule::Op("vm_kill"); hypervkit_protocol::limits::MAX_APPROVAL_RULES + 1];
    assert_eq!(
        Policy::new(vec![e], 300),
        Err(PolicyError::TooMany("approval"))
    );
    assert_eq!(
        Policy::new(vec![Entry::new(&format!("S-{}", "1-".repeat(100)))], 300),
        Err(PolicyError::OutOfRange("sid"))
    );
}

#[test]
fn approval_rules_match_by_grant_or_operation() {
    let mut e = eff(GrantSet::all(), None);
    let power = ops::find("vm_power").unwrap();
    let kill = ops::find("vm_kill").unwrap();
    assert!(!e.needs_approval(power, Some("start")));
    e.approval = vec![ApprovalRule::Grant(Grant::Launch)];
    assert!(
        e.needs_approval(power, Some("start")),
        "launch covers a start"
    );
    assert!(!e.needs_approval(power, Some("shutdown")));
    e.approval = vec![ApprovalRule::Grant(Grant::Destructive)];
    assert!(e.needs_approval(kill, None));
    assert!(!e.needs_approval(power, Some("start")));
    e.approval = vec![ApprovalRule::Op("vm_power")];
    assert!(e.needs_approval(power, Some("shutdown")));
    assert!(!e.needs_approval(kill, None));
    // The engine reports the hold only for what would otherwise run.
    e.approval = vec![ApprovalRule::Op("vm_kill")];
    let req = request("vm_kill", None, None);
    let live = Context {
        vm_state: Some(VmState::Running),
        ..Context::default()
    };
    assert_eq!(decide(&e, &req, &live), Decision::RequireApproval);
    let off = Context {
        vm_state: Some(VmState::Off),
        ..Context::default()
    };
    assert_eq!(
        decide(&e, &req, &off),
        denial(
            ErrorCode::InvalidState,
            Reason::WrongState {
                actual: Some(VmState::Off)
            }
        )
    );
}

#[test]
fn a_scoped_caller_is_refused_an_operation_that_names_no_vm_even_when_the_request_carries_one() {
    let e = eff(GrantSet::all(), Some(&[VM]));
    let mut req = request("create_vm", None, None);
    req.vm = Some(VM.to_owned());
    assert_eq!(
        decide(&e, &req, &Context::default()),
        denial(ErrorCode::PolicyDenied, Reason::OutOfScope)
    );
}

#[test]
fn an_operation_with_no_grant_is_whoami_capabilities_or_a_refused_session_operation() {
    let all = eff(GrantSet::all(), None);
    let ctx = Context {
        vm_state: Some(VmState::Running),
        vm_spec: Some((1, 64)),
        live_vms: 0,
    };
    let mut refused = Vec::new();
    for o in OPS.iter().filter(|o| o.grant.is_none()) {
        let got = decide(&all, &request(o.op, None, None), &ctx);
        if matches!(o.op, "whoami" | "capabilities") {
            assert_eq!(got, Decision::Allow, "{}", o.op);
        } else {
            // Even a caller holding every grant gets no run of a session operation.
            assert_eq!(
                got,
                denial(ErrorCode::NotImplemented, Reason::NotImplemented),
                "{}",
                o.op
            );
            refused.push(o.op);
        }
    }
    assert_eq!(
        refused,
        [
            "guest_hello",
            "guest_read",
            "guest_resize",
            "guest_kill",
            "guest_close"
        ]
    );
}

#[test]
fn a_caller_without_read_cannot_tell_a_limit_or_a_hold_from_any_other_refusal() {
    let ctx = |state, live| Context {
        vm_state: state,
        vm_spec: Some((8, 9999)),
        live_vms: live,
    };
    let mut e = eff(
        GrantSet::none()
            .with(Grant::Operate)
            .with(Grant::Launch)
            .with(Grant::Destructive),
        None,
    );
    e.limits = Limits {
        max_cpus: 2,
        max_mem_mib: 256,
        max_vms: 1,
    };
    let start = request("vm_power", Some("start"), None);
    let hidden = decide(&e, &start, &ctx(None, 0));
    assert_eq!(hidden, denial(ErrorCode::InvalidState, Reason::Hidden));
    // An existing Off VM over the limits looks the same as no VM at all.
    assert_eq!(decide(&e, &start, &ctx(Some(VmState::Off), 0)), hidden);
    assert_eq!(decide(&e, &start, &ctx(Some(VmState::Off), 1)), hidden);
    // Each limit on its own: memory alone, and the VM count alone.
    let one = |spec, live| Context {
        vm_state: Some(VmState::Off),
        vm_spec: Some(spec),
        live_vms: live,
    };
    assert_eq!(decide(&e, &start, &one((1, 9999), 0)), hidden);
    assert_eq!(decide(&e, &start, &one((1, 64), 1)), hidden);
    assert_eq!(decide(&e, &start, &one((1, 64), 0)), Decision::Allow);
    // So does an approval hold: such a caller is not held, it is refused as for a VM that is not there.
    e.approval = vec![ApprovalRule::Grant(Grant::Destructive)];
    let kill = request("vm_kill", None, None);
    assert_eq!(decide(&e, &kill, &ctx(Some(VmState::Running), 0)), hidden);
    assert_eq!(decide(&e, &kill, &ctx(None, 0)), hidden);
    // A caller with `read` is held, and told.
    let mut r = e.clone();
    r.grants = r.grants.with(Grant::Read);
    assert_eq!(
        decide(&r, &kill, &ctx(Some(VmState::Running), 0)),
        Decision::RequireApproval
    );
}
