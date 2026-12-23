//! P1: the operation table, its argument schemas and the request and reply lines.

use hypervkit_protocol::error::{ErrorCode, ProtoError};
use hypervkit_protocol::json::{JsonError, Value};
use hypervkit_protocol::limits::{MAX_LINE, MAX_MESSAGE};
use hypervkit_protocol::ops::{self, Grant, OPS, Origin, Status};
use hypervkit_protocol::request::{Reply, parse_reply, parse_request};
use hypervkit_protocol::schema::{Arg, Kind};

/// A value that meets the schema.
fn sample(kind: Kind) -> Value {
    match kind {
        Kind::Any => Value::object(vec![("name", Value::str("d"))]),
        Kind::Str { .. } => Value::str("x"),
        Kind::Uint { min, .. } => Value::uint(min),
        Kind::Bool => Value::Bool(true),
        Kind::Enum(names) => Value::str(names[0]),
        Kind::Base64 { .. } => Value::str("aGk="),
        Kind::StrList { .. } => Value::Array(vec![Value::str("ls")]),
        Kind::Object(args) => Value::Object(
            args.iter()
                .filter(|a| a.required)
                .map(|a| (a.name.to_owned(), sample(a.kind)))
                .collect(),
        ),
    }
}

/// The smallest valid request line for an operation: only what it requires.
fn minimal(o: &ops::OpInfo) -> Vec<(String, Value)> {
    let mut m = vec![("op".to_owned(), Value::str(o.op))];
    if o.names_vm {
        m.push(("vm".to_owned(), Value::str("vm1")));
    }
    for a in o.args.iter().filter(|a| a.required) {
        m.push((a.name.to_owned(), sample(a.kind)));
    }
    m
}

fn line(members: Vec<(String, Value)>) -> String {
    Value::Object(members).to_text()
}

#[test]
fn the_table_is_well_formed() {
    assert!(OPS.len() > 20);
    for (i, o) in OPS.iter().enumerate() {
        assert!(!OPS[..i].iter().any(|q| q.op == o.op), "{} twice", o.op);
        assert!(
            o.op.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
            "{}",
            o.op
        );
        // No schema may redefine a member of the envelope.
        for (j, a) in o.args.iter().enumerate() {
            assert!(
                !["op", "id", "vm", "expect_state"].contains(&a.name),
                "{} {}",
                o.op,
                a.name
            );
            assert!(
                !o.args[..j].iter().any(|b| b.name == a.name),
                "{} {}",
                o.op,
                a.name
            );
        }
        // Nothing is verified before a real-host record exists.
        assert_ne!(o.status, Status::Verified, "{}", o.op);
        for f in o.unimplemented {
            assert_eq!(o.status, Status::Written);
            assert!(f.len() > 2);
        }
    }
}

#[test]
fn the_rules_of_the_design_are_in_the_table() {
    let get = |n: &str| ops::find(n).unwrap();
    assert_eq!(get("vm_kill").grant, Some(Grant::Destructive));
    assert_eq!(get("delete_vm").grant, Some(Grant::Destructive));
    assert_eq!(get("vm_power").grant, Some(Grant::Operate));
    assert_eq!(ops::VM_POWER_START_GRANT, Grant::Launch);
    assert_eq!(get("console_attach").grant, Some(Grant::Console));
    assert_eq!(get("console_detach").grant, Some(Grant::Console));
    assert_eq!(get("console_write").grant, Some(Grant::GuestExec));
    assert!(get("subscribe").streams);
    assert_eq!(OPS.iter().filter(|o| o.streams).count(), 1);
    // Provisioning edits and power are refused in the wrong state through expect_state.
    for n in [
        "vm_power",
        "modify_vm",
        "attach_vm_disk",
        "detach_vm_disk",
        "delete_vm",
        "vm_kill",
    ] {
        assert!(get(n).expect_state, "{n}");
    }
    // delete_vm requires the exact name as confirmation.
    assert!(
        get("delete_vm")
            .args
            .iter()
            .any(|a| a.name == "name" && a.required)
    );
    // turn_off and the rest are accepted by the schema and refused NOT_IMPLEMENTED by the broker.
    for f in ["turn_off", "save", "pause", "resume", "reset"] {
        assert!(get("vm_power").unimplemented.contains(&f));
    }
    // Every operation that names a VM says which; the ones that do not carry no `vm` member.
    assert!(get("list_vms").args.is_empty() && !get("list_vms").names_vm);
    assert_eq!(
        OPS.iter().filter(|o| o.origin == Origin::Hypervkit).count(),
        7
    );
}

#[test]
fn the_minimal_request_of_every_operation_is_accepted_and_round_trips() {
    for o in OPS {
        let text = line(minimal(o));
        let r = parse_request(text.as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", o.op));
        assert_eq!(r.op.op, o.op);
        assert_eq!(r.vm.is_some(), o.names_vm);
        assert_eq!(r.id, None);
        assert_eq!(
            parse_request(r.to_text().as_bytes()).unwrap(),
            r,
            "{}",
            o.op
        );
    }
}

#[test]
fn a_full_request_of_every_operation_is_accepted_with_id_and_expect_state() {
    for o in OPS {
        let mut m = minimal(o);
        m.push(("id".to_owned(), Value::uint(u64::MAX)));
        for a in o.args.iter().filter(|a| !a.required) {
            m.push((a.name.to_owned(), sample(a.kind)));
        }
        if o.expect_state {
            m.push(("expect_state".to_owned(), Value::str("Off")));
        }
        let r = parse_request(line(m).as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", o.op));
        assert_eq!(r.id, Some(u64::MAX));
        assert_eq!(r.expect_state.is_some(), o.expect_state);
        assert_eq!(parse_request(r.to_text().as_bytes()).unwrap(), r);
    }
}

#[test]
fn an_operation_refuses_what_its_schema_does_not_name() {
    for o in OPS {
        let mut with_unknown = minimal(o);
        with_unknown.push(("zzz".to_owned(), Value::Null));
        assert!(
            matches!(parse_request(line(with_unknown).as_bytes()), Err(ProtoError::UnknownMember(m)) if m == "zzz"),
            "{}",
            o.op
        );
        if !o.expect_state {
            let mut m = minimal(o);
            m.push(("expect_state".to_owned(), Value::str("Off")));
            assert!(
                matches!(
                    parse_request(line(m).as_bytes()),
                    Err(ProtoError::UnknownMember(_))
                ),
                "{}",
                o.op
            );
        }
        if !o.names_vm {
            let mut m = minimal(o);
            m.push(("vm".to_owned(), Value::str("v")));
            assert!(
                matches!(
                    parse_request(line(m).as_bytes()),
                    Err(ProtoError::UnknownMember(_))
                ),
                "{}",
                o.op
            );
        }
    }
}

#[test]
fn a_missing_required_member_is_refused_by_name() {
    for o in OPS {
        let required: Vec<&Arg> = o.args.iter().filter(|a| a.required).collect();
        for gone in &required {
            let m: Vec<_> = minimal(o)
                .into_iter()
                .filter(|(k, _)| k != gone.name)
                .collect();
            assert_eq!(
                parse_request(line(m).as_bytes()),
                Err(ProtoError::Missing(gone.name)),
                "{} without {}",
                o.op,
                gone.name
            );
        }
        if o.names_vm {
            let m: Vec<_> = minimal(o).into_iter().filter(|(k, _)| k != "vm").collect();
            assert_eq!(
                parse_request(line(m).as_bytes()),
                Err(ProtoError::Missing("vm"))
            );
        }
    }
}

#[test]
fn a_wrong_type_or_an_out_of_range_value_is_refused() {
    let p = |text: &str| parse_request(text.as_bytes());
    assert!(matches!(
        p(r#"{"op":"list_vms","id":"1"}"#),
        Err(ProtoError::WrongType(_))
    ));
    assert!(matches!(
        p(r#"{"op":"list_vms","id":-1}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(p(r#"{"op":5}"#), Err(ProtoError::WrongType(_))));
    assert!(matches!(p(r#"{"vm":"x"}"#), Err(ProtoError::Missing("op"))));
    assert!(matches!(p(r#"["op"]"#), Err(ProtoError::NotObject)));
    assert!(matches!(
        p(r#"{"op":"get_vm_settings","vm":7}"#),
        Err(ProtoError::WrongType(_))
    ));
    let long = "v".repeat(65);
    assert!(matches!(
        p(&format!(r#"{{"op":"get_vm_settings","vm":"{long}"}}"#)),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"vm_power","vm":"v","action":"explode"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"vm_power","vm":"v","action":"start","expect_state":"Limbo"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"audit_tail","count":0}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"audit_tail","count":1001}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(p(r#"{"op":"audit_tail","count":1000}"#).is_ok());
    assert!(matches!(
        p(r#"{"op":"audit_tail","count":1.5}"#),
        Err(ProtoError::Json(JsonError::Number))
    ));
}

#[test]
fn guest_arguments_are_checked() {
    let p = |text: &str| parse_request(text.as_bytes());
    assert!(matches!(
        p(r#"{"op":"guest_write","session":"s","channel":0,"data":"not base64!"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"guest_write","session":"s","channel":0,"data":"abc"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(p(r#"{"op":"guest_write","session":"s","channel":0,"data":"aGk="}"#).is_ok());
    assert!(matches!(
        p(r#"{"op":"guest_start","session":"s","argv":"ls"}"#),
        Err(ProtoError::WrongType(_))
    ));
    assert!(matches!(
        p(r#"{"op":"guest_start","session":"s","argv":[1]}"#),
        Err(ProtoError::WrongType(_))
    ));
    assert!(matches!(
        p(r#"{"op":"guest_start","session":"s","argv":["a"],"pty":{"cols":80}}"#),
        Err(ProtoError::Missing("rows"))
    ));
    assert!(matches!(
        p(r#"{"op":"guest_start","session":"s","argv":["a"],"pty":{"cols":80,"rows":0}}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        p(r#"{"op":"guest_start","session":"s","argv":["a"],"pty":{"cols":80,"rows":24,"x":1}}"#),
        Err(ProtoError::UnknownMember(_))
    ));
    assert!(
        p(r#"{"op":"guest_start","session":"s","argv":["a"],"pty":{"cols":80,"rows":24}}"#).is_ok()
    );
    let big_item = "a".repeat(4097);
    assert!(matches!(
        p(&format!(
            r#"{{"op":"guest_start","session":"s","argv":["{big_item}"]}}"#
        )),
        Err(ProtoError::OutOfRange(_))
    ));
    let item_at_cap = "a".repeat(4096);
    assert!(
        p(&format!(
            r#"{{"op":"guest_start","session":"s","argv":["{item_at_cap}"]}}"#
        ))
        .is_ok()
    );
    for bad in ["a===", "====", "aG=k", "aGk*"] {
        assert!(
            matches!(
                p(&format!(
                    r#"{{"op":"guest_write","session":"s","channel":0,"data":"{bad}"}}"#
                )),
                Err(ProtoError::OutOfRange(_))
            ),
            "{bad}"
        );
    }
    assert!(p(r#"{"op":"guest_write","session":"s","channel":0,"data":"aA=="}"#).is_ok());
    assert!(p(r#"{"op":"guest_write","session":"s","channel":0,"data":""}"#).is_ok());
    let many = vec!["\"a\""; 65].join(",");
    assert!(matches!(
        p(&format!(
            r#"{{"op":"guest_start","session":"s","argv":[{many}]}}"#
        )),
        Err(ProtoError::OutOfRange(_))
    ));
}

#[test]
fn an_unknown_operation_is_refused_with_a_cut_name() {
    let p = |text: &str| parse_request(text.as_bytes());
    assert!(matches!(
        p(r#"{"op":"list_checkpoints","vm":"v"}"#),
        Err(ProtoError::UnknownOp(_))
    ));
    assert!(matches!(
        p(r#"{"op":"type_text","vm":"v"}"#),
        Err(ProtoError::UnknownOp(_))
    ));
    assert!(matches!(
        p(r#"{"op":"LIST_VMS"}"#),
        Err(ProtoError::UnknownOp(_))
    ));
    let Err(ProtoError::UnknownOp(name)) = p(&format!(r#"{{"op":"{}"}}"#, "x".repeat(70))) else {
        panic!("accepted");
    };
    assert_eq!(name.len(), hypervkit_protocol::limits::MAX_ECHO);
    // The refusal maps to a code.
    assert_eq!(
        ProtoError::UnknownOp(String::new()).code(),
        ErrorCode::NotFound
    );
    assert_eq!(ProtoError::Missing("x").code(), ErrorCode::InvalidArgument);
}

#[test]
fn a_duplicate_key_a_deep_value_and_a_long_line_are_refused() {
    let p = |text: &str| parse_request(text.as_bytes());
    assert_eq!(
        p(r#"{"op":"list_vms","op":"whoami"}"#),
        Err(ProtoError::Json(JsonError::DuplicateKey))
    );
    assert_eq!(
        p(r#"{"op":"list_vms","id":1,"id":2}"#),
        Err(ProtoError::Json(JsonError::DuplicateKey))
    );
    let deep = format!(
        r#"{{"op":"definition_validate","definition":{}{}}}"#,
        "[".repeat(40),
        "]".repeat(40)
    );
    assert_eq!(p(&deep), Err(ProtoError::Json(JsonError::TooDeep)));
    let long = format!(r#"{{"op":"list_vms"{}}}"#, " ".repeat(MAX_LINE));
    assert_eq!(p(&long), Err(ProtoError::Json(JsonError::TooLong)));
    // A line of exactly the cap is read.
    let at = format!(r#"{{"op":"list_vms"}}{}"#, " ".repeat(MAX_LINE - 17));
    assert_eq!(at.len(), MAX_LINE);
    assert!(p(&at).is_ok());
    assert_eq!(
        p(&format!("{at} ")),
        Err(ProtoError::Json(JsonError::TooLong))
    );
    assert_eq!(
        p("{\"op\":\"list_vms\""),
        Err(ProtoError::Json(JsonError::Truncated))
    );
    assert_eq!(
        p("{\"op\":\"list_vms\"} {}"),
        Err(ProtoError::Json(JsonError::Trailing))
    );
}

#[test]
fn replies_round_trip_with_and_without_an_id_and_cut_long_errors() {
    let cases = [
        Reply::ok(Some(5), Value::object(vec![("n", Value::uint(1))])),
        Reply::ok(None, Value::Null),
        Reply::error(Some(1), ErrorCode::PolicyDenied, "no"),
        Reply::error(None, ErrorCode::ApprovalRequired, ""),
    ];
    for r in cases {
        let text = r.to_text();
        assert_eq!(parse_reply(text.as_bytes()).unwrap(), r, "{text}");
    }
    assert_eq!(
        Reply::ok(Some(5), Value::Null).to_text(),
        r#"{"id":5,"ok":true,"result":null}"#
    );
    assert_eq!(
        Reply::error(None, ErrorCode::InvalidState, "x").to_text(),
        r#"{"ok":false,"code":9,"error":"x"}"#
    );
    let Err((_, cut)) =
        Reply::error(None, ErrorCode::Timeout, &format!("a{}", "é".repeat(200))).outcome
    else {
        panic!()
    };
    assert!(cut.len() == MAX_MESSAGE - 1 && cut.starts_with('a'));
    for bad in [
        r#"{"ok":false,"code":0,"error":"x"}"#,
        r#"{"ok":false,"code":99,"error":"x"}"#,
        r#"{"ok":false,"code":9}"#,
        r#"{"ok":true}"#,
        r#"{"ok":true,"result":1,"code":9}"#,
        r#"{"ok":1,"result":1}"#,
        r#"{"result":1}"#,
        r#"{"ok":true,"result":1,"extra":1}"#,
    ] {
        assert!(parse_reply(bad.as_bytes()).is_err(), "{bad}");
    }
}
