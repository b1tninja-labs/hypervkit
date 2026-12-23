//! The `capabilities` reply: `{"protocol_version":N,"backend":"hvmkit","ops":[...]}`, built from [`crate::ops::OPS`]
//! so the table and the reply cannot disagree. A golden copy of the text is kept in `tests/golden/capabilities.json`.

use crate::json::Value;
use crate::ops::{OPS, OpInfo, Origin};
use crate::schema::{Arg, Kind};

/// The version of P1's request and reply shapes. Independent of every other version number.
pub const P1_VERSION: u64 = 1;
/// The backend name `capabilities` reports (hyperward's own broker reports a different one).
pub const BACKEND: &str = "hvmkit";

fn kind_members(kind: Kind, members: &mut Vec<(String, Value)>) {
    let mut put = |k: &str, v: Value| members.push((k.to_owned(), v));
    match kind {
        Kind::Any | Kind::Bool => {}
        Kind::Str { max } | Kind::Base64 { max } => put("max", Value::uint(max as u64)),
        Kind::Uint { min, max } => {
            put("min", Value::uint(min));
            put("max", Value::uint(max));
        }
        Kind::Enum(names) => put(
            "values",
            Value::Array(names.iter().map(|n| Value::str(*n)).collect()),
        ),
        Kind::StrList {
            max_items,
            max_each,
        } => {
            put("max_items", Value::uint(max_items as u64));
            put("max_each", Value::uint(max_each as u64));
        }
        Kind::Object(args) => put(
            "members",
            Value::Array(args.iter().map(arg_value).collect()),
        ),
    }
}

fn arg_value(arg: &Arg) -> Value {
    let mut members = vec![
        ("name".to_owned(), Value::str(arg.name)),
        ("type".to_owned(), Value::str(arg.kind.type_name())),
        ("required".to_owned(), Value::Bool(arg.required)),
    ];
    kind_members(arg.kind, &mut members);
    Value::Object(members)
}

/// One row of the table as JSON: `{op, grant, names_vm, status, unimplemented, expect_state, streams, origin, args}`.
#[must_use]
pub fn op_value(o: &OpInfo) -> Value {
    Value::object(vec![
        ("op", Value::str(o.op)),
        (
            "grant",
            o.grant.map_or(Value::Null, |g| Value::str(g.name())),
        ),
        ("names_vm", Value::Bool(o.names_vm)),
        ("status", Value::str(o.status.name())),
        (
            "unimplemented",
            Value::Array(o.unimplemented.iter().map(|u| Value::str(*u)).collect()),
        ),
        ("expect_state", Value::Bool(o.expect_state)),
        ("streams", Value::Bool(o.streams)),
        (
            "origin",
            Value::str(match o.origin {
                Origin::Hyperward => "hyperward",
                Origin::Hypervkit => "hypervkit",
            }),
        ),
        ("args", Value::Array(o.args.iter().map(arg_value).collect())),
    ])
}

/// The `capabilities` result.
#[must_use]
pub fn capabilities() -> Value {
    Value::object(vec![
        ("protocol_version", Value::uint(P1_VERSION)),
        ("backend", Value::str(BACKEND)),
        ("ops", Value::Array(OPS.iter().map(op_value).collect())),
    ])
}

/// The `capabilities` result as text, on one line.
#[must_use]
pub fn capabilities_text() -> String {
    capabilities().to_text()
}
