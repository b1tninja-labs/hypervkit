//! P1: a request from a client to the broker, and the reply, as JSON lines. A request is checked against the schema
//! of its operation in [`crate::ops::OPS`]: unknown members, missing members, wrong types and out-of-range values
//! are refused, and so are duplicate keys, deep nesting and long lines (the parser's bounds).
//!
//! The envelope follows hyperward's (`{"op", "vm"?, ...}` in, `{"ok":true,"result":...}` or
//! `{"ok":false,"code":N,"error":"..."}` out) with one deliberate addition: an optional request `id`, echoed in the
//! reply when present (`hypervkit-design.md` section 5.3).

use crate::error::{ErrorCode, ProtoError, echo};
use crate::json::{self, Value};
use crate::limits::MAX_MESSAGE;
use crate::ops::{self, EXPECT_STATE_ARG, ID_ARG, OP_ARG, OpInfo, VM_ARG};
use crate::schema::{Arg, validate_members};

/// A checked request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The request id, echoed in the reply.
    pub id: Option<u64>,
    /// The operation.
    pub op: &'static OpInfo,
    /// The `vm` member, present exactly when the operation names a VM.
    pub vm: Option<String>,
    /// The `expect_state` member.
    pub expect_state: Option<String>,
    /// The other members, in the order received, each checked against the operation's schema.
    pub args: Vec<(String, Value)>,
}

impl Request {
    /// The line for this request (no `\n`).
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut members = vec![("op".to_owned(), Value::str(self.op.op))];
        if let Some(id) = self.id {
            members.push(("id".to_owned(), Value::uint(id)));
        }
        if let Some(vm) = &self.vm {
            members.push(("vm".to_owned(), Value::str(vm.as_str())));
        }
        if let Some(state) = &self.expect_state {
            members.push(("expect_state".to_owned(), Value::str(state.as_str())));
        }
        members.extend(self.args.iter().cloned());
        Value::Object(members).to_text()
    }
}

/// Read and check one request line.
///
/// # Errors
/// A [`ProtoError`] for the first rule the line breaks; [`ProtoError::UnknownOp`] when the operation is not in the
/// table.
pub fn parse_request(bytes: &[u8]) -> Result<Request, ProtoError> {
    let value = json::parse(bytes)?;
    let Value::Object(members) = value else {
        return Err(ProtoError::NotObject);
    };
    let name = match members.iter().find(|(k, _)| k == "op") {
        None => return Err(ProtoError::Missing("op")),
        Some((_, Value::Str(s))) => s.as_str(),
        Some(_) => return Err(ProtoError::WrongType("op".to_owned())),
    };
    let op = ops::find(name).ok_or_else(|| ProtoError::UnknownOp(echo(name)))?;
    let mut specs: Vec<&Arg> = vec![&OP_ARG, &ID_ARG];
    if op.names_vm {
        specs.push(&VM_ARG);
    }
    if op.expect_state {
        specs.push(&EXPECT_STATE_ARG);
    }
    specs.extend(op.args.iter());
    validate_members(&members, &specs)?;

    let mut request = Request {
        id: None,
        op,
        vm: None,
        expect_state: None,
        args: Vec::new(),
    };
    for (key, value) in members {
        match (key.as_str(), value) {
            ("op", _) => {}
            ("id", Value::Int(n)) => request.id = u64::try_from(n).ok(),
            ("vm", Value::Str(s)) => request.vm = Some(s),
            ("expect_state", Value::Str(s)) => request.expect_state = Some(s),
            (_, value) => request.args.push((key, value)),
        }
    }
    Ok(request)
}

/// A reply to a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The id of the request, when it carried a readable one.
    pub id: Option<u64>,
    /// The result, or the code and text of the refusal.
    pub outcome: Result<Value, (ErrorCode, String)>,
}

/// Cut a text to at most [`MAX_MESSAGE`] bytes on a character boundary.
pub(crate) fn cut_message(message: &str) -> String {
    let mut end = message.len().min(MAX_MESSAGE);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

impl Reply {
    /// A success.
    #[must_use]
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Self {
            id,
            outcome: Ok(result),
        }
    }

    /// A refusal. The text is cut to [`MAX_MESSAGE`] bytes.
    #[must_use]
    pub fn error(id: Option<u64>, code: ErrorCode, message: &str) -> Self {
        Self {
            id,
            outcome: Err((code, cut_message(message))),
        }
    }

    /// The line for this reply (no `\n`).
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut members = Vec::new();
        if let Some(id) = self.id {
            members.push(("id".to_owned(), Value::uint(id)));
        }
        match &self.outcome {
            Ok(result) => {
                members.push(("ok".to_owned(), Value::Bool(true)));
                members.push(("result".to_owned(), result.clone()));
            }
            Err((code, message)) => {
                members.push(("ok".to_owned(), Value::Bool(false)));
                members.push(("code".to_owned(), Value::uint(u64::from(code.number()))));
                members.push(("error".to_owned(), Value::str(message.as_str())));
            }
        }
        Value::Object(members).to_text()
    }
}

/// Read one reply line.
///
/// # Errors
/// A [`ProtoError`] when the line is not a reply this crate would write.
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, ProtoError> {
    let Value::Object(members) = json::parse(bytes)? else {
        return Err(ProtoError::NotObject);
    };
    let ok = match members.iter().find(|(k, _)| k == "ok") {
        Some((_, Value::Bool(b))) => *b,
        Some(_) => return Err(ProtoError::WrongType("ok".to_owned())),
        None => return Err(ProtoError::Missing("ok")),
    };
    let mut reply_id = None;
    let mut result = None;
    let mut code = None;
    let mut text = None;
    for (key, value) in members {
        match (key.as_str(), value, ok) {
            ("ok", _, _) => {}
            ("id", Value::Int(n), _) => {
                reply_id = Some(u64::try_from(n).map_err(|_| ProtoError::OutOfRange(key.clone()))?);
            }
            ("result", value, true) => result = Some(value),
            ("code", Value::Int(n), false) => {
                code = u64::try_from(n).ok().and_then(ErrorCode::from_number);
            }
            ("error", Value::Str(s), false) if s.len() <= MAX_MESSAGE => text = Some(s),
            (name, _, _) => return Err(ProtoError::UnknownMember(echo(name))),
        }
    }
    let outcome = if ok {
        Ok(result.ok_or(ProtoError::Missing("result"))?)
    } else {
        let code = code.filter(|c| *c != ErrorCode::Ok);
        Err((
            code.ok_or(ProtoError::Missing("code"))?,
            text.ok_or(ProtoError::Missing("error"))?,
        ))
    };
    Ok(Reply {
        id: reply_id,
        outcome,
    })
}
