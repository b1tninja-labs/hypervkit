//! Argument schemas: the names, types and bounds of a request's members, as data. The operation table
//! ([`crate::ops::OPS`]) holds one schema per operation, so the validator, the generated documentation and the
//! `capabilities` reply come from one place.

use crate::error::{ProtoError, echo};
use crate::json::Value;

/// The type and bounds of one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Any JSON value the parser accepts (its bounds are the parser's).
    Any,
    /// A string of at most `max` bytes.
    Str {
        /// Longest allowed, in bytes.
        max: usize,
    },
    /// An integer from `min` to `max`, both included.
    Uint {
        /// Smallest allowed.
        min: u64,
        /// Largest allowed.
        max: u64,
    },
    /// `true` or `false`.
    Bool,
    /// One of a fixed set of strings (compared exactly).
    Enum(&'static [&'static str]),
    /// Standard base64 with padding, at most `max` encoded bytes.
    Base64 {
        /// Longest allowed, in encoded bytes.
        max: usize,
    },
    /// An array of strings.
    StrList {
        /// Most items.
        max_items: usize,
        /// Longest item, in bytes.
        max_each: usize,
    },
    /// An object whose members follow another schema.
    Object(&'static [Arg]),
}

impl Kind {
    /// The name of the type in the `capabilities` reply.
    #[must_use]
    pub fn type_name(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Str { .. } => "string",
            Self::Uint { .. } => "uint",
            Self::Bool => "bool",
            Self::Enum(_) => "enum",
            Self::Base64 { .. } => "base64",
            Self::StrList { .. } => "string_list",
            Self::Object(_) => "object",
        }
    }
}

/// One member of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arg {
    /// The member's name.
    pub name: &'static str,
    /// Its type and bounds.
    pub kind: Kind,
    /// Whether a request must carry it.
    pub required: bool,
}

/// A required member.
#[must_use]
pub const fn req(name: &'static str, kind: Kind) -> Arg {
    Arg {
        name,
        kind,
        required: true,
    }
}

/// An optional member.
#[must_use]
pub const fn opt(name: &'static str, kind: Kind) -> Arg {
    Arg {
        name,
        kind,
        required: false,
    }
}

/// Check the members of an object against `specs`: every member must be named by a spec and fit it, and every
/// required spec must be present. The object parser has already refused duplicate keys.
///
/// # Errors
/// [`ProtoError::UnknownMember`], [`ProtoError::WrongType`], [`ProtoError::OutOfRange`] or [`ProtoError::Missing`],
/// the first rule broken, members taken in order.
pub fn validate_members(members: &[(String, Value)], specs: &[&Arg]) -> Result<(), ProtoError> {
    for (name, value) in members {
        let Some(spec) = specs.iter().find(|a| a.name == name) else {
            return Err(ProtoError::UnknownMember(echo(name)));
        };
        check(spec, value)?;
    }
    for spec in specs {
        if spec.required && !members.iter().any(|(k, _)| k == spec.name) {
            return Err(ProtoError::Missing(spec.name));
        }
    }
    Ok(())
}

fn check(spec: &Arg, value: &Value) -> Result<(), ProtoError> {
    let wrong = || ProtoError::WrongType(spec.name.to_owned());
    let range = || ProtoError::OutOfRange(spec.name.to_owned());
    match (spec.kind, value) {
        (Kind::Any, _) | (Kind::Bool, Value::Bool(_)) => Ok(()),
        (Kind::Str { max }, Value::Str(s)) => (s.len() <= max).then_some(()).ok_or_else(range),
        (Kind::Uint { min, max }, Value::Int(n)) => (*n >= i128::from(min)
            && *n <= i128::from(max))
        .then_some(())
        .ok_or_else(range),
        (Kind::Enum(names), Value::Str(s)) => {
            names.contains(&s.as_str()).then_some(()).ok_or_else(range)
        }
        (Kind::Base64 { max }, Value::Str(s)) => (s.len() <= max && is_base64(s))
            .then_some(())
            .ok_or_else(range),
        (
            Kind::StrList {
                max_items,
                max_each,
            },
            Value::Array(items),
        ) => {
            if items.len() > max_items {
                return Err(range());
            }
            for item in items {
                match item {
                    Value::Str(s) if s.len() <= max_each => {}
                    Value::Str(_) => return Err(range()),
                    _ => return Err(wrong()),
                }
            }
            Ok(())
        }
        (Kind::Object(args), Value::Object(members)) => {
            let specs: Vec<&Arg> = args.iter().collect();
            validate_members(members, &specs)
        }
        _ => Err(wrong()),
    }
}

/// Standard base64 with padding: a multiple of four characters, padding only at the end, at most two characters of it.
#[must_use]
pub fn is_base64(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() % 4 != 0 {
        return false;
    }
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    pad <= 2
        && b[..b.len() - pad]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}
