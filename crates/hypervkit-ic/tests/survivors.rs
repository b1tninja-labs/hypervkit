//! Tests that kill the surviving mutants of `docs/mutation-audit-2026-12-19.md` for `hypervkit-hv`.
//!
//! Equivalent, no test: the two `kvp.rs:237` rows (the validators repeat the checks) and `kvp.rs:70`
//! `text.len() < 2 -> < 1` (a length of 0 is below 1 as well, a length of 1 is odd and refused by the parity check).

use hypervkit_ic::proto::IcError;
use hypervkit_ic::proto::kvp::{
    TYPE_STRING, VALUE_BYTES, build_enumerate_reply, build_set, parse_enumerate_reply, parse_set,
    utf16z,
};

/// A string value of exactly `VALUE_BYTES` bytes: 0x3ff non-NUL code units and the terminator.
fn max_value() -> Vec<u8> {
    let mut v: Vec<u8> = [0x41u8, 0].repeat(VALUE_BYTES / 2 - 1);
    v.extend_from_slice(&[0, 0]);
    assert_eq!(v.len(), VALUE_BYTES);
    v
}

// kvp.rs:182 `value_size > VALUE_BYTES -> >=` in parse_enumerate_reply
#[test]
fn an_enumerate_reply_with_a_0x800_byte_value_is_accepted_and_0x802_refused() {
    let key = utf16z("k");
    let value = max_value();
    let mut p = build_enumerate_reply(7, TYPE_STRING, &key, &value).unwrap();
    let reply = parse_enumerate_reply(&p).unwrap();
    assert_eq!(reply.value, value);
    p[0x10..0x14].copy_from_slice(&0x802u32.to_le_bytes());
    assert_eq!(parse_enumerate_reply(&p), Err(IcError::Invalid));
}

// kvp.rs:182 `value_size > VALUE_BYTES -> >=` (the same bound in parse_set, the mutation of the sibling line)
#[test]
fn a_set_request_with_a_0x800_byte_value_is_accepted_and_0x802_refused() {
    let key = utf16z("k");
    let value = max_value();
    let mut p = build_set(0, TYPE_STRING, &key, &value).unwrap();
    assert_eq!(parse_set(&p).unwrap().value, value);
    p[12..16].copy_from_slice(&0x802u32.to_le_bytes());
    assert_eq!(parse_set(&p), Err(IcError::Invalid));
}
