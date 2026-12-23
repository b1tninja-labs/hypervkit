//! Each field of `Bounds` on its own: at the limit a text is read, one over it is refused with that limit's error.

use hypervkit_machine::json::{Bounds, JsonError, parse_with};

const NONE: Bounds = Bounds {
    line: usize::MAX,
    depth: usize::MAX,
    values: usize::MAX,
    members: usize::MAX,
    items: usize::MAX,
    string: usize::MAX,
    key: usize::MAX,
};

fn check(bounds: Bounds, at: &str, over: &str, error: JsonError) {
    assert!(parse_with(at.as_bytes(), &bounds).is_ok(), "at: {at}");
    assert_eq!(
        parse_with(over.as_bytes(), &bounds),
        Err(error),
        "over: {over}"
    );
}

#[test]
fn line() {
    let bounds = Bounds { line: 4, ..NONE };
    check(bounds, "1234", "12345", JsonError::TooLong);
}

#[test]
fn depth() {
    let bounds = Bounds { depth: 2, ..NONE };
    check(bounds, "[[1]]", "[[[1]]]", JsonError::TooDeep);
    check(
        bounds,
        r#"{"a":{}}"#,
        r#"{"a":{"b":{}}}"#,
        JsonError::TooDeep,
    );
}

#[test]
fn values() {
    let bounds = Bounds { values: 3, ..NONE };
    check(bounds, "[1,2]", "[1,2,3]", JsonError::TooManyValues);
}

#[test]
fn members() {
    let bounds = Bounds { members: 2, ..NONE };
    let over = r#"{"a":1,"b":2,"c":3}"#;
    check(bounds, r#"{"a":1,"b":2}"#, over, JsonError::TooManyMembers);
}

#[test]
fn items() {
    let bounds = Bounds { items: 2, ..NONE };
    check(bounds, "[1,2]", "[1,2,3]", JsonError::TooManyItems);
}

#[test]
fn string_is_bounded_in_decoded_bytes_and_does_not_bound_keys() {
    let bounds = Bounds { string: 2, ..NONE };
    check(bounds, r#""ab""#, r#""abc""#, JsonError::StringTooLong);
    check(
        bounds,
        r#""\u00e9""#,
        r#""\u00e9a""#,
        JsonError::StringTooLong,
    );
    assert!(parse_with(br#"{"abc":1}"#, &bounds).is_ok());
}

#[test]
fn key_is_bounded_and_does_not_bound_strings() {
    let bounds = Bounds { key: 2, ..NONE };
    check(
        bounds,
        r#"{"ab":1}"#,
        r#"{"abc":1}"#,
        JsonError::StringTooLong,
    );
    assert!(parse_with(br#""abc""#, &bounds).is_ok());
}
