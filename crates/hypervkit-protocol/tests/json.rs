//! The bounded JSON parser: every bound, duplicate keys, number and string rules, truncation.

use hypervkit_protocol::json::{JsonError, Value, parse};
use hypervkit_protocol::limits::{
    MAX_DEPTH, MAX_ITEMS, MAX_KEY, MAX_LINE, MAX_MEMBERS, MAX_STRING, MAX_VALUES,
};

fn p(text: &str) -> Result<Value, JsonError> {
    parse(text.as_bytes())
}

#[test]
fn values_round_trip_through_the_writer() {
    let text =
        r#"{"a":[true,false,null,-12,18446744073709551615,"x\u00e9\ud83d\ude00\n\"\\"],"b":{}}"#;
    let v = p(text).unwrap();
    let again = p(&v.to_text()).unwrap();
    assert_eq!(v, again);
    assert_eq!(v.get("b"), Some(&Value::Object(vec![])));
    assert_eq!(
        v.get("a"),
        Some(&Value::Array(vec![
            Value::Bool(true),
            Value::Bool(false),
            Value::Null,
            Value::Int(-12),
            Value::Int(i128::from(u64::MAX)),
            Value::str("x\u{e9}\u{1f600}\n\"\\"),
        ]))
    );
}

#[test]
fn the_writer_makes_one_line_whatever_the_string_holds() {
    let nasty: String = (0u8..0x30)
        .map(char::from)
        .chain("\u{7f}\u{85}\u{2028}".chars())
        .collect();
    let text = Value::str(nasty.as_str()).to_text();
    assert!(!text.contains('\n') && !text.contains('\r'));
    assert_eq!(p(&text), Ok(Value::str(nasty)));
}

#[test]
fn every_proper_prefix_of_a_value_is_refused() {
    let text = r#"{"a":[true,false,null,-12,"x\u00e9\ud83d\ude00"],"b":{}}"#;
    assert!(p(text).is_ok());
    for end in 0..text.len() {
        assert!(parse(&text.as_bytes()[..end]).is_err(), "prefix {end}");
    }
}

#[test]
fn nesting_is_bounded() {
    let nest = |n: usize| "[".repeat(n) + &"]".repeat(n);
    assert!(p(&nest(MAX_DEPTH)).is_ok());
    assert_eq!(p(&nest(MAX_DEPTH + 1)), Err(JsonError::TooDeep));
    let obj = |n: usize| r#"{"a":"#.repeat(n) + "1" + &"}".repeat(n);
    assert!(p(&obj(MAX_DEPTH)).is_ok());
    assert_eq!(p(&obj(MAX_DEPTH + 1)), Err(JsonError::TooDeep));
    // Far deeper than the stack could take, still refused at the bound.
    assert_eq!(p(&"[".repeat(MAX_LINE)), Err(JsonError::TooDeep));
}

#[test]
fn the_number_of_values_is_bounded() {
    // An outer array of four rows of zeros: 1 + 4 + zeros values, each row within the item bound.
    let with_values = |total: usize| {
        let zeros = total - 5;
        let rows: Vec<String> = (0..4)
            .map(|i| {
                let n = zeros / 4 + usize::from(i < zeros % 4);
                format!("[{}]", vec!["0"; n].join(","))
            })
            .collect();
        format!("[{}]", rows.join(","))
    };
    assert!(p(&with_values(MAX_VALUES)).is_ok());
    assert_eq!(
        p(&with_values(MAX_VALUES + 1)),
        Err(JsonError::TooManyValues)
    );
    assert_eq!(
        p(&with_values(MAX_VALUES + 4)),
        Err(JsonError::TooManyValues)
    );
    // The per-array bound alone, with few values in all.
    let arrays = format!("[{}]", vec!["[]"; MAX_ITEMS].join(","));
    assert!(p(&arrays).is_ok());
}

#[test]
fn members_items_strings_and_keys_are_bounded() {
    let members = |n: usize| {
        let parts: Vec<_> = (0..n).map(|i| format!("\"k{i}\":0")).collect();
        format!("{{{}}}", parts.join(","))
    };
    assert!(p(&members(MAX_MEMBERS)).is_ok());
    assert_eq!(p(&members(MAX_MEMBERS + 1)), Err(JsonError::TooManyMembers));

    let items = |n: usize| format!("[{}]", vec!["0"; n].join(","));
    assert!(p(&items(MAX_ITEMS)).is_ok());
    assert_eq!(p(&items(MAX_ITEMS + 1)), Err(JsonError::TooManyItems));

    let string = |n: usize| format!("\"{}\"", "a".repeat(n));
    assert!(p(&string(MAX_STRING)).is_ok());
    assert_eq!(p(&string(MAX_STRING + 1)), Err(JsonError::StringTooLong));
    // The bound is in bytes, not characters: two-byte characters reach it at half the count.
    assert!(p(&format!("\"{}\"", "\u{e9}".repeat(MAX_STRING / 2))).is_ok());
    assert_eq!(
        p(&format!("\"{}\"", "\u{e9}".repeat(MAX_STRING / 2 + 1))),
        Err(JsonError::StringTooLong)
    );

    let key = |n: usize| format!("{{\"{}\":0}}", "k".repeat(n));
    assert!(p(&key(MAX_KEY)).is_ok());
    assert_eq!(p(&key(MAX_KEY + 1)), Err(JsonError::StringTooLong));
}

#[test]
fn a_text_over_the_line_cap_is_refused_whatever_it_holds() {
    let at = format!("\"{}\"", "a".repeat(MAX_LINE - 2));
    assert_eq!(at.len(), MAX_LINE);
    // Within MAX_STRING? No: this is a string longer than MAX_STRING, so the other bound fires first for a string,
    // but a long run of spaces tests the line cap alone.
    let spaces = format!("{}1", " ".repeat(MAX_LINE - 1));
    assert_eq!(spaces.len(), MAX_LINE);
    assert_eq!(p(&spaces), Ok(Value::Int(1)));
    assert_eq!(p(&format!(" {spaces}")), Err(JsonError::TooLong));
}

#[test]
fn duplicate_keys_are_refused_at_any_depth() {
    assert_eq!(p(r#"{"a":1,"a":2}"#), Err(JsonError::DuplicateKey));
    assert_eq!(
        p(r#"{"a":1,"b":{"c":1,"c":1}}"#),
        Err(JsonError::DuplicateKey)
    );
    assert_eq!(p(r#"[{"x":0,"y":0,"x":0}]"#), Err(JsonError::DuplicateKey));
    // The same key with different escapes decodes to the same key.
    assert_eq!(p(r#"{"a":1,"\u0061":2}"#), Err(JsonError::DuplicateKey));
    // The same key in two objects is fine.
    assert!(p(r#"[{"a":1},{"a":2}]"#).is_ok());
}

#[test]
fn numbers_are_integers_in_range_without_leading_zeros() {
    assert_eq!(p("0"), Ok(Value::Int(0)));
    assert_eq!(p("-0"), Ok(Value::Int(0)));
    assert_eq!(
        p("-9223372036854775808"),
        Ok(Value::Int(i128::from(i64::MIN)))
    );
    assert_eq!(
        p("18446744073709551615"),
        Ok(Value::Int(i128::from(u64::MAX)))
    );
    assert_eq!(p("-9223372036854775809"), Err(JsonError::Number));
    assert_eq!(p("18446744073709551616"), Err(JsonError::Number));
    for bad in [
        "1.5", "1e3", "1E3", "2.0", "01", "-01", "+1", "-", ".5", "0x10",
    ] {
        assert!(p(bad).is_err(), "{bad}");
    }
    assert_eq!(p("1.5"), Err(JsonError::Number));
    assert_eq!(p("01"), Err(JsonError::Syntax));
}

#[test]
fn strings_refuse_controls_bad_escapes_and_lone_surrogates() {
    assert!(p("\"a\tb\"").is_err());
    assert!(p("\"a\nb\"").is_err());
    assert!(p(r#""\x41""#).is_err());
    assert!(p(r#""\ud800""#).is_err());
    assert!(p(r#""\udc00""#).is_err());
    assert!(p(r#""\ud800\u0041""#).is_err());
    assert!(p(r#""\u12""#).is_err());
    assert_eq!(p(r#""\ud83d\ude00""#), Ok(Value::str("\u{1f600}")));
    assert_eq!(p(r#""\/\b\f""#), Ok(Value::str("/\u{8}\u{c}")));
}

#[test]
fn not_utf8_trailing_bytes_and_non_json_are_refused() {
    assert_eq!(parse(b"\"\xff\""), Err(JsonError::NotUtf8));
    assert_eq!(parse(b"\"\xc3\""), Err(JsonError::NotUtf8));
    assert_eq!(p("1 2"), Err(JsonError::Trailing));
    assert_eq!(p("{} x"), Err(JsonError::Trailing));
    assert_eq!(p(""), Err(JsonError::Truncated));
    assert_eq!(p("   "), Err(JsonError::Truncated));
    assert_eq!(p("tru"), Err(JsonError::Truncated));
    assert_eq!(p("trux"), Err(JsonError::Syntax));
    assert_eq!(p("NaN"), Err(JsonError::Syntax));
    assert_eq!(p("{\"a\" 1}"), Err(JsonError::Syntax));
    assert_eq!(p("{\"a\":1,}"), Err(JsonError::Syntax));
    assert_eq!(p("[1,]"), Err(JsonError::Syntax));
    assert_eq!(p("{1:1}"), Err(JsonError::Syntax));
    assert_eq!(p("// c"), Err(JsonError::Syntax));
}
