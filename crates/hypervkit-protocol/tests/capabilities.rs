//! The golden `capabilities` reply. The golden file has one operation per line so a change reads as a diff; the
//! reply itself is one line.

use hypervkit_protocol::capabilities::{BACKEND, P1_VERSION, capabilities, capabilities_text};
use hypervkit_protocol::json::{Value, parse};
use hypervkit_protocol::limits::MAX_LINE;
use hypervkit_protocol::ops::OPS;

const GOLDEN_RAW: &str = include_str!("golden/capabilities.json");

/// The golden with line endings normalised, so a checkout with CRLF reads the same.
fn golden() -> String {
    GOLDEN_RAW.replace("\r\n", "\n")
}

fn split_lines(text: &str) -> String {
    text.replace(r#"{"op":""#, "\n{\"op\":\"") + "\n"
}

#[test]
fn the_reply_is_the_golden_text() {
    let text = capabilities_text();
    assert!(!text.contains('\n'));
    assert_eq!(split_lines(&text), golden());
}

#[test]
fn the_reply_fits_one_line_and_is_read_back_by_the_parser() {
    let text = capabilities_text();
    assert!(text.len() < MAX_LINE, "{} bytes", text.len());
    let v = parse(text.as_bytes()).unwrap();
    assert_eq!(v, capabilities());
    assert_eq!(v.get("protocol_version"), Some(&Value::uint(P1_VERSION)));
    assert_eq!(v.get("backend"), Some(&Value::str(BACKEND)));
    let Some(Value::Array(ops)) = v.get("ops") else {
        panic!()
    };
    assert_eq!(ops.len(), OPS.len());
}

#[test]
fn the_golden_names_every_operation_once_with_its_status() {
    let golden = golden();
    for o in OPS {
        let needle = format!(r#"{{"op":"{}","#, o.op);
        assert_eq!(golden.matches(&needle).count(), 1, "{}", o.op);
    }
    assert_eq!(
        golden
            .lines()
            .filter(|l| l.contains(r#""status":"verified""#))
            .count(),
        0
    );
    assert!(golden.starts_with("{\"protocol_version\":1,\"backend\":\"hvmkit\",\"ops\":[\n"));
}
