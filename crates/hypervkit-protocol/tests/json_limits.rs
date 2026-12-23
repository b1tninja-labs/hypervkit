//! The NDJSON protocol keeps its own limits on the shared reader: it takes none of the four the control-plane protocols add.

use hypervkit_protocol::json::{self, JsonError};
use hypervkit_protocol::limits::{MAX_ITEMS, MAX_KEY, MAX_MEMBERS, MAX_STRING};
use hypervkit_protocol::ndjson;

#[test]
fn ndjson_takes_what_the_control_plane_limits_refuse() {
    let members: Vec<String> = (0..=MAX_MEMBERS).map(|i| format!("\"{i}\":0")).collect();
    for (text, error) in [
        (
            format!("{{{}}}", members.join(",")),
            JsonError::TooManyMembers,
        ),
        (
            format!("[{}0]", "0,".repeat(MAX_ITEMS)),
            JsonError::TooManyItems,
        ),
        (
            format!("\"{}\"", "a".repeat(MAX_STRING + 1)),
            JsonError::StringTooLong,
        ),
        (
            format!("{{\"{}\":0}}", "a".repeat(MAX_KEY + 1)),
            JsonError::StringTooLong,
        ),
    ] {
        assert_eq!(json::parse(text.as_bytes()), Err(error));
        assert!(ndjson::json::parse(text.as_bytes()).is_ok(), "{error}");
    }
}
