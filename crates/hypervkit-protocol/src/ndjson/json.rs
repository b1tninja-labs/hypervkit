//! The bounded JSON reader and writer of `hypervkit-machine`, with the limits of the NDJSON protocol: a line of at most
//! [`MAX_LINE`] bytes, nesting at most [`MAX_DEPTH`] deep and at most [`MAX_VALUES`] values. Members, items, strings and
//! keys have no limit of their own here.

use hypervkit_machine::json::{Bounds, parse_with};
pub use hypervkit_machine::json::{JsonError, Value};

use crate::ndjson::limits::{MAX_DEPTH, MAX_LINE, MAX_VALUES};

/// The limits of this protocol.
const BOUNDS: Bounds = Bounds {
    line: MAX_LINE,
    depth: MAX_DEPTH,
    values: MAX_VALUES,
    members: usize::MAX,
    items: usize::MAX,
    string: usize::MAX,
    key: usize::MAX,
};

/// Read one value that fills the whole text, within the limits of this protocol.
///
/// # Errors
/// A [`JsonError`] naming the first rule the text breaks.
pub fn parse(bytes: &[u8]) -> Result<Value, JsonError> {
    parse_with(bytes, &BOUNDS)
}
