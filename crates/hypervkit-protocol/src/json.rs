//! The bounded JSON reader and writer of `hypervkit-machine`, with the limits of the control-plane protocols: a text of
//! at most [`MAX_LINE`] bytes, nesting at most [`MAX_DEPTH`] deep, at most [`MAX_VALUES`] values, [`MAX_MEMBERS`]
//! members in an object, [`MAX_ITEMS`] items in an array, [`MAX_STRING`] bytes in a string and [`MAX_KEY`] in a key.

use hypervkit_machine::json::{Bounds, parse_with};
pub use hypervkit_machine::json::{JsonError, Value};

use crate::limits::{MAX_DEPTH, MAX_ITEMS, MAX_KEY, MAX_LINE, MAX_MEMBERS, MAX_STRING, MAX_VALUES};

/// The limits of this protocol.
const BOUNDS: Bounds = Bounds {
    line: MAX_LINE,
    depth: MAX_DEPTH,
    values: MAX_VALUES,
    members: MAX_MEMBERS,
    items: MAX_ITEMS,
    string: MAX_STRING,
    key: MAX_KEY,
};

/// Read one value that fills the whole text, within the limits of this protocol.
///
/// # Errors
/// A [`JsonError`] naming the first rule the text breaks.
pub fn parse(bytes: &[u8]) -> Result<Value, JsonError> {
    parse_with(bytes, &BOUNDS)
}
