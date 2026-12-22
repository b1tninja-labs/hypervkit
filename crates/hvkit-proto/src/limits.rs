//! The bounds of the control plane. The first six are the owner's decision O5
//! (`hvworker/docs/control-plane-design.md` section 13): proposed values, not measured. The others are this crate's
//! choice, the host's choice, not observed values. There is deliberately no maximum worker lifetime.

/// Longest control line or frame payload, in bytes (O5: 64 KiB). The `\n` of a line is not counted.
pub const MAX_LINE: usize = 64 * 1024;
/// Most console viewers attached to one worker at once (O5).
pub const MAX_VIEWERS: usize = 4;
/// Console bytes kept for replay (O5).
pub const MAX_SCROLLBACK: usize = 1 << 20;
/// Most live console bytes one viewer may leave unread before it is dropped (O5).
pub const MAX_VIEWER_QUEUE: usize = 256 * 1024;
/// Most events sent in any one second; replies are not events (O5).
pub const MAX_EVENTS_PER_SECOND: usize = 100;
/// Longest wait for a guest to shut down, in milliseconds (O5).
pub const MAX_SHUTDOWN_WAIT_MS: u64 = 30_000;

/// Deepest nesting of arrays and objects.
pub const MAX_DEPTH: usize = 16;
/// Most JSON values in one text.
pub const MAX_VALUES: usize = 1024;
/// Most members of one object.
pub const MAX_MEMBERS: usize = 64;
/// Most items of one array.
pub const MAX_ITEMS: usize = 256;
/// Longest decoded string value, in bytes.
pub const MAX_STRING: usize = 32 * 1024;
/// Longest object key, in bytes.
pub const MAX_KEY: usize = 64;
/// Most characters of a received name repeated in an error message.
pub const MAX_ECHO: usize = 64;
/// Longest error message a reply carries, in bytes.
pub const MAX_MESSAGE: usize = 256;
/// Shortest and longest per-instance token, in bytes.
pub const TOKEN_LEN: std::ops::RangeInclusive<usize> = 16..=128;

/// Add to a counter without wrapping.
pub fn bump(counter: &mut u64, by: u64) {
    *counter = counter.saturating_add(by);
}
