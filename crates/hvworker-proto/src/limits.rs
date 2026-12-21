//! The bounds of the control plane. The first six are the owner's decision O5 (`docs/control-plane-design.md`
//! section 13): proposed values, not measured. The others are this crate's choice. There is deliberately no maximum
//! worker lifetime.

/// Longest control line, in bytes, not counting the `\n`.
pub const MAX_LINE: usize = 64 * 1024;
/// Most console viewers attached to one worker at once.
pub const MAX_VIEWERS: usize = 4;
/// Console bytes kept for replay.
pub const MAX_SCROLLBACK: usize = 1 << 20;
/// Most live console bytes one viewer may leave unread before it is dropped.
pub const MAX_VIEWER_QUEUE: usize = 256 * 1024;
/// Most events sent in any one second. Replies are not events.
pub const MAX_EVENTS_PER_SECOND: usize = 100;
/// Longest wait for a guest to shut down.
pub const MAX_SHUTDOWN_WAIT_MS: u64 = 30_000;

/// Events held back by the rate limit before the oldest is dropped (this crate's choice).
pub const MAX_PENDING_EVENTS: usize = 100;
/// Deepest nesting of arrays and objects (this crate's choice).
pub const MAX_DEPTH: usize = 16;
/// Most JSON values in one line (this crate's choice).
pub const MAX_VALUES: usize = 1024;
/// Most characters of a received name repeated in an error message (this crate's choice).
pub const MAX_ECHO: usize = 64;

/// Add to a counter without wrapping.
pub(crate) fn bump(counter: &mut u64, by: u64) {
    *counter = counter.saturating_add(by);
}
