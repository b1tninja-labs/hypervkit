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

// Stage H3 (supervisor, policy, audit, approval). All are the host's choice, not observed values, and none is measured.

/// Most rows (definitions) in the supervisor's worker table.
pub const MAX_WORKERS: usize = 64;
/// Most workers alive at once, whatever any policy says. The approved envelope (decision Q12) is one.
pub const MAX_LIVE_WORKERS: usize = 16;
/// Shortest and longest silence, in milliseconds, before a worker is marked failed; a configured value outside is
/// clamped and counted.
pub const SILENT_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 1_000..=300_000;
/// How long a worker may take from its spawn to a finished start, in milliseconds: the range a configured value is
/// clamped into (an out-of-range value is counted, not refused). Separate from the silence timeout: a worker may be
/// busy and talkative and still slow to start.
pub const START_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 5_000..=600_000;
/// Consecutive failures to end one process before the supervisor stops trying and lets the orphan scan find it.
pub const MAX_TERMINATE_ATTEMPTS: u32 = 10;
/// How long after `Stop{Force}` the supervisor waits before it terminates the process, in milliseconds.
pub const KILL_WAIT_MS: u64 = 5_000;
/// Most processes a start-up scan looks at; the rest are counted and not examined.
pub const MAX_PROCESS_SCAN: usize = 4096;
/// Longest VM name, in bytes.
pub const MAX_VM_NAME: usize = 64;

/// Most caller entries in a policy.
pub const MAX_POLICY_ENTRIES: usize = 32;
/// Most SIDs in one caller's token that are examined; the rest are counted and ignored.
pub const MAX_CALLER_SIDS: usize = 32;
/// Longest SID text, in bytes.
pub const MAX_SID: usize = 184;
/// Most VM ids in one entry's scope.
pub const MAX_SCOPE_VMS: usize = 16;
/// Most approval rules in one entry.
pub const MAX_APPROVAL_RULES: usize = 16;
/// The range of `approval_ttl_seconds`, and its default.
pub const APPROVAL_TTL_SECONDS: std::ops::RangeInclusive<u64> = 10..=3600;
/// Default approval lifetime, in seconds.
pub const APPROVAL_TTL_DEFAULT_SECONDS: u64 = 300;
/// Most live approval entries (pending, approved or denied) for one caller.
pub const MAX_APPROVALS_PER_CALLER: usize = 5;
/// Most live approval entries in all.
pub const MAX_APPROVALS: usize = 100;
/// Longest request that is held for approval, in bytes of its canonical text. The operator is shown that text
/// whole, because the approval binds the whole request; a longer request is refused, not cut.
pub const MAX_SUMMARY: usize = 2048;

/// Longest string field of an audit record, in bytes (longer is cut and counted).
pub const MAX_AUDIT_STRING: usize = 160;
/// Longest audit record, in bytes. Every record is bounded by construction; a test checks the worst case.
pub const MAX_AUDIT_RECORD: usize = 4096;
/// Most bytes the in-memory audit sink keeps; past it a write fails, as a full volume does.
pub const MAX_MEMORY_SINK_BYTES: usize = 1 << 20;
/// Records about requests nothing was granted for, per caller per minute (burst and refill).
pub const BAD_REQUESTS_PER_MINUTE: u32 = 60;
/// Most callers the bad-request limiter tracks; a new one past it is treated as over its allowance.
pub const MAX_LIMITER_CALLERS: usize = 256;
/// Bytes of audit sink kept free for records of state-changing operations: a routine record (a read, a refusal) is
/// not written when the sink has less than this left, so a flood of them cannot make every state change fail.
pub const AUDIT_RESERVE_BYTES: usize = 65_536;
