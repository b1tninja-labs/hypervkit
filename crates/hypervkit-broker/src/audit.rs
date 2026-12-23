//! The audit writer (design section 8; hyperward's "The audit file").
//!
//! One JSON object per line, written to an [`AuditSink`] before the request proceeds. The sink here is in memory;
//! the durable file is H6's. What a caller can make a record say is bounded: only an operation the table knows is
//! copied (anything else is `?` plus a cleaned 32-character hint), ids are kept only when they look like ids, every
//! string is cut to [`MAX_AUDIT_STRING`] bytes of printable ASCII, and no argument body, name, path or reply is
//! recorded. The time is milliseconds since the epoch, as `ts_ms` (the caller supplies it; formatting a calendar
//! date is not this crate's job).

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;

use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::limits::{
    AUDIT_RESERVE_BYTES, BAD_REQUESTS_PER_MINUTE, MAX_AUDIT_RECORD, MAX_AUDIT_STRING,
    MAX_LIMITER_CALLERS, MAX_MEMORY_SINK_BYTES, bump,
};
use hypervkit_protocol::ops;

/// A record could not be made durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditError;

/// Where records go. One call is one whole line, without its newline.
pub trait AuditSink {
    /// Append one line.
    ///
    /// # Errors
    /// [`AuditError`] when it could not be written and flushed.
    fn append(&mut self, line: &str) -> Result<(), AuditError>;

    /// Bytes still free, when the sink knows (a file on a volume may not). `None` means unknown, and no reserve
    /// is kept.
    fn free_bytes(&self) -> Option<usize> {
        None
    }
}

#[derive(Debug, Default)]
struct MemState {
    lines: Vec<String>,
    bytes: usize,
    fail: bool,
    refused_full: u64,
}

/// An in-memory sink. Clones share the lines, so a test keeps one handle. It holds at most
/// [`MAX_MEMORY_SINK_BYTES`]; past that a write fails, as a full volume does, and is counted.
#[derive(Clone, Debug, Default)]
pub struct MemorySink(Rc<RefCell<MemState>>);

impl MemorySink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Make every write fail (or stop failing).
    pub fn set_fail(&self, on: bool) {
        self.0.borrow_mut().fail = on;
    }
    /// The lines written.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.0.borrow().lines.clone()
    }
    /// Writes refused because the sink was full.
    #[must_use]
    pub fn refused_full(&self) -> u64 {
        self.0.borrow().refused_full
    }
}

impl AuditSink for MemorySink {
    fn append(&mut self, line: &str) -> Result<(), AuditError> {
        let mut s = self.0.borrow_mut();
        if s.fail {
            return Err(AuditError);
        }
        if s.bytes.saturating_add(line.len() + 1) > MAX_MEMORY_SINK_BYTES {
            bump(&mut s.refused_full, 1);
            return Err(AuditError);
        }
        s.bytes += line.len() + 1;
        s.lines.push(line.to_owned());
        Ok(())
    }

    fn free_bytes(&self) -> Option<usize> {
        Some(MAX_MEMORY_SINK_BYTES.saturating_sub(self.0.borrow().bytes))
    }
}

/// The kind of record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The broker started.
    Start,
    /// Written before a state-changing operation runs.
    Started,
    /// After any request.
    Outcome,
    /// One step of an approval.
    Approval,
    /// Something an operator should see.
    Warning,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Started => "started",
            Self::Outcome => "outcome",
            Self::Approval => "approval",
            Self::Warning => "warning",
        }
    }
}

/// What one record says. Borrowed text is cleaned and cut when written.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// The kind.
    pub phase: Phase,
    /// Pairs a `started` with its `outcome`.
    pub rid: u64,
    /// The account name.
    pub caller: &'a str,
    /// The user SID.
    pub sid: &'a str,
    /// The operation: copied only when the table has it (or `connect`); otherwise `?`.
    pub op: &'a str,
    /// For an unknown operation: what the line called it (cut to 32 characters).
    pub op_hint: Option<&'a str>,
    /// The VM id the request named.
    pub vm: Option<&'a str>,
    /// The result code.
    pub code: Option<ErrorCode>,
    /// The approval this record belongs to.
    pub approval_id: Option<&'a str>,
    /// For an approval step: `requested`, `approved`, `denied`, `expired`, `consumed`, `refused`.
    pub event: Option<&'a str>,
    /// Who approved, denied or consumed.
    pub approver: Option<&'a str>,
    /// Their SID.
    pub approver_sid: Option<&'a str>,
}

impl<'a> Record<'a> {
    /// A record with only its identifying fields.
    #[must_use]
    pub fn new(phase: Phase, rid: u64, caller: &'a str, sid: &'a str, op: &'a str) -> Self {
        Self {
            phase,
            rid,
            caller,
            sid,
            op,
            op_hint: None,
            vm: None,
            code: None,
            approval_id: None,
            event: None,
            approver: None,
            approver_sid: None,
        }
    }
}

/// Counters of the writer. Each saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditCounters {
    /// Records written.
    pub written: u64,
    /// Records the sink refused.
    pub write_failures: u64,
    /// Strings cut to [`MAX_AUDIT_STRING`].
    pub strings_cut: u64,
    /// Records of nothing-was-granted requests that were not written, over a caller's allowance.
    pub suppressed: u64,
    /// Routine records not written because the sink was down to its reserve for state-changing operations.
    pub reserve_refused: u64,
    /// Callers the limiter had no room to track (every slot busy), treated as over their allowance.
    pub limiter_full: u64,
    /// VM ids written as `?` because they are not a short ASCII token.
    pub ids_unwritable: u64,
}

/// Printable ASCII only, no quote or backslash (so no escaping and no growth), cut to `max` bytes. Returns the text
/// and whether it was cut.
fn clean(s: &str, max: usize) -> (String, bool) {
    let mut out = String::new();
    let mut cut = false;
    for c in s.chars() {
        if out.len() >= max {
            cut = true;
            break;
        }
        out.push(
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '?'
            },
        );
    }
    (out, cut)
}

/// An id is kept only when it is a short ASCII token; anything else is shown as `?` (the flag says so, for the
/// counter).
fn id_text(s: &str) -> (String, bool) {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        (s.to_owned(), true)
    } else {
        ("?".to_owned(), false)
    }
}

#[derive(Debug)]
struct Bucket {
    sid: String,
    milli: u64,
    last_ms: u64,
    /// Requests of this caller that got no record since its last record.
    suppressed: u64,
}

/// The per-caller allowance for records about requests that were refused (a line that did not parse, an unknown
/// operation, a caller with no entry, a denial by the policy): a token bucket of [`BAD_REQUESTS_PER_MINUTE`], as a
/// burst and as a refill per minute. A bucket that has refilled to its full allowance holds nothing a new caller
/// would not start with, so it is reused when the table is full (a dropped count it still owes moves to the shared
/// `lost` count, which the next record written carries); when every slot is busy a new caller is treated as over
/// its allowance (and counted).
#[derive(Debug, Default)]
struct Limiter {
    buckets: Vec<Bucket>,
    full: u64,
    /// Dropped records no bucket could carry (the caller had no slot, or its slot was reclaimed with a debt): the
    /// next record written, of any caller, says how many (`suppressed_other`).
    lost: u64,
}

impl Limiter {
    fn allow(&mut self, sid: &str, now_ms: u64) -> bool {
        let cap = u64::from(BAD_REQUESTS_PER_MINUTE) * 1000;
        // A clock that went back must not leave a bucket waiting for time that is already past: it would never
        // refill, and could never be reused.
        for b in &mut self.buckets {
            b.last_ms = b.last_ms.min(now_ms);
        }
        let idx = if let Some(i) = self.buckets.iter().position(|b| b.sid == sid) {
            i
        } else {
            let fresh = Bucket {
                sid: sid.to_owned(),
                milli: cap,
                last_ms: now_ms,
                suppressed: 0,
            };
            if self.buckets.len() < MAX_LIMITER_CALLERS {
                self.buckets.push(fresh);
                self.buckets.len() - 1
            } else {
                let idle = self.buckets.iter().position(|b| {
                    let elapsed = now_ms.saturating_sub(b.last_ms);
                    let refilled = b
                        .milli
                        .saturating_add(
                            elapsed.saturating_mul(u64::from(BAD_REQUESTS_PER_MINUTE)) / 60,
                        )
                        .min(cap);
                    refilled >= cap
                });
                let Some(i) = idle else {
                    bump(&mut self.full, 1);
                    return false;
                };
                // A debt moves to the shared count instead of pinning the slot.
                bump(&mut self.lost, self.buckets[i].suppressed);
                self.buckets[i] = fresh;
                i
            }
        };
        let b = &mut self.buckets[idx];
        let elapsed = now_ms.saturating_sub(b.last_ms);
        b.last_ms = now_ms;
        // 60 a minute is 1000 milli-records per second: `BAD_REQUESTS_PER_MINUTE` milli-records per 60 ms... in
        // whole numbers, `elapsed * BAD / 60` milli-records.
        b.milli = b
            .milli
            .saturating_add(elapsed.saturating_mul(u64::from(BAD_REQUESTS_PER_MINUTE)) / 60)
            .min(cap);
        if b.milli >= 1000 {
            b.milli -= 1000;
            true
        } else {
            false
        }
    }
}

impl Limiter {
    fn bucket(&mut self, sid: &str) -> Option<&mut Bucket> {
        self.buckets.iter_mut().find(|b| b.sid == sid)
    }
}

/// Writes records.
pub struct AuditWriter {
    sink: Box<dyn AuditSink>,
    seq: u64,
    suppressed_pending: u64,
    counters: AuditCounters,
    limiter: Limiter,
}

impl AuditWriter {
    /// A writer on a sink.
    #[must_use]
    pub fn new(sink: Box<dyn AuditSink>) -> Self {
        Self {
            sink,
            seq: 0,
            suppressed_pending: 0,
            counters: AuditCounters::default(),
            limiter: Limiter::default(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> AuditCounters {
        let mut c = self.counters;
        c.limiter_full = self.limiter.full;
        c
    }

    /// The `seq` of the last record written.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    fn render(&mut self, seq: u64, now_ms: u64, r: &Record<'_>) -> String {
        let known = ops::find(r.op).is_some() || r.op == "connect";
        let op = if known { r.op } else { "?" };
        let mut cut_count = 0_u64;
        let mut ids_unwritable = 0_u64;
        let mut hint_cut = 0_u64;
        let mut text = |s: &str| {
            let (t, cut) = clean(s, MAX_AUDIT_STRING);
            cut_count += u64::from(cut);
            t
        };
        let mut line = format!(
            "{{\"ts_ms\":{now_ms},\"seq\":{seq},\"phase\":\"{}\",\"rid\":{},\"caller\":\"{}\",\"sid\":\"{}\",\"op\":\"{op}\"",
            r.phase.name(),
            r.rid,
            text(r.caller),
            text(r.sid),
        );
        if let Some(h) = r.op_hint.filter(|_| !known) {
            let (hint, cut) = clean(h, 32);
            hint_cut += u64::from(cut);
            let _ = write!(
                line,
                ",\"op_hint\":\"{hint}{}\"",
                if cut { "~" } else { "" }
            );
        }
        if let Some(vm) = r.vm {
            let (id, ok) = id_text(vm);
            ids_unwritable += u64::from(!ok);
            let _ = write!(line, ",\"vm\":\"{id}\"");
        }
        if let Some(code) = r.code {
            let _ = write!(
                line,
                ",\"code\":{},\"outcome\":\"{}\"",
                code.number(),
                code.name()
            );
        }
        for (key, value) in [
            ("approval_id", r.approval_id),
            ("event", r.event),
            ("approver", r.approver),
            ("approver_sid", r.approver_sid),
        ] {
            if let Some(v) = value {
                let _ = write!(line, ",\"{key}\":\"{}\"", text(v));
            }
        }
        if self.suppressed_pending > 0 {
            let _ = write!(line, ",\"suppressed\":{}", self.suppressed_pending);
        }
        if self.limiter.lost > 0 {
            let _ = write!(line, ",\"suppressed_other\":{}", self.limiter.lost);
        }
        line.push('}');
        bump(
            &mut self.counters.strings_cut,
            cut_count.saturating_add(hint_cut),
        );
        bump(&mut self.counters.ids_unwritable, ids_unwritable);
        debug_assert!(line.len() <= MAX_AUDIT_RECORD);
        line
    }

    /// Write one record. `seq` advances only when the sink took it.
    ///
    /// # Errors
    /// [`AuditError`] when the sink refused; the caller decides what that means (a state-changing operation is
    /// refused).
    pub fn write(&mut self, r: &Record<'_>, now_ms: u64) -> Result<u64, AuditError> {
        let seq = self.seq.saturating_add(1);
        // The caller's dropped-record count rides on its next record, whatever the kind.
        self.suppressed_pending = self.limiter.bucket(r.sid).map_or(0, |b| b.suppressed);
        let line = self.render(seq, now_ms, r);
        let carried = std::mem::take(&mut self.suppressed_pending);
        let carried_other = self.limiter.lost;
        match self.sink.append(&line) {
            Ok(()) => {
                self.seq = seq;
                bump(&mut self.counters.written, 1);
                self.limiter.lost = self.limiter.lost.saturating_sub(carried_other);
                if carried > 0 {
                    if let Some(b) = self.limiter.bucket(r.sid) {
                        b.suppressed = 0;
                    }
                }
                Ok(seq)
            }
            Err(e) => {
                bump(&mut self.counters.write_failures, 1);
                Err(e)
            }
        }
    }

    /// A record that may be dropped when the sink is nearly full: it is written only while the sink would still
    /// have [`AUDIT_RESERVE_BYTES`] free after the largest record ([`MAX_AUDIT_RECORD`]), so a flood of reads cannot starve the records state changes need. A
    /// refusal is counted. Errors are the caller's to count.
    ///
    /// # Errors
    /// [`AuditError`] when the sink refused, or when the reserve stopped the write.
    pub fn write_routine(&mut self, r: &Record<'_>, now_ms: u64) -> Result<u64, AuditError> {
        if self
            .sink
            .free_bytes()
            .is_some_and(|f| f < AUDIT_RESERVE_BYTES.saturating_add(MAX_AUDIT_RECORD))
        {
            bump(&mut self.counters.reserve_refused, 1);
            self.note_dropped(r.sid);
            return Err(AuditError);
        }
        let written = self.write(r, now_ms);
        if written.is_err() {
            self.note_dropped(r.sid);
        }
        written
    }

    /// A routine record was not written: the caller's next record says so, or, with no slot for the caller, the
    /// next record of anyone does.
    fn note_dropped(&mut self, sid: &str) {
        if let Some(b) = self.limiter.bucket(sid) {
            bump(&mut b.suppressed, 1);
        } else {
            bump(&mut self.limiter.lost, 1);
        }
    }

    /// A record about a request that was refused. Limited per caller, and routine as to the reserve; over the
    /// allowance it is counted and the caller's next record, of any kind, says how many were dropped. A failed
    /// write is counted, not returned: the request is refused either way.
    pub fn write_bad_request(&mut self, r: &Record<'_>, now_ms: u64) {
        if self.limiter.allow(r.sid, now_ms) {
            let _ = self.write_routine(r, now_ms);
        } else {
            bump(&mut self.counters.suppressed, 1);
            self.note_dropped(r.sid);
        }
    }
}
