//! The approval state machine (design section 8; hyperward's "Operator approval").
//!
//! A request whose caller's entry marks it `approval` is held, not run. An operator on the admin pipe approves or
//! denies it by id; the same caller's identical retry then runs once. Rules kept from hyperward: the held request
//! is bound to the caller and to the request's canonical form (here the canonical text itself, compared exactly:
//! this crate has no hash and no dependency, so a SHA-256 of it is **unconfirmed** and not needed for the
//! comparison); it is single use; it lapses; the same caller repeating the same request gets the same id; at most
//! [`MAX_APPROVALS_PER_CALLER`] live entries per caller and [`MAX_APPROVALS`] in all. **A caller cannot approve its
//! own request**: the approver's SID may not be any SID of the caller's token. **Every transition is written to the
//! audit log before it happens**; when the write fails the transition does not happen.

use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::limits::{MAX_APPROVALS, MAX_APPROVALS_PER_CALLER, bump};
use hypervkit_protocol::ops::OpInfo;

use crate::audit::{AuditWriter, Phase, Record};
use crate::policy::Caller;

/// A refusal of an approval step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalError {
    /// The P1 code.
    pub code: ErrorCode,
    /// What happened, fixed text.
    pub message: &'static str,
}

const fn err(code: ErrorCode, message: &'static str) -> ApprovalError {
    ApprovalError { code, message }
}

/// A person at the admin pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator {
    /// Account name, for the audit record.
    pub name: String,
    /// User SID.
    pub sid: String,
    /// Whether the connection's token has an enabled Administrators group or is the service account (the check
    /// hyperward makes after the pipe's access list).
    pub elevated: bool,
}

/// Makes the 40 bits behind an approval id. The real source is the OS CSPRNG (H5, **unconfirmed** which call).
pub trait IdSource {
    /// The next value; only the low 40 bits are used.
    fn next_u64(&mut self) -> u64;
}

/// Ids from a counter, for tests.
#[derive(Debug, Default)]
pub struct SequenceIds(pub u64);

impl IdSource for SequenceIds {
    fn next_u64(&mut self) -> u64 {
        self.0 += 1;
        self.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24
    }
}

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn id_text(n: u64) -> String {
    let mut s = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            s.push('-');
        }
        s.push(char::from(
            ALPHABET[usize::try_from((n >> (5 * (7 - i))) & 31).unwrap_or(0)],
        ));
    }
    s
}

/// The form an id is compared in: upper case, no hyphen.
fn normal(id: &str) -> String {
    id.chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Pending,
    Approved,
    Denied,
}

#[derive(Debug)]
struct Entry {
    id: String,
    caller: Caller,
    op: &'static str,
    vm: Option<String>,
    canonical: String,
    summary: String,
    status: Status,
    expires_ms: u64,
    /// Name and SID of the operator who approved, once one has.
    approver: Option<(String, String)>,
}

/// What `pending` shows an operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingView {
    /// The id.
    pub id: String,
    /// `pending`, `approved` or `denied`.
    pub status: &'static str,
    /// Milliseconds left.
    pub left_ms: u64,
    /// Who asked.
    pub caller: String,
    /// What would run.
    pub summary: String,
}

/// Counters. Each saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApprovalCounters {
    /// Requests held.
    pub requested: u64,
    /// Approvals.
    pub approved: u64,
    /// Denials.
    pub denied: u64,
    /// Entries that lapsed.
    pub expired: u64,
    /// Approvals used.
    pub consumed: u64,
    /// Approve or deny attempts by a caller of the request itself.
    pub self_approval_refused: u64,
    /// Approve or deny attempts without elevation.
    pub not_elevated_refused: u64,
    /// Holds refused because the table or the caller's share was full.
    pub table_full_refusals: u64,
    /// Steps not taken because the audit record could not be written.
    pub audit_failures: u64,
    /// Entries dropped as lapsed whose `expired` record could not be written.
    pub expiry_unrecorded: u64,
}

/// The table.
pub struct ApprovalTable {
    entries: Vec<Entry>,
    ttl_ms: u64,
    ids: Box<dyn IdSource>,
    counters: ApprovalCounters,
}

impl ApprovalTable {
    /// An empty table. Entries live `ttl_ms` from the request, and an approval `ttl_ms` from the approval.
    #[must_use]
    pub fn new(ttl_ms: u64, ids: Box<dyn IdSource>) -> Self {
        Self {
            entries: Vec::new(),
            ttl_ms,
            ids,
            counters: ApprovalCounters::default(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> ApprovalCounters {
        self.counters
    }

    /// Entries not lapsed at `now_ms`, as [`ApprovalTable::pending`] lists them.
    #[must_use]
    pub fn len(&self, now_ms: u64) -> usize {
        self.entries
            .iter()
            .filter(|e| e.expires_ms > now_ms)
            .count()
    }

    /// Whether there are none at `now_ms`.
    #[must_use]
    pub fn is_empty(&self, now_ms: u64) -> bool {
        self.len(now_ms) == 0
    }

    /// What is waiting.
    #[must_use]
    pub fn pending(&self, now_ms: u64) -> Vec<PendingView> {
        self.entries
            .iter()
            .filter(|e| e.expires_ms > now_ms)
            .map(|e| PendingView {
                id: e.id.clone(),
                status: match e.status {
                    Status::Pending => "pending",
                    Status::Approved => "approved",
                    Status::Denied => "denied",
                },
                left_ms: e.expires_ms.saturating_sub(now_ms),
                caller: e.caller.name.clone(),
                summary: e.summary.clone(),
            })
            .collect()
    }

    fn record(
        audit: &mut AuditWriter,
        e: &Entry,
        event: &'static str,
        rid: u64,
        approver: Option<&Operator>,
        now_ms: u64,
    ) -> Result<(), ()> {
        let mut r = Record::new(
            Phase::Approval,
            rid,
            &e.caller.name,
            e.caller.user_sid(),
            e.op,
        );
        r.vm = e.vm.as_deref();
        r.approval_id = Some(&e.id);
        r.event = Some(event);
        // A step by an operator names that operator; a later step on an approved entry (its use, its lapse) names
        // the one who approved.
        r.approver = approver
            .map(|o| o.name.as_str())
            .or(e.approver.as_ref().map(|(n, _)| n.as_str()));
        r.approver_sid = approver
            .map(|o| o.sid.as_str())
            .or(e.approver.as_ref().map(|(_, s)| s.as_str()));
        audit.write(&r, now_ms).map(|_| ()).map_err(|_| ())
    }

    /// Drop what has lapsed. An expiry is recorded when it can be; the entry is dropped either way.
    pub fn expire(&mut self, audit: &mut AuditWriter, rid: u64, now_ms: u64) {
        let (live, gone): (Vec<Entry>, Vec<Entry>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|e| e.expires_ms > now_ms);
        self.entries = live;
        for e in &gone {
            bump(&mut self.counters.expired, 1);
            if Self::record(audit, e, "expired", rid, None, now_ms).is_err() {
                bump(&mut self.counters.expiry_unrecorded, 1);
            }
        }
    }

    /// The id of an approved, unexpired entry for exactly this caller and request, if there is one.
    #[must_use]
    pub fn approved_for(&self, caller: &Caller, canonical: &str, now_ms: u64) -> Option<String> {
        self.entries
            .iter()
            .find(|e| {
                e.status == Status::Approved
                    && e.expires_ms > now_ms
                    && e.caller.user_sid() == caller.user_sid()
                    && e.canonical == canonical
            })
            .map(|e| e.id.clone())
    }

    /// Hold a request (or find the one already held). Returns the id.
    ///
    /// # Errors
    /// `POLICY_DENIED` when the operator denied this request and it has not lapsed, or when the caller's share or
    /// the table is full (counted); `BACKEND_FAILURE` when the `requested` record cannot be written (nothing is
    /// held).
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &mut self,
        audit: &mut AuditWriter,
        caller: &Caller,
        op: &'static OpInfo,
        vm: Option<&str>,
        canonical: String,
        summary: String,
        rid: u64,
        now_ms: u64,
    ) -> Result<String, ApprovalError> {
        self.expire(audit, rid, now_ms);
        if let Some(e) = self
            .entries
            .iter()
            .find(|e| e.caller.user_sid() == caller.user_sid() && e.canonical == canonical)
        {
            return match e.status {
                Status::Denied => Err(err(
                    ErrorCode::PolicyDenied,
                    "the operator denied this request",
                )),
                _ => Ok(e.id.clone()),
            };
        }
        let mine = self
            .entries
            .iter()
            .filter(|e| e.caller.user_sid() == caller.user_sid())
            .count();
        if mine >= MAX_APPROVALS_PER_CALLER || self.entries.len() >= MAX_APPROVALS {
            bump(&mut self.counters.table_full_refusals, 1);
            return Err(err(
                ErrorCode::PolicyDenied,
                "too many requests are waiting for approval",
            ));
        }
        let mut id = id_text(self.ids.next_u64());
        for _ in 0..3 {
            if !self.entries.iter().any(|e| normal(&e.id) == normal(&id)) {
                break;
            }
            id = id_text(self.ids.next_u64());
        }
        if self.entries.iter().any(|e| normal(&e.id) == normal(&id)) {
            return Err(err(ErrorCode::BackendFailure, "no free approval id"));
        }
        let entry = Entry {
            id: id.clone(),
            caller: caller.clone(),
            op: op.op,
            vm: vm.map(str::to_owned),
            canonical,
            summary,
            status: Status::Pending,
            expires_ms: now_ms.saturating_add(self.ttl_ms),
            approver: None,
        };
        if Self::record(audit, &entry, "requested", rid, None, now_ms).is_err() {
            bump(&mut self.counters.audit_failures, 1);
            return Err(err(
                ErrorCode::BackendFailure,
                "the audit log cannot be written",
            ));
        }
        bump(&mut self.counters.requested, 1);
        self.entries.push(entry);
        Ok(id)
    }

    fn check_operator(&mut self, operator: &Operator, idx: usize) -> Result<(), ApprovalError> {
        if !operator.elevated {
            bump(&mut self.counters.not_elevated_refused, 1);
            return Err(err(ErrorCode::AccessDenied, "the operator is not elevated"));
        }
        if self.entries[idx].caller.sids.contains(&operator.sid) {
            bump(&mut self.counters.self_approval_refused, 1);
            return Err(err(
                ErrorCode::PolicyDenied,
                "a caller cannot decide its own request",
            ));
        }
        Ok(())
    }

    fn find(&self, id: &str) -> Option<usize> {
        let want = normal(id);
        self.entries.iter().position(|e| normal(&e.id) == want)
    }

    /// An operator approves a pending request. The approval lives `ttl` from now.
    ///
    /// # Errors
    /// `NOT_FOUND`; `ACCESS_DENIED` without elevation; `POLICY_DENIED` for the caller's own request (a refusal
    /// record is attempted); `INVALID_STATE` unless pending; `BACKEND_FAILURE` when the record cannot be written
    /// (the entry stays pending).
    pub fn approve(
        &mut self,
        audit: &mut AuditWriter,
        operator: &Operator,
        id: &str,
        rid: u64,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.expire(audit, rid, now_ms);
        let idx = self
            .find(id)
            .ok_or(err(ErrorCode::NotFound, "no such approval"))?;
        self.check_operator_recorded(audit, operator, idx, rid, now_ms)?;
        if self.entries[idx].status != Status::Pending {
            return Err(err(ErrorCode::InvalidState, "the request is not waiting"));
        }
        if Self::record(
            audit,
            &self.entries[idx],
            "approved",
            rid,
            Some(operator),
            now_ms,
        )
        .is_err()
        {
            bump(&mut self.counters.audit_failures, 1);
            return Err(err(
                ErrorCode::BackendFailure,
                "the audit log cannot be written",
            ));
        }
        let e = &mut self.entries[idx];
        e.status = Status::Approved;
        e.approver = Some((operator.name.clone(), operator.sid.clone()));
        e.expires_ms = now_ms.saturating_add(self.ttl_ms);
        bump(&mut self.counters.approved, 1);
        Ok(())
    }

    fn check_operator_recorded(
        &mut self,
        audit: &mut AuditWriter,
        operator: &Operator,
        idx: usize,
        rid: u64,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        let checked = self.check_operator(operator, idx);
        if checked.is_err() {
            // Best effort: a refused attempt is evidence worth keeping.
            let _ = Self::record(
                audit,
                &self.entries[idx],
                "refused",
                rid,
                Some(operator),
                now_ms,
            );
        }
        checked
    }

    /// An operator denies a pending request, or revokes an approval not yet used.
    ///
    /// # Errors
    /// As [`ApprovalTable::approve`]; `INVALID_STATE` when already denied.
    pub fn deny(
        &mut self,
        audit: &mut AuditWriter,
        operator: &Operator,
        id: &str,
        rid: u64,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.expire(audit, rid, now_ms);
        let idx = self
            .find(id)
            .ok_or(err(ErrorCode::NotFound, "no such approval"))?;
        self.check_operator_recorded(audit, operator, idx, rid, now_ms)?;
        if self.entries[idx].status == Status::Denied {
            return Err(err(ErrorCode::InvalidState, "already denied"));
        }
        if Self::record(
            audit,
            &self.entries[idx],
            "denied",
            rid,
            Some(operator),
            now_ms,
        )
        .is_err()
        {
            bump(&mut self.counters.audit_failures, 1);
            return Err(err(
                ErrorCode::BackendFailure,
                "the audit log cannot be written",
            ));
        }
        self.entries[idx].status = Status::Denied;
        // A refused request has no approver: a later record of it (its lapse) must not name one.
        self.entries[idx].approver = None;
        bump(&mut self.counters.denied, 1);
        Ok(())
    }

    /// Use an approval, once. The `consumed` record is written first; when it cannot be, the request does not run
    /// and the approval stays.
    ///
    /// # Errors
    /// `NOT_FOUND` when no such approved entry; `BACKEND_FAILURE` when the record cannot be written.
    pub fn consume(
        &mut self,
        audit: &mut AuditWriter,
        caller: &Caller,
        id: &str,
        rid: u64,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.expire(audit, rid, now_ms);
        let idx = self
            .find(id)
            .ok_or(err(ErrorCode::NotFound, "no such approval"))?;
        let e = &self.entries[idx];
        if e.status != Status::Approved || e.caller.user_sid() != caller.user_sid() {
            return Err(err(ErrorCode::NotFound, "no such approval"));
        }
        if Self::record(audit, e, "consumed", rid, None, now_ms).is_err() {
            bump(&mut self.counters.audit_failures, 1);
            return Err(err(
                ErrorCode::BackendFailure,
                "the audit log cannot be written",
            ));
        }
        self.entries.remove(idx);
        bump(&mut self.counters.consumed, 1);
        Ok(())
    }
}
