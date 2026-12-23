//! The policy engine and the policy file (design section 8; hyperward's `docs/policy.md`).
//!
//! Rules kept from hyperward: grants are independent, not a ladder; an entry with no `tiers` grants `read` only; a
//! caller that matches several entries gets the **intersection** (a grant needs every entry, the VM scope is the
//! intersection of scopes, each limit is the smallest, approval is the union); `read` is never limited by a VM
//! scope; an operation that names no VM is refused to a scoped caller; the grant and the scope are checked before
//! the VM is looked up, so a denied caller learns nothing about it.
//!
//! Fields of hyperward's file that are not here, and why: `audit_file` (a path is the service's business, H6),
//! `max_subscriptions_per_caller` (the subscription table is H4 and later), `copy_paths`, `vhdkit_cli`, `paths`,
//! `switches`, `trust_existing_disks` (Hyper-V disk and switch policy), and the virtual-TPM limit (in scope, not in the MVP,
//! stage not yet chosen: an open item for the owner). Unknown members are refused, so a file that still has one fails closed.

use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::json::{self, Value};
use hypervkit_protocol::limits::{
    APPROVAL_TTL_DEFAULT_SECONDS, APPROVAL_TTL_SECONDS, MAX_APPROVAL_RULES, MAX_CALLER_SIDS,
    MAX_POLICY_ENTRIES, MAX_SCOPE_VMS, MAX_SID, MAX_VM_NAME, MAX_WORKERS,
};
use hypervkit_protocol::ops::{self, Grant, OpInfo, Status, VM_POWER_START_GRANT};
use hypervkit_protocol::request::Request;
use hypervkit_supervisor::VmState;

/// The memory a `create_vm` without `mem_mib` gets, in MiB.
pub const DEFAULT_MEM_MIB: u64 = 256;
/// The vCPUs a `create_vm` without `cpus` gets.
pub const DEFAULT_CPUS: u64 = 1;

const ALL_GRANTS: [Grant; 7] = [
    Grant::Read,
    Grant::Operate,
    Grant::Launch,
    Grant::Provision,
    Grant::Console,
    Grant::GuestExec,
    Grant::Destructive,
];

fn bit(g: Grant) -> u8 {
    1 << ALL_GRANTS.iter().position(|x| *x == g).unwrap_or(0)
}

/// A set of grants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantSet(u8);

impl GrantSet {
    /// The empty set.
    #[must_use]
    pub fn none() -> Self {
        Self(0)
    }
    /// Just `read`.
    #[must_use]
    pub fn read_only() -> Self {
        Self(bit(Grant::Read))
    }
    /// Every grant (for tests and for the service's own admin entry, never a default).
    #[must_use]
    pub fn all() -> Self {
        Self(ALL_GRANTS.iter().fold(0, |a, g| a | bit(*g)))
    }
    /// With one more.
    #[must_use]
    pub fn with(self, g: Grant) -> Self {
        Self(self.0 | bit(g))
    }
    /// Whether it holds `g`.
    #[must_use]
    pub fn contains(self, g: Grant) -> bool {
        self.0 & bit(g) != 0
    }
    /// What both hold.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    /// The names, in table order.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        ALL_GRANTS
            .into_iter()
            .filter(|g| self.contains(*g))
            .map(Grant::name)
            .collect()
    }
}

fn grant_from_name(name: &str) -> Option<Grant> {
    ALL_GRANTS
        .into_iter()
        .find(|g| g.name() == name || g.name().replace('-', "_") == name)
}

/// What a caller may ask a start to use. The default is the approved partition envelope (decision Q12): 2 vCPUs,
/// 256 MiB, one VM at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most vCPUs a VM may be given.
    pub max_cpus: u32,
    /// Most memory a VM may be given, in MiB.
    pub max_mem_mib: u32,
    /// Most workers alive at once when this caller starts another.
    pub max_vms: u32,
}

impl Limits {
    /// The approved envelope.
    pub const APPROVED: Limits = Limits {
        max_cpus: 2,
        max_mem_mib: 256,
        max_vms: 1,
    };

    fn smallest(self, other: Self) -> Self {
        Self {
            max_cpus: self.max_cpus.min(other.max_cpus),
            max_mem_mib: self.max_mem_mib.min(other.max_mem_mib),
            max_vms: self.max_vms.min(other.max_vms),
        }
    }
}

/// One thing a caller's entry holds for approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalRule {
    /// Every operation that needs this grant.
    Grant(Grant),
    /// One operation.
    Op(&'static str),
}

/// One entry of the policy file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The SID this entry names (a user or a group of the caller's token).
    pub sid: String,
    /// The grants.
    pub grants: GrantSet,
    /// The VM ids the grants above `read` apply to; `None` is any.
    pub vms: Option<Vec<String>>,
    /// The limits.
    pub limits: Limits,
    /// What is held for approval.
    pub approval: Vec<ApprovalRule>,
}

impl Entry {
    /// An entry with the defaults: `read` only, any VM, the approved envelope, no approval.
    #[must_use]
    pub fn new(sid: &str) -> Self {
        Self {
            sid: sid.to_owned(),
            grants: GrantSet::read_only(),
            vms: None,
            limits: Limits::APPROVED,
            approval: Vec::new(),
        }
    }
}

/// Who is asking, as the pipe says (never as the request says).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The account name, for audit text.
    pub name: String,
    /// The user SID first, then the group SIDs of the token.
    pub sids: Vec<String>,
}

impl Caller {
    /// A caller.
    #[must_use]
    pub fn new(name: &str, sids: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            sids: sids.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
    /// The user SID, or `?` for a token that has none.
    #[must_use]
    pub fn user_sid(&self) -> &str {
        self.sids.first().map_or("?", String::as_str)
    }
}

/// Why a policy is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Not acceptable JSON (the parser's bounds apply).
    Json(json::JsonError),
    /// A member that is not defined here. The name is cut.
    Unknown(String),
    /// A member of the wrong type.
    WrongType(&'static str),
    /// A value outside its range or set.
    OutOfRange(&'static str),
    /// More of something than its cap.
    TooMany(&'static str),
    /// A required member is missing.
    Missing(&'static str),
}

/// A policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    entries: Vec<Entry>,
    approval_ttl_ms: u64,
}

/// The result of looking a caller up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// No entry names any SID of the token.
    NoEntry,
    /// The token has more than [`MAX_CALLER_SIDS`] SIDs, so the intersection cannot be trusted to be complete.
    TooManySids,
    /// The merged policy.
    Found(Effective),
}

/// What several entries merge to for one caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    /// Grants every matching entry gives.
    pub grants: GrantSet,
    /// VM scope: the intersection; `None` is any.
    pub vms: Option<Vec<String>>,
    /// The smallest of each limit.
    pub limits: Limits,
    /// Every matching entry's approval rules.
    pub approval: Vec<ApprovalRule>,
    /// How many entries merged.
    pub matched: usize,
}

impl Effective {
    /// Whether the operation (with this `vm_power` action, if any) is held for approval.
    #[must_use]
    pub fn needs_approval(&self, op: &OpInfo, action: Option<&str>) -> bool {
        let start = op.op == "vm_power" && action == Some("start");
        self.approval.iter().any(|rule| match rule {
            ApprovalRule::Op(name) => *name == op.op,
            ApprovalRule::Grant(g) => op.grant == Some(*g) || (start && *g == VM_POWER_START_GRANT),
        })
    }
}

impl Policy {
    /// A policy from entries.
    ///
    /// # Errors
    /// [`PolicyError::TooMany`] past [`MAX_POLICY_ENTRIES`], or when an entry's lists pass their caps;
    /// [`PolicyError::OutOfRange`] for an unusable SID, VM id, limit or approval rule or lifetime.
    pub fn new(entries: Vec<Entry>, approval_ttl_seconds: u64) -> Result<Self, PolicyError> {
        if entries.len() > MAX_POLICY_ENTRIES {
            return Err(PolicyError::TooMany("callers"));
        }
        if !APPROVAL_TTL_SECONDS.contains(&approval_ttl_seconds) {
            return Err(PolicyError::OutOfRange("approval_ttl_seconds"));
        }
        for e in &entries {
            if !sid_ok(&e.sid) {
                return Err(PolicyError::OutOfRange("sid"));
            }
            if e.vms.as_ref().is_some_and(|v| v.len() > MAX_SCOPE_VMS) {
                return Err(PolicyError::TooMany("vms"));
            }
            if e.vms.iter().flatten().any(|v| !token_ok(v)) {
                return Err(PolicyError::OutOfRange("vms"));
            }
            if e.approval.len() > MAX_APPROVAL_RULES {
                return Err(PolicyError::TooMany("approval"));
            }
            let l = e.limits;
            if !(1..=64).contains(&l.max_cpus)
                || !(16..=1 << 20).contains(&l.max_mem_mib)
                || !(1..=u32::try_from(MAX_WORKERS).unwrap_or(u32::MAX)).contains(&l.max_vms)
            {
                return Err(PolicyError::OutOfRange("limits"));
            }
        }
        Ok(Self {
            entries,
            approval_ttl_ms: approval_ttl_seconds * 1000,
        })
    }

    /// The approval lifetime, in milliseconds.
    #[must_use]
    pub fn approval_ttl_ms(&self) -> u64 {
        self.approval_ttl_ms
    }

    /// The entries.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Merge every entry a caller matches. Order of entries does not matter.
    #[must_use]
    pub fn lookup(&self, caller: &Caller) -> Lookup {
        if caller.sids.len() > MAX_CALLER_SIDS {
            return Lookup::TooManySids;
        }
        let mut merged: Option<Effective> = None;
        for e in self.entries.iter().filter(|e| caller.sids.contains(&e.sid)) {
            merged = Some(match merged {
                None => Effective {
                    grants: e.grants,
                    vms: e.vms.clone(),
                    limits: e.limits,
                    approval: e.approval.clone(),
                    matched: 1,
                },
                Some(m) => Effective {
                    grants: m.grants.intersect(e.grants),
                    vms: match (m.vms, &e.vms) {
                        (None, other) => other.clone(),
                        (some, None) => some,
                        (Some(a), Some(b)) => {
                            Some(a.into_iter().filter(|v| b.contains(v)).collect())
                        }
                    },
                    limits: m.limits.smallest(e.limits),
                    approval: [m.approval, e.approval.clone()].concat(),
                    matched: m.matched + 1,
                },
            });
        }
        merged.map_or(Lookup::NoEntry, Lookup::Found)
    }

    /// Read a policy file. Unknown members, duplicate keys and values outside their ranges are refused.
    ///
    /// # Errors
    /// A [`PolicyError`].
    pub fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let value = json::parse(bytes).map_err(PolicyError::Json)?;
        let Value::Object(members) = &value else {
            return Err(PolicyError::WrongType("policy"));
        };
        let mut ttl = APPROVAL_TTL_DEFAULT_SECONDS;
        let mut entries = Vec::new();
        for (key, v) in members {
            match key.as_str() {
                "approval_ttl_seconds" => ttl = uint(v, "approval_ttl_seconds")?,
                "callers" => {
                    let Value::Array(items) = v else {
                        return Err(PolicyError::WrongType("callers"));
                    };
                    if items.len() > MAX_POLICY_ENTRIES {
                        return Err(PolicyError::TooMany("callers"));
                    }
                    for item in items {
                        entries.push(parse_entry(item)?);
                    }
                }
                other => return Err(PolicyError::Unknown(other.chars().take(32).collect())),
            }
        }
        Self::new(entries, ttl)
    }
}

fn uint(v: &Value, what: &'static str) -> Result<u64, PolicyError> {
    match v {
        Value::Int(n) => u64::try_from(*n).map_err(|_| PolicyError::OutOfRange(what)),
        _ => Err(PolicyError::WrongType(what)),
    }
}

fn strings<'a>(v: &'a Value, what: &'static str, cap: usize) -> Result<Vec<&'a str>, PolicyError> {
    let Value::Array(items) = v else {
        return Err(PolicyError::WrongType(what));
    };
    if items.len() > cap {
        return Err(PolicyError::TooMany(what));
    }
    items
        .iter()
        .map(|i| match i {
            Value::Str(s) => Ok(s.as_str()),
            _ => Err(PolicyError::WrongType(what)),
        })
        .collect()
}

fn sid_ok(s: &str) -> bool {
    s.starts_with("S-")
        && s.len() <= MAX_SID
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VM_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Grants an approval list may name, and operations it may not: reads change nothing, and a guest session is a
/// stream a one-shot approval does not fit (hyperward's rule).
fn approval_rule(word: &str) -> Result<ApprovalRule, PolicyError> {
    const BAD: PolicyError = PolicyError::OutOfRange("approval");
    if let Some(g) = grant_from_name(word) {
        return match g {
            Grant::Operate | Grant::Launch | Grant::Provision | Grant::Destructive => {
                Ok(ApprovalRule::Grant(g))
            }
            _ => Err(BAD),
        };
    }
    let op = ops::find(word).ok_or(BAD)?;
    match op.grant {
        Some(Grant::Operate | Grant::Launch | Grant::Provision | Grant::Destructive) => {
            Ok(ApprovalRule::Op(op.op))
        }
        _ => Err(BAD),
    }
}

fn parse_entry(item: &Value) -> Result<Entry, PolicyError> {
    let Value::Object(members) = item else {
        return Err(PolicyError::WrongType("callers"));
    };
    let mut sid = None;
    let mut entry = Entry::new("S-0");
    for (key, v) in members {
        match key.as_str() {
            "sid" => match v {
                Value::Str(s) => sid = Some(s.clone()),
                _ => return Err(PolicyError::WrongType("sid")),
            },
            "tiers" => {
                let mut set = GrantSet::none();
                for word in strings(v, "tiers", ALL_GRANTS.len())? {
                    set = set.with(grant_from_name(word).ok_or(PolicyError::OutOfRange("tiers"))?);
                }
                entry.grants = set;
            }
            "vms" => {
                let ids = strings(v, "vms", MAX_SCOPE_VMS)?;
                entry.vms = Some(ids.into_iter().map(str::to_owned).collect());
            }
            "limits" => {
                let Value::Object(ls) = v else {
                    return Err(PolicyError::WrongType("limits"));
                };
                for (k, lv) in ls {
                    let n = u32::try_from(uint(lv, "limits")?)
                        .map_err(|_| PolicyError::OutOfRange("limits"))?;
                    match k.as_str() {
                        "cpus" => entry.limits.max_cpus = n,
                        "mem_mib" => entry.limits.max_mem_mib = n,
                        "vms" => entry.limits.max_vms = n,
                        other => {
                            return Err(PolicyError::Unknown(other.chars().take(32).collect()));
                        }
                    }
                }
            }
            "approval" => {
                for word in strings(v, "approval", MAX_APPROVAL_RULES)? {
                    entry.approval.push(approval_rule(word)?);
                }
            }
            other => return Err(PolicyError::Unknown(other.chars().take(32).collect())),
        }
    }
    entry.sid = sid.ok_or(PolicyError::Missing("sid"))?;
    Ok(entry)
}

// ---------------------------------------------------------------------------------------------------------------
// The decision

/// What the engine needs to know besides the request.
#[derive(Clone, Copy, Debug, Default)]
pub struct Context {
    /// The state of the VM the request names; `None` when there is no such VM.
    pub vm_state: Option<VmState>,
    /// The definition's vCPUs and memory in MiB, for a start.
    pub vm_spec: Option<(u32, u32)>,
    /// Workers alive now.
    pub live_vms: usize,
}

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Run it.
    Allow,
    /// It would be allowed; a person must say so first.
    RequireApproval,
    /// Refuse it.
    Deny(Denial),
}

/// A refusal: the code of the reply and the named reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    /// The P1 code.
    pub code: ErrorCode,
    /// Why.
    pub reason: Reason,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The caller's merged policy lacks this grant.
    MissingGrant(Grant),
    /// The VM, or an operation that names none, is outside the caller's scope.
    OutOfScope,
    /// `expect_state: Saved`: there is no snapshot here.
    SavedNotSupported,
    /// The operation or this feature of it is refused `NOT_IMPLEMENTED`.
    NotImplemented,
    /// More vCPUs than the limit.
    LimitCpus,
    /// More memory than the limit.
    LimitMemory,
    /// Too many VMs would be running.
    LimitVms,
    /// No such VM.
    UnknownVm,
    /// A caller without `read` is not told whether the VM exists, what state it is in, or which of its own
    /// conditions failed: one answer covers an unknown VM, an `expect_state` that does not match and a state the
    /// operation does not apply in.
    Hidden,
    /// `expect_state` named a state the VM is not in. `actual` is filled only for a caller with `read`.
    StateMismatch {
        /// What the VM is in, when the caller may know.
        actual: Option<VmState>,
    },
    /// The operation does not apply in the VM's state. `actual` is filled only for a caller with `read`.
    WrongState {
        /// What the VM is in, when the caller may know.
        actual: Option<VmState>,
    },
}

impl Reason {
    /// Fixed text for the reply and nothing else (no caller text is repeated).
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::MissingGrant(g) => format!("the `{}` grant is required", g.name()),
            Self::OutOfScope => "the VM is outside the caller's scope".to_owned(),
            Self::SavedNotSupported => "state Saved does not exist here".to_owned(),
            Self::NotImplemented => "not implemented".to_owned(),
            Self::LimitCpus => "more vCPUs than the caller's limit".to_owned(),
            Self::LimitMemory => "more memory than the caller's limit".to_owned(),
            Self::LimitVms => "more VMs than the caller's limit".to_owned(),
            Self::UnknownVm => "no such VM".to_owned(),
            Self::Hidden => "no such VM, or not in a state this applies in".to_owned(),
            Self::StateMismatch { actual: Some(a) } => {
                format!("the VM is {}, not the expected state", a.name())
            }
            Self::StateMismatch { actual: None } => {
                "the VM is not in the expected state".to_owned()
            }
            Self::WrongState { actual: Some(a) } => {
                format!("not possible while the VM is {}", a.name())
            }
            Self::WrongState { actual: None } => {
                "not possible in the VM's current state".to_owned()
            }
        }
    }
}

const fn deny(code: ErrorCode, reason: Reason) -> Decision {
    Decision::Deny(Denial { code, reason })
}

/// The states an operation applies in, hyperward's rules where it has them (a modification, a disk change and a
/// delete need the VM off) and the obvious ones for the new operations.
#[must_use]
pub fn allowed_states(op: &OpInfo, action: Option<&str>) -> &'static [VmState] {
    use VmState::{Off, Paused, Running, Transitioning};
    match (op.op, action) {
        ("vm_power", Some("start"))
        | ("modify_vm" | "attach_vm_disk" | "detach_vm_disk" | "delete_vm", _) => &[Off],
        ("vm_power", Some("shutdown")) | ("guest_open", _) => &[Running],
        ("vm_kill" | "console_attach" | "console_write" | "vm_stats", _) => {
            &[Running, Paused, Transitioning]
        }
        _ => &VmState::ALL,
    }
}

/// Text of a `Str` argument.
#[must_use]
pub fn arg_str<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.args.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k, Value::Str(s)) if k == name => Some(s.as_str()),
        _ => None,
    })
}

/// An integer argument.
#[must_use]
pub fn arg_uint(req: &Request, name: &str) -> Option<u64> {
    req.args.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k, Value::Int(n)) if k == name => u64::try_from(*n).ok(),
        _ => None,
    })
}

/// Steps 6 to 8 of [`decide`]: the VM's existence, the `expect_state` the caller stated, and the state rule (the
/// single-instance rule is the `start` row: only an `Off` VM starts). A caller without `read` gets [`Reason::Hidden`]
/// for all three, so which condition failed is not told.
fn check_vm(
    op: &OpInfo,
    action: Option<&str>,
    expected: Option<VmState>,
    ctx: &Context,
    sees_state: bool,
) -> Option<Decision> {
    let refuse = |code, reason| {
        Some(if sees_state {
            deny(code, reason)
        } else {
            deny(ErrorCode::InvalidState, Reason::Hidden)
        })
    };
    let Some(actual) = ctx.vm_state else {
        return refuse(ErrorCode::NotFound, Reason::UnknownVm);
    };
    let shown = sees_state.then_some(actual);
    if expected.is_some_and(|e| e != actual) {
        return refuse(
            ErrorCode::InvalidState,
            Reason::StateMismatch { actual: shown },
        );
    }
    if !allowed_states(op, action).contains(&actual) {
        return refuse(
            ErrorCode::InvalidState,
            Reason::WrongState { actual: shown },
        );
    }
    None
}

/// An operation with no grant of its own that acts on a guest session (`guest_hello`, `guest_read`,
/// `guest_resize`, `guest_kill`, `guest_close`).
#[must_use]
pub fn is_session_op(op: &OpInfo) -> bool {
    op.grant.is_none() && op.op.starts_with("guest_")
}

/// Decide one request. Pure: no I/O, no clock. The order is the design's: grant, VM scope, `expect_state`'s value,
/// not-implemented, request limits, the VM's existence, `expect_state`'s match, the state rule, the launch limits,
/// and last the approval hold.
#[must_use]
pub fn decide(eff: &Effective, req: &Request, ctx: &Context) -> Decision {
    let op = req.op;
    let Some(primary) = op.grant else {
        // An operation with no grant is `whoami` and `capabilities`, which tell a caller about itself and the
        // service, or a guest-session operation, which the design guards by who owns the session. No session can
        // exist before stage H9, so until then each is refused outright rather than left to run with no check.
        return if is_session_op(op) {
            deny(ErrorCode::NotImplemented, Reason::NotImplemented)
        } else {
            Decision::Allow
        };
    };
    let action = arg_str(req, "action");
    let start = op.op == "vm_power" && action == Some("start");

    // 1. Grants. `vm_power` start also needs `launch` (decision O1).
    let extra = if start {
        Some(VM_POWER_START_GRANT)
    } else {
        None
    };
    for g in std::iter::once(primary).chain(extra) {
        if !eff.grants.contains(g) {
            return deny(ErrorCode::PolicyDenied, Reason::MissingGrant(g));
        }
    }
    // 2. Scope. `read` is never limited; anything above it is, and an operation naming no VM is refused to a
    //    scoped caller.
    if primary != Grant::Read {
        if let Some(scope) = &eff.vms {
            let inside = req.vm.as_ref().is_some_and(|v| scope.contains(v));
            if !op.names_vm || !inside {
                return deny(ErrorCode::PolicyDenied, Reason::OutOfScope);
            }
        }
    }
    // 3. The value of expect_state.
    let expected = req.expect_state.as_deref().and_then(VmState::from_name);
    if expected == Some(VmState::Saved) {
        return deny(ErrorCode::InvalidArgument, Reason::SavedNotSupported);
    }
    // 4. Not implemented.
    if op.status == Status::NotImplemented
        || (op.op == "vm_power" && action.is_some_and(|a| op.unimplemented.contains(&a)))
    {
        return deny(ErrorCode::NotImplemented, Reason::NotImplemented);
    }
    // 5. Limits on what a definition asks for.
    if matches!(op.op, "create_vm" | "modify_vm") {
        let default_cpus = if op.op == "create_vm" {
            DEFAULT_CPUS
        } else {
            0
        };
        let default_mem = if op.op == "create_vm" {
            DEFAULT_MEM_MIB
        } else {
            0
        };
        if arg_uint(req, "cpus").unwrap_or(default_cpus) > u64::from(eff.limits.max_cpus) {
            return deny(ErrorCode::PolicyDenied, Reason::LimitCpus);
        }
        if arg_uint(req, "mem_mib").unwrap_or(default_mem) > u64::from(eff.limits.max_mem_mib) {
            return deny(ErrorCode::PolicyDenied, Reason::LimitMemory);
        }
    }
    // 6 to 8. The VM, the precondition the caller stated, and the state rule.
    if op.names_vm {
        if let Some(d) = check_vm(op, action, expected, ctx, eff.grants.contains(Grant::Read)) {
            return d;
        }
    }
    // 9. Launch limits. They are reached only by an existing VM in a usable state, so a caller without `read` is
    //    given the same hidden answer as for the earlier steps.
    let sees_state = eff.grants.contains(Grant::Read);
    let hide = |reason| {
        if sees_state {
            deny(ErrorCode::PolicyDenied, reason)
        } else {
            deny(ErrorCode::InvalidState, Reason::Hidden)
        }
    };
    if start {
        let (cpus, mem) = ctx.vm_spec.unwrap_or((u32::MAX, u32::MAX));
        if cpus > eff.limits.max_cpus {
            return hide(Reason::LimitCpus);
        }
        if mem > eff.limits.max_mem_mib {
            return hide(Reason::LimitMemory);
        }
        if ctx.live_vms >= eff.limits.max_vms as usize {
            return hide(Reason::LimitVms);
        }
    }
    // 10. Approval. A hold on an operation that names a VM is given only to a VM that exists in a usable state, so
    //     a caller without `read` is refused as above and cannot be held: it needs `read` to ask for an approval.
    if eff.needs_approval(op, action) {
        if op.names_vm && !sees_state {
            deny(ErrorCode::InvalidState, Reason::Hidden)
        } else {
            Decision::RequireApproval
        }
    } else {
        Decision::Allow
    }
}
