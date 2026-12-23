//! One request line in, one reply out: the broker joins the policy engine, the audit writer, the approval table and
//! the supervisor (design section 3.1). It executes only what H3 can run against a fake worker: `whoami`,
//! `capabilities`, `list_vms`, `worker_list`, `create_vm`, `delete_vm`, `vm_power` (start and shutdown) and
//! `vm_kill`. Every other operation is decided by the engine and then answers `NOT_IMPLEMENTED` ("not wired").
//!
//! Order for a request: the caller's entry, the line's checks, the engine, the approval hold or an approved retry,
//! the `started` record (for an operation that changes state; if it cannot be written the operation is refused
//! `BACKEND_FAILURE` and reads continue), the effect, the `outcome` record.

use hypervkit_protocol::capabilities::capabilities;
use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::json::Value;
use hypervkit_protocol::limits::bump;
use hypervkit_protocol::message::StartSpec;
use hypervkit_protocol::ops::Grant;
use hypervkit_protocol::request::{Reply, Request, parse_request};
use hypervkit_supervisor::Supervisor;

use crate::approval::{ApprovalError, ApprovalTable, Operator, PendingView};
use crate::audit::{AuditWriter, Phase, Record};
use crate::policy::{
    Caller, Context, DEFAULT_CPUS, DEFAULT_MEM_MIB, Decision, Effective, Lookup, Policy, arg_str,
    arg_uint, decide,
};

/// Counters of the broker. Each saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrokerCounters {
    /// Lines that did not make a request.
    pub bad_requests: u64,
    /// Requests from a caller with no entry, or too many SIDs.
    pub no_entry: u64,
    /// Requests the engine refused.
    pub denied: u64,
    /// Requests held for approval.
    pub held: u64,
    /// Requests run.
    pub ran: u64,
    /// State-changing requests refused because the `started` record could not be written.
    pub audit_refusals: u64,
    /// `outcome` records that could not be written after the effect.
    pub outcome_write_failures: u64,
    /// Requests that needed approval and were refused instead of held, because the operator could not be shown
    /// all of the request (too long, or not plain ASCII).
    pub summary_refusals: u64,
    /// Requests that needed approval and were refused instead of held, because they could not run at this stage
    /// (an operation not wired, or a `create_vm` without its kernel): an approval must not be spent on them.
    pub unrunnable_refusals: u64,
}

/// The broker.
pub struct Broker {
    policy: Policy,
    audit: AuditWriter,
    approvals: ApprovalTable,
    sup: Supervisor,
    rid: u64,
    counters: BrokerCounters,
}

/// Whether the operation changes state, so a `started` record must be written first (and its failure refuses the
/// operation). Console views and reads are not gated.
fn gated(req: &Request) -> bool {
    matches!(
        req.op.grant,
        Some(
            Grant::Operate
                | Grant::Launch
                | Grant::Provision
                | Grant::GuestExec
                | Grant::Destructive
        )
    )
}

/// The request in a form that does not depend on member order or the request `id`.
fn canonical(req: &Request) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut m: Vec<(String, Value)> =
                    m.iter().map(|(k, v)| (k.clone(), sorted(v))).collect();
                m.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(m)
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    let mut members = vec![("op".to_owned(), Value::str(req.op.op))];
    if let Some(vm) = &req.vm {
        members.push(("vm".to_owned(), Value::str(vm.as_str())));
    }
    if let Some(s) = &req.expect_state {
        members.push(("expect_state".to_owned(), Value::str(s.as_str())));
    }
    members.extend(req.args.iter().cloned());
    sorted(&Value::Object(members)).to_text()
}

/// What the operator is shown: the canonical text the approval is bound to, whole. A request whose canonical text is
/// longer than [`hypervkit_protocol::limits::MAX_SUMMARY`] or has a character that is not printable ASCII (JSON escapes
/// the control characters, so only non-ASCII text is left) has no summary and is not held: the operator never
/// approves what they cannot see. No argument here is a secret; the table has none.
fn summary(canonical: &str) -> Option<&str> {
    let plain = canonical.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    (plain && canonical.len() <= hypervkit_protocol::limits::MAX_SUMMARY).then_some(canonical)
}

/// Operations `execute` runs at this stage.
const WIRED: [&str; 8] = [
    "whoami",
    "capabilities",
    "list_vms",
    "worker_list",
    "create_vm",
    "delete_vm",
    "vm_power",
    "vm_kill",
];

/// Why a request cannot run at this stage, found before anything is held or spent.
fn unrunnable(req: &Request) -> Option<(ErrorCode, &'static str)> {
    if !WIRED.contains(&req.op.op) {
        return Some((ErrorCode::NotImplemented, "not wired at stage H3"));
    }
    if req.op.op == "create_vm" && arg_str(req, "kernel").is_none() {
        return Some((ErrorCode::InvalidArgument, "`kernel` is required"));
    }
    None
}

/// The reply of `whoami`: the caller's own merged policy, and nothing about anyone else.
fn whoami(caller: &Caller, eff: &Effective) -> Value {
    Value::object(vec![
        ("caller", Value::str(caller.name.as_str())),
        (
            "grants",
            Value::Array(eff.grants.names().into_iter().map(Value::str).collect()),
        ),
        (
            "vms",
            eff.vms.as_ref().map_or(Value::Null, |v| {
                Value::Array(v.iter().map(|s| Value::str(s.as_str())).collect())
            }),
        ),
        (
            "limits",
            Value::object(vec![
                ("cpus", Value::uint(u64::from(eff.limits.max_cpus))),
                ("mem_mib", Value::uint(u64::from(eff.limits.max_mem_mib))),
                ("vms", Value::uint(u64::from(eff.limits.max_vms))),
            ]),
        ),
        ("matched", Value::uint(eff.matched as u64)),
    ])
}

fn failure(id: Option<u64>, code: ErrorCode, message: &str) -> Reply {
    Reply::error(id, code, message)
}

impl Broker {
    /// A broker.
    #[must_use]
    pub fn new(
        policy: Policy,
        audit: AuditWriter,
        approvals: ApprovalTable,
        sup: Supervisor,
    ) -> Self {
        Self {
            policy,
            audit,
            approvals,
            sup,
            rid: 0,
            counters: BrokerCounters::default(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> BrokerCounters {
        self.counters
    }

    /// The supervisor, for the service's event loop.
    pub fn supervisor(&mut self) -> &mut Supervisor {
        &mut self.sup
    }

    /// The supervisor, read only.
    #[must_use]
    pub fn supervisor_ref(&self) -> &Supervisor {
        &self.sup
    }

    /// The audit writer, for its counters.
    #[must_use]
    pub fn audit(&self) -> &AuditWriter {
        &self.audit
    }

    /// The approval table, for its counters.
    #[must_use]
    pub fn approvals(&self) -> &ApprovalTable {
        &self.approvals
    }

    /// The `start` record of the broker.
    ///
    /// # Errors
    /// [`crate::audit::AuditError`] when it cannot be written.
    pub fn record_start(&mut self, now_ms: u64) -> Result<(), crate::audit::AuditError> {
        self.audit
            .write(
                &Record::new(Phase::Start, 0, "broker", "?", "connect"),
                now_ms,
            )
            .map(|_| ())
    }

    /// Time passes: the supervisor's heartbeat checks and the approvals' lapse.
    pub fn tick(&mut self, now_ms: u64) {
        self.sup.tick(now_ms);
        self.rid = self.rid.saturating_add(1);
        self.approvals.expire(&mut self.audit, self.rid, now_ms);
    }

    /// What is waiting on the admin pipe.
    #[must_use]
    pub fn pending(&self, now_ms: u64) -> Vec<PendingView> {
        self.approvals.pending(now_ms)
    }

    /// An operator approves.
    ///
    /// # Errors
    /// See [`ApprovalTable::approve`].
    pub fn approve(
        &mut self,
        operator: &Operator,
        id: &str,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.rid = self.rid.saturating_add(1);
        self.approvals
            .approve(&mut self.audit, operator, id, self.rid, now_ms)
    }

    /// An operator denies.
    ///
    /// # Errors
    /// See [`ApprovalTable::deny`].
    pub fn deny(
        &mut self,
        operator: &Operator,
        id: &str,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        self.rid = self.rid.saturating_add(1);
        self.approvals
            .deny(&mut self.audit, operator, id, self.rid, now_ms)
    }

    fn outcome(
        &mut self,
        rid: u64,
        caller: &Caller,
        req: &Request,
        code: ErrorCode,
        approval: Option<&str>,
        now_ms: u64,
    ) {
        let mut r = Record::new(
            Phase::Outcome,
            rid,
            &caller.name,
            caller.user_sid(),
            req.op.op,
        );
        r.vm = req.vm.as_deref();
        r.code = Some(code);
        r.approval_id = approval;
        // The outcome of a state-changing operation may use the whole sink; any other is routine and leaves the
        // reserve alone.
        let written = if gated(req) {
            self.audit.write(&r, now_ms)
        } else {
            self.audit.write_routine(&r, now_ms)
        };
        if written.is_err() {
            bump(&mut self.counters.outcome_write_failures, 1);
        }
    }

    /// The record of a refusal by the policy: limited per caller like any other request nothing was granted for,
    /// so a caller that is refused over and over cannot fill the audit sink.
    fn denied_outcome(
        &mut self,
        rid: u64,
        caller: &Caller,
        req: &Request,
        code: ErrorCode,
        approval: Option<&str>,
        now_ms: u64,
    ) {
        let mut r = Record::new(
            Phase::Outcome,
            rid,
            &caller.name,
            caller.user_sid(),
            req.op.op,
        );
        r.vm = req.vm.as_deref();
        r.code = Some(code);
        r.approval_id = approval;
        self.audit.write_bad_request(&r, now_ms);
    }

    /// Handle one request line from a caller.
    pub fn handle(&mut self, caller: &Caller, line: &[u8], now_ms: u64) -> Reply {
        self.rid = self.rid.saturating_add(1);
        let rid = self.rid;
        self.approvals.expire(&mut self.audit, rid, now_ms);

        let eff = match self.policy.lookup(caller) {
            Lookup::Found(e) => e,
            Lookup::NoEntry | Lookup::TooManySids => {
                bump(&mut self.counters.no_entry, 1);
                let mut r = Record::new(
                    Phase::Outcome,
                    rid,
                    &caller.name,
                    caller.user_sid(),
                    "connect",
                );
                r.code = Some(ErrorCode::AccessDenied);
                self.audit.write_bad_request(&r, now_ms);
                return failure(
                    None,
                    ErrorCode::AccessDenied,
                    "the caller has no policy entry",
                );
            }
        };
        let mut req = match parse_request(line) {
            Ok(r) => r,
            Err(e) => {
                bump(&mut self.counters.bad_requests, 1);
                let hint = match &e {
                    hypervkit_protocol::error::ProtoError::UnknownOp(name) => Some(name.as_str()),
                    _ => None,
                };
                let mut r = Record::new(Phase::Outcome, rid, &caller.name, caller.user_sid(), "?");
                r.op_hint = hint;
                r.code = Some(e.code());
                self.audit.write_bad_request(&r, now_ms);
                return failure(None, e.code(), &e.to_string());
            }
        };
        let id = req.id;
        let resolved = req
            .vm
            .as_deref()
            .and_then(|text| self.sup.resolve(text))
            .map(str::to_owned);
        if resolved.is_some() {
            req.vm = resolved;
        }
        let ctx = self.context(&req);
        match decide(&eff, &req, &ctx) {
            Decision::Deny(d) => {
                bump(&mut self.counters.denied, 1);
                self.denied_outcome(rid, caller, &req, d.code, None, now_ms);
                failure(id, d.code, &d.reason.text())
            }
            Decision::Allow => self.run(&eff, caller, &req, None, rid, now_ms),
            Decision::RequireApproval => self.hold(&eff, caller, &req, rid, now_ms),
        }
    }

    /// A request that needs approval: run it when an approved entry is there, otherwise hold it (or refuse it).
    fn hold(
        &mut self,
        eff: &Effective,
        caller: &Caller,
        req: &Request,
        rid: u64,
        now_ms: u64,
    ) -> Reply {
        let id = req.id;
        if let Some((c, m)) = unrunnable(req) {
            bump(&mut self.counters.unrunnable_refusals, 1);
            self.denied_outcome(rid, caller, req, c, None, now_ms);
            return failure(id, c, m);
        }
        let canon = canonical(req);
        if let Some(approved) = self.approvals.approved_for(caller, &canon, now_ms) {
            return self.run(eff, caller, req, Some(&approved), rid, now_ms);
        }
        let Some(shown) = summary(&canon).map(str::to_owned) else {
            bump(&mut self.counters.summary_refusals, 1);
            self.denied_outcome(rid, caller, req, ErrorCode::PolicyDenied, None, now_ms);
            return failure(
                id,
                ErrorCode::PolicyDenied,
                "the request is too long, or not plain ASCII, to be shown to an operator for approval",
            );
        };
        match self.approvals.request(
            &mut self.audit,
            caller,
            req.op,
            req.vm.as_deref(),
            canon,
            shown.clone(),
            rid,
            now_ms,
        ) {
            Ok(approval) => {
                bump(&mut self.counters.held, 1);
                // A hold is repeated by asking again, so its record is limited like a refusal.
                self.denied_outcome(
                    rid,
                    caller,
                    req,
                    ErrorCode::ApprovalRequired,
                    Some(&approval),
                    now_ms,
                );
                failure(
                    id,
                    ErrorCode::ApprovalRequired,
                    &format!("approval {approval}: {shown}"),
                )
            }
            Err(e) => {
                self.denied_outcome(rid, caller, req, e.code, None, now_ms);
                failure(id, e.code, e.message)
            }
        }
    }

    fn context(&self, req: &Request) -> Context {
        let row = req.vm.as_deref().and_then(|v| self.sup.row(v));
        Context {
            vm_state: row.map(hypervkit_supervisor::Row::vm_state),
            vm_spec: row.map(|r| (r.spec.cpus, r.spec.mem_mib)),
            live_vms: self.sup.live_count(),
        }
    }

    fn run(
        &mut self,
        eff: &Effective,
        caller: &Caller,
        req: &Request,
        approval: Option<&str>,
        rid: u64,
        now_ms: u64,
    ) -> Reply {
        let id = req.id;
        let approval_ref = approval;
        if gated(req) {
            let mut r = Record::new(
                Phase::Started,
                rid,
                &caller.name,
                caller.user_sid(),
                req.op.op,
            );
            r.vm = req.vm.as_deref();
            r.approval_id = approval_ref;
            if self.audit.write(&r, now_ms).is_err() {
                bump(&mut self.counters.audit_refusals, 1);
                self.outcome(
                    rid,
                    caller,
                    req,
                    ErrorCode::BackendFailure,
                    approval_ref,
                    now_ms,
                );
                return failure(
                    id,
                    ErrorCode::BackendFailure,
                    "the audit log cannot be written",
                );
            }
        }
        if let Some(a) = approval_ref {
            if let Err(e) = self
                .approvals
                .consume(&mut self.audit, caller, a, rid, now_ms)
            {
                self.outcome(rid, caller, req, e.code, approval_ref, now_ms);
                return failure(id, e.code, e.message);
            }
        }
        let result = self.execute(eff, caller, req, now_ms);
        bump(&mut self.counters.ran, 1);
        let code = result.as_ref().err().map_or(ErrorCode::Ok, |(c, _)| *c);
        self.outcome(rid, caller, req, code, approval_ref, now_ms);
        match result {
            Ok(v) => Reply::ok(id, v),
            Err((c, m)) => failure(id, c, &m),
        }
    }

    fn execute(
        &mut self,
        eff: &Effective,
        caller: &Caller,
        req: &Request,
        now_ms: u64,
    ) -> Result<Value, (ErrorCode, String)> {
        let vm = req.vm.clone().unwrap_or_default();
        let sup_err = |e: hypervkit_supervisor::SupError| (e.code, e.message.to_owned());
        match req.op.op {
            "whoami" => Ok(whoami(caller, eff)),
            "capabilities" => Ok(capabilities()),
            "list_vms" => Ok(Value::object(vec![(
                "vms",
                Value::Array(
                    self.sup
                        .rows()
                        .iter()
                        .map(|r| {
                            Value::object(vec![
                                ("id", Value::str(r.id.as_str())),
                                ("name", Value::str(r.name.as_str())),
                                ("state", Value::str(r.vm_state().name())),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "worker_list" => Ok(Value::object(vec![(
                "workers",
                Value::Array(
                    self.sup
                        .rows()
                        .iter()
                        .map(|r| {
                            Value::object(vec![
                                ("vm", Value::str(r.id.as_str())),
                                ("state", Value::str(r.state.name())),
                                ("viewers", Value::uint(r.viewers as u64)),
                                ("detail", r.detail.map_or(Value::Null, Value::str)),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "create_vm" => {
                let name = arg_str(req, "name").unwrap_or_default();
                let Some(kernel) = arg_str(req, "kernel") else {
                    return Err((
                        ErrorCode::InvalidArgument,
                        "`kernel` is required".to_owned(),
                    ));
                };
                let spec = StartSpec {
                    kernel: kernel.to_owned(),
                    initrd: arg_str(req, "initrd").map(str::to_owned),
                    cmdline_append: arg_str(req, "cmdline_append").map(str::to_owned),
                    cpus: u32::try_from(arg_uint(req, "cpus").unwrap_or(DEFAULT_CPUS))
                        .unwrap_or(u32::MAX),
                    mem_mib: u32::try_from(arg_uint(req, "mem_mib").unwrap_or(DEFAULT_MEM_MIB))
                        .unwrap_or(u32::MAX),
                };
                let id = self.sup.define(name, spec).map_err(sup_err)?;
                Ok(Value::object(vec![("vm", Value::str(id))]))
            }
            "delete_vm" => {
                let confirm = arg_str(req, "name").unwrap_or_default();
                if self.sup.row(&vm).is_none_or(|r| r.name != confirm) {
                    return Err((
                        ErrorCode::InvalidArgument,
                        "the name does not match".to_owned(),
                    ));
                }
                self.sup.remove(&vm).map_err(sup_err)?;
                Ok(Value::object(vec![]))
            }
            "vm_power" => {
                match arg_str(req, "action") {
                    Some("start") => self.sup.start(&vm, now_ms),
                    _ => self.sup.stop(&vm, None, now_ms),
                }
                .map_err(sup_err)?;
                Ok(Value::object(vec![
                    ("vm", Value::str(vm.as_str())),
                    ("state", Value::str("Transitioning")),
                ]))
            }
            "vm_kill" => {
                self.sup.kill(&vm, now_ms).map_err(sup_err)?;
                Ok(Value::object(vec![("vm", Value::str(vm.as_str()))]))
            }
            _ => Err((
                ErrorCode::NotImplemented,
                "not wired at stage H3".to_owned(),
            )),
        }
    }
}
