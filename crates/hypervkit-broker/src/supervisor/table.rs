//! The worker table and the supervisor's state machine (design sections 3.1 and 4), against a [`WorkerHost`].
//!
//! One row per VM: id, name, definition, state, pid, token, start time, viewer count. Time is the caller's
//! `now_ms`; nothing here reads a clock. Every refusal is a [`SupError`] with the code a P1 reply carries, and every
//! count a worker or a caller can drive is a [`Counters`] field that saturates.

use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::handshake::choose_version;
use hypervkit_protocol::limits::{
    KILL_WAIT_MS, MAX_LIVE_WORKERS, MAX_PROCESS_SCAN, MAX_SHUTDOWN_WAIT_MS, MAX_TERMINATE_ATTEMPTS,
    MAX_VIEWERS, MAX_VM_NAME, MAX_WORKERS, SILENT_TIMEOUT_MS, START_TIMEOUT_MS, bump,
};
use hypervkit_protocol::message::{
    Ending, Event, Message, OnTimeout, P2_VERSIONS, ReplyBody, Request, StartSpec, State, Stats,
    StopMode, Token,
};

use crate::supervisor::host::{HostError, Pid, ProcessTable, TokenSource, WorkerHost};
use crate::supervisor::state::{VmState, is_live};

/// A refusal: the P1 code and a fixed text (never worker or caller text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupError {
    /// The code.
    pub code: ErrorCode,
    /// What happened.
    pub message: &'static str,
}

const fn err(code: ErrorCode, message: &'static str) -> SupError {
    SupError { code, message }
}

/// What the supervisor counts. Every field saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Workers spawned.
    pub spawned: u64,
    /// `spawn` calls the host refused.
    pub spawn_failures: u64,
    /// `send` calls the host refused.
    pub send_failures: u64,
    /// A worker message at the wrong time, of the wrong kind, or with a wrong id or version.
    pub violations: u64,
    /// Workers marked failed for silence.
    pub silent_workers: u64,
    /// Workers that exited while a run was meant to be live.
    pub worker_crashes: u64,
    /// Workers the supervisor terminated after a forced stop was not enough.
    pub forced_terminations: u64,
    /// `terminate` calls the host refused.
    pub terminate_failures: u64,
    /// Processes the supervisor gave up ending after [`MAX_TERMINATE_ATTEMPTS`] refusals; the orphan scan finds
    /// them.
    pub terminate_abandoned: u64,
    /// Workers failed for not finishing their start in time.
    pub start_timeouts: u64,
    /// Starts refused because the live cap was reached.
    pub live_cap_refusals: u64,
    /// Defines refused because the table was full.
    pub table_full_refusals: u64,
    /// Viewer attaches refused at [`MAX_VIEWERS`].
    pub viewer_refusals: u64,
    /// Configured values that were clamped into range.
    pub config_clamped: u64,
    /// Error replies workers sent.
    pub worker_errors: u64,
    /// Orphan workers found at a scan.
    pub orphans_found: u64,
    /// Orphans ended.
    pub orphans_killed: u64,
    /// Orphans that could not be ended.
    pub orphan_kill_failures: u64,
    /// Processes of a scan beyond [`MAX_PROCESS_SCAN`], not examined.
    pub scan_truncated: u64,
}

/// What a start-up scan did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanReport {
    /// Worker processes nobody owns.
    pub found: u64,
    /// Ended.
    pub killed: u64,
    /// Could not be ended.
    pub kill_failures: u64,
    /// Processes not examined, past the scan cap.
    pub not_scanned: u64,
}

/// The supervisor's configuration. Out-of-range values are clamped and counted, never refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Silence after which a live worker is marked failed, in milliseconds ([`SILENT_TIMEOUT_MS`]).
    pub silent_timeout_ms: u64,
    /// Time from spawn to a finished start after which the worker is failed, in milliseconds
    /// ([`START_TIMEOUT_MS`]).
    pub start_timeout_ms: u64,
    /// Workers alive at once (1 to [`MAX_LIVE_WORKERS`]). The approved envelope is one (decision Q12).
    pub live_cap: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            silent_timeout_ms: 10_000,
            start_timeout_ms: 30_000,
            live_cap: 1,
        }
    }
}

/// How far the handshake has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Spawned; waiting for the worker's `hello` event.
    Spawned,
    /// `hello` request sent; waiting for its reply.
    HelloSent { id: u64, proto: u64 },
    /// `start` sent; waiting for its reply.
    StartSent { id: u64 },
    /// The worker is under way.
    Live,
}

/// One VM.
#[derive(Debug)]
pub struct Row {
    /// The id the supervisor minted.
    pub id: String,
    /// The name.
    pub name: String,
    /// What to run.
    pub spec: StartSpec,
    /// The worker's state as the supervisor knows it.
    pub state: State,
    /// The process, while there is one.
    pub pid: Option<Pid>,
    /// When the last start was begun.
    pub started_ms: Option<u64>,
    /// The last time any message arrived from the worker.
    pub last_seen_ms: u64,
    /// Console viewers attached.
    pub viewers: usize,
    /// How the last run ended.
    pub ending: Option<Ending>,
    /// Why the last run failed or was ended, fixed text.
    pub detail: Option<&'static str>,
    /// The last stats the worker reported.
    pub stats: Option<Stats>,
    token: Option<Token>,
    phase: Phase,
    next_req: u64,
    kill_deadline_ms: Option<u64>,
    terminate_attempts: u32,
    /// A process the supervisor gave up ending. The run is over, but the process may still be there, so the VM
    /// keeps counting against the live cap and cannot start again until the process is gone (`on_exit`, or the
    /// orphan scan ends it).
    leaked: Option<Pid>,
}

/// How an attempt to end a worker's process went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The process is gone (or there was none).
    Gone,
    /// The host refused; the pid stays and a later tick tries again.
    Retry,
    /// The host refused [`MAX_TERMINATE_ATTEMPTS`] times; the process is left to the orphan scan.
    Abandoned,
}

impl Row {
    /// The state a P1 client sees.
    #[must_use]
    pub fn vm_state(&self) -> VmState {
        VmState::from_worker(self.state)
    }
}

/// The supervisor.
pub struct Supervisor {
    config: Config,
    host: Box<dyn WorkerHost>,
    tokens: Box<dyn TokenSource>,
    rows: Vec<Row>,
    next_id: u64,
    counters: Counters,
}

impl Supervisor {
    /// A supervisor with an empty table. A configured value outside its range is clamped and counted.
    #[must_use]
    pub fn new(config: Config, host: Box<dyn WorkerHost>, tokens: Box<dyn TokenSource>) -> Self {
        let mut counters = Counters::default();
        let silent = config
            .silent_timeout_ms
            .clamp(*SILENT_TIMEOUT_MS.start(), *SILENT_TIMEOUT_MS.end());
        let live = config.live_cap.clamp(1, MAX_LIVE_WORKERS);
        let start_to = config
            .start_timeout_ms
            .clamp(*START_TIMEOUT_MS.start(), *START_TIMEOUT_MS.end());
        if silent != config.silent_timeout_ms {
            bump(&mut counters.config_clamped, 1);
        }
        if start_to != config.start_timeout_ms {
            bump(&mut counters.config_clamped, 1);
        }
        if live != config.live_cap {
            bump(&mut counters.config_clamped, 1);
        }
        Self {
            config: Config {
                silent_timeout_ms: silent,
                start_timeout_ms: start_to,
                live_cap: live,
            },
            host,
            tokens,
            rows: Vec::new(),
            next_id: 0,
            counters,
        }
    }

    /// The configuration in force, after clamping.
    #[must_use]
    pub fn config(&self) -> Config {
        self.config
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The table, in definition order.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The row with this id.
    #[must_use]
    pub fn row(&self, vm: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.id == vm)
    }

    /// The row an id or a name means: an exact id first, then a name no other row shares.
    #[must_use]
    pub fn resolve(&self, text: &str) -> Option<&str> {
        if let Some(r) = self.row(text) {
            return Some(&r.id);
        }
        let mut named = self.rows.iter().filter(|r| r.name == text);
        match (named.next(), named.next()) {
            (Some(r), None) => Some(&r.id),
            _ => None,
        }
    }

    /// Workers that are, or may be, alive.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| is_live(r.state) || r.pid.is_some() || r.leaked.is_some())
            .count()
    }

    fn row_mut(&mut self, vm: &str) -> Option<&mut Row> {
        self.rows.iter_mut().find(|r| r.id == vm)
    }

    /// Add a definition. Returns its id.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` for an unusable name, `ALREADY_EXISTS` for a name in use, `POLICY_DENIED` when the table
    /// holds [`MAX_WORKERS`] rows. A name of the form of an id (`vm-` and digits) is unusable: ids are never reused,
    /// and [`Supervisor::resolve`] must not give a removed VM's id to another.
    pub fn define(&mut self, name: &str, spec: StartSpec) -> Result<String, SupError> {
        let name_ok = !name.is_empty()
            && name.len() <= MAX_VM_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        let id_like = name
            .strip_prefix("vm-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !name_ok || id_like {
            return Err(err(ErrorCode::InvalidArgument, "unusable VM name"));
        }
        if self.rows.iter().any(|r| r.name == name) {
            return Err(err(ErrorCode::AlreadyExists, "a VM has this name"));
        }
        if self.rows.len() >= MAX_WORKERS {
            bump(&mut self.counters.table_full_refusals, 1);
            return Err(err(ErrorCode::PolicyDenied, "worker table is full"));
        }
        bump(&mut self.next_id, 1);
        let id = format!("vm-{}", self.next_id);
        self.rows.push(Row {
            id: id.clone(),
            name: name.to_owned(),
            spec,
            state: State::Idle,
            pid: None,
            started_ms: None,
            last_seen_ms: 0,
            viewers: 0,
            ending: None,
            detail: None,
            stats: None,
            token: None,
            phase: Phase::Spawned,
            next_req: 1,
            kill_deadline_ms: None,
            terminate_attempts: 0,
            leaked: None,
        });
        Ok(id)
    }

    /// Remove a definition that has no worker.
    ///
    /// # Errors
    /// `NOT_FOUND`, or `INVALID_STATE` while a worker is live or its process is still present.
    pub fn remove(&mut self, vm: &str) -> Result<(), SupError> {
        let row = self.row(vm).ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        if is_live(row.state) || row.pid.is_some() || row.leaked.is_some() {
            return Err(err(ErrorCode::InvalidState, "VM has a worker"));
        }
        self.rows.retain(|r| r.id != vm);
        Ok(())
    }

    /// Start a worker for a VM. The single-instance rule: a VM with a live worker, or a process still present,
    /// refuses with `INVALID_STATE`.
    ///
    /// # Errors
    /// `NOT_FOUND`; `INVALID_STATE` (single instance); `POLICY_DENIED` at the live cap; `BACKEND_FAILURE` when the
    /// token is unusable or the host cannot spawn or send (the row is then `Failed`).
    pub fn start(&mut self, vm: &str, now_ms: u64) -> Result<(), SupError> {
        let row = self.row(vm).ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        if is_live(row.state) || row.pid.is_some() || row.leaked.is_some() {
            return Err(err(ErrorCode::InvalidState, "VM already has a worker"));
        }
        if self.live_count() >= self.config.live_cap {
            bump(&mut self.counters.live_cap_refusals, 1);
            return Err(err(ErrorCode::PolicyDenied, "too many workers are running"));
        }
        let token = Token::new(&self.tokens.next_token())
            .map_err(|_| err(ErrorCode::BackendFailure, "no usable token"))?;
        let spawned = self.host.spawn(vm);
        let Some(row) = self.row_mut(vm) else {
            return Err(err(ErrorCode::NotFound, "no such VM"));
        };
        row.ending = None;
        row.detail = None;
        row.stats = None;
        row.viewers = 0;
        row.kill_deadline_ms = None;
        row.started_ms = Some(now_ms);
        row.last_seen_ms = now_ms;
        row.phase = Phase::Spawned;
        row.next_req = 1;
        if let Ok(pid) = spawned {
            row.pid = Some(pid);
            row.token = Some(token);
            row.state = State::Starting;
            bump(&mut self.counters.spawned, 1);
            return Ok(());
        }
        row.state = State::Failed;
        row.detail = Some("spawn failed");
        bump(&mut self.counters.spawn_failures, 1);
        Err(err(
            ErrorCode::BackendFailure,
            "worker could not be started",
        ))
    }

    /// Ask the guest to stop and wait for the worker to say it has (graceful path, design section 4). The wait has
    /// a deadline: the grace (at most [`MAX_SHUTDOWN_WAIT_MS`], which is also the default) plus [`KILL_WAIT_MS`];
    /// then the supervisor terminates the process, whatever the worker still says.
    ///
    /// # Errors
    /// `NOT_FOUND`; `INVALID_ARGUMENT` for a grace over [`MAX_SHUTDOWN_WAIT_MS`]; `INVALID_STATE` unless the worker
    /// is running or paused.
    pub fn stop(&mut self, vm: &str, grace_ms: Option<u64>, now_ms: u64) -> Result<(), SupError> {
        let row = self.row(vm).ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        if !matches!(row.state, State::Running | State::Paused) || row.phase != Phase::Live {
            return Err(err(ErrorCode::InvalidState, "VM is not running"));
        }
        if grace_ms.is_some_and(|g| g > MAX_SHUTDOWN_WAIT_MS) {
            return Err(err(ErrorCode::InvalidArgument, "grace is too long"));
        }
        let mode = StopMode::Graceful {
            grace_ms,
            then: OnTimeout::PowerOff,
        };
        self.send(vm, Request::Stop(mode))?;
        if let Some(row) = self.row_mut(vm) {
            row.state = State::Stopping;
            let wait = grace_ms.unwrap_or(MAX_SHUTDOWN_WAIT_MS);
            let deadline = now_ms.saturating_add(wait).saturating_add(KILL_WAIT_MS);
            row.kill_deadline_ms.get_or_insert(deadline);
        }
        Ok(())
    }

    /// Force a stop: `Stop{Force}` now, and if the process is still there after [`KILL_WAIT_MS`] the supervisor
    /// terminates it (design section 4, stop paths 2 and 3).
    ///
    /// # Errors
    /// `NOT_FOUND`; `INVALID_STATE` when no worker is live.
    pub fn kill(&mut self, vm: &str, now_ms: u64) -> Result<(), SupError> {
        let row = self.row(vm).ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        if !is_live(row.state) {
            return Err(err(ErrorCode::InvalidState, "VM is not running"));
        }
        // A worker that has not finished its handshake cannot take a stop; the deadline ends it.
        let live = row.phase == Phase::Live;
        if live {
            // A failed send is counted by `send`; the deadline still ends the process.
            let _ = self.send(vm, Request::Stop(StopMode::Force));
        }
        if let Some(row) = self.row_mut(vm) {
            row.state = State::Stopping;
            // A second kill does not push the deadline back, and a kill after a graceful stop pulls it in.
            let forced = now_ms.saturating_add(KILL_WAIT_MS);
            row.kill_deadline_ms = Some(row.kill_deadline_ms.map_or(forced, |d| d.min(forced)));
        }
        Ok(())
    }

    /// Attach a console viewer.
    ///
    /// # Errors
    /// `NOT_FOUND`; `INVALID_STATE` unless live; `POLICY_DENIED` at [`MAX_VIEWERS`] (counted).
    pub fn attach_viewer(&mut self, vm: &str) -> Result<(), SupError> {
        let row = self
            .row_mut(vm)
            .ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        if !is_live(row.state) {
            return Err(err(ErrorCode::InvalidState, "VM is not running"));
        }
        if row.viewers >= MAX_VIEWERS {
            bump(&mut self.counters.viewer_refusals, 1);
            return Err(err(ErrorCode::PolicyDenied, "too many viewers"));
        }
        row.viewers += 1;
        Ok(())
    }

    /// Detach a viewer. Closing a viewer never stops a worker (decision O4). Detaching when none is attached does
    /// nothing.
    ///
    /// # Errors
    /// `NOT_FOUND`.
    pub fn detach_viewer(&mut self, vm: &str) -> Result<(), SupError> {
        let row = self
            .row_mut(vm)
            .ok_or(err(ErrorCode::NotFound, "no such VM"))?;
        row.viewers = row.viewers.saturating_sub(1);
        Ok(())
    }

    fn send(&mut self, vm: &str, request: Request) -> Result<(), SupError> {
        let Some(row) = self.rows.iter_mut().find(|r| r.id == vm) else {
            return Err(err(ErrorCode::NotFound, "no such VM"));
        };
        let Some(pid) = row.pid else {
            return Err(err(ErrorCode::InvalidState, "VM has no process"));
        };
        let id = row.next_req;
        row.next_req = row.next_req.saturating_add(1);
        if self
            .host
            .send(pid, &Message::Request { id, request })
            .is_ok()
        {
            return Ok(());
        }
        bump(&mut self.counters.send_failures, 1);
        Err(err(ErrorCode::BackendFailure, "worker pipe failed"))
    }

    fn send_tracked(&mut self, vm: &str, request: Request) -> Result<u64, SupError> {
        let id = self.row(vm).map_or(0, |r| r.next_req);
        self.send(vm, request)?;
        Ok(id)
    }

    /// End the process and mark the row failed with a fixed reason.
    fn fail(&mut self, vm: &str, detail: &'static str) {
        self.end_process(vm);
        if let Some(row) = self.row_mut(vm) {
            row.state = State::Failed;
            row.detail = Some(detail);
            row.kill_deadline_ms = None;
        }
    }

    fn end_process(&mut self, vm: &str) -> End {
        let Some(pid) = self.row(vm).and_then(|r| r.pid) else {
            return End::Gone;
        };
        match self.host.terminate(pid) {
            // A process that is already gone is what was asked for.
            Ok(()) | Err(HostError::NoSuchProcess) => {
                if let Some(row) = self.row_mut(vm) {
                    row.pid = None;
                    row.terminate_attempts = 0;
                }
                End::Gone
            }
            Err(HostError::Failed) => {
                bump(&mut self.counters.terminate_failures, 1);
                let give_up = self.row_mut(vm).is_some_and(|row| {
                    row.terminate_attempts = row.terminate_attempts.saturating_add(1);
                    row.terminate_attempts >= MAX_TERMINATE_ATTEMPTS
                });
                if !give_up {
                    // The pid stays in the row, so a later tick retries and an orphan scan does not mistake it for
                    // a leak.
                    return End::Retry;
                }
                // Stop retrying: the row can end, but the process may still be there, so it is kept as `leaked`
                // (counted against the live cap, blocking a second worker for this VM) until it is seen to be
                // gone, and the orphan scan reports it for the operator.
                bump(&mut self.counters.terminate_abandoned, 1);
                if let Some(row) = self.row_mut(vm) {
                    row.pid = None;
                    row.leaked = Some(pid);
                    row.terminate_attempts = 0;
                }
                End::Abandoned
            }
        }
    }

    /// One message from a worker. Hostile: a wrong one fails the worker.
    pub fn on_message(&mut self, vm: &str, message: &Message, now_ms: u64) {
        let Some(row) = self.row_mut(vm) else {
            return;
        };
        if row.pid.is_none() || !is_live(row.state) {
            // A late message from a process the supervisor already let go, or from one whose run has ended or
            // failed: it cannot revive the row.
            return;
        }
        row.last_seen_ms = now_ms;
        let phase = row.phase;
        let killed = row.kill_deadline_ms.is_some();
        match (phase, message) {
            (Phase::Spawned, Message::Event(hello @ Event::Hello { .. })) => {
                let Ok(proto) = choose_version(&Message::Event(hello.clone()), P2_VERSIONS) else {
                    bump(&mut self.counters.violations, 1);
                    self.fail(vm, "no common protocol version");
                    return;
                };
                let Some(token) = self.row(vm).and_then(|r| r.token.clone()) else {
                    self.fail(vm, "no token");
                    return;
                };
                match self.send_tracked(vm, Request::Hello { proto, token }) {
                    Ok(id) => {
                        if let Some(row) = self.row_mut(vm) {
                            row.phase = Phase::HelloSent { id, proto };
                        }
                    }
                    Err(_) => self.fail(vm, "worker pipe failed"),
                }
            }
            (Phase::HelloSent { id, proto }, Message::Reply(reply)) if reply.id == Some(id) => {
                match &reply.outcome {
                    // A kill came during the handshake: the guest is not started, and the deadline ends the worker.
                    Ok(ReplyBody::Hello { proto: chosen, .. }) if *chosen == proto && killed => {}
                    Ok(ReplyBody::Hello { proto: chosen, .. }) if *chosen == proto => {
                        let spec = self.row(vm).map(|r| r.spec.clone()).unwrap_or_default();
                        match self.send_tracked(vm, Request::Start(spec)) {
                            Ok(id) => {
                                if let Some(row) = self.row_mut(vm) {
                                    row.phase = Phase::StartSent { id };
                                }
                            }
                            Err(_) => self.fail(vm, "worker pipe failed"),
                        }
                    }
                    Ok(_) => {
                        bump(&mut self.counters.violations, 1);
                        self.fail(vm, "handshake answer was wrong");
                    }
                    Err(_) => {
                        bump(&mut self.counters.worker_errors, 1);
                        self.fail(vm, "worker refused the handshake");
                    }
                }
            }
            (Phase::StartSent { id }, Message::Reply(reply)) if reply.id == Some(id) => {
                match &reply.outcome {
                    Ok(ReplyBody::Ack) => {
                        if let Some(row) = self.row_mut(vm) {
                            row.phase = Phase::Live;
                        }
                    }
                    Ok(ReplyBody::State(state)) => {
                        if let Some(row) = self.row_mut(vm) {
                            row.phase = Phase::Live;
                        }
                        // The reply says where the worker is; `Starting` is where it already is.
                        if *state != State::Starting {
                            self.apply_state(vm, *state, now_ms);
                        }
                    }
                    Ok(_) => {
                        bump(&mut self.counters.violations, 1);
                        self.fail(vm, "start answer was wrong");
                    }
                    Err(_) => {
                        bump(&mut self.counters.worker_errors, 1);
                        self.fail(vm, "worker refused to start");
                    }
                }
            }
            (Phase::StartSent { .. } | Phase::Live, Message::Event(event)) => {
                self.on_event(vm, event, now_ms);
            }
            (Phase::Live, Message::Reply(reply)) => {
                if reply.outcome.is_err() {
                    bump(&mut self.counters.worker_errors, 1);
                }
            }
            _ => {
                bump(&mut self.counters.violations, 1);
                self.fail(vm, "message out of order");
            }
        }
    }

    /// The worker says it is in `state`.
    fn apply_state(&mut self, vm: &str, state: State, now_ms: u64) {
        match state {
            State::Failed => self.fail(vm, "worker reported failure"),
            State::Idle | State::Starting => {
                // A live worker does not go back to waiting.
                bump(&mut self.counters.violations, 1);
                self.fail(vm, "state went backwards");
            }
            _ => {
                if let Some(row) = self.row_mut(vm) {
                    row.state = state;
                    if row.phase != Phase::Live {
                        row.phase = Phase::Live;
                    }
                    if state == State::Stopping {
                        // A worker that says it is stopping gets the same wait a requested stop gets.
                        let deadline = now_ms
                            .saturating_add(MAX_SHUTDOWN_WAIT_MS)
                            .saturating_add(KILL_WAIT_MS);
                        row.kill_deadline_ms.get_or_insert(deadline);
                    }
                }
            }
        }
    }

    fn on_event(&mut self, vm: &str, event: &Event, now_ms: u64) {
        match event {
            Event::State { state, .. } => self.apply_state(vm, *state, now_ms),
            Event::Stats(stats) => {
                if let Some(row) = self.row_mut(vm) {
                    row.stats = Some(*stats);
                }
            }
            Event::Ended { ending, .. } => {
                if let Some(row) = self.row_mut(vm) {
                    row.state = State::Stopped;
                    row.ending = Some(*ending);
                    row.kill_deadline_ms = None;
                }
            }
            Event::Hello { .. } => {
                bump(&mut self.counters.violations, 1);
                self.fail(vm, "second hello");
            }
        }
    }

    /// The worker's process ended on its own (the host saw it). A live run that ends this way is a crash.
    pub fn on_exit(&mut self, vm: &str, pid: Pid) {
        let Some(row) = self.row_mut(vm) else {
            return;
        };
        if row.leaked == Some(pid) {
            // The process the supervisor gave up on has gone.
            row.leaked = None;
            return;
        }
        if row.pid != Some(pid) {
            // A stale notice about an earlier worker of this VM.
            return;
        }
        row.pid = None;
        row.terminate_attempts = 0;
        row.kill_deadline_ms = None;
        if is_live(row.state) {
            row.state = State::Failed;
            row.detail = Some("worker exited");
            bump(&mut self.counters.worker_crashes, 1);
        }
    }

    /// Time passes: end a forced stop that did not finish, fail a silent worker, retry a process that would not
    /// end.
    pub fn tick(&mut self, now_ms: u64) {
        let ids: Vec<String> = self.rows.iter().map(|r| r.id.clone()).collect();
        for id in ids {
            let Some(row) = self.row(&id) else { continue };
            let (state, last, deadline, pid) =
                (row.state, row.last_seen_ms, row.kill_deadline_ms, row.pid);
            // A worker that keeps talking but never reaches `Running` is not alive in any useful sense, whatever
            // else it says.
            let still_starting = row.state == State::Starting;
            let started = row.started_ms.unwrap_or(now_ms);
            if is_live(state) {
                if deadline.is_some_and(|d| now_ms >= d) {
                    // Only a process that is really gone ends the run as stopped; otherwise the deadline stays
                    // passed and the next tick tries again, until the attempts run out.
                    match self.end_process(&id) {
                        End::Gone => {
                            if let Some(row) = self.row_mut(&id) {
                                row.state = State::Stopped;
                                row.ending = Some(Ending::HostStopped);
                                row.detail = Some("terminated after a forced stop");
                                row.kill_deadline_ms = None;
                                bump(&mut self.counters.forced_terminations, 1);
                            }
                        }
                        End::Abandoned => {
                            if let Some(row) = self.row_mut(&id) {
                                row.state = State::Failed;
                                row.detail = Some("process could not be ended");
                                row.kill_deadline_ms = None;
                            }
                        }
                        End::Retry => {}
                    }
                } else if still_starting
                    && now_ms.saturating_sub(started) > self.config.start_timeout_ms
                {
                    bump(&mut self.counters.start_timeouts, 1);
                    self.fail(&id, "worker did not finish starting");
                } else if deadline.is_none()
                    && now_ms.saturating_sub(last) > self.config.silent_timeout_ms
                {
                    bump(&mut self.counters.silent_workers, 1);
                    self.fail(&id, "worker went silent");
                }
            } else if pid.is_some() {
                self.end_process(&id);
            }
        }
    }

    /// The supervisor is going away: no worker outlives it (decision O4). Every process is ended and every live row
    /// becomes `Stopped`.
    pub fn shutdown(&mut self) {
        let ids: Vec<String> = self.rows.iter().map(|r| r.id.clone()).collect();
        for id in ids {
            self.end_process(&id);
            if let Some(row) = self.row_mut(&id).filter(|r| is_live(r.state)) {
                row.state = State::Stopped;
                row.ending = Some(Ending::HostStopped);
                row.detail = Some("supervisor stopped");
            }
        }
    }

    /// Start-up scan (design section 3.1): a worker process nobody in the table owns is a leak. It is ended and
    /// counted. At most [`MAX_PROCESS_SCAN`] processes are examined.
    pub fn reap_orphans(&mut self, processes: &mut dyn ProcessTable) -> OrphanReport {
        let all = processes.list();
        let mut report = OrphanReport::default();
        let examined = all.len().min(MAX_PROCESS_SCAN);
        report.not_scanned = (all.len() - examined) as u64;
        bump(&mut self.counters.scan_truncated, report.not_scanned);
        for entry in &all[..examined] {
            let owned = self.rows.iter().any(|r| r.pid == Some(entry.pid));
            if entry.is_worker && !owned {
                bump(&mut report.found, 1);
                // A process that is gone by now is what was asked for.
                if matches!(
                    processes.terminate(entry.pid),
                    Ok(()) | Err(HostError::NoSuchProcess)
                ) {
                    bump(&mut report.killed, 1);
                    // A process the supervisor had given up on is no longer a reason to refuse its VM.
                    for row in self.rows.iter_mut().filter(|r| r.leaked == Some(entry.pid)) {
                        row.leaked = None;
                    }
                } else {
                    bump(&mut report.kill_failures, 1);
                }
            }
        }
        bump(&mut self.counters.orphans_found, report.found);
        bump(&mut self.counters.orphans_killed, report.killed);
        bump(
            &mut self.counters.orphan_kill_failures,
            report.kill_failures,
        );
        report
    }
}
