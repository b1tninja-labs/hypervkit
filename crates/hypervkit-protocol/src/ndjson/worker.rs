//! The worker side of the protocol, as a state machine with no I/O and no clock.
//!
//! ```text
//! greeting -> [await hello] -> idle -> starting -> running <-> stopping -> stopped
//!                   |            `------------- one machine per worker ------'
//!                   `-> closed (bad token, wrong version, anything that is not a hello)
//! ```
//!
//! Before `hello` succeeds, any bad line closes the channel. After it, a bad line gets an error reply and the channel
//! stays open. When the channel ends ([`Worker::input_closed`]) the machine is stopped, because a worker does not
//! outlive its supervisor (decision O4): the guest is asked to shut down and forced after
//! [`MAX_SHUTDOWN_WAIT_MS`]. There is no maximum lifetime.

use std::collections::VecDeque;
use std::fmt;

use crate::ndjson::PROTOCOL_VERSIONS;
use crate::ndjson::console::{Console, ConsoleCounters};
use crate::ndjson::frame::{FrameError, LineReader};
use crate::ndjson::json::Value;
use crate::ndjson::limits::{
    MAX_EVENTS_PER_SECOND, MAX_PENDING_EVENTS, MAX_SHUTDOWN_WAIT_MS, bump,
};
use crate::ndjson::message::{Capability, ErrorCode, OnTimeout, Op, Request, StartSpec, StopMode};

/// The per-instance secret the supervisor generates. It is never printed.
#[derive(Clone)]
pub struct Token(String);

impl Token {
    /// Wrap a token. An empty one matches nothing.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// Compare without stopping at the first difference.
    fn matches(&self, other: &str) -> bool {
        let (a, b) = (self.0.as_bytes(), other.as_bytes());
        !a.is_empty()
            && a.len() == b.len()
            && a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<hidden>)")
    }
}

/// What a worker is told at creation.
#[derive(Clone, Debug)]
pub struct Config {
    /// The token `hello` must carry.
    pub token: Token,
    /// A build name for the greeting; keep it short.
    pub build: String,
    /// What this build can do.
    pub caps: Vec<Capability>,
}

/// Something the owner of the virtual machine must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Build and run the machine, then call [`Worker::started`].
    Start(StartSpec),
    /// Ask the guest to shut down.
    RequestShutdown,
    /// Discard the machine, then call [`Worker::ended`].
    ForceStop,
}

/// What one call produced, in order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Lines to write, without the `\n`.
    pub lines: Vec<String>,
    /// Work to carry out.
    pub actions: Vec<Action>,
    /// Stop reading and close the channel.
    pub close: bool,
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// A run deadline passed.
    Deadline,
    /// The guest powered off.
    GuestPoweredOff,
    /// The guest halted.
    Halt,
    /// The run failed.
    Failed,
    /// The monitor met something it does not handle.
    Unhandled,
    /// [`Action::ForceStop`] was carried out.
    Forced,
}

impl Ending {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::GuestPoweredOff => "guest_powered_off",
            Self::Halt => "halt",
            Self::Failed => "failed",
            Self::Unhandled => "unhandled",
            Self::Forced => "forced",
        }
    }
}

/// The machine's counters, named as in the monitor's run report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmStats {
    /// Exits serviced.
    pub exits: u64,
    /// Serial bytes dropped.
    pub serial_dropped: u64,
    /// `VMBus` log lines dropped.
    pub vmbus_log_dropped: u64,
    /// Messages the hypervisor refused.
    pub post_refusals: u64,
    /// Outbox messages dropped.
    pub outbox_dropped: u64,
}

/// Saturating counts kept by the protocol itself. The console keeps its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Lines over the line bound.
    pub lines_too_long: u64,
    /// Other lines that were not an acceptable request, truncation included.
    pub lines_refused: u64,
    /// Events discarded because the rate limit held back too many.
    pub events_dropped: u64,
    /// Requested shutdown waits cut to the bound.
    pub grace_clamped: u64,
    /// Shutdown waits that ran out.
    pub shutdown_timeouts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Starting,
    Running,
    /// `deadline` is `None` once a force stop has been asked for.
    Stopping {
        deadline: Option<u64>,
        then: OnTimeout,
    },
    Stopped {
        ending: Ending,
    },
}

impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping { .. } => "stopping",
            Self::Stopped { .. } => "stopped",
        }
    }
}

const FORCING: State = State::Stopping {
    deadline: None,
    then: OnTimeout::PowerOff,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channel {
    AwaitHello,
    Open,
    Closed,
}

/// Events waiting for room under the rate limit, and when the recent ones went out.
#[derive(Debug, Default)]
struct Events {
    sent: VecDeque<u64>,
    pending: VecDeque<String>,
}

/// One worker.
#[derive(Debug)]
pub struct Worker {
    config: Config,
    channel: Channel,
    state: State,
    reader: LineReader,
    console: Console,
    events: Events,
    counters: Counters,
    stats: VmStats,
    running_since: Option<u64>,
    ran_ms: u64,
}

type Body = Vec<(&'static str, Value)>;
type Reply = Result<Body, (ErrorCode, String)>;

fn refuse(code: ErrorCode, message: &str) -> Reply {
    Err((code, message.to_owned()))
}

fn reply_line(id: Option<u64>, reply: Reply) -> String {
    let mut m = vec![("id", id.map_or(Value::Null, Value::uint))];
    match reply {
        Ok(body) => {
            m.push(("ok", Value::Bool(true)));
            m.extend(body);
        }
        Err((code, message)) => {
            m.push(("ok", Value::Bool(false)));
            let error = vec![
                ("code", Value::str(code.name())),
                ("message", Value::str(message)),
            ];
            m.push(("error", Value::object(error)));
        }
    }
    Value::object(m).to_text()
}

impl Worker {
    /// A worker that has not yet been greeted.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            config,
            channel: Channel::AwaitHello,
            state: State::Idle,
            reader: LineReader::new(),
            console: Console::default(),
            events: Events::default(),
            counters: Counters::default(),
            stats: VmStats::default(),
            running_since: None,
            ran_ms: 0,
        }
    }

    /// The first line the worker writes (the worker speaks first).
    #[must_use]
    pub fn greeting(&self) -> String {
        let proto = PROTOCOL_VERSIONS.iter().map(|&v| Value::uint(v)).collect();
        Value::object(vec![
            ("event", Value::str("hello")),
            ("proto", Value::Array(proto)),
            ("worker", Value::str("hvmkit")),
            ("build", Value::str(&self.config.build)),
        ])
        .to_text()
    }

    /// The protocol counters.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The console counters.
    #[must_use]
    pub fn console_counters(&self) -> ConsoleCounters {
        self.console.counters()
    }

    /// The state's wire name.
    #[must_use]
    pub fn state_name(&self) -> &'static str {
        self.state.name()
    }

    /// Replace the machine counters that `stats` reports.
    pub fn set_vm_stats(&mut self, stats: VmStats) {
        self.stats = stats;
    }

    /// Consume bytes from the front of `input` up to the end of one line and answer it. Call again while `input` is
    /// not empty: one line per call keeps the output of a call small.
    pub fn input(&mut self, input: &mut &[u8], now_ms: u64) -> Output {
        let mut out = Output::default();
        if self.channel == Channel::Closed {
            *input = &[];
            out.close = true;
            return out;
        }
        match self.reader.next_line(input) {
            None => {}
            Some(Ok(line)) => self.line(&line, now_ms, &mut out),
            Some(Err(e)) => {
                bump(&mut self.counters.lines_too_long, 1);
                self.bad_line(None, ErrorCode::InvalidArgument, e.to_string(), &mut out);
            }
        }
        if out.close {
            *input = &[];
        }
        self.flush(now_ms, &mut out);
        out
    }

    /// The channel has ended: the supervisor is gone.
    pub fn input_closed(&mut self, now_ms: u64) -> Output {
        let mut out = Output {
            close: true,
            ..Output::default()
        };
        if self.reader.finish() == Err(FrameError::Truncated) {
            bump(&mut self.counters.lines_refused, 1);
        }
        self.channel = Channel::Closed;
        self.events.pending.clear();
        let then = OnTimeout::PowerOff;
        match self.state {
            State::Running if self.has(Capability::Shutdown) => {
                out.actions.push(Action::RequestShutdown);
                let deadline = Some(now_ms.saturating_add(MAX_SHUTDOWN_WAIT_MS));
                self.state = State::Stopping { deadline, then };
            }
            State::Running | State::Starting => {
                out.actions.push(Action::ForceStop);
                self.state = FORCING;
            }
            // A wait already under way now ends in a force, whatever it asked for.
            State::Stopping {
                deadline: deadline @ Some(_),
                ..
            } => self.state = State::Stopping { deadline, then },
            State::Idle | State::Stopping { deadline: None, .. } | State::Stopped { .. } => {}
        }
        out
    }

    /// Let time pass: ends shutdown waits and sends held events.
    pub fn tick(&mut self, now_ms: u64) -> Output {
        let mut out = Output::default();
        if let State::Stopping {
            deadline: Some(deadline),
            then,
        } = self.state
        {
            if now_ms >= deadline {
                bump(&mut self.counters.shutdown_timeouts, 1);
                if then == OnTimeout::PowerOff {
                    out.actions.push(Action::ForceStop);
                    self.state = FORCING;
                } else {
                    self.state = State::Running;
                    self.state_event(Some("shutdown_timeout"), None);
                }
            }
        }
        self.flush(now_ms, &mut out);
        out
    }

    /// The answer to [`Action::Start`]. Ignored unless the worker is starting, except that a failure is also taken
    /// when a force stop overtook the start: there is then no machine whose end could be reported.
    pub fn started(&mut self, result: Result<(), &str>, now_ms: u64) -> Output {
        let mut out = Output::default();
        let overtaken = result.is_err() && self.state == FORCING && self.running_since.is_none();
        if self.state == State::Starting || overtaken {
            match result {
                Ok(()) => {
                    self.state = State::Running;
                    self.running_since = Some(now_ms);
                    self.state_event(None, None);
                }
                Err(reason) => {
                    self.state = State::Stopped {
                        ending: Ending::Failed,
                    };
                    self.state_event(Some(reason), None);
                }
            }
        }
        self.flush(now_ms, &mut out);
        out
    }

    /// The run has ended. Ignored when no machine was started or it already ended.
    pub fn ended(&mut self, ending: Ending, exit_code: Option<i32>, now_ms: u64) -> Output {
        let mut out = Output::default();
        if !matches!(self.state, State::Idle | State::Stopped { .. }) {
            self.ran_ms = self.elapsed(now_ms);
            self.running_since = None;
            self.state = State::Stopped { ending };
            self.state_event(None, exit_code);
        }
        self.flush(now_ms, &mut out);
        out
    }

    /// Bytes the guest wrote to its console.
    pub fn console_output(&mut self, bytes: &[u8], now_ms: u64) -> Output {
        let mut out = Output::default();
        for viewer in self.console.write(bytes) {
            self.event(vec![
                ("event", Value::str("console_dropped")),
                ("viewer", Value::uint(viewer)),
            ]);
        }
        self.flush(now_ms, &mut out);
        out
    }

    /// Take bytes owed to a console viewer. They do not travel on the control channel.
    pub fn console_read(&mut self, viewer: u64, max: usize) -> Option<Vec<u8>> {
        self.console.read(viewer, max)
    }

    fn has(&self, cap: Capability) -> bool {
        self.config.caps.contains(&cap)
    }

    fn caps(&self) -> Value {
        let names = self.config.caps.iter().map(|c| Value::str(c.name()));
        Value::Array(names.collect())
    }

    fn elapsed(&self, now_ms: u64) -> u64 {
        self.running_since
            .map_or(self.ran_ms, |since| now_ms.saturating_sub(since))
    }

    fn bad_line(&mut self, id: Option<u64>, code: ErrorCode, message: String, out: &mut Output) {
        out.lines.push(reply_line(id, Err((code, message))));
        if self.channel == Channel::AwaitHello {
            self.channel = Channel::Closed;
            out.close = true;
        }
    }

    fn line(&mut self, line: &[u8], now_ms: u64, out: &mut Output) {
        let request = match Request::parse(line) {
            Ok(request) => request,
            Err(e) => {
                bump(&mut self.counters.lines_refused, 1);
                self.bad_line(e.id, e.code, e.message, out);
                return;
            }
        };
        let id = Some(request.id);
        if self.channel == Channel::AwaitHello {
            self.hello(id, &request.op, out);
            return;
        }
        // The reply goes before the events the request causes; they are held until the flush.
        let reply = self.request(request.op, now_ms, out);
        out.lines.push(reply_line(id, reply));
    }

    /// The token is checked before the version.
    fn hello(&mut self, id: Option<u64>, op: &Op, out: &mut Output) {
        let Op::Hello { proto, token } = op else {
            let message = "hello must come first".to_owned();
            self.bad_line(id, ErrorCode::InvalidState, message, out);
            return;
        };
        if !self.config.token.matches(token) {
            self.bad_line(id, ErrorCode::PolicyDenied, "bad token".to_owned(), out);
        } else if !PROTOCOL_VERSIONS.contains(proto) {
            let message = "unsupported protocol version".to_owned();
            self.bad_line(id, ErrorCode::InvalidArgument, message, out);
        } else {
            self.channel = Channel::Open;
            let body = vec![("proto", Value::uint(*proto)), ("caps", self.caps())];
            out.lines.push(reply_line(id, Ok(body)));
        }
    }

    fn request(&mut self, op: Op, now_ms: u64, out: &mut Output) -> Reply {
        match op {
            Op::Hello { .. } => refuse(ErrorCode::InvalidState, "hello was already accepted"),
            Op::Reserved(_) => refuse(ErrorCode::NotImplemented, "reserved operation"),
            Op::Start(spec) => {
                if self.state != State::Idle {
                    return refuse(ErrorCode::InvalidState, "a worker runs one machine, once");
                }
                self.state = State::Starting;
                out.actions.push(Action::Start(spec));
                Ok(vec![("state", Value::str("starting"))])
            }
            Op::Stop(mode) => self.stop(mode, now_ms, out),
            Op::Status => {
                let ending = match self.state {
                    State::Stopped { ending } => Value::str(ending.name()),
                    _ => Value::Null,
                };
                Ok(vec![
                    ("state", Value::str(self.state.name())),
                    ("elapsed_ms", Value::uint(self.elapsed(now_ms))),
                    ("ending", ending),
                    ("caps", self.caps()),
                ])
            }
            Op::Stats => Ok(vec![("stats", self.stats_value())]),
            Op::ConsoleAttach {
                replay,
                max_replay_bytes,
            } => {
                if !self.has(Capability::Console) {
                    return refuse(ErrorCode::NotImplemented, "no console");
                }
                match self.console.attach(replay, max_replay_bytes) {
                    Some(a) => Ok(vec![
                        ("stream", Value::str("console")),
                        ("viewer", Value::uint(a.viewer)),
                        ("replayed", Value::uint(a.replayed)),
                        ("dropped_before", Value::uint(a.dropped_before)),
                    ]),
                    None => refuse(ErrorCode::InvalidState, "too many viewers"),
                }
            }
            Op::ConsoleDetach { viewer } => {
                if self.console.detach(viewer) {
                    Ok(Vec::new())
                } else {
                    refuse(ErrorCode::NotFound, "no such viewer")
                }
            }
        }
    }

    fn stop(&mut self, mode: StopMode, now_ms: u64, out: &mut Output) -> Reply {
        match mode {
            StopMode::Force => {
                if matches!(self.state, State::Idle | State::Stopped { .. }) {
                    return refuse(ErrorCode::InvalidState, "no machine is running");
                }
                // A second force while one is under way adds nothing.
                if self.state != FORCING {
                    self.state = FORCING;
                    out.actions.push(Action::ForceStop);
                    self.state_event(Some("forced"), None);
                }
                Ok(Vec::new())
            }
            StopMode::Graceful { grace_ms, then } => {
                if self.state != State::Running {
                    return refuse(ErrorCode::InvalidState, "the machine is not running");
                }
                if !self.has(Capability::Shutdown) {
                    return refuse(ErrorCode::NotImplemented, "the guest cannot be asked");
                }
                let asked = grace_ms.unwrap_or(MAX_SHUTDOWN_WAIT_MS);
                if asked > MAX_SHUTDOWN_WAIT_MS {
                    bump(&mut self.counters.grace_clamped, 1);
                }
                let grace = asked.min(MAX_SHUTDOWN_WAIT_MS);
                self.state = State::Stopping {
                    deadline: Some(now_ms.saturating_add(grace)),
                    then,
                };
                out.actions.push(Action::RequestShutdown);
                self.state_event(Some("shutdown_requested"), None);
                Ok(vec![("grace_ms", Value::uint(grace))])
            }
        }
    }

    fn stats_value(&self) -> Value {
        let (vm, c, console) = (&self.stats, self.counters, self.console.counters());
        let n = Value::uint;
        Value::object(vec![
            ("exits", n(vm.exits)),
            ("serial_dropped", n(vm.serial_dropped)),
            ("vmbus_log_dropped", n(vm.vmbus_log_dropped)),
            ("post_refusals", n(vm.post_refusals)),
            ("outbox_dropped", n(vm.outbox_dropped)),
            ("lines_too_long", n(c.lines_too_long)),
            ("lines_refused", n(c.lines_refused)),
            ("events_dropped", n(c.events_dropped)),
            ("grace_clamped", n(c.grace_clamped)),
            ("shutdown_timeouts", n(c.shutdown_timeouts)),
            ("scrollback_dropped", n(console.scrollback_dropped)),
            ("viewers_refused", n(console.viewers_refused)),
            ("console_dropped", n(console.viewers_dropped)),
            ("viewer_bytes_dropped", n(console.viewer_bytes_dropped)),
        ])
    }

    fn state_event(&mut self, reason: Option<&str>, exit_code: Option<i32>) {
        let mut m = vec![
            ("event", Value::str("state")),
            ("state", Value::str(self.state.name())),
        ];
        if let Some(reason) = reason {
            // A backend's text; cut so the line stays small.
            let cut: String = reason.chars().take(256).collect();
            m.push(("reason", Value::str(cut)));
        }
        if let State::Stopped { ending } = self.state {
            m.push(("ending", Value::str(ending.name())));
        }
        if let Some(code) = exit_code {
            m.push(("exit_code", Value::Int(code.into())));
        }
        self.event(m);
    }

    fn event(&mut self, event: Body) {
        if self.channel != Channel::Open {
            return;
        }
        if self.events.pending.len() >= MAX_PENDING_EVENTS {
            self.events.pending.pop_front();
            bump(&mut self.counters.events_dropped, 1);
        }
        let line = Value::object(event).to_text();
        self.events.pending.push_back(line);
    }

    /// Send held events while fewer than the bound went out in the last second.
    fn flush(&mut self, now_ms: u64, out: &mut Output) {
        let sent = &mut self.events.sent;
        while sent
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= 1000)
        {
            sent.pop_front();
        }
        while sent.len() < MAX_EVENTS_PER_SECOND {
            let Some(line) = self.events.pending.pop_front() else {
                break;
            };
            sent.push_back(now_ms);
            out.lines.push(line);
        }
    }
}

#[cfg(test)]
mod tests;
