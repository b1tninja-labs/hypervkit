//! Requests (supervisor to worker), error codes, and the grant each request needs.
//!
//! A request is one object with `id`, `op` and that operation's members; any other member is refused. Every request,
//! `hello` included, carries an `id`. A reply carries the request's `id` (`null` when the line gave none that could be
//! read); an event carries no `id`.
//!
//! `start` carries run inputs only. A machine profile has no serialised form yet
//! (`docs/architecture-layering-2026-12-20.md` D3 and D7), so there is no member for one.

use std::fmt;

use crate::ndjson::json::{Value, parse};
use crate::ndjson::limits::MAX_ECHO;

/// Error codes, named after hyperward's `ErrorCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// A line or member is malformed, unknown or missing.
    InvalidArgument,
    /// The object named does not exist.
    NotFound,
    /// The token is wrong.
    PolicyDenied,
    /// The operation is reserved or this worker lacks the capability.
    NotImplemented,
    /// The worker's state does not allow the operation.
    InvalidState,
}

impl ErrorCode {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::NotFound => "NOT_FOUND",
            Self::PolicyDenied => "POLICY_DENIED",
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::InvalidState => "INVALID_STATE",
        }
    }
}

/// A grant a supervisor must hold for its caller before sending a request. The worker does not enforce grants: it
/// talks only to its supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Look at state, counters and console output.
    Read,
    /// Ask a guest to shut down.
    Operate,
    /// Discard guest state by force (decision O3).
    Destructive,
    /// Start a virtual machine: a grant of its own (decision O1).
    StartVm,
}

/// What a worker says it can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// A guest can be asked to shut down.
    Shutdown,
    /// Console output can be attached to.
    Console,
}

impl Capability {
    /// The wire name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Console => "console",
        }
    }
}

/// The run inputs of `start`. The strings and numbers are not checked here beyond their types: the code that builds
/// the machine applies its own limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartSpec {
    /// Kernel to boot.
    pub kernel: String,
    /// Initial RAM disk.
    pub initrd: Option<String>,
    /// Text added to the kernel command line.
    pub cmdline_append: Option<String>,
    /// Virtual processors.
    pub cpus: u32,
    /// Guest memory in MiB.
    pub mem_mib: u32,
}

/// What a graceful stop does when the guest has not shut down in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnTimeout {
    /// Stop by force. The default, after decision O5.
    PowerOff,
    /// Leave the guest running and say so.
    Report,
}

/// How to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// Ask the guest, and wait.
    Graceful {
        /// Wait in milliseconds; `None` means the longest allowed.
        grace_ms: Option<u64>,
        /// What happens when the wait ends.
        then: OnTimeout,
    },
    /// Discard the guest now.
    Force,
}

/// One operation.
#[derive(Clone, PartialEq, Eq)]
pub enum Op {
    /// Version negotiation and the per-instance token.
    Hello {
        /// The version the supervisor chose.
        proto: u64,
        /// The token it generated for this worker.
        token: String,
    },
    /// Start the virtual machine.
    Start(StartSpec),
    /// Report the state.
    Status,
    /// Stop the virtual machine.
    Stop(StopMode),
    /// Report the counters.
    Stats,
    /// Add a console viewer.
    ConsoleAttach {
        /// Send the scrollback before live output.
        replay: bool,
        /// Most scrollback bytes wanted.
        max_replay_bytes: Option<u64>,
    },
    /// Remove a console viewer.
    ConsoleDetach {
        /// The number `console_attach` returned.
        viewer: u64,
    },
    /// A name of the design sketch that is not implemented. Its members are not read.
    Reserved(&'static str),
}

/// The token is never printed.
impl fmt::Debug for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { proto, .. } => write!(f, "Hello {{ proto: {proto}, token: <hidden> }}"),
            Self::Start(spec) => write!(f, "Start({spec:?})"),
            Self::Status => f.write_str("Status"),
            Self::Stop(mode) => write!(f, "Stop({mode:?})"),
            Self::Stats => f.write_str("Stats"),
            Self::ConsoleAttach {
                replay,
                max_replay_bytes,
            } => write!(f, "ConsoleAttach({replay}, {max_replay_bytes:?})"),
            Self::ConsoleDetach { viewer } => write!(f, "ConsoleDetach({viewer})"),
            Self::Reserved(name) => write!(f, "Reserved({name})"),
        }
    }
}

const RESERVED: [&str; 6] = [
    "pause",
    "resume",
    "snapshot",
    "kvp_get",
    "kvp_enumerate",
    "probe_report",
];

impl Op {
    /// Every grant needed; all of them, since grants are not a ladder. `hello` and reserved names need none.
    #[must_use]
    pub fn grants(&self) -> &'static [Grant] {
        match self {
            Self::Hello { .. } | Self::Reserved(_) => &[],
            Self::Start(_) => &[Grant::StartVm],
            Self::Status
            | Self::Stats
            | Self::ConsoleAttach { .. }
            | Self::ConsoleDetach { .. } => &[Grant::Read],
            Self::Stop(StopMode::Graceful {
                then: OnTimeout::Report,
                ..
            }) => &[Grant::Operate],
            Self::Stop(StopMode::Graceful {
                then: OnTimeout::PowerOff,
                ..
            }) => &[Grant::Operate, Grant::Destructive],
            Self::Stop(StopMode::Force) => &[Grant::Destructive],
        }
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Chosen by the supervisor and repeated in the reply.
    pub id: u64,
    /// What to do.
    pub op: Op,
}

/// A request that cannot be accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestError {
    /// The request's `id`, when one could be read.
    pub id: Option<u64>,
    /// The code.
    pub code: ErrorCode,
    /// The reason, safe to log.
    pub message: String,
}

fn echo(s: &str) -> String {
    s.chars().take(MAX_ECHO).collect()
}

/// The members of an object, each to be taken once; what is left is unknown.
struct Members(Vec<(String, Value)>);

impl Members {
    fn take(&mut self, key: &str) -> Option<Value> {
        let at = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(at).1)
    }

    fn end(&self) -> Result<(), String> {
        match self.0.first() {
            Some((key, _)) => Err(format!("unknown member {}", echo(key))),
            None => Ok(()),
        }
    }

    fn opt_uint(&mut self, key: &str) -> Result<Option<u64>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Int(n)) => u64::try_from(n)
                .map(Some)
                .map_err(|_| format!("{key} must not be negative")),
            Some(_) => Err(format!("{key} must be an integer")),
        }
    }

    fn uint(&mut self, key: &str) -> Result<u64, String> {
        self.opt_uint(key)?.ok_or_else(|| format!("missing {key}"))
    }

    fn small(&mut self, key: &str) -> Result<u32, String> {
        u32::try_from(self.uint(key)?).map_err(|_| format!("{key} is out of range"))
    }

    fn opt_str(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Str(s)) => Ok(Some(s)),
            Some(_) => Err(format!("{key} must be a string")),
        }
    }

    fn str(&mut self, key: &str) -> Result<String, String> {
        self.opt_str(key)?.ok_or_else(|| format!("missing {key}"))
    }
}

fn start_spec(members: &mut Members) -> Result<StartSpec, String> {
    let Some(Value::Object(vm)) = members.take("vm") else {
        return Err("vm must be an object".into());
    };
    let mut vm = Members(vm);
    let spec = StartSpec {
        kernel: vm.str("kernel")?,
        initrd: vm.opt_str("initrd")?,
        cmdline_append: vm.opt_str("cmdline_append")?,
        cpus: vm.small("cpus")?,
        mem_mib: vm.small("mem_mib")?,
    };
    vm.end()?;
    Ok(spec)
}

fn stop_mode(members: &mut Members) -> Result<StopMode, String> {
    match members.str("mode")?.as_str() {
        "force" => Ok(StopMode::Force),
        "graceful" => Ok(StopMode::Graceful {
            grace_ms: members.opt_uint("grace_ms")?,
            then: match members.opt_str("then")?.as_deref() {
                None | Some("power_off") => OnTimeout::PowerOff,
                Some("report") => OnTimeout::Report,
                Some(_) => return Err("then must be power_off or report".into()),
            },
        }),
        _ => Err("mode must be graceful or force".into()),
    }
}

fn operation(name: &str, members: &mut Members) -> Result<Op, String> {
    let op = match name {
        "hello" => Op::Hello {
            proto: members.uint("proto")?,
            token: members.str("token")?,
        },
        "start" => Op::Start(start_spec(members)?),
        "status" => Op::Status,
        "stop" => Op::Stop(stop_mode(members)?),
        "stats" => Op::Stats,
        "console_attach" => Op::ConsoleAttach {
            replay: match members.take("replay") {
                None => false,
                Some(Value::Bool(b)) => b,
                Some(_) => return Err("replay must be true or false".into()),
            },
            max_replay_bytes: members.opt_uint("max_replay_bytes")?,
        },
        "console_detach" => Op::ConsoleDetach {
            viewer: members.uint("viewer")?,
        },
        _ => return Err(format!("unknown op {}", echo(name))),
    };
    members.end()?;
    Ok(op)
}

impl Request {
    /// Read one line.
    ///
    /// # Errors
    /// A [`RequestError`] with the request's `id` when the line got that far.
    pub fn parse(line: &[u8]) -> Result<Self, RequestError> {
        let fail = |id, message: String| RequestError {
            id,
            code: ErrorCode::InvalidArgument,
            message,
        };
        let value = parse(line).map_err(|e| fail(None, e.to_string()))?;
        let Value::Object(members) = value else {
            return Err(fail(None, "a request must be an object".into()));
        };
        let mut members = Members(members);
        let id = members.uint("id").map_err(|e| fail(None, e))?;
        let name = members.str("op").map_err(|e| fail(Some(id), e))?;
        if let Some(reserved) = RESERVED.iter().find(|r| **r == name) {
            return Ok(Self {
                id,
                op: Op::Reserved(reserved),
            });
        }
        let op = operation(&name, &mut members).map_err(|e| fail(Some(id), e))?;
        Ok(Self { id, op })
    }

    /// The line a supervisor sends, without the `\n`. It may exceed the line bound if the strings do.
    #[must_use]
    pub fn to_line(&self) -> String {
        let mut m: Vec<(&str, Value)> = Vec::new();
        let name = match &self.op {
            Op::Hello { proto, token } => {
                m.push(("proto", Value::uint(*proto)));
                m.push(("token", Value::str(token)));
                "hello"
            }
            Op::Start(spec) => {
                let mut vm = vec![("kernel", Value::str(&spec.kernel))];
                if let Some(initrd) = &spec.initrd {
                    vm.push(("initrd", Value::str(initrd)));
                }
                if let Some(append) = &spec.cmdline_append {
                    vm.push(("cmdline_append", Value::str(append)));
                }
                vm.push(("cpus", Value::uint(spec.cpus.into())));
                vm.push(("mem_mib", Value::uint(spec.mem_mib.into())));
                m.push(("vm", Value::object(vm)));
                "start"
            }
            Op::Status => "status",
            Op::Stop(StopMode::Force) => {
                m.push(("mode", Value::str("force")));
                "stop"
            }
            Op::Stop(StopMode::Graceful { grace_ms, then }) => {
                m.push(("mode", Value::str("graceful")));
                if let Some(ms) = grace_ms {
                    m.push(("grace_ms", Value::uint(*ms)));
                }
                let then = match then {
                    OnTimeout::PowerOff => "power_off",
                    OnTimeout::Report => "report",
                };
                m.push(("then", Value::str(then)));
                "stop"
            }
            Op::Stats => "stats",
            Op::ConsoleAttach {
                replay,
                max_replay_bytes,
            } => {
                m.push(("replay", Value::Bool(*replay)));
                if let Some(n) = max_replay_bytes {
                    m.push(("max_replay_bytes", Value::uint(*n)));
                }
                "console_attach"
            }
            Op::ConsoleDetach { viewer } => {
                m.push(("viewer", Value::uint(*viewer)));
                "console_detach"
            }
            Op::Reserved(name) => name,
        };
        m.splice(
            0..0,
            [("id", Value::uint(self.id)), ("op", Value::str(name))],
        );
        Value::object(m).to_text()
    }
}
