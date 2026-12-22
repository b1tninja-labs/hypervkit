//! P2 control messages, carried one per frame on [`Channel::Control`]: requests (supervisor to worker), replies and
//! events (worker to supervisor). Field names follow section 9.2 of `control-plane-design.md`; **no name is final**.
//!
//! A request has `id` and `op`, a reply has `id` and `ok`, an event has `event`, and exactly one of the three keys
//! `op`, `ok` and `event` decides which. Any member a message does not define is refused, so is a duplicate key, and
//! so is a value outside its bound. Every request carries an `id` (the hello included); a reply echoes it and
//! carries `null` when the line gave none that could be read. The token is never echoed: [`Token`] has no
//! `Display` and its `Debug` is redacted.

use std::fmt;

use crate::error::{ErrorCode, ProtoError, echo};
use crate::frame::{Channel, Frame};
use crate::json::{self, Value};
use crate::limits::{MAX_ITEMS, MAX_MESSAGE, MAX_SHUTDOWN_WAIT_MS, TOKEN_LEN};
use crate::request::cut_message;

/// The longest text member of a message, in bytes.
const MAX_FIELD: usize = 1024;

/// The protocol versions this build speaks on P2.
pub const P2_VERSIONS: &[u64] = &[1];

/// The per-instance token: printable ASCII without spaces, [`TOKEN_LEN`] bytes. It has no `Display` and a redacted
/// `Debug`, and is compared without an early exit.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// A token from its text.
    ///
    /// # Errors
    /// [`ProtoError::BadToken`] when the text is too short, too long or not printable ASCII.
    pub fn new(text: &str) -> Result<Self, ProtoError> {
        if TOKEN_LEN.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(text.to_owned()))
        } else {
            Err(ProtoError::BadToken)
        }
    }

    /// The text, for the one place that puts it on the wire.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether two tokens are equal, looking at every byte of the longer one.
    #[must_use]
    pub fn matches(&self, other: &Token) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().max(b.len()) {
            diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
        }
        diff == 0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

macro_rules! named_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$vm])* $variant),+ }

        impl $name {
            /// Every value.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The wire name.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            /// The value with this wire name.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name { $($text => Some($name::$variant),)+ _ => None }
            }
        }
    };
}

named_enum! {
    /// What a worker says it can do.
    Capability {
        /// A guest can be asked to shut down.
        Shutdown => "shutdown",
        /// Console output can be attached to.
        Console => "console",
        /// A memory balloon can be steered.
        Balloon => "balloon",
        /// The KVP store can be queried.
        Kvp => "kvp",
        /// The `VMBus` probe report can be read.
        Probe => "probe",
    }
}

named_enum! {
    /// The state of a worker.
    State {
        /// Waiting for `start`.
        Idle => "idle",
        /// Building the machine.
        Starting => "starting",
        /// The guest runs.
        Running => "running",
        /// The guest is held (refused `NOT_IMPLEMENTED` until a pause exists).
        Paused => "paused",
        /// A stop is under way.
        Stopping => "stopping",
        /// The run has ended.
        Stopped => "stopped",
        /// The run could not start or ended in failure.
        Failed => "failed",
    }
}

named_enum! {
    /// How a run ended. The names are this crate's spelling of hvmkit's `Ending` variants (`AGENTS.md` of hvworker
    /// lists `Deadline`, `GuestPoweredOff`, `Halt`, `Failed`, `Unhandled`, `HostStopped` and `GuestReset`).
    Ending {
        /// The deadline passed.
        Deadline => "deadline",
        /// The guest powered itself off.
        GuestPoweredOff => "guest_powered_off",
        /// Every processor halted.
        Halt => "halt",
        /// The run failed.
        Failed => "failed",
        /// An exit nothing handled.
        Unhandled => "unhandled",
        /// The host stopped the run.
        HostStopped => "host_stopped",
        /// The guest asked for a reset, which ends the run.
        GuestReset => "guest_reset",
    }
}

/// The run inputs of `start`. Strings and numbers are checked here for type and bound only; the code that builds the
/// machine applies its own limits.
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
    /// Stop by force (the default, decision O5).
    PowerOff,
    /// Leave the guest running and say so.
    Report,
}

/// How to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// Ask the guest, and wait.
    Graceful {
        /// Wait in milliseconds; `None` means the longest allowed ([`MAX_SHUTDOWN_WAIT_MS`]).
        grace_ms: Option<u64>,
        /// What happens when the wait ends.
        then: OnTimeout,
    },
    /// Discard the guest now.
    Force,
}

/// One request, supervisor to worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Version choice and the per-instance token. It must be the first request.
    Hello {
        /// The chosen version.
        proto: u64,
        /// The token.
        token: Token,
    },
    /// Build the machine and run it.
    Start(StartSpec),
    /// Stop it.
    Stop(StopMode),
    /// Hold the guest.
    Pause,
    /// Release it.
    Resume,
    /// A snapshot of the counters.
    Stats,
    /// Start streaming console bytes.
    ConsoleAttach {
        /// Whether to replay the scrollback first.
        replay: bool,
        /// Most bytes to replay.
        max_replay_bytes: u64,
    },
    /// Stop streaming.
    ConsoleDetach,
    /// Read one KVP item.
    KvpGet {
        /// The pool.
        pool: u32,
        /// The key.
        key: String,
    },
    /// Read the KVP item at an index.
    KvpEnumerate {
        /// The pool.
        pool: u32,
        /// The index.
        index: u32,
    },
    /// The `VMBus` probe report.
    ProbeReport,
    /// Steer the balloon.
    BalloonTarget {
        /// Target size in pages.
        pages: u32,
    },
}

/// Counters a worker reports, named after `RunReport` members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Exits handled.
    pub exits: u64,
    /// Serial bytes dropped.
    pub serial_dropped: u64,
    /// `VMBus` log lines dropped.
    pub vmbus_log_dropped: u64,
    /// Refused posts.
    pub post_refusals: u64,
    /// Outbox messages dropped.
    pub outbox_dropped: u64,
    /// Console bytes dropped before a viewer (this crate's addition, design 5.2).
    pub console_dropped: u64,
}

/// The body of a successful reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyBody {
    /// Done, nothing to say.
    Ack,
    /// The answer to `hello`: the version in force and what this build can do.
    Hello {
        /// The version.
        proto: u64,
        /// The capabilities.
        caps: Vec<Capability>,
    },
    /// The state now.
    State(State),
    /// The counters.
    Stats(Stats),
    /// A console attach.
    ConsoleAttached {
        /// Bytes replayed.
        replayed: u64,
        /// Bytes that scrolled out before the viewer attached.
        dropped_before: u64,
    },
    /// A KVP value.
    Kvp {
        /// The value.
        value: String,
    },
    /// The probe report text.
    Report {
        /// The text.
        text: String,
    },
}

/// A reply, worker to supervisor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The request's id, or `None` when the request gave none that could be read.
    pub id: Option<u64>,
    /// The body, or the code and text of the refusal.
    pub outcome: Result<ReplyBody, (ErrorCode, String)>,
}

/// An event, worker to supervisor. Events carry no `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The worker speaks first.
    Hello {
        /// The versions the worker speaks.
        proto: Vec<u64>,
        /// The worker's name.
        worker: String,
        /// A build identifier.
        build: String,
        /// What it can do.
        caps: Vec<Capability>,
        /// The channels it will use.
        channels: Vec<Channel>,
    },
    /// The state changed.
    State {
        /// The new state.
        state: State,
        /// Why, when it is known.
        reason: Option<String>,
    },
    /// Counters.
    Stats(Stats),
    /// The run ended.
    Ended {
        /// How.
        ending: Ending,
        /// The process exit code `hvmkit run` would give.
        exit_code: u64,
    },
}

/// One message of any direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A request with its id.
    Request {
        /// The id the reply echoes.
        id: u64,
        /// The request.
        request: Request,
    },
    /// A reply.
    Reply(Reply),
    /// An event.
    Event(Event),
}

// ---------------------------------------------------------------------------------------------------------------
// Reading members

struct Obj<'a> {
    members: &'a [(String, Value)],
    used: Vec<bool>,
}

impl<'a> Obj<'a> {
    fn new(value: &'a Value) -> Result<Self, ProtoError> {
        match value {
            Value::Object(members) => Ok(Self {
                members,
                used: vec![false; members.len()],
            }),
            _ => Err(ProtoError::NotObject),
        }
    }

    fn has(&self, key: &str) -> bool {
        self.members.iter().any(|(k, _)| k == key)
    }

    fn take(&mut self, key: &str) -> Option<&'a Value> {
        let at = self.members.iter().position(|(k, _)| k == key)?;
        self.used[at] = true;
        Some(&self.members[at].1)
    }

    fn req(&mut self, key: &'static str) -> Result<&'a Value, ProtoError> {
        self.take(key).ok_or(ProtoError::Missing(key))
    }

    fn string(&mut self, key: &'static str) -> Result<String, ProtoError> {
        string_of(self.req(key)?, key)
    }

    fn opt_string(&mut self, key: &'static str) -> Result<Option<String>, ProtoError> {
        self.take(key).map(|v| string_of(v, key)).transpose()
    }

    fn uint(&mut self, key: &'static str, max: u64) -> Result<u64, ProtoError> {
        uint_of(self.req(key)?, key, max)
    }

    fn opt_uint(&mut self, key: &'static str, max: u64) -> Result<Option<u64>, ProtoError> {
        self.take(key).map(|v| uint_of(v, key, max)).transpose()
    }

    fn u32(&mut self, key: &'static str) -> Result<u32, ProtoError> {
        u32::try_from(self.uint(key, u64::from(u32::MAX))?)
            .map_err(|_| ProtoError::OutOfRange(key.to_owned()))
    }

    fn boolean(&mut self, key: &'static str) -> Result<bool, ProtoError> {
        match self.req(key)? {
            Value::Bool(b) => Ok(*b),
            _ => Err(ProtoError::WrongType(key.to_owned())),
        }
    }

    fn array(&mut self, key: &'static str) -> Result<&'a [Value], ProtoError> {
        match self.req(key)? {
            Value::Array(items) if items.len() <= MAX_ITEMS => Ok(items),
            Value::Array(_) => Err(ProtoError::OutOfRange(key.to_owned())),
            _ => Err(ProtoError::WrongType(key.to_owned())),
        }
    }

    /// Refuse the first member nothing took.
    fn finish(self) -> Result<(), ProtoError> {
        match self.used.iter().position(|u| !u) {
            Some(at) => Err(ProtoError::UnknownMember(echo(&self.members[at].0))),
            None => Ok(()),
        }
    }
}

fn string_of(value: &Value, key: &str) -> Result<String, ProtoError> {
    match value {
        Value::Str(s) if s.len() <= MAX_FIELD => Ok(s.clone()),
        Value::Str(_) => Err(ProtoError::OutOfRange(key.to_owned())),
        _ => Err(ProtoError::WrongType(key.to_owned())),
    }
}

fn uint_of(value: &Value, key: &str, max: u64) -> Result<u64, ProtoError> {
    match value {
        Value::Int(n) => u64::try_from(*n)
            .ok()
            .filter(|n| *n <= max)
            .ok_or_else(|| ProtoError::OutOfRange(key.to_owned())),
        _ => Err(ProtoError::WrongType(key.to_owned())),
    }
}

fn named<T>(text: &str, key: &str, from_name: fn(&str) -> Option<T>) -> Result<T, ProtoError> {
    from_name(text).ok_or_else(|| ProtoError::OutOfRange(key.to_owned()))
}

fn names_of<T>(
    items: &[Value],
    key: &str,
    from_name: fn(&str) -> Option<T>,
) -> Result<Vec<T>, ProtoError> {
    items
        .iter()
        .map(|v| named(&string_of(v, key)?, key, from_name))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Requests

impl Request {
    fn op_name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Start(_) => "start",
            Self::Stop(_) => "stop",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Stats => "stats",
            Self::ConsoleAttach { .. } => "console_attach",
            Self::ConsoleDetach => "console_detach",
            Self::KvpGet { .. } => "kvp_get",
            Self::KvpEnumerate { .. } => "kvp_enumerate",
            Self::ProbeReport => "probe_report",
            Self::BalloonTarget { .. } => "balloon_target",
        }
    }

    fn members(&self) -> Vec<(&'static str, Value)> {
        match self {
            Self::Hello { proto, token } => vec![
                ("proto", Value::uint(*proto)),
                ("token", Value::str(token.expose())),
            ],
            Self::Start(spec) => {
                let mut m = vec![("kernel", Value::str(spec.kernel.as_str()))];
                if let Some(initrd) = &spec.initrd {
                    m.push(("initrd", Value::str(initrd.as_str())));
                }
                if let Some(cmdline) = &spec.cmdline_append {
                    m.push(("cmdline_append", Value::str(cmdline.as_str())));
                }
                m.push(("cpus", Value::uint(u64::from(spec.cpus))));
                m.push(("mem_mib", Value::uint(u64::from(spec.mem_mib))));
                m
            }
            Self::Stop(StopMode::Force) => vec![("mode", Value::str("force"))],
            Self::Stop(StopMode::Graceful { grace_ms, then }) => {
                let mut m = vec![("mode", Value::str("graceful"))];
                if let Some(ms) = grace_ms {
                    m.push(("grace_ms", Value::uint(*ms)));
                }
                let then = match then {
                    OnTimeout::PowerOff => "power_off",
                    OnTimeout::Report => "report",
                };
                m.push(("then", Value::str(then)));
                m
            }
            Self::Pause | Self::Resume | Self::Stats | Self::ConsoleDetach | Self::ProbeReport => {
                Vec::new()
            }
            Self::ConsoleAttach {
                replay,
                max_replay_bytes,
            } => vec![
                ("replay", Value::Bool(*replay)),
                ("max_replay_bytes", Value::uint(*max_replay_bytes)),
            ],
            Self::KvpGet { pool, key } => vec![
                ("pool", Value::uint(u64::from(*pool))),
                ("key", Value::str(key.as_str())),
            ],
            Self::KvpEnumerate { pool, index } => vec![
                ("pool", Value::uint(u64::from(*pool))),
                ("index", Value::uint(u64::from(*index))),
            ],
            Self::BalloonTarget { pages } => vec![("pages", Value::uint(u64::from(*pages)))],
        }
    }

    fn decode(op: &str, obj: &mut Obj<'_>) -> Result<Self, ProtoError> {
        Ok(match op {
            "hello" => Self::Hello {
                proto: obj.uint("proto", u64::MAX)?,
                token: Token::new(&obj.string("token")?)?,
            },
            "start" => Self::Start(StartSpec {
                kernel: obj.string("kernel")?,
                initrd: obj.opt_string("initrd")?,
                cmdline_append: obj.opt_string("cmdline_append")?,
                cpus: obj.u32("cpus")?,
                mem_mib: obj.u32("mem_mib")?,
            }),
            "stop" => Self::Stop(Self::decode_stop(obj)?),
            "pause" => Self::Pause,
            "resume" => Self::Resume,
            "stats" => Self::Stats,
            "console_attach" => Self::ConsoleAttach {
                replay: obj.boolean("replay")?,
                max_replay_bytes: obj.uint("max_replay_bytes", u64::MAX)?,
            },
            "console_detach" => Self::ConsoleDetach,
            "kvp_get" => Self::KvpGet {
                pool: obj.u32("pool")?,
                key: obj.string("key")?,
            },
            "kvp_enumerate" => Self::KvpEnumerate {
                pool: obj.u32("pool")?,
                index: obj.u32("index")?,
            },
            "probe_report" => Self::ProbeReport,
            "balloon_target" => Self::BalloonTarget {
                pages: obj.u32("pages")?,
            },
            other => return Err(ProtoError::UnknownOp(echo(other))),
        })
    }

    fn decode_stop(obj: &mut Obj<'_>) -> Result<StopMode, ProtoError> {
        match obj.string("mode")?.as_str() {
            "force" => Ok(StopMode::Force),
            "graceful" => {
                let grace_ms = obj.opt_uint("grace_ms", MAX_SHUTDOWN_WAIT_MS)?;
                let then = match obj.opt_string("then")?.as_deref() {
                    None | Some("power_off") => OnTimeout::PowerOff,
                    Some("report") => OnTimeout::Report,
                    Some(_) => return Err(ProtoError::OutOfRange("then".to_owned())),
                };
                Ok(StopMode::Graceful { grace_ms, then })
            }
            _ => Err(ProtoError::OutOfRange("mode".to_owned())),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Replies

impl Stats {
    fn value(&self) -> Value {
        Value::object(vec![
            ("exits", Value::uint(self.exits)),
            ("serial_dropped", Value::uint(self.serial_dropped)),
            ("vmbus_log_dropped", Value::uint(self.vmbus_log_dropped)),
            ("post_refusals", Value::uint(self.post_refusals)),
            ("outbox_dropped", Value::uint(self.outbox_dropped)),
            ("console_dropped", Value::uint(self.console_dropped)),
        ])
    }

    fn decode(value: &Value) -> Result<Self, ProtoError> {
        let mut obj = Obj::new(value)?;
        let stats = Self {
            exits: obj.uint("exits", u64::MAX)?,
            serial_dropped: obj.uint("serial_dropped", u64::MAX)?,
            vmbus_log_dropped: obj.uint("vmbus_log_dropped", u64::MAX)?,
            post_refusals: obj.uint("post_refusals", u64::MAX)?,
            outbox_dropped: obj.uint("outbox_dropped", u64::MAX)?,
            console_dropped: obj.uint("console_dropped", u64::MAX)?,
        };
        obj.finish()?;
        Ok(stats)
    }
}

fn caps_value(caps: &[Capability]) -> Value {
    Value::Array(caps.iter().map(|c| Value::str(c.name())).collect())
}

impl ReplyBody {
    fn members(&self) -> Vec<(&'static str, Value)> {
        match self {
            Self::Ack => vec![("kind", Value::str("ack"))],
            Self::Hello { proto, caps } => vec![
                ("kind", Value::str("hello")),
                ("proto", Value::uint(*proto)),
                ("caps", caps_value(caps)),
            ],
            Self::State(state) => vec![
                ("kind", Value::str("state")),
                ("state", Value::str(state.name())),
            ],
            Self::Stats(stats) => vec![("kind", Value::str("stats")), ("stats", stats.value())],
            Self::ConsoleAttached {
                replayed,
                dropped_before,
            } => vec![
                ("kind", Value::str("console_attached")),
                ("replayed", Value::uint(*replayed)),
                ("dropped_before", Value::uint(*dropped_before)),
            ],
            Self::Kvp { value } => vec![
                ("kind", Value::str("kvp")),
                ("value", Value::str(value.as_str())),
            ],
            Self::Report { text } => vec![
                ("kind", Value::str("report")),
                ("text", Value::str(text.as_str())),
            ],
        }
    }

    fn decode(obj: &mut Obj<'_>) -> Result<Self, ProtoError> {
        Ok(match obj.string("kind")?.as_str() {
            "ack" => Self::Ack,
            "hello" => Self::Hello {
                proto: obj.uint("proto", u64::MAX)?,
                caps: names_of(obj.array("caps")?, "caps", Capability::from_name)?,
            },
            "state" => Self::State(named(&obj.string("state")?, "state", State::from_name)?),
            "stats" => Self::Stats(Stats::decode(obj.req("stats")?)?),
            "console_attached" => Self::ConsoleAttached {
                replayed: obj.uint("replayed", u64::MAX)?,
                dropped_before: obj.uint("dropped_before", u64::MAX)?,
            },
            "kvp" => Self::Kvp {
                value: obj.string("value")?,
            },
            "report" => Self::Report {
                text: obj.string("text")?,
            },
            _ => return Err(ProtoError::OutOfRange("kind".to_owned())),
        })
    }
}

impl Reply {
    /// A success.
    #[must_use]
    pub fn ok(id: Option<u64>, body: ReplyBody) -> Self {
        Self {
            id,
            outcome: Ok(body),
        }
    }

    /// A refusal. The text is cut to [`MAX_MESSAGE`] bytes.
    #[must_use]
    pub fn error(id: Option<u64>, code: ErrorCode, message: &str) -> Self {
        Self {
            id,
            outcome: Err((code, cut_message(message))),
        }
    }

    fn value(&self) -> Value {
        let mut members = vec![("id".to_owned(), self.id.map_or(Value::Null, Value::uint))];
        match &self.outcome {
            Ok(body) => {
                members.push(("ok".to_owned(), Value::Bool(true)));
                members.extend(body.members().into_iter().map(|(k, v)| (k.to_owned(), v)));
            }
            Err((code, message)) => {
                members.push(("ok".to_owned(), Value::Bool(false)));
                members.push((
                    "error".to_owned(),
                    Value::object(vec![
                        ("code", Value::str(code.name())),
                        ("message", Value::str(message.as_str())),
                    ]),
                ));
            }
        }
        Value::Object(members)
    }

    fn decode(obj: &mut Obj<'_>) -> Result<Self, ProtoError> {
        let id = match obj.req("id")? {
            Value::Null => None,
            other => Some(uint_of(other, "id", u64::MAX)?),
        };
        let outcome = if obj.boolean("ok")? {
            Ok(ReplyBody::decode(obj)?)
        } else {
            let mut error = Obj::new(obj.req("error")?)?;
            let code = named(&error.string("code")?, "code", ErrorCode::from_name)?;
            if code == ErrorCode::Ok {
                return Err(ProtoError::OutOfRange("code".to_owned()));
            }
            let message = error.string("message")?;
            if message.len() > MAX_MESSAGE {
                return Err(ProtoError::OutOfRange("message".to_owned()));
            }
            error.finish()?;
            Err((code, message))
        };
        Ok(Self { id, outcome })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Events

impl Event {
    fn value(&self) -> Value {
        match self {
            Self::Hello {
                proto,
                worker,
                build,
                caps,
                channels,
            } => Value::object(vec![
                ("event", Value::str("hello")),
                (
                    "proto",
                    Value::Array(proto.iter().map(|p| Value::uint(*p)).collect()),
                ),
                ("worker", Value::str(worker.as_str())),
                ("build", Value::str(build.as_str())),
                ("caps", caps_value(caps)),
                (
                    "channels",
                    Value::Array(
                        channels
                            .iter()
                            .map(|c| Value::uint(u64::from(c.number())))
                            .collect(),
                    ),
                ),
            ]),
            Self::State { state, reason } => {
                let mut m = vec![
                    ("event", Value::str("state")),
                    ("state", Value::str(state.name())),
                ];
                if let Some(reason) = reason {
                    m.push(("reason", Value::str(reason.as_str())));
                }
                Value::object(m)
            }
            Self::Stats(stats) => Value::object(vec![
                ("event", Value::str("stats")),
                ("stats", stats.value()),
            ]),
            Self::Ended { ending, exit_code } => Value::object(vec![
                ("event", Value::str("ended")),
                ("ending", Value::str(ending.name())),
                ("exit_code", Value::uint(*exit_code)),
            ]),
        }
    }

    fn decode_hello(obj: &mut Obj<'_>) -> Result<Self, ProtoError> {
        let mut proto = Vec::new();
        for v in obj.array("proto")? {
            proto.push(uint_of(v, "proto", u64::MAX)?);
        }
        let worker = obj.string("worker")?;
        let build = obj.string("build")?;
        let caps = names_of(obj.array("caps")?, "caps", Capability::from_name)?;
        let mut channels = Vec::new();
        for v in obj.array("channels")? {
            let n = uint_of(v, "channels", u64::from(u8::MAX))?;
            let channel = u8::try_from(n).ok().and_then(Channel::from_u8);
            channels.push(channel.ok_or_else(|| ProtoError::OutOfRange("channels".to_owned()))?);
        }
        Ok(Self::Hello {
            proto,
            worker,
            build,
            caps,
            channels,
        })
    }

    fn decode(name: &str, obj: &mut Obj<'_>) -> Result<Self, ProtoError> {
        Ok(match name {
            "hello" => Self::decode_hello(obj)?,
            "state" => Self::State {
                state: named(&obj.string("state")?, "state", State::from_name)?,
                reason: obj.opt_string("reason")?,
            },
            "stats" => Self::Stats(Stats::decode(obj.req("stats")?)?),
            "ended" => Self::Ended {
                ending: named(&obj.string("ending")?, "ending", Ending::from_name)?,
                exit_code: obj.uint("exit_code", u64::MAX)?,
            },
            other => return Err(ProtoError::UnknownOp(echo(other))),
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Messages

impl Message {
    /// The JSON value of this message.
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Self::Request { id, request } => {
                let mut members = vec![
                    ("id".to_owned(), Value::uint(*id)),
                    ("op".to_owned(), Value::str(request.op_name())),
                ];
                members.extend(
                    request
                        .members()
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v)),
                );
                Value::Object(members)
            }
            Self::Reply(reply) => reply.value(),
            Self::Event(event) => event.value(),
        }
    }

    /// The text of this message, one line without the `\n`.
    #[must_use]
    pub fn to_text(&self) -> String {
        self.to_value().to_text()
    }

    /// Read one message from a text.
    ///
    /// # Errors
    /// A [`ProtoError`] naming the first rule the text breaks.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let value = json::parse(bytes)?;
        let mut obj = Obj::new(&value)?;
        let kinds = [obj.has("op"), obj.has("ok"), obj.has("event")];
        let message = match kinds {
            [true, false, false] => {
                let id = obj.uint("id", u64::MAX)?;
                let op = obj.string("op")?;
                Self::Request {
                    id,
                    request: Request::decode(&op, &mut obj)?,
                }
            }
            [false, true, false] => Self::Reply(Reply::decode(&mut obj)?),
            [false, false, true] => {
                let name = obj.string("event")?;
                Self::Event(Event::decode(&name, &mut obj)?)
            }
            _ => return Err(ProtoError::UnknownKind),
        };
        obj.finish()?;
        Ok(message)
    }

    /// Encode as a frame on [`Channel::Control`].
    ///
    /// # Errors
    /// [`ProtoError::Frame`] when the text is longer than a frame holds.
    pub fn to_frame(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(crate::frame::encode(
            Channel::Control,
            self.to_text().as_bytes(),
        )?)
    }

    /// Read a frame of [`Channel::Control`].
    ///
    /// # Errors
    /// [`ProtoError::WrongChannel`] for a frame of another channel, otherwise as [`Message::decode`].
    pub fn from_frame(frame: &Frame) -> Result<Self, ProtoError> {
        if frame.channel != Channel::Control {
            return Err(ProtoError::WrongChannel);
        }
        Self::decode(&frame.payload)
    }
}
