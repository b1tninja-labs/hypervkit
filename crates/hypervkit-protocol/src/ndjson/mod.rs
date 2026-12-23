//! `ndjson`: the NDJSON control protocol (folded in from the former `hypervkit-proto` crate), between a supervisor and one hvmkit worker process
//! (`docs/control-plane-design.md` sections 5, 8, 9 and 10, stage 1; owner decisions O1 to O7 in section 13).
//!
//! The control channel is the worker's standard input and output, held by the supervisor: UTF-8 JSON, one object per
//! line. This module does no I/O, reads no clock, starts no thread and no partition. A caller feeds it bytes and a
//! time in milliseconds, writes the lines it returns (each followed by `\n`) and carries out its [`Action`]s.
//!
//! * [`frame`] splits a byte stream into lines of at most [`limits::MAX_LINE`] bytes.
//! * [`json`] is a bounded, hand-written JSON reader and writer.
//! * [`message`] holds the requests, their error codes and the grant each needs.
//! * [`worker`] is the worker-side state machine; [`console`] its scrollback and viewers.
//! * [`fake`] is a worker with an in-memory virtual machine, for testing a supervisor.
//!
//! The console byte stream is not carried on the control channel (design section 9.1). This module models its ring and
//! viewers only; which pipe carries the bytes is not decided.
//!
//! Everything received is untrusted. No message echoes the token, and names copied from a request into an error
//! are cut to [`limits::MAX_ECHO`] characters.

pub mod console;
pub mod fake;
pub mod frame;
pub mod json;
pub mod limits;
pub mod message;
pub mod worker;

pub use message::{Capability, ErrorCode, Grant, Op, Request};
pub use worker::{Action, Config, Ending, Output, Token, Worker};

/// The protocol versions this build speaks.
pub const PROTOCOL_VERSIONS: &[u64] = &[1];
