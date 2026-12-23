//! `hypervkit-supervisor`: the OS-free half of the supervisor, stage H3 of `hvworker/docs/hypervkit-design.md`.
//!
//! * [`state`] maps a worker's seven states onto the five of P1's `expect_state` (design section 5.3).
//! * [`host`] holds the two seams the real service will fill at H5 and H6: [`host::WorkerHost`] (spawn, send,
//!   terminate) and [`host::ProcessTable`] (list processes, kill one), plus [`host::TokenSource`].
//! * [`fake`] is the fake worker host and process table every test here uses. Nothing in this crate calls the
//!   operating system: no process, no pipe, no clock (time is a `now_ms` argument), no random number.
//! * [`supervisor`] is the worker table and its state machine: define, start (single-instance rule, live cap),
//!   handshake, stop, kill, heartbeat, exit classification, orphan detection and shutdown.
//!
//! Everything a worker sends is hostile: a message out of order, or at the wrong time, marks the worker failed.

#![forbid(unsafe_code)]

pub mod fake;
pub mod host;
pub mod state;
pub mod supervisor;

pub use host::{HostError, Pid, ProcEntry, ProcessTable, TokenSource, WorkerHost};
pub use state::VmState;
pub use supervisor::{Config, Counters, OrphanReport, Row, SupError, Supervisor};
