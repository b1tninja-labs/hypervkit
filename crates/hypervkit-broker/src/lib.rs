//! `hypervkit-broker`: the OS-free half of the broker, stage H3 of `hvworker/docs/hypervkit-design.md` (sections 3.1 and
//! 8). No Windows API, no clock (time is a `now_ms` argument), no file, no random number.
//!
//! * [`policy`] is the pure engine: caller identity, request, current state in; allow, hold for approval, or a
//!   named denial out. It also reads the policy file and intersects every entry a caller matches.
//! * [`audit`] writes JSON-lines records to an [`audit::AuditSink`]; the in-memory sink stands in for the durable
//!   file. A record that cannot be written refuses the operation it guards.
//! * [`approval`] is the approval state machine: held, approved or denied by an operator who is not the caller,
//!   single use, expiring.
//! * [`broker`] joins them to a [`hypervkit_supervisor::Supervisor`]: one request line in, one reply out.
//!
//! The supervisor's own state machine and worker table are in `hypervkit-supervisor`. The split: both crates are
//! OS-free and depend only on `hypervkit-protocol`; the broker also uses the supervisor's `VmState` and table, so the
//! real service (`hypervkit-service`, H6) can bind each to its OS seam separately.

#![forbid(unsafe_code)]

pub mod approval;
pub mod audit;
pub mod broker;
pub mod policy;

pub use approval::Operator;
pub use broker::Broker;
pub use policy::{Caller, Decision, Policy};
