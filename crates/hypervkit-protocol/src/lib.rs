//! `hypervkit-protocol`: the control protocols of hypervkit, stage H1 of `hvworker/docs/hypervkit-design.md`. Pure: no I/O,
//! no clock, no thread, no partition, no dependency beyond `std`
//! and the std-only `hypervkit-machine` (the bounded JSON reader).
//!
//! * [`frame`] is P2's frame codec: channels multiplexed over the one pipe pair between supervisor and worker.
//! * [`json`] is a bounded, hand-written JSON reader and writer; [`schema`] checks objects against argument schemas.
//! * [`message`] holds the P2 requests, replies and events; [`handshake`] the negotiation (version and token).
//! * [`ops`] is the one `OPS` table of P1 with argument schemas; [`request`] reads and checks P1 lines against it;
//!   [`capabilities`] builds the `capabilities` reply from it.
//! * [`ndjson`] is the earlier NDJSON worker protocol (requests, state machine, fake worker), kept as it was.
//! * [`parity`] is the section 2 parity table as data: hyperward's 53 operations, each classified exactly once.
//!
//! Everything received is untrusted. Every bound is the host's choice ([`limits`]), no field name is final, and no
//! message echoes the token.

#![forbid(unsafe_code)]

pub mod capabilities;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod json;
pub mod limits;
pub mod message;
pub mod ndjson;
pub mod ops;
pub mod parity;
pub mod request;
pub mod schema;

pub use error::{ErrorCode, ProtoError};
pub use frame::{Channel, Frame, FrameError, FrameReader};
