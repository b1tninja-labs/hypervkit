//! VMBus protocol logic, pure and free of I/O: channel messages as observed in Microsoft's binaries
//! (`docs/vmbus-observed.md`), the SynIC `HV_MESSAGE` wrapper, ring buffers over a [`GuestMemory`](hypervkit_mem::GuestMemory) and a [`Host`]
//! state machine that answers a guest's channel messages. Nothing here touches a partition; a caller owns the
//! guest memory and posts the messages the host produces.
//!
//! Layouts are the ones the first-boot prototype in `hypervkit-whv/tests/linux.rs` used against a real guest kernel;
//! offsets are from the start of the channel message unless a name says otherwise.

#![allow(clippy::doc_markdown)] // VMBus, SynIC and the message names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod host;
pub mod message;
pub mod probe;
pub mod probe_spec;
pub mod ring;
pub mod synic;

pub use host::{
    GpadlLimits, GpadlStats, Host, LateOfferError, LateStats, MAX_INCOMPLETE_GPADL_AGE,
    MAX_INCOMPLETE_GPADLS, MAX_OFFERS, MAX_PENDING_HOST_MESSAGES, OpenChannel, RescindError,
};
pub use message::{GuestMessage, HostMessage};
pub use probe::{
    ChannelId, GpadlLookup, MemoryError, MemoryFailures, Packet, PollBudget, ProbeMemory,
    ProbeRecord, ProbeResponder, ProbeStats, Reply,
};
pub use probe_spec::{ProbeResponderFactory, ProbeSpec};
pub use ring::{Ring, SparseMemory, WriteOutcome};
pub use synic::HvMessage;
