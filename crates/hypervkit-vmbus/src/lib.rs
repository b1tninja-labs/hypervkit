//! The host side of VMBus, pure and free of I/O: a [`Host`] state machine that answers a guest's channel messages, and
//! the probe channel for a device class. Nothing here touches a partition; a caller owns the guest memory and posts the
//! messages the host produces. The bytes both ends agree on are in `hypervkit-vmbus-protocol`.

#![allow(clippy::doc_markdown)] // VMBus, SynIC and the message names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod host;
pub mod hypercall;
pub mod plugin;
pub mod probe;
pub mod probe_spec;

pub use host::{
    GpadlLimits, GpadlStats, Host, LateOfferError, LateStats, MAX_INCOMPLETE_GPADL_AGE,
    MAX_INCOMPLETE_GPADLS, MAX_OFFERS, MAX_PENDING_HOST_MESSAGES, OpenChannel, RescindError,
};
pub use plugin::{PluginOffer, VmbusPlugin, Waker};
pub use probe::{
    ChannelId, GpadlLookup, MemoryError, MemoryFailures, PollBudget, ProbeMemory, ProbeRecord,
    ProbeResponder, ProbeStats, Reply,
};
pub use probe_spec::{ProbeResponderFactory, ProbeSpec};
