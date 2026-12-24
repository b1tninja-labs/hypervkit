//! The guest side of VMBus: what a guest driver says and keeps, as state machines that take the host's channel
//! messages and return the guest's. No I/O: the caller posts messages (`HvPostMessage`), signals events and supplies
//! guest memory.
//!
//! **What this has been checked against.** Only `hypervkit-vmbus`, the host in this repository, written from the same
//! notes (`hypervkit-vmbus/tests/guest_driver.rs`). That shows the two ends agree, not that either matches Windows or
//! Linux.

#![no_std]
#![allow(clippy::doc_markdown)] // VMBus and the message names are prose, not code

extern crate alloc;

mod channel;
mod connection;
mod pages;

pub use channel::{ChannelRings, Outgoing, Received};
pub use connection::{Connection, Event, MAX_OFFERS, Step};
pub use pages::PageAllocator;
