//! What the two ends of VMBus agree on: channel messages as observed in Microsoft's binaries (`docs/vmbus-observed.md`), the
//! SynIC `HV_MESSAGE` wrapper, ring buffers over a [`hypervkit_mem::GuestMemory`], the packet descriptor and GUID wire
//! bytes. No I/O and no side: `hypervkit-vmbus` is the host.
//!
//! Layouts are the ones the first-boot prototype in `hypervkit-whv/tests/linux.rs` used against a real guest kernel;
//! offsets are from the start of the channel message unless a name says otherwise.

#![no_std]
#![allow(clippy::doc_markdown)] // VMBus, SynIC and the message names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

#[macro_use]
extern crate alloc;

pub mod gpa_direct;
pub mod guid;
pub mod message;
pub mod packet;
pub mod ring;
pub mod synic;
pub mod transfer_page;

pub use message::{GuestMessage, HostMessage};
pub use packet::{Packet, PacketKind};
pub use ring::{Ring, SparseMemory, WriteOutcome};
pub use synic::HvMessage;
