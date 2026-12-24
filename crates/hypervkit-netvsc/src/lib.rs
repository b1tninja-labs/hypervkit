//! The guest driver of the synthetic network device, as a state machine over channel packets: the NVSP version walk,
//! the receive and send buffers, RNDIS initialisation and frames both ways. The layouts and the order are those of
//! `docs/netvsc-from-kernel-image.md` sections 3 to 6, read from a Linux guest.
//!
//! No I/O. The caller opens the channel (`hypervkit-vmbus-guest`), makes the two buffer GPADLs, posts each
//! [`Outgoing`] to the send ring, signals, and hands every received packet to [`NetVsc::handle`].
//!
//! **What this has been checked against.** Hand-written host answers here, and our own host in
//! `hypervkit-netvsp/tests/guest_driver.rs`. Not a Windows host.

#![no_std]
#![allow(clippy::doc_markdown)] // NVSP, RNDIS and the message names are prose, not code

#[macro_use]
extern crate alloc;

mod driver;
mod messages;

pub use driver::{Buffers, Event, Failure, NetVsc, Step};
pub use hypervkit_vmbus_guest::Outgoing;

/// The NVSP versions the driver proposes, newest first, one at a time (section 5, step 2).
pub const NVSP_VERSIONS: [u32; 6] = [
    0x0006_0001,
    0x0006_0000,
    0x0005_0000,
    0x0004_0000,
    0x0003_0002,
    0x0000_0002,
];

/// The receive buffer a host's section size and count expect (9709 sections of 1728 bytes, rounded up to pages).
pub const RECEIVE_BUFFER_PAGES: usize = 4096;

/// The send buffer the observed guest makes (170 sections of 6144 bytes).
pub const SEND_BUFFER_PAGES: usize = 255;
