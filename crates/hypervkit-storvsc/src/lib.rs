//! The guest driver of the synthetic SCSI device, as a state machine over channel packets: the initialisation, then
//! SCSI commands, of which it builds INQUIRY, READ CAPACITY and reads.
//!
//! No I/O and no guest memory: the caller opens the channel (`hypervkit-vmbus-guest`), posts each [`Outgoing`] to the
//! send ring, signals, and hands every received packet to [`StorVsc::handle`]. Data buffers are pages the caller names;
//! it reads them when the command completes.
//!
//! **Packet sizes.** The handshake is the Windows guest's (`docs/ghidra-storvsc-findings.md` section 2): 48-byte packets
//! until a version is accepted, 64 after. The versions offered are those a Linux guest offers
//! (`docs/storvsc-from-kernel-image.md` section 4). No sub-channels are asked for.
//!
//! **What this has been checked against.** Hand-written host answers here, and our own host in
//! `hypervkit-storvsp/tests/guest_driver.rs`. Not a Windows host.

#![no_std]
#![allow(clippy::doc_markdown)] // SCSI and protocol names are prose, not code

#[macro_use]
extern crate alloc;

mod driver;
mod scsi;

pub use driver::{Command, Direction, Event, Failure, Status, Step, StorVsc};
pub use hypervkit_vmbus_guest::Outgoing;
pub use scsi::{BLOCK_LEN, Capacity, Inquiry, Sense};

/// The versions offered, newest first.
pub const VERSIONS: [u16; 3] = [0x0602, 0x0600, 0x0501];

/// The most pages one command names: a transfer of 64 KiB, the size our host allows.
pub const MAX_PAGES: usize = 16;

/// The most commands outstanding at once.
pub const MAX_OUTSTANDING: usize = 64;
