//! Pure protocol responders for the three Windows guest drivers of the synthetic display and input devices, built from
//! `docs/ghidra-synthvideo-input-findings.md` (a decompile of `HyperVideo.sys`, `VMBusHID.sys` and `hyperkbd.sys`; no
//! Windows guest has run against any of this). Nothing here starts a partition, reads guest memory or does I/O: a
//! responder maps one guest [`Packet`] to at most a few [`Reply`] values, and the channel plumbing (offer, ring GPADL,
//! open) is somebody else's.
//!
//! - [`video`]: the synthetic video protocol, version 3.5 only (the guest asks for exactly that and has no fallback).
//! - [`hid`]: the synthetic HID class `CFA8B69E-5B4A-4cc0-B98B-8BA1A1F3F95A`, protocol 2.0, with a designed keyboard
//!   and a designed pointer report descriptor, and the keyboard class `f912ad6d-2b17-48ea-bd65-f927a61c7684`, protocol
//!   1.0.
//!
//! # Reply discipline
//!
//! Both follow the storvsc and netvsc Windows profiles (`docs/ghidra-vmbkmcl-findings.md`; also a decompile): a reply to
//! a request the guest waits for is a **completion** (descriptor type `0xb`, flags 0) carrying the request's
//! transaction id, and it is sent **only** when the request carried the completion-requested flag and a non-zero
//! transaction id; a waited-for request without them is dropped, counted, and changes no state. A message the host
//! originates (a feature change, a device-info message, an input report) is an in-band type 6 packet with transaction
//! id 0 and flags 0. Whether the real host answers the synthetic video and input channels with type `0xb` completions
//! at all is **unconfirmed**: the video read completion copies any reply type without a check (findings section 3.1)
//! and the HID read dispatches on its own message type, so a type 6 reply might serve as well; the completion shape is
//! chosen to match the other Windows profiles.
//!
//! Every counter is a saturating `u64`; the state each responder keeps is a handful of fixed-size fields, and nothing
//! the guest sends makes it grow. No input panics.

#![allow(clippy::doc_markdown)] // register and protocol names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

use hypervkit_vmbus::probe::Reply;
use hypervkit_vmbus_protocol::packet::{Packet, PacketKind};

pub mod hid;
pub mod proto;
pub mod video;
pub mod wiring;

#[cfg(test)]
mod tests;

/// Saturating increment.
pub(crate) fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// Whether the guest is waiting for an answer to `packet`: completion requested and a non-zero transaction id.
pub(crate) fn guest_waits(packet: &Packet) -> bool {
    packet.completion_requested() && packet.transaction_id != 0
}

/// The completion (type `0xb`, flags 0, the request's transaction id) that answers `packet`.
pub(crate) fn completion(packet: &Packet, payload: Vec<u8>) -> Reply {
    Reply {
        packet_type: PacketKind::Completion.raw(),
        flags: 0,
        transaction_id: packet.transaction_id,
        payload,
    }
}

/// A host-originated packet: in-band, flags 0, transaction id 0.
pub(crate) fn unsolicited(payload: Vec<u8>) -> Reply {
    Reply::inband(0, payload)
}

/// The message bytes of an in-band `packet` (from its data offset on, padding included); `None` for any other kind.
pub(crate) fn inband_payload(packet: &Packet) -> Option<&[u8]> {
    (packet.kind() == PacketKind::Inband).then(|| packet.payload())
}

/// Little-endian reads that are `None` past the end instead of panicking.
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// See [`u32_at`].
pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// See [`u32_at`].
pub(crate) fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}
