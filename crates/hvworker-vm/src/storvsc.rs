//! Stage 1 of `docs/vmbus-storage-plan.md`: a [`ProbeResponder`] for the synthetic SCSI class that answers only the
//! `hv_storvsc` initialization handshake and has **no disk, no LUN and no data path** behind it.
//!
//! Every wire fact is from `docs/storvsc-from-kernel-image.md` (read from the WSL2 kernel image; nothing here was
//! checked against a real Hyper-V host):
//!
//! - a request is a type-6 packet with a 64-byte `vstor_packet` payload and transaction id -3 (section 2 to 4);
//! - the guest accepts a reply when its payload is at least 64 bytes, its operation is 1 and its status is 0; it
//!   inspects neither the descriptor type nor the flags (section 5);
//! - the reply to `QUERY_PROPERTIES` carries `max_channel_cnt` (offset 16), `flags` (offset 20) and
//!   `max_transfer_bytes` (offset 24) (section 3 and 6).
//!
//! # Chosen values (not observed on a real host)
//!
//! The reply descriptor is type 6, flags 0 ([`Reply::inband`]), the transaction id echoed. `QUERY_PROPERTIES` answers
//! `max_channel_cnt` 0 and `flags` 0 (no sub-channels, so the guest skips `CREATE_SUB_CHANNELS`) and
//! `max_transfer_bytes` [`MAX_TRANSFER_BYTES`] = 0x10000, a value **chosen here**; the note requires only that it is not
//! zero. The first protocol version the guest offers is accepted whatever it is, and the reply carries nothing but
//! operation 1 and status 0.
//!
//! # What is deliberately not answered
//!
//! Only a type-6 packet whose payload is exactly 64 bytes is looked at; anything else is counted and dropped. An
//! operation other than 7, 8, 9 and 10 gets **no reply**. **(Stage 1 / no writer only:** `EXECUTE_SRB`, 3, is in that
//! set only while the responder has no [`GuestWrite`], that is, without [`StorvscResponder::with_absent_target`] or
//! [`StorvscResponder::with_guest_write`]; with one, it is answered as the stage 2 section below says. Stage 1 left it
//! unanswered because the note gave the layout of the SRB completion but not the `srb_status` for a failure, and
//! inventing one would have been a guess about the guest; the guest's scan commands then wait on its side.) Handshake
//! operations are answered whenever they arrive, in any order and any number of times: the responder keeps no sequence
//! state beyond counters.
//!
//! # Stage 2: an absent target (`answer_srb`)
//!
//! [`answer_srb`] is a pure function from one `EXECUTE_SRB` packet (type 9 GPA-direct as in section 10.1, or a type-6
//! packet with no data) and a [`GuestWrite`] to the completion of section 10.7: an INQUIRY gets the 36 absent-target
//! bytes (`7F` at 0, `1F` at 4, rest zero) written to the guest pages **before** the completion is returned, a REPORT
//! LUNS gets 8 zero bytes, and every other command gets `srb_status` 0x20 (no such LUN). The completion descriptor is
//! type 11, flags 0 (inferred in section 10.2; no run has shown it accepted). `srb_status` for a write that failed or a
//! packet that cannot be parsed is **not invented**: the function returns `None` and the guest waits (its command timer
//! never expires, section 10.3), which is preferred to an INQUIRY completion with zero data (a phantom disk).
//!
//! The data range of a type-9 packet is validated only for the two commands that carry data back (INQUIRY and REPORT
//! LUNS); every other opcode is answered `0x20` whatever its range says, because that answer touches no guest page.
//!
//! **Not implemented, on purpose:** the "not supported" answer of section 10.7 E (`srb_status` 0x84, `scsi_status` 2, sense
//! data). Its sense layout is SPC and unconfirmed (section 10.7 E itself), and an absent target needs only the `0x20`
//! of section 10.7 C. [`answer_srb`] never produces 0x84.
//!
//! **The reply does not depend on the completion-requested flag** (bit 0 of the descriptor flags) of the request: every
//! recognized request is answered, as the handshake replies are. The guest's EXECUTE_SRB (observed, flags 1) and its
//! handshake requests all carry it, so the choice changes nothing for this guest; a request without it would still get
//! a reply, which the guest matches by transaction id.
//!
//! **Counters.** `answered_srb` counts completions *produced*; a completion the guest's receive ring refused for good
//! (not merely for want of room, which the probe now defers and retries) is counted only in the probe's
//! `replies_dropped`, which the responder cannot see. Read both (`RunReport::probe_stats`) for what reached the guest.
//!
//! Wiring: [`StorvscResponder::with_absent_target`] makes `on_packet_with_memory` (the `hvworker-vmbus` memory access added
//! during this work) route `EXECUTE_SRB` through `answer_srb` over `ProbeMemory::write_gpa`; [`StorvscResponder::with_guest_write`]
//! does the same with an arbitrary writer for `on_packet`. Without either, `EXECUTE_SRB` is dropped as in stage 1, and
//! the default responder (used by the real-guest test) is unchanged.
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`StorvscStats`] of saturating `u64` counters and nothing the guest chooses grows
//! it. At most one reply is returned per packet. No input panics.

use std::fmt;
use std::sync::{Arc, Mutex};

use hvworker_vmbus::probe::{Packet, PacketKind, ProbeMemory, ProbeResponder, Reply};

use crate::vm::{ProbeResponderFactory, ProbeSpec};

/// The synthetic SCSI device class `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` as the mixed-endian bytes of an offer. The
/// guest bound it (`docs/vmbus-observed.md`, 2026-12-19), so its role is observed.
pub const SCSI_CLASS: [u8; 16] = [
    0xd9, 0x63, 0x61, 0xba, 0xa1, 0x04, 0x29, 0x4d, 0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1, 0xdc, 0x7f,
];

/// Size of a `vstor_packet`, which is also the exact payload size accepted.
pub const VSTOR_PACKET_LEN: usize = 64;

/// The `max_transfer_bytes` of the `QUERY_PROPERTIES` reply. **Chosen**, not observed: the note requires nonzero; the
/// guest derives `sg_tablesize` 17 and `max_sectors` 128 from it.
pub const MAX_TRANSFER_BYTES: u32 = 0x1_0000;

/// `vstor_packet.operation` values used here (`docs/storvsc-from-kernel-image.md` section 3).
pub mod op {
    /// `COMPLETE_IO`: the operation of every reply.
    pub const COMPLETE_IO: u32 = 1;
    /// `EXECUTE_SRB`.
    pub const EXECUTE_SRB: u32 = 3;
    /// `BEGIN_INITIALIZATION`.
    pub const BEGIN_INITIALIZATION: u32 = 7;
    /// `END_INITIALIZATION`.
    pub const END_INITIALIZATION: u32 = 8;
    /// `QUERY_PROTOCOL_VERSION`.
    pub const QUERY_PROTOCOL_VERSION: u32 = 9;
    /// `QUERY_PROPERTIES`.
    pub const QUERY_PROPERTIES: u32 = 10;
}

/// Largest transfer `answer_srb` will map (the advertised [`MAX_TRANSFER_BYTES`]); a larger `range.len` is refused.
pub const MAX_DMA_BYTES: u32 = MAX_TRANSFER_BYTES;

/// `srb_status` of a command to a LUN that does not exist (section 10.3; the guest removes the LUN).
pub const SRB_INVALID_LUN: u8 = 0x20;
/// `srb_status` of success.
pub const SRB_SUCCESS: u8 = 1;

/// Writes into guest physical memory. The one thing the host needs from the guest's memory to answer a read command.
pub trait GuestWrite {
    /// Writes all of `data` at guest physical address `gpa`; `false` if any of it could not be written. The caller
    /// never asks for a range that crosses a 4 KiB page boundary.
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool;
}

impl<F: FnMut(u64, &[u8]) -> bool> GuestWrite for F {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        self(gpa, data)
    }
}

const PAGE: u64 = 4096;
/// The 36 bytes of section 10.7 A: peripheral qualifier 3 (byte 0 = 0x7F) and additional length 31 (byte 4 = 0x1F).
const ABSENT_INQUIRY: [u8; 36] = {
    let mut d = [0u8; 36];
    d[0] = 0x7f;
    d[4] = 0x1f;
    d
};

/// The 8 bytes of section 10.7 D: a zero list length and the reserved word.
const EMPTY_REPORT_LUNS: [u8; 8] = [0; 8];

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The completion payload of section 10.7: operation 1, `vm_srb.length` 0x34 (not read by the guest), `srb_status`,
/// `data_transfer_length`; every other byte zero (`scsi_status` 0).
fn completion(srb_status: u8, data_transfer_length: u32) -> Vec<u8> {
    let mut p = vec![0u8; VSTOR_PACKET_LEN];
    p[0..4].copy_from_slice(&op::COMPLETE_IO.to_le_bytes());
    p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    p[14] = srb_status;
    p[24..28].copy_from_slice(&data_transfer_length.to_le_bytes());
    p
}

/// Splits a transfer of `len` bytes starting at `offset` in the first page into per-page `(gpa, start, end)` pieces of
/// the data, using the page frame numbers at `pfns(i)`. `None` on any overflow or a missing frame number.
fn dma_plan(
    offset: u64,
    len: u64,
    pfn_at: impl Fn(usize) -> Option<u64>,
) -> Option<Vec<(u64, usize, usize)>> {
    let mut plan = Vec::new();
    let mut done = 0u64;
    while done < len {
        let at = offset.checked_add(done)?;
        let index = usize::try_from(at / PAGE).ok()?;
        let in_page = at % PAGE;
        let n = (PAGE - in_page).min(len - done);
        let gpa = pfn_at(index)?.checked_mul(PAGE)?.checked_add(in_page)?;
        gpa.checked_add(n)?;
        plan.push((
            gpa,
            usize::try_from(done).ok()?,
            usize::try_from(done + n).ok()?,
        ));
        done += n;
    }
    Some(plan)
}

/// Answers one `EXECUTE_SRB` packet (`packet` is the whole packet from the descriptor on, as [`Packet::bytes`]) as
/// an absent target; see the module notes. Any data is written through `memory` before the completion is returned.
///
/// `None` when the packet cannot be trusted (wrong type, not operation 3) or, for an INQUIRY or REPORT LUNS (the only
/// commands whose data range is looked at), when the range count is not 1, `range.len` is above [`MAX_DMA_BYTES`],
/// `range.offset` is 4096 or more, the frame-number array does not fit in the packet or address arithmetic overflows;
/// when such a command has no buffer; or when `memory` refuses a write. Every other opcode is answered `0x20` without
/// looking at its range.
///
/// All addresses are computed before the first write, so an arithmetic overflow writes nothing. A write that `memory`
/// then refuses is not undone: when the buffer spans two pages and the second is not backed, the first page keeps its
/// bytes (the guest's own buffer, for a command it will never see completed) and no completion is returned.
pub fn answer_srb(packet: &[u8], memory: &mut dyn GuestWrite) -> Option<Reply> {
    let packet_type = le16(packet, 0)?;
    let data_start = usize::from(le16(packet, 2)?) * 8;
    let transaction_id = le64(packet, 8)?;
    let vstor = packet.get(data_start..data_start.checked_add(VSTOR_PACKET_LEN)?)?;
    if le32(vstor, 0)? != op::EXECUTE_SRB {
        return None;
    }
    let kind = PacketKind::from_raw(packet_type);
    if !matches!(kind, PacketKind::Inband | PacketKind::GpaDirect) {
        return None;
    }
    let cdb_length = usize::from(*vstor.get(20)?);
    let opcode = if cdb_length == 0 {
        None
    } else {
        vstor.get(28).copied()
    };
    let data: &[u8] = match opcode {
        Some(0x12) => &ABSENT_INQUIRY,
        Some(0xa0) => &EMPTY_REPORT_LUNS,
        // No data goes back, so the data range (valid or not) is not looked at.
        _ => {
            return Some(Reply {
                packet_type: PacketKind::Completion.raw(),
                flags: 0,
                transaction_id,
                payload: completion(SRB_INVALID_LUN, 0),
            });
        }
    };
    // (offset, len) of the one range, if the packet has one.
    let (range_offset, range_len) = match kind {
        PacketKind::GpaDirect => {
            if le32(packet, 20)? != 1 {
                return None;
            }
            let len = u64::from(le32(packet, 24)?);
            let offset = u64::from(le32(packet, 28)?);
            if len > u64::from(MAX_DMA_BYTES) || offset >= PAGE {
                return None;
            }
            let pages = len.checked_add(offset)?.div_ceil(PAGE);
            // 32 bytes of header, then 8 per page, must fit before the vstor packet.
            let array_end = pages.checked_mul(8)?.checked_add(32)?;
            if array_end > u64::try_from(data_start).ok()? {
                return None;
            }
            (offset, len)
        }
        _ => (0u64, 0u64),
    };
    let n = u64::try_from(data.len()).ok()?.min(range_len);
    if n == 0 {
        return None;
    }
    let plan = dma_plan(range_offset, n, |i| {
        le64(packet, 32usize.checked_add(i.checked_mul(8)?)?)
    })?;
    let data = &data[..usize::try_from(n).ok()?];
    for (gpa, from, to) in plan {
        if !memory.write(gpa, &data[from..to]) {
            return None;
        }
    }
    Some(Reply {
        packet_type: PacketKind::Completion.raw(),
        flags: 0,
        transaction_id,
        payload: completion(SRB_SUCCESS, u32::try_from(n).ok()?),
    })
}

/// Counters of one responder. All saturate; none is reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorvscStats {
    /// Packets handed to the responder.
    pub packets: u64,
    /// `BEGIN_INITIALIZATION` answered.
    pub begin_init: u64,
    /// `QUERY_PROTOCOL_VERSION` answered.
    pub query_version: u64,
    /// `QUERY_PROPERTIES` answered.
    pub query_properties: u64,
    /// `END_INITIALIZATION` answered.
    pub end_init: u64,
    /// Packets dropped because the descriptor type was not 6.
    pub dropped_kind: u64,
    /// Packets dropped because the payload was not exactly 64 bytes.
    pub dropped_length: u64,
    /// `EXECUTE_SRB` packets dropped: no [`GuestWrite`] set, or [`answer_srb`] returned `None`.
    pub dropped_srb: u64,
    /// `EXECUTE_SRB` packets answered by [`answer_srb`].
    pub answered_srb: u64,
    /// Packets with any other operation, dropped.
    pub dropped_other_operation: u64,
    /// The version the guest offered most recently (`major_minor`), 0 if none.
    pub last_version_offered: u16,
}

impl StorvscStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.begin_init
            .saturating_add(self.query_version)
            .saturating_add(self.query_properties)
            .saturating_add(self.end_init)
            .saturating_add(self.answered_srb)
    }

    /// Packets dropped for any reason.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped_kind
            .saturating_add(self.dropped_length)
            .saturating_add(self.dropped_srb)
            .saturating_add(self.dropped_other_operation)
    }
}

/// Answers the storvsc handshake and nothing else; see the module notes.
#[derive(Default)]
pub struct StorvscResponder {
    stats: StorvscStats,
    shared: Option<Arc<Mutex<StorvscStats>>>,
    guest_write: Option<Box<dyn GuestWrite + Send>>,
    /// Stage 2: answer `EXECUTE_SRB` using the memory the probe hands to `on_packet_with_memory`.
    absent_target: bool,
}

/// [`GuestWrite`] over the probe's bounded memory access.
struct ProbeWrite<'a, 'b>(&'a mut ProbeMemory<'b>);

impl GuestWrite for ProbeWrite<'_, '_> {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        self.0.write_gpa(gpa, data).is_ok()
    }
}

impl fmt::Debug for StorvscResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorvscResponder")
            .field("stats", &self.stats)
            .field("guest_write", &self.guest_write.is_some())
            .field("absent_target", &self.absent_target)
            .finish_non_exhaustive()
    }
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

impl StorvscResponder {
    /// A responder with fresh counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder that copies its counters to `shared` after every packet.
    #[must_use]
    pub fn with_shared_stats(shared: Arc<Mutex<StorvscStats>>) -> Self {
        Self {
            stats: StorvscStats::default(),
            shared: Some(shared),
            guest_write: None,
            absent_target: false,
        }
    }

    /// Stage 2: answers `EXECUTE_SRB` as an absent target, writing the INQUIRY and REPORT LUNS data through the guest
    /// memory the probe passes to [`ProbeResponder::on_packet_with_memory`].
    #[must_use]
    pub fn with_absent_target(mut self) -> Self {
        self.absent_target = true;
        self
    }

    /// A factory of stage 2 responders (see [`StorvscResponder::with_absent_target`]).
    #[must_use]
    pub fn absent_target_factory_with_shared_stats(
        shared: Arc<Mutex<StorvscStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(Self::with_shared_stats(Arc::clone(&shared)).with_absent_target())
        })
    }

    /// Answers `EXECUTE_SRB` through [`answer_srb`] with this writer (stage 2). Without one it is dropped.
    #[must_use]
    pub fn with_guest_write(mut self, writer: Box<dyn GuestWrite + Send>) -> Self {
        self.guest_write = Some(writer);
        self
    }

    fn execute_srb(
        &mut self,
        packet: &Packet,
        writer: Option<&mut dyn GuestWrite>,
    ) -> Option<Reply> {
        let reply = writer.and_then(|memory| answer_srb(&packet.bytes, memory));
        match &reply {
            Some(_) => bump(&mut self.stats.answered_srb),
            None => bump(&mut self.stats.dropped_srb),
        }
        reply
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> StorvscStats {
        self.stats
    }

    /// A factory for [`ProbeSpec::with_responder`]; every `Vm` built from the config gets a fresh responder.
    #[must_use]
    pub fn factory() -> ProbeResponderFactory {
        ProbeResponderFactory::new(|| Box::new(Self::new()))
    }

    /// A factory whose responders all publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_shared_stats(shared: Arc<Mutex<StorvscStats>>) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || Box::new(Self::with_shared_stats(Arc::clone(&shared))))
    }

    /// A probe offering the SCSI class with this responder.
    #[must_use]
    pub fn probe_spec(instance: [u8; 16], name: &str) -> ProbeSpec {
        ProbeSpec::new(SCSI_CLASS, instance, name).with_responder(Self::factory())
    }

    fn publish(&self) {
        if let Some(shared) = &self.shared {
            if let Ok(mut guard) = shared.lock() {
                *guard = self.stats;
            }
        }
    }

    fn handle(
        &mut self,
        packet: &Packet,
        mut writer: Option<&mut dyn GuestWrite>,
    ) -> Option<Reply> {
        bump(&mut self.stats.packets);
        if writer.is_some() && packet.kind() == PacketKind::GpaDirect {
            return self.execute_srb(packet, writer);
        }
        if packet.kind() != PacketKind::Inband {
            bump(&mut self.stats.dropped_kind);
            return None;
        }
        let payload = packet.payload();
        let declared =
            usize::from(packet.length).saturating_sub(usize::from(packet.data_offset)) * 8;
        if payload.len() != VSTOR_PACKET_LEN || declared != VSTOR_PACKET_LEN {
            bump(&mut self.stats.dropped_length);
            return None;
        }
        let operation = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let mut reply = vec![0u8; VSTOR_PACKET_LEN];
        reply[0..4].copy_from_slice(&op::COMPLETE_IO.to_le_bytes());
        // flags (4..8) and status (8..12) stay 0.
        match operation {
            op::BEGIN_INITIALIZATION => bump(&mut self.stats.begin_init),
            op::END_INITIALIZATION => bump(&mut self.stats.end_init),
            op::QUERY_PROTOCOL_VERSION => {
                bump(&mut self.stats.query_version);
                self.stats.last_version_offered = u16::from_le_bytes([payload[12], payload[13]]);
            }
            op::QUERY_PROPERTIES => {
                bump(&mut self.stats.query_properties);
                // max_channel_cnt (16) and flags (20) stay 0.
                reply[24..28].copy_from_slice(&MAX_TRANSFER_BYTES.to_le_bytes());
            }
            op::EXECUTE_SRB => return self.execute_srb(packet, writer.take()),
            _ => {
                bump(&mut self.stats.dropped_other_operation);
                return None;
            }
        }
        Some(Reply::inband(packet.transaction_id, reply))
    }
}

impl ProbeResponder for StorvscResponder {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let mut stored = self.guest_write.take();
        let reply = self.handle(
            packet,
            stored.as_mut().map(|w| w.as_mut() as &mut dyn GuestWrite),
        );
        self.guest_write = stored;
        self.publish();
        reply.into_iter().collect()
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        if !self.absent_target {
            return self.on_packet(packet);
        }
        let reply = self.handle(packet, Some(&mut ProbeWrite(memory)));
        self.publish();
        reply.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest-style packet: type `kind`, offset 2, length `2 + payload.len()/8` (payload padded to 8), flags 1.
    fn packet(kind: u16, txid: u64, payload: &[u8]) -> Packet {
        let padded = payload.len().div_ceil(8) * 8;
        let mut bytes = vec![0u8; 16 + padded];
        bytes[0..2].copy_from_slice(&kind.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..16].copy_from_slice(&txid.to_le_bytes());
        bytes[16..16 + payload.len()].copy_from_slice(payload);
        Packet::from_bytes(0, bytes).unwrap()
    }

    fn vstor(operation: u32, version: u16) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0..4].copy_from_slice(&operation.to_le_bytes());
        p[4..8].copy_from_slice(&1u32.to_le_bytes());
        p[12..14].copy_from_slice(&version.to_le_bytes());
        p
    }

    const TXID: u64 = 0xffff_ffff_ffff_fffd;

    fn expected_plain() -> Vec<u8> {
        let mut e = vec![0u8; 64];
        e[0] = 1;
        e
    }

    #[test]
    fn the_first_reply_is_the_bytes_of_section_6() {
        let mut r = StorvscResponder::new();
        let replies = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
        assert_eq!(replies.len(), 1);
        let reply = &replies[0];
        assert_eq!(reply.packet_type, 6);
        assert_eq!(reply.flags, 0);
        assert_eq!(reply.transaction_id, TXID);
        // `01 00 00 00 00 00 00 00 00 00 00 00` then 52 zero bytes.
        assert_eq!(reply.payload, expected_plain());
        assert_eq!(&reply.payload[..12], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_whole_handshake_is_answered_with_the_chosen_properties() {
        let mut r = StorvscResponder::new();
        let begin = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
        let version = r.on_packet(&packet(6, TXID, &vstor(9, 0x0602)));
        let props = r.on_packet(&packet(6, TXID, &vstor(10, 0)));
        let end = r.on_packet(&packet(6, TXID, &vstor(8, 0)));
        assert_eq!(begin[0].payload, expected_plain());
        assert_eq!(version[0].payload, expected_plain());
        assert_eq!(end[0].payload, expected_plain());
        let p = &props[0].payload;
        assert_eq!(p.len(), 64);
        assert_eq!(&p[0..12], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&p[16..18], &[0, 0], "max_channel_cnt");
        assert_eq!(&p[20..24], &[0, 0, 0, 0], "flags");
        assert_eq!(&p[24..28], &[0x00, 0x00, 0x01, 0x00], "max_transfer_bytes");
        assert!(p[28..].iter().all(|b| *b == 0));
        for reply in begin.iter().chain(&version).chain(&props).chain(&end) {
            assert_eq!(reply.transaction_id, TXID);
        }
        let s = r.stats();
        assert_eq!(
            (
                s.begin_init,
                s.query_version,
                s.query_properties,
                s.end_init
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(s.replies(), 4);
        assert_eq!(s.dropped(), 0);
        assert_eq!(s.last_version_offered, 0x0602);
    }

    #[test]
    fn any_first_offered_version_is_accepted() {
        let mut r = StorvscResponder::new();
        let replies = r.on_packet(&packet(6, TXID, &vstor(9, 0x0501)));
        assert_eq!(replies[0].payload, expected_plain());
        assert_eq!(r.stats().last_version_offered, 0x0501);
    }

    #[test]
    fn the_transaction_id_is_echoed_whatever_it_is() {
        let mut r = StorvscResponder::new();
        let replies = r.on_packet(&packet(6, 0x1234_5678_9abc_def0, &vstor(7, 0)));
        assert_eq!(replies[0].transaction_id, 0x1234_5678_9abc_def0);
    }

    #[test]
    fn a_payload_that_is_not_64_bytes_is_counted_and_dropped() {
        let mut r = StorvscResponder::new();
        for len in [0usize, 4, 8, 56, 72, 128] {
            let mut payload = vec![0u8; len];
            if len >= 4 {
                payload[0] = 7;
            }
            assert!(
                r.on_packet(&packet(6, TXID, &payload)).is_empty(),
                "len {len}"
            );
        }
        assert_eq!(r.stats().dropped_length, 6);
        assert_eq!(r.stats().replies(), 0);
    }

    #[test]
    fn a_length_field_that_disagrees_with_the_bytes_is_dropped() {
        let mut p = packet(6, TXID, &vstor(7, 0));
        p.length = 8; // claims 48 payload bytes while 64 are present
        let mut r = StorvscResponder::new();
        assert!(r.on_packet(&p).is_empty());
        let mut p = packet(6, TXID, &vstor(7, 0));
        p.length = 1; // shorter than the data offset
        assert!(r.on_packet(&p).is_empty());
        let mut p = packet(6, TXID, &vstor(7, 0));
        p.data_offset = 0xffff; // payload() is empty
        assert!(r.on_packet(&p).is_empty());
        assert_eq!(r.stats().dropped_length, 3);
    }

    #[test]
    fn a_packet_that_is_not_inband_is_dropped() {
        let mut r = StorvscResponder::new();
        for kind in [7u16, 9, 0xb, 0, 0xffff] {
            assert!(r.on_packet(&packet(kind, TXID, &vstor(7, 0))).is_empty());
        }
        assert_eq!(r.stats().dropped_kind, 5);
    }

    #[test]
    fn execute_srb_and_unknown_operations_are_dropped_not_answered() {
        let mut r = StorvscResponder::new();
        assert!(r.on_packet(&packet(6, 1, &vstor(3, 0))).is_empty());
        for operation in [0u32, 1, 2, 4, 11, 12, 13, 0xffff_ffff] {
            assert!(r.on_packet(&packet(6, 1, &vstor(operation, 0))).is_empty());
        }
        let s = r.stats();
        assert_eq!(s.dropped_srb, 1);
        assert_eq!(s.dropped_other_operation, 8);
        assert_eq!(s.replies(), 0);
    }

    #[test]
    fn garbage_never_panics_and_counters_stay_consistent() {
        let mut r = StorvscResponder::new();
        // A packet shorter than its own descriptor is not constructible (`from_bytes` refuses under 16 bytes).
        assert!(Packet::from_bytes(0, vec![6, 0, 2]).is_none());
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut sent = 0u64;
        for _ in 0..2000 {
            let n = usize::try_from(next() % 200).unwrap();
            let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
            if next() % 2 == 0 {
                bytes[0] = 6;
                bytes[1] = 0;
            }
            let packet = Packet::from_bytes(0, bytes).unwrap();
            let _ = r.on_packet(&packet);
            sent += 1;
        }
        let s = r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.replies() + s.dropped(), sent);
    }

    #[test]
    fn shared_stats_follow_the_responder() {
        let shared = Arc::new(Mutex::new(StorvscStats::default()));
        let factory = StorvscResponder::factory_with_shared_stats(Arc::clone(&shared));
        let spec = ProbeSpec::new(SCSI_CLASS, [1; 16], "s").with_responder(factory);
        assert!(spec.responder.is_some());
        let mut r = StorvscResponder::with_shared_stats(Arc::clone(&shared));
        let _ = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
        assert_eq!(shared.lock().unwrap().begin_init, 1);
    }

    // ---- stage 2: answer_srb ----

    /// A `vstor_packet` for `EXECUTE_SRB` with `cdb` and `data_in`.
    fn srb(cdb: &[u8], data_in: u8) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0..4].copy_from_slice(&3u32.to_le_bytes());
        p[4..8].copy_from_slice(&1u32.to_le_bytes());
        p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
        p[21] = 0x14;
        p[20] = u8::try_from(cdb.len()).unwrap();
        p[22] = data_in;
        p[28..28 + cdb.len()].copy_from_slice(cdb);
        p
    }

    /// A type-9 packet of section 10.1.
    fn gpa_direct(txid: u64, len: u32, offset: u32, pfns: &[u64], vstor: &[u8]) -> Vec<u8> {
        let payload = 32 + 8 * pfns.len();
        let mut b = vec![0u8; payload + 64];
        b[0..2].copy_from_slice(&9u16.to_le_bytes());
        b[2..4].copy_from_slice(&u16::try_from(payload / 8).unwrap().to_le_bytes());
        b[4..6].copy_from_slice(&u16::try_from((payload + 64) / 8).unwrap().to_le_bytes());
        b[6..8].copy_from_slice(&1u16.to_le_bytes());
        b[8..16].copy_from_slice(&txid.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[24..28].copy_from_slice(&len.to_le_bytes());
        b[28..32].copy_from_slice(&offset.to_le_bytes());
        for (i, pfn) in pfns.iter().enumerate() {
            b[32 + 8 * i..40 + 8 * i].copy_from_slice(&pfn.to_le_bytes());
        }
        b[payload..].copy_from_slice(vstor);
        b
    }

    /// The observed INQUIRY: pfn 0x48ee, offset 0xe00, length 0x24, id 0xc1.
    fn observed_inquiry() -> Vec<u8> {
        gpa_direct(
            0xc1,
            0x24,
            0xe00,
            &[0x48ee],
            &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
        )
    }

    #[derive(Default)]
    struct Mem {
        writes: Vec<(u64, Vec<u8>)>,
        fail_after: Option<usize>,
    }

    impl GuestWrite for Mem {
        fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
            if self.fail_after.is_some_and(|n| self.writes.len() >= n) {
                return false;
            }
            self.writes.push((gpa, data.to_vec()));
            true
        }
    }

    fn completion_bytes(srb_status: u8, dtl: u32) -> Vec<u8> {
        let mut e = vec![0u8; 64];
        e[0] = 1;
        e[12] = 0x34;
        e[14] = srb_status;
        e[24..28].copy_from_slice(&dtl.to_le_bytes());
        e
    }

    #[test]
    fn inquiry_gets_the_absent_target_bytes_and_the_section_10_7_a_completion() {
        let mut mem = Mem::default();
        let reply = answer_srb(&observed_inquiry(), &mut mem).unwrap();
        assert_eq!(reply.packet_type, 11);
        assert_eq!(reply.flags, 0);
        assert_eq!(reply.transaction_id, 0xc1);
        // 01 00 00 00 at 0; 34 00 at 12; 01 at 14; 00 at 15; 24 00 00 00 at 24.
        assert_eq!(reply.payload, completion_bytes(1, 36));
        assert_eq!(&reply.payload[12..16], &[0x34, 0, 1, 0]);
        assert_eq!(&reply.payload[24..28], &[0x24, 0, 0, 0]);
        let mut data = vec![0u8; 36];
        data[0] = 0x7f;
        data[4] = 0x1f;
        assert_eq!(mem.writes, vec![(0x48e_e000 + 0xe00, data)]);
    }

    #[test]
    fn the_data_is_written_before_the_completion_is_returned() {
        // A failing writer yields no completion at all (never an INQUIRY completion with no data).
        let mut mem = Mem {
            fail_after: Some(0),
            ..Mem::default()
        };
        assert!(answer_srb(&observed_inquiry(), &mut mem).is_none());
        assert!(mem.writes.is_empty());
    }

    #[test]
    fn a_non_inquiry_command_is_no_such_lun_and_writes_nothing() {
        // TEST UNIT READY (type 6, no data), READ CAPACITY(10) with data, MODE SENSE(6), and an empty CDB.
        let mut mem = Mem::default();
        let mut tur = vec![0u8; 16];
        tur[0..2].copy_from_slice(&6u16.to_le_bytes());
        tur[2..4].copy_from_slice(&2u16.to_le_bytes());
        tur[4..6].copy_from_slice(&10u16.to_le_bytes());
        tur[8..16].copy_from_slice(&0x77u64.to_le_bytes());
        tur.extend(srb(&[0; 6], 2));
        let reply = answer_srb(&tur, &mut mem).unwrap();
        assert_eq!(reply.transaction_id, 0x77);
        assert_eq!(reply.packet_type, 11);
        assert_eq!(reply.payload, completion_bytes(0x20, 0));
        assert_eq!(reply.payload[14], 0x20);
        assert_eq!(reply.payload[15], 0);
        assert_eq!(&reply.payload[24..28], &[0, 0, 0, 0]);
        for cdb in [
            &[0x25u8, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &[0x1a, 0, 0x3f, 0, 0x40, 0][..],
            &[][..],
        ] {
            let packet = gpa_direct(9, 8, 0, &[0x100], &srb(cdb, 1));
            let reply = answer_srb(&packet, &mut mem).unwrap();
            assert_eq!(reply.payload, completion_bytes(0x20, 0));
            assert_eq!(reply.transaction_id, 9);
        }
        assert!(mem.writes.is_empty());
    }

    #[test]
    fn a_command_that_returns_no_data_is_answered_even_if_its_range_is_malformed() {
        // TEST UNIT READY and READ CAPACITY with a data range the INQUIRY path would refuse in every way; the answer
        // touches no guest page, so the range is not looked at. (Before: all of these got no reply and the guest hung.)
        let tur = srb(&[0; 6], 2);
        let cap = srb(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1);
        for vstor in [&tur, &cap] {
            for (count, len, offset, pfns) in [
                (0u32, 8u32, 0u32, vec![0x100u64]),
                (2, 8, 0, vec![0x100]),
                (1, 8, 4096, vec![0x100]),
                (1, 0xffff_ffff, 0, vec![0x100]),
                (1, 0x10000, 0, vec![0x100]), // array too short for 16 pages
                (1, 8, 0, vec![u64::MAX]),
            ] {
                let mut p = gpa_direct(0x31, len, offset, &pfns, vstor);
                p[20..24].copy_from_slice(&count.to_le_bytes());
                let mut mem = Mem::default();
                let reply = answer_srb(&p, &mut mem)
                    .unwrap_or_else(|| panic!("count {count} len {len:#x} offset {offset}"));
                assert_eq!(reply.payload, completion_bytes(0x20, 0));
                assert_eq!(reply.transaction_id, 0x31);
                assert!(mem.writes.is_empty());
            }
        }
        // The same ranges for an INQUIRY are still refused: that command would write through them.
        let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        for (count, len, offset) in [(0u32, 0x24u32, 0u32), (2, 0x24, 0), (1, 0x24, 4096)] {
            let mut p = gpa_direct(0x31, len, offset, &[0x100], &inq);
            p[20..24].copy_from_slice(&count.to_le_bytes());
            assert!(answer_srb(&p, &mut Mem::default()).is_none());
        }
        // A packet that is not operation 3, or of another type, is still not trusted whatever its opcode.
        let mut p = gpa_direct(1, 8, 0, &[0x100], &tur);
        p[0..2].copy_from_slice(&7u16.to_le_bytes());
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
    }

    #[test]
    fn an_unbacked_second_page_leaves_the_first_pages_bytes_and_returns_no_completion() {
        // The documented partial write: the data of page 1 is in the guest's buffer, the command is never completed.
        let p = gpa_direct(
            1,
            36,
            0xff0,
            &[0x10, 0x20],
            &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
        );
        let mut mem = Mem {
            fail_after: Some(1),
            ..Mem::default()
        };
        assert!(answer_srb(&p, &mut mem).is_none());
        assert_eq!(mem.writes.len(), 1);
        assert_eq!(mem.writes[0].0, 0x1_0ff0);
    }

    #[test]
    fn report_luns_is_an_empty_list_of_eight_zero_bytes() {
        let mut cdb = [0u8; 12];
        cdb[0] = 0xa0;
        cdb[6..10].copy_from_slice(&4096u32.to_be_bytes());
        let packet = gpa_direct(5, 4096, 0, &[0x2000], &srb(&cdb, 1));
        let mut mem = Mem::default();
        let reply = answer_srb(&packet, &mut mem).unwrap();
        assert_eq!(reply.payload, completion_bytes(1, 8));
        assert_eq!(reply.payload[24], 8);
        assert_eq!(mem.writes, vec![(0x200_0000, vec![0u8; 8])]);
    }

    #[test]
    fn a_transfer_across_pages_is_split_per_page() {
        let packet = gpa_direct(
            2,
            36,
            0xff0,
            &[0x10, 0x20],
            &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
        );
        let mut mem = Mem::default();
        let reply = answer_srb(&packet, &mut mem).unwrap();
        assert_eq!(reply.payload, completion_bytes(1, 36));
        assert_eq!(mem.writes.len(), 2);
        assert_eq!((mem.writes[0].0, mem.writes[0].1.len()), (0x1_0ff0, 16));
        assert_eq!((mem.writes[1].0, mem.writes[1].1.len()), (0x20_000, 20));
        let all: Vec<u8> = mem.writes.iter().flat_map(|w| w.1.clone()).collect();
        assert_eq!(all[0], 0x7f);
        assert_eq!(all[4], 0x1f);
        assert_eq!(all.iter().filter(|b| **b != 0).count(), 2);
    }

    #[test]
    fn a_short_buffer_gets_a_short_answer() {
        let packet = gpa_direct(2, 5, 0, &[0x10], &srb(&[0x12, 0, 0, 0, 5, 0], 1));
        let mut mem = Mem::default();
        let reply = answer_srb(&packet, &mut mem).unwrap();
        assert_eq!(reply.payload, completion_bytes(1, 5));
        assert_eq!(mem.writes, vec![(0x10_000, vec![0x7f, 0, 0, 0, 0x1f])]);
    }

    #[test]
    fn an_inquiry_with_no_buffer_is_not_answered_with_zero_bytes() {
        // Zero data would make a phantom disk (section 10.3 fact 3).
        let mut p = vec![0u8; 16];
        p[0..2].copy_from_slice(&6u16.to_le_bytes());
        p[2..4].copy_from_slice(&2u16.to_le_bytes());
        p.extend(srb(&[0x12, 0, 0, 0, 0x24, 0], 1));
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
        let zero_len = gpa_direct(1, 0, 0, &[], &srb(&[0x12, 0, 0, 0, 0x24, 0], 1));
        assert!(answer_srb(&zero_len, &mut Mem::default()).is_none());
    }

    #[test]
    fn malformed_ranges_are_refused_without_a_write() {
        let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        let good = gpa_direct(1, 0x24, 0, &[0x10], &inq);
        assert!(answer_srb(&good, &mut Mem::default()).is_some());
        for count in [0u32, 2, 0xffff_ffff] {
            let mut p = good.clone();
            p[20..24].copy_from_slice(&count.to_le_bytes());
            assert!(
                answer_srb(&p, &mut Mem::default()).is_none(),
                "count {count}"
            );
        }
        // offset of a page or more
        for offset in [4096u32, 0xffff_ffff] {
            let p = gpa_direct(1, 0x24, offset, &[0x10], &inq);
            assert!(
                answer_srb(&p, &mut Mem::default()).is_none(),
                "offset {offset}"
            );
        }
        // frame-number array shorter than the pages the range spans (data offset too small)
        let p = gpa_direct(1, 0x24, 0xff0, &[0x10], &inq);
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
        // truncated packets, at every length
        for cut in 0..good.len() {
            let _ = answer_srb(&good[..cut], &mut Mem::default());
            assert!(
                answer_srb(&good[..cut], &mut Mem::default()).is_none(),
                "cut {cut}"
            );
        }
        // data offset beyond the packet
        let mut p = good.clone();
        p[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
        // not operation 3, and wrong packet types
        let mut p = good.clone();
        let at = usize::from(u16::from_le_bytes([p[2], p[3]])) * 8;
        p[at] = 10;
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
        for ty in [0u16, 7, 11, 0xffff] {
            let mut p = good.clone();
            p[0..2].copy_from_slice(&ty.to_le_bytes());
            assert!(answer_srb(&p, &mut Mem::default()).is_none(), "type {ty}");
        }
    }

    #[test]
    fn huge_byte_counts_are_refused() {
        let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        for len in [MAX_DMA_BYTES + 1, 0x7fff_ffff, 0xffff_ffff] {
            // Even with a frame array that would fit the arithmetic in 32 bits.
            let p = gpa_direct(1, len, 0xfff, &[0x10], &inq);
            assert!(answer_srb(&p, &mut Mem::default()).is_none(), "len {len}");
        }
        // The cap itself is allowed when the array is complete (offset 0: 16 pages).
        let pfns: Vec<u64> = (0..16).map(|i| 0x100 + i).collect();
        let p = gpa_direct(1, MAX_DMA_BYTES, 0, &pfns, &inq);
        let mut mem = Mem::default();
        assert!(answer_srb(&p, &mut mem).is_some());
        assert_eq!(mem.writes.len(), 1);
        // One page of array for a 16-page range is refused.
        let p = gpa_direct(1, MAX_DMA_BYTES, 0, &[0x100], &inq);
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
    }

    #[test]
    fn frame_number_arithmetic_that_overflows_is_refused_before_any_write() {
        let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        // pfn * 4096 overflows
        for pfn in [u64::MAX, 1u64 << 52, (u64::MAX >> 12) + 1] {
            let p = gpa_direct(1, 0x24, 0, &[pfn], &inq);
            let mut mem = Mem::default();
            assert!(answer_srb(&p, &mut mem).is_none(), "pfn {pfn:#x}");
            assert!(mem.writes.is_empty());
        }
        // The last frame that fits plus an in-page offset overflows nowhere; the highest page is still addressed.
        let top = u64::MAX >> 12;
        let p = gpa_direct(1, 0x24, 0xe00, &[top], &inq);
        let mut mem = Mem::default();
        assert!(answer_srb(&p, &mut mem).is_some());
        assert_eq!(mem.writes[0].0, (top << 12) + 0xe00);
        // The first page is fine and the second overflows: nothing at all is written.
        let p = gpa_direct(1, 36, 0xff0, &[0x10, u64::MAX], &inq);
        let mut mem = Mem::default();
        assert!(answer_srb(&p, &mut mem).is_none());
        assert!(mem.writes.is_empty());
        // The second write fails: no completion.
        let p = gpa_direct(1, 36, 0xff0, &[0x10, 0x20], &inq);
        let mut mem = Mem {
            fail_after: Some(1),
            ..Mem::default()
        };
        assert!(answer_srb(&p, &mut mem).is_none());
    }

    #[test]
    fn answer_srb_never_panics_on_garbage() {
        let mut seed = 0x1234_5678_9abc_def1_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = observed_inquiry();
        for _ in 0..5000 {
            let mut b = base.clone();
            for _ in 0..=(next() % 6) {
                let i = usize::try_from(next()).unwrap() % b.len();
                b[i] = next().to_le_bytes()[0];
            }
            let cut = usize::try_from(next()).unwrap() % (b.len() + 1);
            b.truncate(cut.max(1));
            if let Some(r) = answer_srb(&b, &mut |_gpa: u64, _d: &[u8]| true) {
                assert_eq!(r.payload.len(), 64);
                assert_eq!(r.payload[0], 1);
            }
        }
    }

    #[test]
    fn the_responder_routes_execute_srb_through_answer_srb_when_it_has_a_writer() {
        let log = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
        let sink = Arc::clone(&log);
        let mut r =
            StorvscResponder::new().with_guest_write(Box::new(move |gpa: u64, data: &[u8]| {
                sink.lock().unwrap().push((gpa, data.to_vec()));
                true
            }));
        let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
        let replies = r.on_packet(&packet);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].payload, completion_bytes(1, 36));
        assert_eq!(log.lock().unwrap().len(), 1);
        // An inband EXECUTE_SRB (no data) is answered too.
        let replies = r.on_packet(&packet_with(6, 3, &srb(&[0; 6], 2)));
        assert_eq!(replies[0].payload, completion_bytes(0x20, 0));
        // The handshake still works.
        assert_eq!(r.on_packet(&packet_with(6, 4, &vstor(7, 0))).len(), 1);
        let s = r.stats();
        assert_eq!((s.answered_srb, s.dropped_srb, s.begin_init), (2, 0, 1));
        assert_eq!(s.replies() + s.dropped(), s.packets);
    }

    fn packet_with(kind: u16, txid: u64, payload: &[u8]) -> Packet {
        packet(kind, txid, payload)
    }

    #[test]
    fn without_a_writer_a_gpa_direct_packet_is_still_dropped() {
        let mut r = StorvscResponder::new();
        let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
        assert!(r.on_packet(&packet).is_empty());
        assert_eq!(r.stats().dropped_kind, 1);
    }

    #[test]
    fn the_absent_target_responder_writes_through_the_probe_memory() {
        use hvworker_vmbus::{PageMemory, SparseMemory};
        use std::collections::BTreeMap;
        let mut ram = SparseMemory::new();
        ram.map_page(0x48ee);
        let gpadls: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
        let mut r = StorvscResponder::new().with_absent_target();
        let replies = {
            let mut access = ProbeMemory::new(&mut ram, &gpadls);
            r.on_packet_with_memory(&packet, &mut access)
        };
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].payload, completion_bytes(1, 36));
        let data = ram.read(0x48e_e000 + 0xe00, 36).unwrap();
        assert_eq!((data[0], data[4]), (0x7f, 0x1f));
        assert_eq!(data.iter().filter(|b| **b != 0).count(), 2);
        // An unbacked page: no completion.
        let packet = Packet::from_bytes(
            0,
            gpa_direct(2, 36, 0, &[0x9999], &srb(&[0x12, 0, 0, 0, 0x24, 0], 1)),
        )
        .unwrap();
        let mut access = ProbeMemory::new(&mut ram, &gpadls);
        assert!(r.on_packet_with_memory(&packet, &mut access).is_empty());
        assert_eq!((r.stats().answered_srb, r.stats().dropped_srb), (1, 1));
        // The default responder ignores the memory and drops the packet as in stage 1.
        let mut d = StorvscResponder::new();
        let mut access = ProbeMemory::new(&mut ram, &gpadls);
        assert!(d.on_packet_with_memory(&packet, &mut access).is_empty());
        assert_eq!(d.stats().dropped_kind, 1);
    }
}
