//! The host side of the synthetic SCSI device: [`StorVsp`], a [`ProbeResponder`] for the SCSI class. By default it
//! answers only the `hv_storvsc` initialization handshake. It can also answer `EXECUTE_SRB`, as an absent target
//! ([`StorVsp::with_absent_target`]) or from a **read-only** disk ([`disk`], [`StorVsp::with_linux_disk`] or
//! [`StorVsp::with_read_only_disk`]). The stages named below are those of `docs/vmbus-storage-plan.md`.
//!
//! The Linux handshake's wire facts are from `docs/storvsc-from-kernel-image.md` (read from the WSL2 kernel image;
//! nothing here was checked against a real Hyper-V host):
//!
//! - a request is a type-6 packet with a 64-byte `vstor_packet` payload and transaction id -3 (section 2 to 4);
//! - the guest accepts a reply when its payload is at least 64 bytes, its operation is 1 and its status is 0; it
//!   inspects neither the descriptor type nor the flags (section 5);
//! - the reply to `QUERY_PROPERTIES` carries `max_channel_cnt` (offset 16), `flags` (offset 20) and
//!   `max_transfer_bytes` (offset 24) (section 3 and 6).
//!
//! # Chosen values (not observed on a real host)
//!
//! A handshake reply's descriptor is type 6, flags 0 ([`Reply::inband`]), the transaction id echoed.
//! `QUERY_PROPERTIES` answers `max_channel_cnt` 0 and `flags` 0 (no sub-channels, so the guest skips `CREATE_SUB_CHANNELS`) and
//! `max_transfer_bytes` [`MAX_TRANSFER_BYTES`] = 0x10000, a value **chosen here**; the note requires only that it is not
//! zero. The first protocol version the guest offers is accepted whatever it is, and the reply carries nothing but
//! operation 1 and status 0.
//!
//! # What is deliberately not answered
//!
//! Only a type-6 packet whose payload is exactly 64 bytes is looked at; anything else is counted and dropped. An
//! operation other than 7, 8, 9 and 10 gets **no reply**. **(Stage 1 / no writer only:** `EXECUTE_SRB`, 3, is in that
//! set only while the responder has no way to write guest memory, that is, without [`StorVsp::with_absent_target`],
//! [`StorVsp::with_guest_write`] or a disk it serves; with one, it is answered as the sections below say.
//! Stage 1 left it unanswered because the note gave the layout of the SRB completion but not the `srb_status` for a failure, and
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
//! type 11, flags 0 (inferred in section 10.2; a Linux guest accepted it for INQUIRY and REPORT LUNS,
//! `docs/vmbus-storage-plan.md`, "Storvsc stage 2 guest result"; no guest has been sent the `0x20` one there).
//! `srb_status` for a write that failed or a packet that cannot be parsed is **not invented**: the function returns
//! `None` and the guest waits (its command timer never expires, section 10.3), which is preferred to an INQUIRY completion with zero data (a phantom disk).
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
//! Wiring: [`StorVsp::with_absent_target`] makes `on_packet_with_memory` (the `hypervkit-vmbus` memory access added
//! during this work) route `EXECUTE_SRB` through `answer_srb` over `ProbeMemory::write_gpa`; [`StorVsp::with_guest_write`]
//! does the same with an arbitrary writer for `on_packet`. Without either, and with no disk, `EXECUTE_SRB` is dropped as
//! in stage 1, and the default responder (used by the real-guest test) is unchanged.
//!
//! # Profiles
//!
//! [`StorProfile::LinuxObserved`] (the default) is everything above, byte for byte. [`StorProfile::WindowsShaped`]
//! (select it with [`StorVsp::with_profile`]) follows `docs/ghidra-storvsc-findings.md`, which is **from a
//! decompile of the Windows guest driver; no Windows guest has run against it**:
//!
//! - the initial packet size is 48 (M1): `BEGIN_INITIALIZATION` is accepted only at 48 bytes and resets the
//!   negotiation; every other handshake packet must have exactly the current packet size; the reply has the **same
//!   length as the request** (M3);
//! - `QUERY_PROTOCOL_VERSION` is answered with the offered version echoed at offset 12 (M2) when the host serves it,
//!   else with status `0xC0000059` ([`STATUS_REVISION_MISMATCH`], M4) so the guest tries its next offer. Served:
//!   `0x0602`, `0x0600` and `0x0501`, the three whose packet, SRB and sense sizes are 64, 52 and 20 (the layout this
//!   file already builds; `0x0600` only adds a flag the reply leaves clear and multi-channel is never offered).
//!   Refused: `0x0A00` (nothing is known to differ, but nothing is built for it), `0x0402` and `0x0200` (their 48,
//!   36 and 18 layout is not built), version 0 and anything else;
//! - after a served version the packet size is 64;
//! - `max_transfer_bytes` is validated at construction ([`StorVsp::with_max_transfer_bytes`], 1 to
//!   [`MAX_TRANSFER_BYTES_LIMIT`]; the guest fast-fails otherwise);
//! - [`answer_srb_for`] never completes more than the `data_transfer_length` the request asked for;
//! - [`check_condition_completion`] builds the CHECK CONDITION completion the guest accepts (`srb_status` 0x84,
//!   `scsi_status` 2, fixed-format sense 0x70 of 18 bytes). It is a builder: no command in this file produces it.
//!
//! [`enumerate_bus_packet`] builds the unsolicited `ENUMERATE_BUS` packet for adding a disk after boot. It is a
//! builder only and is not wired to anything. It stays an in-band type-6 packet: a host-initiated packet is never a
//! completion, and the guest queues it to its packet callback.
//!
//! Three further rules of [`StorProfile::WindowsShaped`] come from `docs/ghidra-vmbkmcl-findings.md` (also a decompile;
//! no Windows guest has run): a reply to a synchronous guest request is a **completion** (type `0xb`, flags 0, the
//! request's transaction id), because the guest library completes a pending request only with a type `0xb` packet and
//! sends any type 6 packet to its unsolicited-packet callback (F8, F9, V1); a reply is sent **only** when the request
//! carried the completion-requested flag (bit 0) and a non-zero transaction id, because a completion for an id that
//! is not pending is a protocol fault in the guest (F10, V3), and a request without them is counted in
//! [`StorVspStats::dropped_no_completion`] and changes no state; and a reply whose payload (padded to 8) is above the
//! channel's maximum packet size, [`MAX_PACKET_LEN`] (0x40, F15), is refused and counted in
//! [`StorVspStats::refused_oversize`] (V11). [`StorProfile::LinuxObserved`] keeps type 6, flags 0 and
//! no gate, byte for byte.
//!
//! # A read-only disk
//!
//! [`StorVsp::with_linux_disk`] serves the disk to a Linux guest under [`StorProfile::LinuxObserved`]. In one partition
//! run a Linux guest attached it and read its partition table, and did not mount a file system
//! (`docs/linux-disk-real-run-2026-12-23.md`). The rest of this section is the Windows case.
//!
//! [`StorVsp::with_read_only_disk`] gives a Windows-shaped responder a [`disk::ReadOnlyDisk`] over a
//! `BlockBackend`, and `EXECUTE_SRB` is then answered by [`disk`] (the boot SCSI sequence of
//! `docs/ghidra-scsi-boot-findings.md`, the per-command table of `docs/ghidra-disk-identity-findings.md` section 8;
//! decompile only, no Windows guest has run) instead of as an absent target. It needs the guest memory the probe hands
//! to `on_packet_with_memory` or a [`GuestWrite`]. Under [`StorProfile::LinuxObserved`] the disk is ignored and every
//! byte is as without it.
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`StorVspStats`] of saturating `u64` counters and nothing the guest chooses grows
//! it. At most one reply is returned per packet. No input panics.

#![allow(clippy::doc_markdown)] // register and protocol names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

use std::any::Any;
use std::fmt;
use std::sync::{Arc, Mutex};

use hypervkit_storvsc_protocol::{
    INITIAL_PACKET_LEN, MAX_PACKET_LEN, MAX_TRANSFER_BYTES_LIMIT, SCSI_CLASS, SRB_INVALID_LUN,
    SRB_SUCCESS, STATUS_REVISION_MISMATCH, VSTOR_PACKET_LEN, check_condition_completion,
    completion, enumerate_bus_payload, op,
};
use hypervkit_vmbus::plugin::{PluginOffer, VmbusPlugin, Waker};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::{Packet, PacketKind};

pub mod disk;
use disk::DiskStats;

use hypervkit_vmbus::probe_spec::{ProbeResponderFactory, ProbeSpec};

/// The `max_transfer_bytes` of the `QUERY_PROPERTIES` reply. **Chosen**, not observed: the note requires nonzero; the
/// guest derives `sg_tablesize` 17 and `max_sectors` 128 from it.
pub const MAX_TRANSFER_BYTES: u32 = 0x1_0000;

/// Which guest the responder is shaped for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StorProfile {
    /// What the Linux `hv_storvsc` driver was seen to accept; the original behaviour, unchanged.
    #[default]
    LinuxObserved,
    /// What the decompile of the Windows `storvsc.sys` requires (`docs/ghidra-storvsc-findings.md`); unverified on a
    /// running Windows guest.
    WindowsShaped,
}

/// Versions [`StorProfile::WindowsShaped`] accepts: the ones with the 64-byte packet layout built here.
pub const WINDOWS_SERVED_VERSIONS: [u16; 3] = [0x0602, 0x0600, 0x0501];

/// A configuration the guest would reject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorvscConfigError {
    /// `max_transfer_bytes` outside `1..=`[`MAX_TRANSFER_BYTES_LIMIT`].
    MaxTransferBytes(u32),
}

impl fmt::Display for StorvscConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxTransferBytes(v) => write!(
                f,
                "max_transfer_bytes {v:#x} is outside 1..={MAX_TRANSFER_BYTES_LIMIT:#x}"
            ),
        }
    }
}

impl std::error::Error for StorvscConfigError {}

/// Largest transfer `answer_srb` will map (the advertised [`MAX_TRANSFER_BYTES`]); a larger `range.len` is refused.
pub const MAX_DMA_BYTES: u32 = MAX_TRANSFER_BYTES;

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

/// `true` when the `EXECUTE_SRB` in `packet` (the whole packet from the descriptor on) carries an address the Windows
/// driver never sends (`VscStartIO` rejects it locally): `path_id` 8 or more, `target_id` 2 or more, or `lun` `0xFF`.
/// `false` for a packet too short to say.
fn unexpected_srb_address(packet: &[u8]) -> bool {
    let Some(start) = le16(packet, 2).map(|w| usize::from(w) * 8) else {
        return false;
    };
    let Some(vstor) = start
        .checked_add(VSTOR_PACKET_LEN)
        .and_then(|end| packet.get(start..end))
    else {
        return false;
    };
    vstor[17] >= 8 || vstor[18] >= 2 || vstor[19] == 0xff
}

/// [`check_condition_completion`] as a reply to transaction `transaction_id` (descriptor type 11, flags 0, as
/// [`answer_srb`]).
#[must_use]
pub fn check_condition_reply(transaction_id: u64, sense_key: u8, asc: u8, ascq: u8) -> Reply {
    Reply {
        packet_type: PacketKind::Completion.raw(),
        flags: 0,
        transaction_id,
        payload: check_condition_completion(sense_key, asc, ascq),
    }
}

/// The unsolicited `ENUMERATE_BUS` packet that makes a Windows guest rescan (add a disk after boot): a 64-byte
/// `vstor_packet`, operation 0xB, transaction id 0, flags 0, every other byte zero. Not wired to anything.
#[must_use]
pub fn enumerate_bus_packet() -> Reply {
    Reply::inband(0, enumerate_bus_payload())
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
    answer_srb_for(packet, memory, StorProfile::LinuxObserved)
}

/// [`answer_srb`] for a profile. Under [`StorProfile::WindowsShaped`] the data returned is also capped at the
/// request's own `data_transfer_length` (offset 24; the guest fast-fails on a larger completion), so a request that
/// asks for 0 bytes gets `None` from an INQUIRY or REPORT LUNS.
pub fn answer_srb_for(
    packet: &[u8],
    memory: &mut dyn GuestWrite,
    profile: StorProfile,
) -> Option<Reply> {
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
    let mut n = u64::try_from(data.len()).ok()?.min(range_len);
    if profile == StorProfile::WindowsShaped {
        n = n.min(u64::from(le32(vstor, 24)?));
    }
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
pub struct StorVspStats {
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
    /// `QUERY_PROTOCOL_VERSION` answered with a refusal ([`StorProfile::WindowsShaped`] only); also in `query_version`.
    pub refused_version: u64,
    /// The version the guest offered most recently (`major_minor`), 0 if none.
    pub last_version_offered: u16,
    /// Requests that got no reply because they lacked the completion-requested flag or carried transaction id 0
    /// ([`StorProfile::WindowsShaped`] only). Counted in [`StorVspStats::dropped`]; they change no state.
    pub dropped_no_completion: u64,
    /// Replies refused for a payload above [`StorVsp::max_packet_len`] ([`StorProfile::WindowsShaped`]
    /// only). The reply was already counted in the outcome counter of its operation (`begin_init`, ...), so this
    /// counter is **not** part of [`StorVspStats::dropped`] and the sum `replies() + dropped()` exceeds the packet count
    /// by it.
    pub refused_oversize: u64,
    /// `EXECUTE_SRB` requests whose address (`path_id` byte 17, `target_id` 18, `lun` 19) the Windows driver never sends:
    /// `path_id` 8 or more, `target_id` 2 or more, or `lun` `0xFF` (`docs/netvsc-validator-ghidra-2026-12-20.md`
    /// section 7, item 4; from decompile, no Windows guest run). Informational: the request is still answered or
    /// dropped and counted as before, so this counter is **not** part of [`StorVspStats::replies`] or
    /// [`StorVspStats::dropped`]. Counted under either profile. See [`StorVspStats::unexpected_address_block`].
    pub unexpected_address: u64,
}

impl StorVspStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.begin_init
            .saturating_add(self.query_version)
            .saturating_add(self.query_properties)
            .saturating_add(self.end_init)
            .saturating_add(self.answered_srb)
    }

    /// A report block for [`StorVspStats::unexpected_address`], `None` while it is zero (so a report that prints it only
    /// when present is unchanged for every run that saw none). The block is delimited by its own first and last line.
    #[must_use]
    pub fn unexpected_address_block(&self) -> Option<String> {
        (self.unexpected_address != 0).then(|| {
            format!(
                "--- storvsc unexpected addresses ---\nexecute_srb requests with path_id >= 8, target_id >= 2 or lun 0xFF: {}\n--- end storvsc unexpected addresses ---\n",
                self.unexpected_address
            )
        })
    }

    /// Packets dropped for any reason.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped_kind
            .saturating_add(self.dropped_length)
            .saturating_add(self.dropped_srb)
            .saturating_add(self.dropped_other_operation)
            .saturating_add(self.dropped_no_completion)
    }
}

/// The host's storvsc responder. By default it answers only the initialization handshake; configured as an absent target
/// or with a read-only disk it also answers `EXECUTE_SRB`. See the module notes.
pub struct StorVsp {
    stats: StorVspStats,
    shared: Option<Arc<Mutex<StorVspStats>>>,
    guest_write: Option<Box<dyn GuestWrite + Send>>,
    /// Stage 2: answer `EXECUTE_SRB` using the memory the probe hands to `on_packet_with_memory`.
    absent_target: bool,
    profile: StorProfile,
    /// The `max_transfer_bytes` of the `QUERY_PROPERTIES` reply.
    max_transfer_bytes: u32,
    /// Windows profile: the negotiated packet size (48 until a version is served).
    packet_len: usize,
    /// Windows profile: the version served, 0 if none.
    negotiated_version: u16,
    /// Windows profile: the largest reply payload (padded to 8) that is sent.
    max_packet_len: usize,
    /// The disk `EXECUTE_SRB` is answered from, if any: under the Windows profile, or with `linux_disk`.
    disk: Option<disk::ReadOnlyDisk>,
    /// Serve `disk` under the Linux profile too ([`StorVsp::with_linux_disk`]).
    linux_disk: bool,
}

/// [`GuestWrite`] over the probe's bounded memory access.
struct ProbeWrite<'a, 'b>(&'a mut ProbeMemory<'b>);

impl GuestWrite for ProbeWrite<'_, '_> {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        self.0.write_gpa(gpa, data).is_ok()
    }
}

impl fmt::Debug for StorVsp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorVsp")
            .field("stats", &self.stats)
            .field("guest_write", &self.guest_write.is_some())
            .field("absent_target", &self.absent_target)
            .finish_non_exhaustive()
    }
}

impl Default for StorVsp {
    fn default() -> Self {
        Self {
            stats: StorVspStats::default(),
            shared: None,
            guest_write: None,
            absent_target: false,
            profile: StorProfile::LinuxObserved,
            max_transfer_bytes: MAX_TRANSFER_BYTES,
            packet_len: INITIAL_PACKET_LEN,
            negotiated_version: 0,
            max_packet_len: MAX_PACKET_LEN,
            disk: None,
            linux_disk: false,
        }
    }
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

impl StorVsp {
    /// A responder with fresh counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder that copies its counters to `shared` after every packet.
    #[must_use]
    pub fn with_shared_stats(shared: Arc<Mutex<StorVspStats>>) -> Self {
        Self {
            shared: Some(shared),
            ..Self::default()
        }
    }

    /// Selects the guest the replies are shaped for (default [`StorProfile::LinuxObserved`]).
    #[must_use]
    pub fn with_profile(mut self, profile: StorProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Sets the `max_transfer_bytes` of the `QUERY_PROPERTIES` reply.
    ///
    /// # Errors
    ///
    /// [`StorvscConfigError::MaxTransferBytes`] when `value` is 0 or above [`MAX_TRANSFER_BYTES_LIMIT`]; the Windows
    /// guest fast-fails on either, and the Linux note requires non-zero. Checked for both profiles.
    pub fn with_max_transfer_bytes(mut self, value: u32) -> Result<Self, StorvscConfigError> {
        if value == 0 || value > MAX_TRANSFER_BYTES_LIMIT {
            return Err(StorvscConfigError::MaxTransferBytes(value));
        }
        self.max_transfer_bytes = value;
        Ok(self)
    }

    /// Lowers the largest reply payload a [`StorProfile::WindowsShaped`] responder sends (default [`MAX_PACKET_LEN`]);
    /// a larger value is clamped to it. For tests of the size guard.
    #[must_use]
    pub fn with_max_packet_len(mut self, len: usize) -> Self {
        self.max_packet_len = len.min(MAX_PACKET_LEN);
        self
    }

    /// The largest reply payload sent under [`StorProfile::WindowsShaped`].
    #[must_use]
    pub fn max_packet_len(&self) -> usize {
        self.max_packet_len
    }

    /// The profile.
    #[must_use]
    pub fn profile(&self) -> StorProfile {
        self.profile
    }

    /// Windows profile: the version served so far (0 if none).
    #[must_use]
    pub fn negotiated_version(&self) -> u16 {
        self.negotiated_version
    }

    /// Windows profile: the packet size expected of the guest now (48, then 64 after a served version).
    #[must_use]
    pub fn packet_len(&self) -> usize {
        self.packet_len
    }

    /// A factory of responders of `profile`, publishing their counters to `shared`.
    #[must_use]
    pub fn factory_with_profile(
        profile: StorProfile,
        shared: Arc<Mutex<StorVspStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(Self::with_shared_stats(Arc::clone(&shared)).with_profile(profile))
        })
    }

    /// Stage 2: answers `EXECUTE_SRB` as an absent target, writing the INQUIRY and REPORT LUNS data through the guest
    /// memory the probe passes to [`ProbeResponder::on_packet_with_memory`].
    #[must_use]
    pub fn with_absent_target(mut self) -> Self {
        self.absent_target = true;
        self
    }

    /// A factory of stage 2 responders (see [`StorVsp::with_absent_target`]).
    #[must_use]
    pub fn absent_target_factory_with_shared_stats(
        shared: Arc<Mutex<StorVspStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(Self::with_shared_stats(Arc::clone(&shared)).with_absent_target())
        })
    }

    /// Serves `disk` to a [`StorProfile::WindowsShaped`] guest (see the module notes); ignored under
    /// [`StorProfile::LinuxObserved`]. `EXECUTE_SRB` then needs guest memory: the probe's, through
    /// `on_packet_with_memory`, or [`StorVsp::with_guest_write`].
    #[must_use]
    pub fn with_read_only_disk(mut self, disk: disk::ReadOnlyDisk) -> Self {
        self.disk = Some(disk);
        self
    }

    /// The counters of the disk, if one was given.
    #[must_use]
    pub fn disk_stats(&self) -> Option<disk::DiskStats> {
        self.disk.as_ref().map(disk::ReadOnlyDisk::stats)
    }

    /// Serves `disk`, read-only, to a Linux guest: under [`StorProfile::LinuxObserved`] `EXECUTE_SRB` is answered by
    /// [`disk`] instead of as an absent target, and the handshake replies are unchanged. Other addresses keep the Linux
    /// absent-target answers. [`Self::with_read_only_disk`] alone still ignores the disk under that profile.
    #[must_use]
    pub fn with_linux_disk(mut self, disk: disk::ReadOnlyDisk) -> Self {
        self.disk = Some(disk);
        self.linux_disk = true;
        self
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
        let profile = self.profile;
        if self.refuses_without_completion(packet) {
            return None;
        }
        if unexpected_srb_address(&packet.bytes) {
            bump(&mut self.stats.unexpected_address);
        }
        let max_transfer = self.max_transfer_bytes;
        let disk = self
            .disk
            .as_mut()
            .filter(|_| profile == StorProfile::WindowsShaped || self.linux_disk);
        let reply = writer.and_then(|memory| match disk {
            Some(disk) => disk::answer_for(disk, &packet.bytes, memory, max_transfer, profile),
            None => answer_srb_for(&packet.bytes, memory, profile),
        });
        match &reply {
            Some(_) => bump(&mut self.stats.answered_srb),
            None => bump(&mut self.stats.dropped_srb),
        }
        reply
    }

    /// [`StorProfile::WindowsShaped`]: a request nobody waits for (no completion-requested flag, or transaction id 0)
    /// gets no reply and no state change; counts it and returns `true`.
    fn refuses_without_completion(&mut self, packet: &Packet) -> bool {
        if self.profile == StorProfile::WindowsShaped
            && (!packet.completion_requested() || packet.transaction_id == 0)
        {
            bump(&mut self.stats.dropped_no_completion);
            return true;
        }
        false
    }

    /// The reply as it goes out: a completion (type `0xb`, flags 0) under [`StorProfile::WindowsShaped`], and `None`
    /// (counted) when its payload is above the maximum packet size; unchanged under [`StorProfile::LinuxObserved`].
    fn finish(&mut self, reply: Option<Reply>) -> Vec<Reply> {
        let Some(mut reply) = reply else {
            return Vec::new();
        };
        if self.profile == StorProfile::WindowsShaped {
            if reply.payload.len().div_ceil(8).saturating_mul(8) > self.max_packet_len {
                bump(&mut self.stats.refused_oversize);
                return Vec::new();
            }
            if reply.packet_type == PacketKind::Inband.raw() {
                reply.packet_type = PacketKind::Completion.raw();
                reply.flags = 0;
            }
        }
        vec![reply]
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> StorVspStats {
        self.stats
    }

    /// A factory for [`ProbeSpec::with_responder`]; every `Vm` built from the config gets a fresh responder.
    #[must_use]
    pub fn factory() -> ProbeResponderFactory {
        ProbeResponderFactory::new(|| Box::new(Self::new()))
    }

    /// A factory whose responders all publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_shared_stats(shared: Arc<Mutex<StorVspStats>>) -> ProbeResponderFactory {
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
        let operation = le32(payload, 0);
        let expected = match self.profile {
            StorProfile::LinuxObserved => VSTOR_PACKET_LEN,
            StorProfile::WindowsShaped if operation == Some(op::BEGIN_INITIALIZATION) => {
                INITIAL_PACKET_LEN
            }
            StorProfile::WindowsShaped => self.packet_len,
        };
        if payload.len() != expected || declared != expected {
            bump(&mut self.stats.dropped_length);
            return None;
        }
        // `expected` is at least 48, so the operation and the version field are present.
        let operation = operation?;
        if matches!(
            operation,
            op::BEGIN_INITIALIZATION
                | op::END_INITIALIZATION
                | op::QUERY_PROTOCOL_VERSION
                | op::QUERY_PROPERTIES
        ) && self.refuses_without_completion(packet)
        {
            return None;
        }
        let mut reply = vec![0u8; expected];
        reply[0..4].copy_from_slice(&op::COMPLETE_IO.to_le_bytes());
        // flags (4..8) and status (8..12) stay 0.
        match operation {
            op::BEGIN_INITIALIZATION => {
                bump(&mut self.stats.begin_init);
                // A new initialization starts from the oldest layout again.
                self.packet_len = INITIAL_PACKET_LEN;
                self.negotiated_version = 0;
            }
            op::END_INITIALIZATION => bump(&mut self.stats.end_init),
            op::QUERY_PROTOCOL_VERSION => {
                bump(&mut self.stats.query_version);
                let offered = le16(payload, 12)?;
                self.stats.last_version_offered = offered;
                if self.profile == StorProfile::WindowsShaped {
                    if WINDOWS_SERVED_VERSIONS.contains(&offered) {
                        reply[12..14].copy_from_slice(&offered.to_le_bytes());
                        self.negotiated_version = offered;
                        self.packet_len = VSTOR_PACKET_LEN;
                    } else {
                        reply[8..12].copy_from_slice(&STATUS_REVISION_MISMATCH.to_le_bytes());
                        bump(&mut self.stats.refused_version);
                    }
                }
            }
            op::QUERY_PROPERTIES => {
                bump(&mut self.stats.query_properties);
                // max_channel_cnt (16) and flags (20) stay 0.
                reply[24..28].copy_from_slice(&self.max_transfer_bytes.to_le_bytes());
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

impl ProbeResponder for StorVsp {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let mut stored = self.guest_write.take();
        let reply = self.handle(
            packet,
            stored.as_mut().map(|w| w.as_mut() as &mut dyn GuestWrite),
        );
        self.guest_write = stored;
        let out = self.finish(reply);
        self.publish();
        out
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        if !self.absent_target && self.disk.is_none() {
            return self.on_packet(packet);
        }
        let reply = self.handle(packet, Some(&mut ProbeWrite(memory)));
        let out = self.finish(reply);
        self.publish();
        out
    }
}

/// A [`StorVsp`] that also publishes its disk's counters after every packet, so the report can show them: the
/// responder itself publishes only [`StorVspStats`].
pub struct DiskReporting {
    inner: StorVsp,
    disk: Arc<Mutex<DiskStats>>,
}

impl DiskReporting {
    /// `inner`, publishing its disk's counters into `disk`.
    #[must_use]
    pub fn new(inner: StorVsp, disk: Arc<Mutex<DiskStats>>) -> Self {
        Self { inner, disk }
    }

    fn publish(&self) {
        if let Some(stats) = self.inner.disk_stats() {
            if let Ok(mut guard) = self.disk.lock() {
                *guard = stats;
            }
        }
    }
}

impl ProbeResponder for DiskReporting {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let out = self.inner.on_packet(packet);
        self.publish();
        out
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let out = self.inner.on_packet_with_memory(packet, memory);
        self.publish();
        out
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        self.inner.on_poll(memory)
    }
}

/// A read-only disk as a [`VmbusPlugin`]: one SCSI channel, and the counters its responder publishes.
pub struct StorVspPlugin {
    instance: [u8; 16],
    name: &'static str,
    profile: StorProfile,
    disk: Option<disk::ReadOnlyDisk>,
    stats: Arc<Mutex<StorVspStats>>,
    disk_stats: Arc<Mutex<DiskStats>>,
}

impl StorVspPlugin {
    /// A device that serves `disk` on a channel of this instance and name.
    #[must_use]
    pub fn new(
        instance: [u8; 16],
        name: &'static str,
        profile: StorProfile,
        disk: disk::ReadOnlyDisk,
    ) -> Self {
        Self {
            instance,
            name,
            profile,
            disk: Some(disk),
            stats: Arc::default(),
            disk_stats: Arc::default(),
        }
    }

    /// The responder's counters and the disk's, as last published.
    #[must_use]
    pub fn counters(&self) -> (StorVspStats, DiskStats) {
        (
            self.stats.lock().map(|s| *s).unwrap_or_default(),
            self.disk_stats.lock().map(|s| *s).unwrap_or_default(),
        )
    }
}

impl VmbusPlugin for StorVspPlugin {
    fn offers(&mut self, _wake: Waker) -> Vec<PluginOffer> {
        let Some(disk) = self.disk.take() else {
            return Vec::new();
        };
        let responder = StorVsp::with_shared_stats(Arc::clone(&self.stats))
            .with_profile(self.profile)
            .with_read_only_disk(disk);
        vec![PluginOffer {
            class: SCSI_CLASS,
            instance: self.instance,
            name: self.name,
            responder: Box::new(DiskReporting::new(responder, Arc::clone(&self.disk_stats))),
        }]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests;
