//! The probe channel of stages S0 and N0 (`docs/vmbus-storage-plan.md`): a channel offered with any class and
//! instance GUID that accepts what the guest sets up, records what the guest writes, and says nothing unless a
//! [`ProbeResponder`] is installed.
//!
//! # What is decoded, and what is not
//!
//! Only the common packet descriptor is decoded: type u16, data offset u16 and length u16 (8-byte units), flags u16
//! (bit 0 completion requested) and transaction id u64, with the payload padded to 8 bytes
//! (`docs/vmbus-observed.md`, "Rings and packets", read from `vmbkmcl.sys`). The type values named by [`PacketKind`]
//! (6 inband, 7 transfer pages, 9 GPA direct, 0xb completion) come from the same page, whose names are marked
//! medium confidence. **No layout for the body of a transfer-page, GPA-direct or completion packet is confirmed**:
//! the `primarysource` catalogue holds no VMBus document (`docs/sources.md` S6), so those bodies are recorded raw
//! and never interpreted. Every other type value is [`PacketKind::Other`]. Nothing here acts on a packet's meaning.
//!
//! # Bounds
//!
//! The guest chooses everything it writes. At most [`MAX_PROBE_PACKETS`] packets and [`MAX_PROBE_BYTES`] bytes are
//! held undrained; a packet past either is counted in [`ProbeStats`] and not stored, though the ring is still
//! consumed and the responder still called. Non-packet events are held up to [`MAX_PROBE_EVENTS`]. One poll reads
//! at most [`MAX_PROBE_PACKETS_PER_POLL`] packets of at most [`MAX_PROBE_BYTES`] bytes each. The 256 GPADL and 256
//! channel caps of the host apply unchanged. All caps are the host's choice, not observed values.
//!
//! Guest memory a responder touches is bounded twice: per call ([`MAX_PROBE_MEMORY_BYTES`] per operation,
//! [`MAX_PROBE_MEMORY_OPS`] operations) and per poll ([`MAX_PROBE_POLL_MEMORY_BYTES`] bytes and
//! [`MAX_PROBE_POLL_MEMORY_OPS`] operations over all the packets of one poll, carried in a [`PollBudget`]). A poll stops
//! reading packets, leaving them in the guest's ring for the next poll, once the budget could not cover another call at
//! its per-call worst case ([`ProbeStats::budget_limited_polls`]). Every refused memory operation is counted
//! ([`ProbeStats::memory_failures`], by reason in [`ProbeStats::memory_failure_reasons`]).
//!
//! A reply the guest's receive ring has no room for is not lost: the probe keeps it (at most
//! [`MAX_REPLIES_PER_PACKET`] replies, of the one packet being answered), reads no further packet, and writes it at the
//! next poll that finds room ([`ProbeStats::replies_deferred`], [`ProbeStats::backpressure_polls`]). A reply that can
//! never be written (unreadable ring, larger than the ring) is dropped and counted in [`ProbeStats::replies_dropped`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::message::{Offer, Open};
use crate::ring::{Ring, WriteOutcome};
use hypervkit_mem::GuestMemory;

/// Most bytes of packets, replies and stall dumps held undrained.
pub const MAX_PROBE_BYTES: usize = 1 << 20;
/// Most packet records held undrained.
pub const MAX_PROBE_PACKETS: usize = 4096;
/// Most non-packet records (opens, closes, GPADLs, stalls, replies) held undrained.
pub const MAX_PROBE_EVENTS: usize = 1024;
/// Most packets one poll takes from a ring; the rest wait for the next poll.
pub const MAX_PROBE_PACKETS_PER_POLL: usize = 4096;
/// Most replies taken from the responder for one packet; the rest are counted as dropped.
pub const MAX_REPLIES_PER_PACKET: usize = 16;
/// Bytes of ring recorded when a ring cannot be read past.
pub const STALL_DUMP: usize = 64;
/// Most bytes one [`ProbeMemory`] read or write may move. The host's choice.
pub const MAX_PROBE_MEMORY_BYTES: usize = 64 * 1024;
/// Most [`ProbeMemory`] operations (reads and writes, failed ones included) one responder call may make. The host's
/// choice.
pub const MAX_PROBE_MEMORY_OPS: usize = 64;
/// Most bytes all the [`ProbeMemory`] operations of one poll may move, over every packet it reads. The host's choice.
pub const MAX_PROBE_POLL_MEMORY_BYTES: usize = 16 << 20;
/// Most [`ProbeMemory`] operations (failed ones included) one poll may make, over every packet it reads. The host's
/// choice.
pub const MAX_PROBE_POLL_MEMORY_OPS: usize = 1024;

/// A channel, by its relid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(pub u32);

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ch{}", self.0)
    }
}

/// The packet descriptor type. Values are from `docs/vmbus-observed.md`; see the module notes for confidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    /// 6.
    Inband,
    /// 7. Body layout unconfirmed.
    TransferPages,
    /// 9. Body layout unconfirmed.
    GpaDirect,
    /// 0xb. Body layout unconfirmed.
    Completion,
    /// Any other value, raw.
    Other(u16),
}

impl PacketKind {
    /// The kind of a raw descriptor type.
    #[must_use]
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            6 => Self::Inband,
            7 => Self::TransferPages,
            9 => Self::GpaDirect,
            0xb => Self::Completion,
            other => Self::Other(other),
        }
    }

    /// The raw descriptor type.
    #[must_use]
    pub fn raw(self) -> u16 {
        match self {
            Self::Inband => 6,
            Self::TransferPages => 7,
            Self::GpaDirect => 9,
            Self::Completion => 0xb,
            Self::Other(raw) => raw,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Inband => "inband",
            Self::TransferPages => "transfer-pages",
            Self::GpaDirect => "gpa-direct",
            Self::Completion => "completion",
            Self::Other(_) => "unknown",
        }
    }
}

/// One packet the guest wrote, verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Byte offset of the packet's first byte in the ring's data area.
    pub ring_offset: usize,
    /// Raw descriptor type.
    pub packet_type: u16,
    /// Data offset, in 8-byte units, as the guest wrote it.
    pub data_offset: u16,
    /// Length, in 8-byte units, as the guest wrote it (descriptor included, trailer not).
    pub length: u16,
    /// Flags (bit 0: completion requested).
    pub flags: u16,
    /// Transaction id.
    pub transaction_id: u64,
    /// The whole packet from the descriptor on, trailer excluded, padding included.
    pub bytes: Vec<u8>,
}

impl Packet {
    /// Decodes the descriptor of a packet as [`Ring::read`] returns it; `None` under 16 bytes.
    #[must_use]
    pub fn from_bytes(ring_offset: usize, bytes: Vec<u8>) -> Option<Self> {
        let h = bytes.get(..16)?;
        let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
        Some(Self {
            ring_offset,
            packet_type: u16_at(0),
            data_offset: u16_at(2),
            length: u16_at(4),
            flags: u16_at(6),
            transaction_id: u64::from_le_bytes(h[8..16].try_into().ok()?),
            bytes,
        })
    }

    /// The decoded type.
    #[must_use]
    pub fn kind(&self) -> PacketKind {
        PacketKind::from_raw(self.packet_type)
    }

    /// Whether bit 0 of the flags (completion requested) is set.
    #[must_use]
    pub fn completion_requested(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The bytes from the guest's data offset on, padding included; empty if the offset is past the packet.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let at = usize::from(self.data_offset) * 8;
        self.bytes.get(at..).unwrap_or(&[])
    }
}

/// A packet the host writes to the guest's receive ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Raw descriptor type.
    pub packet_type: u16,
    /// Flags.
    pub flags: u16,
    /// Transaction id.
    pub transaction_id: u64,
    /// Payload; padded to 8 bytes by the ring.
    pub payload: Vec<u8>,
}

impl Reply {
    /// An inband (type 6) reply.
    #[must_use]
    pub fn inband(transaction_id: u64, payload: Vec<u8>) -> Self {
        Self {
            packet_type: 6,
            flags: 0,
            transaction_id,
            payload,
        }
    }
}

/// Scripted behaviour for a probe channel. Without one the probe never writes to the guest.
pub trait ProbeResponder {
    /// Called once per packet the guest wrote, in ring order, including packets past the recording caps. The replies
    /// are written in order to the guest's receive ring; at most [`MAX_REPLIES_PER_PACKET`] are used.
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply>;

    /// As [`ProbeResponder::on_packet`], with bounded access to guest memory (for packets that point at guest pages,
    /// such as type 9 GPA-direct packets). The probe calls this one; the default ignores the access and calls
    /// [`ProbeResponder::on_packet`], so a responder that needs no memory implements only that.
    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let _ = memory;
        self.on_packet(packet)
    }

    /// Called once at the end of every poll of an open channel, after the guest's packets were read, whenever no
    /// reply is still waiting for ring room, so a responder can originate packets the guest did not ask for (a frame
    /// to receive, say). The replies are written as for a packet's, at most [`MAX_REPLIES_PER_PACKET`] are used, and
    /// the memory access shares the poll's [`PollBudget`]. The default does nothing.
    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let _ = memory;
        Vec::new()
    }
}

/// The page frame numbers of the GPADLs the guest has completed, as a responder may look them up.
pub trait GpadlLookup {
    /// The page frame numbers of a completed GPADL, `None` if the handle is unknown or incomplete.
    fn pfns(&self, gpadl: u32) -> Option<&[u64]>;
}

impl GpadlLookup for BTreeMap<u32, Vec<u64>> {
    fn pfns(&self, gpadl: u32) -> Option<&[u64]> {
        self.get(&gpadl).map(Vec::as_slice)
    }
}

/// Why a [`ProbeMemory`] operation did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    /// More than [`MAX_PROBE_MEMORY_BYTES`] in one operation.
    TooLarge,
    /// The range wraps past the top of the address space or past the end of a GPADL.
    OutOfRange,
    /// Part of the range is not backed (or the GPADL handle is unknown).
    Unbacked,
    /// [`MAX_PROBE_MEMORY_OPS`] operations were already made during this call.
    TooManyOps,
    /// The poll's [`PollBudget`] ([`MAX_PROBE_POLL_MEMORY_BYTES`] or [`MAX_PROBE_POLL_MEMORY_OPS`]) is spent.
    PollBudget,
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "too large",
            Self::OutOfRange => "out of range",
            Self::Unbacked => "not backed",
            Self::TooManyOps => "too many operations",
            Self::PollBudget => "poll budget spent",
        })
    }
}

impl std::error::Error for MemoryError {}

/// Refused [`ProbeMemory`] operations, by reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryFailures {
    /// [`MemoryError::TooLarge`].
    pub too_large: u64,
    /// [`MemoryError::OutOfRange`].
    pub out_of_range: u64,
    /// [`MemoryError::Unbacked`].
    pub unbacked: u64,
    /// [`MemoryError::TooManyOps`].
    pub too_many_ops: u64,
    /// [`MemoryError::PollBudget`].
    pub poll_budget: u64,
}

impl MemoryFailures {
    /// All refusals.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.too_large
            .saturating_add(self.out_of_range)
            .saturating_add(self.unbacked)
            .saturating_add(self.too_many_ops)
            .saturating_add(self.poll_budget)
    }

    fn count(&mut self, error: MemoryError) {
        let slot = match error {
            MemoryError::TooLarge => &mut self.too_large,
            MemoryError::OutOfRange => &mut self.out_of_range,
            MemoryError::Unbacked => &mut self.unbacked,
            MemoryError::TooManyOps => &mut self.too_many_ops,
            MemoryError::PollBudget => &mut self.poll_budget,
        };
        *slot = slot.saturating_add(1);
    }

    fn add(&mut self, other: &Self) {
        self.too_large = self.too_large.saturating_add(other.too_large);
        self.out_of_range = self.out_of_range.saturating_add(other.out_of_range);
        self.unbacked = self.unbacked.saturating_add(other.unbacked);
        self.too_many_ops = self.too_many_ops.saturating_add(other.too_many_ops);
        self.poll_budget = self.poll_budget.saturating_add(other.poll_budget);
    }
}

/// What one poll has spent of [`MAX_PROBE_POLL_MEMORY_BYTES`] and [`MAX_PROBE_POLL_MEMORY_OPS`], shared by every
/// [`ProbeMemory`] the poll hands out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollBudget {
    bytes: usize,
    ops: usize,
}

impl PollBudget {
    /// A fresh budget: nothing spent.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes charged so far (the sizes of the operations that were allowed).
    #[must_use]
    pub fn bytes_used(&self) -> usize {
        self.bytes
    }

    /// Operations charged so far, failed ones included.
    #[must_use]
    pub fn ops_used(&self) -> usize {
        self.ops
    }

    /// Whether a call at its per-call worst case ([`MAX_PROBE_MEMORY_OPS`] operations of [`MAX_PROBE_MEMORY_BYTES`])
    /// would still fit. The poll reads no further packet when this is false, so a packet it did read is never starved
    /// part way through.
    #[must_use]
    pub fn has_room_for_a_call(&self) -> bool {
        self.ops.saturating_add(MAX_PROBE_MEMORY_OPS) <= MAX_PROBE_POLL_MEMORY_OPS
            && self
                .bytes
                .saturating_add(MAX_PROBE_MEMORY_BYTES.saturating_mul(MAX_PROBE_MEMORY_OPS))
                <= MAX_PROBE_POLL_MEMORY_BYTES
    }
}

/// Bounded access to guest memory for a [`ProbeResponder`], valid for one call. Each operation moves at most
/// [`MAX_PROBE_MEMORY_BYTES`], the whole call makes at most [`MAX_PROBE_MEMORY_OPS`] operations, a range may not
/// wrap, and every failure is an error, never a panic. When built with [`ProbeMemory::with_budget`] the poll's
/// [`PollBudget`] is charged too. Every refused operation (early refusals of [`ProbeMemory::write_gpadl`] included)
/// costs one operation and is counted in `failed` and `failures`. The caller (the guest) chooses every address, so a
/// responder should prefer [`ProbeMemory::write_gpadl`] for writes: it cannot leave the pages the guest registered.
pub struct ProbeMemory<'a> {
    memory: &'a mut dyn GuestMemory,
    gpadls: &'a dyn GpadlLookup,
    budget: Option<&'a mut PollBudget>,
    ops: usize,
    /// Operations that failed, over this call.
    pub failed: usize,
    /// The same failures by reason.
    pub failures: MemoryFailures,
}

impl<'a> ProbeMemory<'a> {
    /// Access over `memory`, with `gpadls` for handle lookups, bounded per call only.
    pub fn new(memory: &'a mut dyn GuestMemory, gpadls: &'a dyn GpadlLookup) -> Self {
        Self {
            memory,
            gpadls,
            budget: None,
            ops: 0,
            failed: 0,
            failures: MemoryFailures::default(),
        }
    }

    /// As [`ProbeMemory::new`], also charging every operation to the poll's `budget`.
    pub fn with_budget(
        memory: &'a mut dyn GuestMemory,
        gpadls: &'a dyn GpadlLookup,
        budget: &'a mut PollBudget,
    ) -> Self {
        let mut access = Self::new(memory, gpadls);
        access.budget = Some(budget);
        access
    }

    fn fail(&mut self, error: MemoryError) -> MemoryError {
        self.failed = self.failed.saturating_add(1);
        self.failures.count(error);
        error
    }

    /// Counts one operation against the call and the poll, and refuses it if either is spent or `len` is over the cap.
    fn charge(&mut self, len: usize) -> Result<(), MemoryError> {
        let mut result = if self.ops >= MAX_PROBE_MEMORY_OPS {
            Err(MemoryError::TooManyOps)
        } else if len > MAX_PROBE_MEMORY_BYTES {
            Err(MemoryError::TooLarge)
        } else {
            Ok(())
        };
        self.ops = self.ops.saturating_add(1);
        if let Some(budget) = self.budget.as_deref_mut() {
            let ops_before = budget.ops;
            budget.ops = budget.ops.saturating_add(1);
            if result.is_ok()
                && (ops_before >= MAX_PROBE_POLL_MEMORY_OPS
                    || budget.bytes.saturating_add(len) > MAX_PROBE_POLL_MEMORY_BYTES)
            {
                result = Err(MemoryError::PollBudget);
            }
            if result.is_ok() {
                budget.bytes = budget.bytes.saturating_add(len);
            }
        }
        result.map_err(|e| self.fail(e))
    }

    /// An early refusal that is still an operation: charged, counted, returned.
    fn refuse<T>(&mut self, error: MemoryError) -> Result<T, MemoryError> {
        // If the call or poll cap refuses this operation too, that reason is the one counted; each refused operation is
        // counted exactly once.
        match self.charge(0) {
            Err(capped) => Err(capped),
            Ok(()) => Err(self.fail(error)),
        }
    }

    fn note<T>(&mut self, r: Result<T, MemoryError>) -> Result<T, MemoryError> {
        r.map_err(|e| self.fail(e))
    }

    /// `len` bytes at guest physical address `gpa`.
    ///
    /// # Errors
    /// [`MemoryError`] if the length or operation count is over its cap, the range wraps or is not backed.
    pub fn read_gpa(&mut self, gpa: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        self.charge(len)?;
        let r = (|| {
            u64::try_from(len)
                .ok()
                .and_then(|l| gpa.checked_add(l))
                .ok_or(MemoryError::OutOfRange)?;
            self.memory.read_vec(gpa, len).ok_or(MemoryError::Unbacked)
        })();
        self.note(r)
    }

    /// Writes `bytes` at guest physical address `gpa`.
    ///
    /// # Errors
    /// [`MemoryError`] as for [`ProbeMemory::read_gpa`]; a failed write may have written part of the range if the
    /// underlying memory does so.
    pub fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        self.charge(bytes.len())?;
        let r = (|| {
            u64::try_from(bytes.len())
                .ok()
                .and_then(|l| gpa.checked_add(l))
                .ok_or(MemoryError::OutOfRange)?;
            if self.memory.write(gpa, bytes) {
                Ok(())
            } else {
                Err(MemoryError::Unbacked)
            }
        })();
        self.note(r)
    }

    /// The page frame numbers of a completed GPADL.
    #[must_use]
    pub fn gpadl_pfns(&self, gpadl: u32) -> Option<&[u64]> {
        self.gpadls.pfns(gpadl)
    }

    /// Reads `len` bytes from byte `offset` of the GPADL's pages (page `i` of the GPADL is `pfns[i]`, the pages need not
    /// be contiguous), one operation per page touched. Every refusal (a length over the cap, an unknown handle, a range
    /// outside the GPADL, a frame number that is not an address, an unbacked page) is an error and counted; nothing
    /// is returned for a partial read.
    ///
    /// # Errors
    /// [`MemoryError::Unbacked`] for an unknown handle or an unbacked page, [`MemoryError::OutOfRange`] if the range
    /// leaves the GPADL or a page frame number cannot be an address, otherwise as [`ProbeMemory::read_gpa`].
    pub fn read_gpadl(
        &mut self,
        gpadl: u32,
        offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        if len > MAX_PROBE_MEMORY_BYTES {
            return self.charge(len).map(|()| Vec::new());
        }
        let gpadls = self.gpadls;
        let Some(pfns) = gpadls.pfns(gpadl) else {
            return self.refuse(MemoryError::Unbacked);
        };
        let in_range = offset
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(4096))
            .is_some_and(|end| end / 4096 <= pfns.len());
        if !in_range {
            return self.refuse(MemoryError::OutOfRange);
        }
        let mut plan = Vec::new();
        let mut done = 0;
        while done < len {
            let at = offset + done;
            let inside = at % 4096;
            let n = (4096 - inside).min(len - done);
            let Some(gpa) = pfns
                .get(at / 4096)
                .and_then(|p| p.checked_mul(4096))
                .and_then(|page| page.checked_add(inside as u64))
            else {
                return self.refuse(MemoryError::OutOfRange);
            };
            plan.push((gpa, n));
            done += n;
        }
        let mut out = Vec::with_capacity(len);
        for (gpa, n) in plan {
            out.extend_from_slice(&self.read_gpa(gpa, n)?);
        }
        Ok(out)
    }

    /// Writes `bytes` at byte `offset` of the GPADL's pages (page `i` of the GPADL is `pfns[i]`, the pages need not be
    /// contiguous), one operation per page touched.
    ///
    /// **Not atomic**: the pages are written in order, so if a later page is unbacked (or the operation budget runs out
    /// between pages) the earlier pages stay written and the error is returned. A refusal before the first write (a
    /// buffer over the cap, an unknown handle, a range outside the GPADL, a frame number that is not an address) writes
    /// nothing, and costs one operation like any other.
    ///
    /// # Errors
    /// [`MemoryError::Unbacked`] for an unknown handle, [`MemoryError::OutOfRange`] if the range leaves the GPADL or
    /// a page frame number cannot be an address, otherwise as [`ProbeMemory::write_gpa`].
    pub fn write_gpadl(
        &mut self,
        gpadl: u32,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), MemoryError> {
        if bytes.len() > MAX_PROBE_MEMORY_BYTES {
            return self.charge(bytes.len());
        }
        let gpadls = self.gpadls;
        let Some(pfns) = gpadls.pfns(gpadl) else {
            return self.refuse(MemoryError::Unbacked);
        };
        let in_range = offset
            .checked_add(bytes.len())
            .and_then(|end| end.checked_next_multiple_of(4096))
            .is_some_and(|end| end / 4096 <= pfns.len());
        if !in_range {
            return self.refuse(MemoryError::OutOfRange);
        }
        // Every address first, so a frame number that is not an address refuses the whole write before the first byte.
        let mut plan = Vec::new();
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done;
            let inside = at % 4096;
            let n = (4096 - inside).min(bytes.len() - done);
            let Some(gpa) = pfns
                .get(at / 4096)
                .and_then(|p| p.checked_mul(4096))
                .and_then(|page| page.checked_add(inside as u64))
            else {
                return self.refuse(MemoryError::OutOfRange);
            };
            plan.push((gpa, done, done + n));
            done += n;
        }
        for (gpa, from, to) in plan {
            self.write_gpa(gpa, &bytes[from..to])?;
        }
        Ok(())
    }
}

/// What a record says happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeEvent {
    /// The guest opened the channel.
    Opened {
        /// The guest's open id.
        open_id: u32,
        /// The ring GPADL handle.
        ring_gpadl: u32,
        /// Downstream offset in pages.
        downstream_offset: u32,
        /// Target vCPU.
        target_vcpu: u32,
        /// The 120 user-data bytes of the OPEN, raw.
        user_data: Vec<u8>,
    },
    /// The guest closed the channel, or unloaded.
    Closed,
    /// A GPADL for this channel completed (`true`) or its ranges did not parse (`false`).
    Gpadl {
        /// GPADL handle.
        gpadl: u32,
        /// Whether it completed.
        created: bool,
        /// Page frame numbers it carries.
        pages: usize,
    },
    /// A packet the guest wrote.
    Packet(Packet),
    /// The guest's send ring has a descriptor the probe will not read past: indices out of range, a length under 16
    /// or past the ring or the per-packet cap. `bytes` is up to [`STALL_DUMP`] raw ring bytes at the read index.
    Stalled {
        /// Write index as the guest left it.
        write: usize,
        /// Read index.
        read: usize,
        /// Raw bytes at the read index (empty if the index is out of range).
        bytes: Vec<u8>,
        /// Byte offset of `bytes[0]` in the data area.
        ring_offset: usize,
    },
    /// A packet the responder asked for; `written` is false if the ring had no room or was unreadable.
    Reply {
        /// Byte offset the reply went to (the guest receive ring's write index before it).
        ring_offset: usize,
        /// The reply.
        reply: Reply,
        /// Whether the ring took it.
        written: bool,
    },
}

/// One entry of the structured log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRecord {
    /// Sequence number: assigned to every event the probe sees, stored or not, so a gap marks events dropped at a
    /// cap. Strictly increasing per probe and never reused after a drain.
    pub seq: u64,
    /// The channel.
    pub channel: ChannelId,
    /// Size of the ring data area the offsets refer to (0 if none).
    pub ring_size: usize,
    /// The event.
    pub event: ProbeEvent,
}

/// Counters over the life of a probe; none is reset by a drain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeStats {
    /// Packets the guest wrote that were read.
    pub packets_seen: u64,
    /// Packet bytes read.
    pub bytes_seen: u64,
    /// Packets not stored for want of room under the caps.
    pub packets_overflowed: u64,
    /// Bytes of those packets.
    pub bytes_overflowed: u64,
    /// Non-packet records not stored for want of room.
    pub events_overflowed: u64,
    /// Replies written to the guest.
    pub replies_sent: u64,
    /// Replies the ring refused or that exceeded [`MAX_REPLIES_PER_PACKET`].
    pub replies_dropped: u64,
    /// Distinct stalled ring states recorded.
    pub stalls: u64,
    /// [`ProbeMemory`] operations refused (every reason; failed operations over all responder calls). Not capped
    /// and not stored: a count only.
    pub memory_failures: u64,
    /// The same refusals by reason.
    pub memory_failure_reasons: MemoryFailures,
    /// Replies the guest's receive ring had no room for when first tried, kept and tried again at a later poll
    /// instead of being dropped.
    pub replies_deferred: u64,
    /// Polls that read no (further) packet because replies were still waiting for room in the receive ring.
    pub backpressure_polls: u64,
    /// Polls that stopped reading packets with the ring not empty because the poll's [`PollBudget`] could not cover
    /// another responder call; the packets stay in the ring for the next poll.
    pub budget_limited_polls: u64,
}

impl ProbeStats {
    /// Adds `other`'s counters to these (for a total over several probes).
    pub fn merge(&mut self, other: &Self) {
        let add = |a: &mut u64, b: u64| *a = a.saturating_add(b);
        add(&mut self.packets_seen, other.packets_seen);
        add(&mut self.bytes_seen, other.bytes_seen);
        add(&mut self.packets_overflowed, other.packets_overflowed);
        add(&mut self.bytes_overflowed, other.bytes_overflowed);
        add(&mut self.events_overflowed, other.events_overflowed);
        add(&mut self.replies_sent, other.replies_sent);
        add(&mut self.replies_dropped, other.replies_dropped);
        add(&mut self.stalls, other.stalls);
        add(&mut self.memory_failures, other.memory_failures);
        self.memory_failure_reasons
            .add(&other.memory_failure_reasons);
        add(&mut self.replies_deferred, other.replies_deferred);
        add(&mut self.backpressure_polls, other.backpressure_polls);
        add(&mut self.budget_limited_polls, other.budget_limited_polls);
    }
}

#[derive(Clone)]
struct SharedResponder(Arc<Mutex<dyn ProbeResponder + Send>>);

impl fmt::Debug for SharedResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeResponder")
    }
}

/// State of one probe channel; owned by [`crate::Host`].
#[derive(Clone, Debug)]
pub(crate) struct Probe {
    pub(crate) name: String,
    pub(crate) class: [u8; 16],
    pub(crate) instance: [u8; 16],
    id: ChannelId,
    responder: Option<SharedResponder>,
    records: Vec<ProbeRecord>,
    stored_bytes: usize,
    stored_packets: usize,
    next_seq: u64,
    last_stall: Option<(usize, usize)>,
    ring_size: usize,
    /// Replies of the packet last answered that the receive ring had no room for yet, oldest first. At most
    /// [`MAX_REPLIES_PER_PACKET`]: no packet is read while any wait.
    pending: Vec<Reply>,
    /// Whether the replies in `pending` were already counted in `replies_deferred`.
    pending_counted: bool,
    pub(crate) stats: ProbeStats,
}

impl Probe {
    pub(crate) fn new(id: ChannelId, offer: &Offer, name: &str) -> Self {
        Self {
            name: name.to_owned(),
            class: offer.class,
            instance: offer.instance,
            id,
            responder: None,
            records: Vec::new(),
            stored_bytes: 0,
            stored_packets: 0,
            next_seq: 0,
            last_stall: None,
            ring_size: 0,
            pending: Vec::new(),
            pending_counted: false,
            stats: ProbeStats::default(),
        }
    }

    pub(crate) fn set_responder(&mut self, responder: Box<dyn ProbeResponder + Send>) {
        self.responder = Some(SharedResponder(Arc::new(Mutex::new(ResponderBox(
            responder,
        )))));
    }

    pub(crate) fn drain(&mut self) -> Vec<ProbeRecord> {
        self.stored_bytes = 0;
        self.stored_packets = 0;
        std::mem::take(&mut self.records)
    }

    fn push(&mut self, event: ProbeEvent, cost: usize) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let is_packet = matches!(event, ProbeEvent::Packet(_));
        let room = if is_packet {
            self.stored_packets < MAX_PROBE_PACKETS
        } else {
            self.records.len() - self.stored_packets < MAX_PROBE_EVENTS
        } && self.stored_bytes.saturating_add(cost) <= MAX_PROBE_BYTES;
        if !room {
            if is_packet {
                self.stats.packets_overflowed += 1;
                self.stats.bytes_overflowed += cost as u64;
            } else {
                self.stats.events_overflowed += 1;
            }
            return;
        }
        self.stored_bytes += cost;
        self.stored_packets += usize::from(is_packet);
        self.records.push(ProbeRecord {
            seq,
            channel: self.id,
            ring_size: self.ring_size,
            event,
        });
    }

    pub(crate) fn note_open(&mut self, open: &Open) {
        self.last_stall = None;
        self.clear_pending();
        let cost = open.user_data.len();
        self.push(
            ProbeEvent::Opened {
                open_id: open.open_id,
                ring_gpadl: open.ring_gpadl,
                downstream_offset: open.downstream_offset,
                target_vcpu: open.target_vcpu,
                user_data: open.user_data.clone(),
            },
            cost,
        );
    }

    fn clear_pending(&mut self) {
        self.pending.clear();
        self.pending_counted = false;
    }

    pub(crate) fn note_closed(&mut self) {
        self.clear_pending();
        self.push(ProbeEvent::Closed, 0);
    }

    pub(crate) fn note_gpadl(&mut self, gpadl: u32, created: bool, pages: usize) {
        self.push(
            ProbeEvent::Gpadl {
                gpadl,
                created,
                pages,
            },
            0,
        );
    }

    /// Reads what the guest wrote to `send`, records it, and writes the responder's replies to `recv`. Returns the
    /// number of packets read.
    ///
    /// Replies the receive ring had no room for are kept and written first at the next poll; while any wait, no packet
    /// is read. One poll's responder calls share one [`PollBudget`]; the poll stops reading when it cannot cover
    /// another call.
    pub(crate) fn poll(
        &mut self,
        send: &Ring,
        recv: &Ring,
        memory: &mut impl GuestMemory,
        gpadls: &dyn GpadlLookup,
    ) -> usize {
        let size = send.data_size();
        self.ring_size = size;
        if !self.flush_pending(recv, memory) {
            self.stats.backpressure_polls += 1;
            return 0;
        }
        let Some((write, read)) = send.indices(memory) else {
            return 0;
        };
        if write >= size || read >= size {
            self.stall(send, memory, write, read, false);
            return 0;
        }
        let mut at = read;
        let mut taken = 0;
        let mut budget = PollBudget::new();
        loop {
            // The indices before and after one attempt to read: the guest runs while the host reads, so a ring that
            // looks unreadable is a stall only if the attempt took nothing and the indices did not move meanwhile (a
            // packet that was still being written, or arrived in between, is not one).
            let before = send.indices(memory);
            if taken >= MAX_PROBE_PACKETS_PER_POLL {
                break;
            }
            if !budget.has_room_for_a_call() {
                if before.is_some_and(|(w, r)| w != r) {
                    self.stats.budget_limited_polls += 1;
                }
                break;
            }
            // One packet at a time, so that the budget and a full receive ring are looked at between packets.
            let raw = send.read_limited(memory, 1, MAX_PROBE_BYTES);
            let got = raw.len();
            for bytes in raw {
                let next = (at + bytes.len() + 8) % size;
                let Some(packet) = Packet::from_bytes(at, bytes) else {
                    break;
                };
                at = next;
                self.on_packet(packet, recv, memory, gpadls, &mut budget);
            }
            taken += got;
            if !self.pending.is_empty() {
                self.stats.backpressure_polls += 1;
                break;
            }
            if got > 0 && taken < MAX_PROBE_PACKETS_PER_POLL {
                continue;
            }
            if got == 0 && taken < MAX_PROBE_PACKETS_PER_POLL {
                if let (Some(first), Some((write, read))) = (before, send.indices(memory)) {
                    let size_ok = write < size && read < size;
                    if first == (write, read) && (!size_ok || write != read) {
                        self.stall(send, memory, write, read, size_ok);
                    }
                }
            }
            break;
        }
        if self.pending.is_empty() {
            self.originate(recv, memory, gpadls, &mut budget);
        }
        taken
    }

    /// Asks the responder for packets of its own ([`ProbeResponder::on_poll`]) and writes them as for a packet.
    fn originate(
        &mut self,
        recv: &Ring,
        memory: &mut impl GuestMemory,
        gpadls: &dyn GpadlLookup,
        budget: &mut PollBudget,
    ) {
        let Some(r) = &self.responder else {
            return;
        };
        if !budget.has_room_for_a_call() {
            return;
        }
        let mut guard =
            r.0.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut access = ProbeMemory::with_budget(&mut *memory, gpadls, budget);
        let mut replies = guard.on_poll(&mut access);
        let failures = access.failures;
        drop(guard);
        self.stats.memory_failures = self.stats.memory_failures.saturating_add(failures.total());
        self.stats.memory_failure_reasons.add(&failures);
        if replies.len() > MAX_REPLIES_PER_PACKET {
            self.stats.replies_dropped += (replies.len() - MAX_REPLIES_PER_PACKET) as u64;
            replies.truncate(MAX_REPLIES_PER_PACKET);
        }
        if replies.is_empty() {
            return;
        }
        self.pending = replies;
        self.pending_counted = false;
        self.flush_pending(recv, memory);
    }

    /// Writes the waiting replies in order; `true` when none is left waiting.
    fn flush_pending(&mut self, recv: &Ring, memory: &mut impl GuestMemory) -> bool {
        while let Some(reply) = self.pending.first() {
            let ring_offset = recv.indices(memory).map_or(0, |(w, _)| w);
            let outcome = recv.try_write_packet_at(
                memory,
                reply.packet_type,
                reply.transaction_id,
                reply.flags,
                reply_data_offset8(reply),
                &reply.payload,
            );
            if outcome == WriteOutcome::Full {
                if !self.pending_counted {
                    self.pending_counted = true;
                    self.stats.replies_deferred += self.pending.len() as u64;
                }
                return false;
            }
            let reply = self.pending.remove(0);
            let written = outcome == WriteOutcome::Written;
            if written {
                self.stats.replies_sent += 1;
            } else {
                self.stats.replies_dropped += 1;
            }
            let cost = reply.payload.len();
            self.push(
                ProbeEvent::Reply {
                    ring_offset,
                    reply,
                    written,
                },
                cost,
            );
        }
        self.pending_counted = false;
        true
    }

    fn stall(
        &mut self,
        ring: &Ring,
        memory: &impl GuestMemory,
        write: usize,
        read: usize,
        in_range: bool,
    ) {
        if self.last_stall == Some((write, read)) {
            return;
        }
        self.last_stall = Some((write, read));
        self.stats.stalls += 1;
        let bytes = if in_range {
            ring.peek(memory, read, STALL_DUMP)
        } else {
            Vec::new()
        };
        let cost = bytes.len();
        self.push(
            ProbeEvent::Stalled {
                write,
                read,
                bytes,
                ring_offset: read,
            },
            cost,
        );
    }

    fn on_packet(
        &mut self,
        packet: Packet,
        recv: &Ring,
        memory: &mut impl GuestMemory,
        gpadls: &dyn GpadlLookup,
        budget: &mut PollBudget,
    ) {
        self.stats.packets_seen += 1;
        let cost = packet.bytes.len();
        self.stats.bytes_seen += cost as u64;
        let replies = match &self.responder {
            Some(r) => {
                let mut guard =
                    r.0.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut access = ProbeMemory::with_budget(&mut *memory, gpadls, budget);
                let mut replies = guard.on_packet_with_memory(&packet, &mut access);
                let failures = access.failures;
                drop(guard);
                self.stats.memory_failures =
                    self.stats.memory_failures.saturating_add(failures.total());
                self.stats.memory_failure_reasons.add(&failures);
                if replies.len() > MAX_REPLIES_PER_PACKET {
                    self.stats.replies_dropped += (replies.len() - MAX_REPLIES_PER_PACKET) as u64;
                    replies.truncate(MAX_REPLIES_PER_PACKET);
                }
                replies
            }
            None => Vec::new(),
        };
        self.push(ProbeEvent::Packet(packet), cost);
        self.pending = replies;
        self.pending_counted = false;
        self.flush_pending(recv, memory);
    }
}

struct ResponderBox(Box<dyn ProbeResponder + Send>);

impl ProbeResponder for ResponderBox {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        self.0.on_packet(packet)
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        self.0.on_packet_with_memory(packet, memory)
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        self.0.on_poll(memory)
    }
}

/// The data offset (8-byte units) a reply is written with: 2 (right after the descriptor) for every type but 7. A type 7
/// (transfer page set) reply's payload starts with `xfer page set id u16, sender owns set u8, reserved u8, range count
/// u32` and then 8 bytes per range, and the message the guest reads follows them
/// (`docs/netvsc-from-kernel-image.md` section 3), so its offset is `3 + range count`; a payload too short for that
/// keeps 2.
fn reply_data_offset8(reply: &Reply) -> u16 {
    if reply.packet_type != 7 {
        return 2;
    }
    let Some(count) = reply.payload.get(4..8).map(|b| {
        usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(usize::MAX)
    }) else {
        return 2;
    };
    let header = count.saturating_mul(8).saturating_add(8);
    if header > reply.payload.len() {
        return 2;
    }
    u16::try_from(2 + header / 8).unwrap_or(2)
}

fn hexdump(f: &mut fmt::Formatter<'_>, base: usize, ring_size: usize, bytes: &[u8]) -> fmt::Result {
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let mut off = base + i * 16;
        if ring_size != 0 {
            off %= ring_size;
        }
        write!(f, "    {off:06x}  ")?;
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => write!(f, "{b:02x} ")?,
                None => f.write_str("   ")?,
            }
            if j == 7 {
                f.write_str(" ")?;
            }
        }
        f.write_str(" |")?;
        for b in chunk {
            let c = if b.is_ascii_graphic() || *b == b' ' {
                char::from(*b)
            } else {
                '.'
            };
            write!(f, "{c}")?;
        }
        f.write_str("|\n")?;
    }
    Ok(())
}

impl fmt::Display for ProbeRecord {
    /// One header line, then a hexdump whose left column is the byte offset in the ring's data area.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{} {} ", self.seq, self.channel)?;
        match &self.event {
            ProbeEvent::Opened {
                open_id,
                ring_gpadl,
                downstream_offset,
                target_vcpu,
                user_data,
            } => {
                writeln!(
                    f,
                    "open id={open_id:#x} ring-gpadl={ring_gpadl:#x} downstream={downstream_offset} vcpu={target_vcpu}"
                )?;
                hexdump(f, 0, 0, user_data)
            }
            ProbeEvent::Closed => writeln!(f, "closed"),
            ProbeEvent::Gpadl {
                gpadl,
                created,
                pages,
            } => writeln!(
                f,
                "gpadl {gpadl:#x} {} pages={pages}",
                if *created { "created" } else { "failed" }
            ),
            ProbeEvent::Packet(p) => {
                writeln!(
                    f,
                    "packet @{:#x} type={:#x}({}) flags={:#06x} txid={:#x} data-offset={} length={} bytes={}",
                    p.ring_offset,
                    p.packet_type,
                    p.kind().name(),
                    p.flags,
                    p.transaction_id,
                    p.data_offset,
                    p.length,
                    p.bytes.len()
                )?;
                hexdump(f, p.ring_offset, self.ring_size, &p.bytes)
            }
            ProbeEvent::Stalled {
                write,
                read,
                bytes,
                ring_offset,
            } => {
                writeln!(f, "stalled write={write:#x} read={read:#x}")?;
                hexdump(f, *ring_offset, self.ring_size, bytes)
            }
            ProbeEvent::Reply {
                ring_offset,
                reply,
                written,
            } => {
                writeln!(
                    f,
                    "reply @{ring_offset:#x} type={:#x}({}) flags={:#06x} txid={:#x} {}",
                    reply.packet_type,
                    PacketKind::from_raw(reply.packet_type).name(),
                    reply.flags,
                    reply.transaction_id,
                    if *written { "written" } else { "NOT written" }
                )?;
                hexdump(f, *ring_offset + 16, self.ring_size, &reply.payload)
            }
        }
    }
}
