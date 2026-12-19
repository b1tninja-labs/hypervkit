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
//! operation other than 7, 8, 9 and 10 (this includes `EXECUTE_SRB`, 3) gets **no reply**: the note gives the layout of
//! the SRB completion but not the `srb_status` value for a failure (only that success is 1, inferred), so inventing one
//! would be a guess about the guest. The guest's scan commands therefore time out on its side. Handshake operations are
//! answered whenever they arrive, in any order and any number of times: the responder keeps no sequence state beyond
//! counters.
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`StorvscStats`] of saturating `u64` counters and nothing the guest chooses grows
//! it. At most one reply is returned per packet. No input panics.

use std::sync::{Arc, Mutex};

use hvworker_vmbus::probe::{Packet, PacketKind, ProbeResponder, Reply};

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
    /// `EXECUTE_SRB` packets logged and dropped (no LUN exists to answer).
    pub dropped_srb: u64,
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
#[derive(Debug, Default)]
pub struct StorvscResponder {
    stats: StorvscStats,
    shared: Option<Arc<Mutex<StorvscStats>>>,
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
        }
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

    fn handle(&mut self, packet: &Packet) -> Option<Reply> {
        bump(&mut self.stats.packets);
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
            op::EXECUTE_SRB => {
                bump(&mut self.stats.dropped_srb);
                return None;
            }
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
        let reply = self.handle(packet);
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
}
