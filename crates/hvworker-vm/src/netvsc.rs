//! Stage 1 of the network half of `docs/vmbus-storage-plan.md`: a [`ProbeResponder`] for the synthetic network class
//! that answers only the NVSP (network VSP) handshake up to the two buffer registrations. **There is no RNDIS, no MAC,
//! no frame path and no NIC behind it.**
//!
//! Every wire fact is from `docs/netvsc-from-kernel-image.md` (read from the WSL2 kernel image; nothing here was
//! checked against a real Hyper-V host):
//!
//! - guest NVSP messages are 40 bytes in a type-6 packet (section 3); `INIT` (1) carries the minimum and maximum
//!   protocol version at offsets 4 and 8; `NDIS_CONFIG` (0x7d) and `NDIS_VER` (0x64) expect no reply; `RECV_BUF` (0x65)
//!   and `SEND_BUF` (0x68) carry a GPADL handle at 4 and an id at 8 (section 4);
//! - the host replies with a type 0xb (completion) packet, transaction id echoed, with a payload of at least 28 bytes
//!   for `INIT_COMPLETE` (2) and `RECV_BUF_COMPLETE` (0x66) and 12 for `SEND_BUF_COMPLETE` (0x69); status at the
//!   offsets of section 4 must be 1 (section 3 and 8).
//!
//! # Chosen values (not observed on a real host)
//!
//! - `INIT_COMPLETE`: if the guest's `min..=max` contains `0x00060001` the reply is status 1 and negotiated version
//!   `0x00060001`; otherwise status 0 and version 0, which the note says makes the guest try its next version (after the
//!   sixth refusal it fails with -71). `max_mdl_chain_length` is 0 (the guest does not read it).
//! - `RECV_BUF_COMPLETE`: status 1, one section at offset 0, `sub_alloc_size` [`RECV_SECTION_SIZE`] = 1728 (the guest's
//!   own default, above the 0x43 floor and no smaller than the largest RNDIS message the host would send), `num_sub_allocs`
//!   [`RECV_SECTION_COUNT`] = 9709 (also the guest's default: `1728 * 9709 = 16,777,152`, under the 16 MiB buffer),
//!   `end_offset` = their product. All **chosen**.
//! - `SEND_BUF_COMPLETE`: status 1, `section_size` [`SEND_SECTION_SIZE`] = 6144 (the guest's default; the note requires
//!   more than 0x43). **Chosen.**
//!
//! # What is deliberately not answered
//!
//! The channel type-9 (GPA direct) packets that carry every RNDIS control message (INITIALIZE, QUERY, SET) are **counted
//! and dropped**: there is no RNDIS layer here, so the guest's `probe` blocks forever at the first one, exactly as the
//! note section 7 says for an unanswered RNDIS request. No `RNDIS_PKT_COMPLETE` is sent for them either. Guest
//! completions (type 0xb) are counted. Any other NVSP type is counted and gets no reply. The responder keeps no
//! sequence state: handshake messages are answered whenever and however often they arrive.
//!
//! # Bounds
//!
//! The responder holds a fixed-size [`NetvscStats`] of saturating `u64` counters; nothing the guest chooses grows it.
//! At most one reply is returned per packet. No input panics.

use std::sync::{Arc, Mutex};

use hvworker_vmbus::probe::{Packet, PacketKind, ProbeResponder, Reply};

use crate::vm::{ProbeResponderFactory, ProbeSpec};

/// The synthetic network class `f8615163-df3e-46c5-913f-f2d2f965ed0e` as the mixed-endian bytes of an offer.
pub const NETWORK_CLASS: [u8; 16] = [
    0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65, 0xed, 0x0e,
];

/// The NVSP version this responder accepts (6.1).
pub const NVSP_VERSION_6_1: u32 = 0x0006_0001;
/// Bytes of every reply payload (the guest copies 40).
pub const NVSP_REPLY_LEN: usize = 40;
/// `sub_alloc_size` of the `RECV_BUF_COMPLETE` section. **Chosen.**
pub const RECV_SECTION_SIZE: u32 = 1728;
/// `num_sub_allocs` of the `RECV_BUF_COMPLETE` section. **Chosen.**
pub const RECV_SECTION_COUNT: u32 = 9709;
/// `section_size` of the `SEND_BUF_COMPLETE`. **Chosen.**
pub const SEND_SECTION_SIZE: u32 = 6144;

/// NVSP message types (`docs/netvsc-from-kernel-image.md` section 4).
pub mod nvsp {
    /// `INIT`.
    pub const INIT: u32 = 1;
    /// `INIT_COMPLETE`.
    pub const INIT_COMPLETE: u32 = 2;
    /// `SEND_NDIS_VER`.
    pub const SEND_NDIS_VER: u32 = 0x64;
    /// `SEND_RECV_BUF`.
    pub const SEND_RECV_BUF: u32 = 0x65;
    /// `SEND_RECV_BUF_COMPLETE`.
    pub const SEND_RECV_BUF_COMPLETE: u32 = 0x66;
    /// `SEND_SEND_BUF`.
    pub const SEND_SEND_BUF: u32 = 0x68;
    /// `SEND_SEND_BUF_COMPLETE`.
    pub const SEND_SEND_BUF_COMPLETE: u32 = 0x69;
    /// `SEND_NDIS_CONFIG`.
    pub const SEND_NDIS_CONFIG: u32 = 0x7d;
}

/// Counters of one responder. All saturate; none is reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetvscStats {
    /// Packets handed to the responder.
    pub packets: u64,
    /// `INIT` answered with status 1.
    pub init_accepted: u64,
    /// `INIT` answered with status 0 (version range excluded 6.1).
    pub init_refused: u64,
    /// `NDIS_CONFIG` accepted silently.
    pub ndis_config: u64,
    /// `NDIS_VER` accepted silently.
    pub ndis_ver: u64,
    /// `RECV_BUF` answered.
    pub recv_buf: u64,
    /// `SEND_BUF` answered.
    pub send_buf: u64,
    /// Type-9 (GPA direct) packets, i.e. RNDIS control, counted and dropped: no RNDIS exists.
    pub rndis_dropped: u64,
    /// Guest completions (type 0xb), counted.
    pub guest_completions: u64,
    /// Packets dropped because the descriptor type was neither 6, 9 nor 0xb.
    pub dropped_kind: u64,
    /// Inband packets too short for their message.
    pub dropped_length: u64,
    /// Inband packets with an NVSP type not listed above.
    pub dropped_other_type: u64,
    /// The GPADL handle of the most recent `RECV_BUF`, 0 if none.
    pub last_recv_gpadl: u32,
    /// The GPADL handle of the most recent `SEND_BUF`, 0 if none.
    pub last_send_gpadl: u32,
    /// The `(min, max)` of the most recent `INIT`.
    pub last_init_range: (u32, u32),
}

impl NetvscStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.init_accepted
            .saturating_add(self.init_refused)
            .saturating_add(self.recv_buf)
            .saturating_add(self.send_buf)
    }

    /// Packets that were neither answered nor counted as accepted-silently or guest completions.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.rndis_dropped
            .saturating_add(self.dropped_kind)
            .saturating_add(self.dropped_length)
            .saturating_add(self.dropped_other_type)
    }

    /// Every packet is exactly one of: replied, silently accepted, a guest completion, or dropped.
    #[must_use]
    pub fn accounted(&self) -> u64 {
        self.replies()
            .saturating_add(self.ndis_config)
            .saturating_add(self.ndis_ver)
            .saturating_add(self.guest_completions)
            .saturating_add(self.dropped())
    }
}

/// Answers the NVSP handshake and nothing else; see the module notes.
#[derive(Debug, Default)]
pub struct NetvscResponder {
    stats: NetvscStats,
    shared: Option<Arc<Mutex<NetvscStats>>>,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn completion(txid: u64, words: &[(usize, u32)]) -> Reply {
    let mut payload = vec![0u8; NVSP_REPLY_LEN];
    for &(at, v) in words {
        payload[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    Reply {
        packet_type: 0xb,
        flags: 0,
        transaction_id: txid,
        payload,
    }
}

impl NetvscResponder {
    /// A responder with fresh counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder that copies its counters to `shared` after every packet.
    #[must_use]
    pub fn with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> Self {
        Self {
            stats: NetvscStats::default(),
            shared: Some(shared),
        }
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> NetvscStats {
        self.stats
    }

    /// A factory for [`ProbeSpec::with_responder`].
    #[must_use]
    pub fn factory() -> ProbeResponderFactory {
        ProbeResponderFactory::new(|| Box::new(Self::new()))
    }

    /// A factory whose responders all publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || Box::new(Self::with_shared_stats(Arc::clone(&shared))))
    }

    /// A probe offering the network class with this responder.
    #[must_use]
    pub fn probe_spec(instance: [u8; 16], name: &str) -> ProbeSpec {
        ProbeSpec::new(NETWORK_CLASS, instance, name).with_responder(Self::factory())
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
        match packet.kind() {
            PacketKind::Inband => {}
            PacketKind::GpaDirect => {
                bump(&mut self.stats.rndis_dropped);
                return None;
            }
            PacketKind::Completion => {
                bump(&mut self.stats.guest_completions);
                return None;
            }
            _ => {
                bump(&mut self.stats.dropped_kind);
                return None;
            }
        }
        let payload = packet.payload();
        let Some(kind) = u32_at(payload, 0) else {
            bump(&mut self.stats.dropped_length);
            return None;
        };
        let txid = packet.transaction_id;
        match kind {
            nvsp::INIT => {
                let (Some(min), Some(max)) = (u32_at(payload, 4), u32_at(payload, 8)) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                self.stats.last_init_range = (min, max);
                if min <= NVSP_VERSION_6_1 && NVSP_VERSION_6_1 <= max {
                    bump(&mut self.stats.init_accepted);
                    Some(completion(
                        txid,
                        &[(0, nvsp::INIT_COMPLETE), (4, NVSP_VERSION_6_1), (12, 1)],
                    ))
                } else {
                    bump(&mut self.stats.init_refused);
                    Some(completion(txid, &[(0, nvsp::INIT_COMPLETE)]))
                }
            }
            nvsp::SEND_NDIS_CONFIG => {
                bump(&mut self.stats.ndis_config);
                None
            }
            nvsp::SEND_NDIS_VER => {
                bump(&mut self.stats.ndis_ver);
                None
            }
            nvsp::SEND_RECV_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.recv_buf);
                self.stats.last_recv_gpadl = handle;
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_RECV_BUF_COMPLETE),
                        (4, 1),
                        (8, 1),
                        (0xc, 0),
                        (0x10, RECV_SECTION_SIZE),
                        (0x14, RECV_SECTION_COUNT),
                        (0x18, RECV_SECTION_SIZE * RECV_SECTION_COUNT),
                    ],
                ))
            }
            nvsp::SEND_SEND_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.send_buf);
                self.stats.last_send_gpadl = handle;
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_SEND_BUF_COMPLETE),
                        (4, 1),
                        (8, SEND_SECTION_SIZE),
                    ],
                ))
            }
            _ => {
                bump(&mut self.stats.dropped_other_type);
                None
            }
        }
    }
}

impl ProbeResponder for NetvscResponder {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let reply = self.handle(packet);
        self.publish();
        reply.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn msg(words: &[(usize, u32)]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        for &(at, v) in words {
            p[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        p
    }

    fn init(min: u32, max: u32) -> Vec<u8> {
        msg(&[(0, 1), (4, min), (8, max)])
    }

    #[test]
    fn init_reply_is_the_bytes_of_section_8() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 1, &init(0x60001, 0x60001)));
        assert_eq!(replies.len(), 1);
        let reply = &replies[0];
        assert_eq!((reply.packet_type, reply.flags), (0xb, 0));
        assert_eq!(reply.transaction_id, 1);
        let mut expected = vec![0u8; 40];
        expected[0..4].copy_from_slice(&[0x02, 0, 0, 0]);
        expected[4..8].copy_from_slice(&[0x01, 0x00, 0x06, 0x00]);
        expected[12..16].copy_from_slice(&[0x01, 0, 0, 0]);
        assert_eq!(reply.payload, expected);
        assert_eq!(r.stats().init_accepted, 1);
    }

    #[test]
    fn init_whose_range_excludes_6_1_is_refused_with_status_0() {
        let mut r = NetvscResponder::new();
        for (min, max) in [(0x60000, 0x60000), (2, 0x50000), (0x60002, 0x60002)] {
            let replies = r.on_packet(&packet(6, 9, &init(min, max)));
            let p = &replies[0].payload;
            assert_eq!(&p[0..4], &[2, 0, 0, 0]);
            assert_eq!(&p[12..16], &[0, 0, 0, 0], "status");
            assert_eq!(&p[4..8], &[0, 0, 0, 0], "version");
        }
        assert_eq!(r.stats().init_refused, 3);
        // A wide range that contains it is accepted.
        let replies = r.on_packet(&packet(6, 9, &init(2, 0x60001)));
        assert_eq!(&replies[0].payload[12..16], &[1, 0, 0, 0]);
    }

    #[test]
    fn ndis_config_and_ver_are_silent_and_counted() {
        let mut r = NetvscResponder::new();
        assert!(
            r.on_packet(&packet(6, u64::MAX - 2, &msg(&[(0, 0x7d), (4, 1514)])))
                .is_empty()
        );
        assert!(
            r.on_packet(&packet(
                6,
                u64::MAX - 2,
                &msg(&[(0, 0x64), (4, 6), (8, 30)])
            ))
            .is_empty()
        );
        let s = r.stats();
        assert_eq!((s.ndis_config, s.ndis_ver, s.replies()), (1, 1, 0));
    }

    #[test]
    fn recv_buf_reply_has_one_section_at_offset_0() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 7, &msg(&[(0, 0x65), (4, 0x1234), (8, 0xcafe)])));
        let reply = &replies[0];
        assert_eq!(
            (reply.packet_type, reply.flags, reply.transaction_id),
            (0xb, 0, 7)
        );
        let p = &reply.payload;
        assert_eq!(p.len(), 40);
        assert_eq!(&p[0..4], &[0x66, 0, 0, 0]);
        assert_eq!(&p[4..8], &[1, 0, 0, 0], "status");
        assert_eq!(&p[8..12], &[1, 0, 0, 0], "num_sections");
        assert_eq!(&p[12..16], &[0, 0, 0, 0], "offset");
        assert_eq!(&p[16..20], &1728u32.to_le_bytes());
        assert_eq!(&p[20..24], &9709u32.to_le_bytes());
        assert_eq!(&p[24..28], &16_777_152u32.to_le_bytes());
        assert!(p[28..].iter().all(|b| *b == 0));
        const { assert!(RECV_SECTION_SIZE > 0x43) };
        assert!(u64::from(RECV_SECTION_SIZE) * u64::from(RECV_SECTION_COUNT) <= 16 << 20);
        assert_eq!(r.stats().last_recv_gpadl, 0x1234);
    }

    #[test]
    fn send_buf_reply_carries_the_section_size() {
        let mut r = NetvscResponder::new();
        let replies = r.on_packet(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
        let p = &replies[0].payload;
        assert_eq!(replies[0].packet_type, 0xb);
        assert_eq!(&p[0..4], &[0x69, 0, 0, 0]);
        assert_eq!(&p[4..8], &[1, 0, 0, 0]);
        assert_eq!(&p[8..12], &6144u32.to_le_bytes());
        assert!(p[12..].iter().all(|b| *b == 0));
        assert_eq!(r.stats().last_send_gpadl, 0x77);
    }

    #[test]
    fn rndis_gpa_direct_is_counted_and_dropped() {
        let mut r = NetvscResponder::new();
        assert!(r.on_packet(&packet(9, 3, &[0u8; 80])).is_empty());
        assert!(r.on_packet(&packet(0xb, 3, &[0u8; 8])).is_empty());
        assert!(r.on_packet(&packet(7, 3, &[0u8; 8])).is_empty());
        let s = r.stats();
        assert_eq!(
            (s.rndis_dropped, s.guest_completions, s.dropped_kind),
            (1, 1, 1)
        );
    }

    #[test]
    fn short_and_unknown_inband_packets_are_dropped() {
        let mut r = NetvscResponder::new();
        for len in [0usize, 4, 8] {
            let mut payload = vec![0u8; len];
            if len >= 4 {
                payload[0] = 1; // INIT, but no room for min/max
            }
            if len == 8 {
                payload[4] = 1;
            }
            assert!(r.on_packet(&packet(6, 1, &payload)).is_empty(), "len {len}");
        }
        assert!(r.on_packet(&packet(6, 1, &msg(&[(0, 0x6b)]))).is_empty());
        assert!(
            r.on_packet(&packet(6, 1, &msg(&[(0, 0xffff_ffff)])))
                .is_empty()
        );
        let s = r.stats();
        assert_eq!((s.dropped_length, s.dropped_other_type), (3, 2));
    }

    #[test]
    fn garbage_never_panics_and_counters_stay_consistent() {
        let mut r = NetvscResponder::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut sent = 0u64;
        for _ in 0..2000 {
            let n = 4 + usize::try_from(next() % 200).unwrap();
            let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
            if next() % 2 == 0 {
                bytes[0] = 6;
                bytes[1] = 0;
                if next() % 2 == 0 {
                    bytes[2] = 2;
                    bytes[3] = 0;
                    bytes[16] = [1, 0x7d, 0x64, 0x65, 0x68][usize::try_from(next() % 5).unwrap()];
                    bytes[17] = 0;
                    bytes[18] = 0;
                    bytes[19] = 0;
                }
            }
            let packet = Packet::from_bytes(0, bytes).unwrap();
            let _ = r.on_packet(&packet);
            sent += 1;
        }
        let s = r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.accounted(), sent);
        assert!(s.replies() > 0, "the structured half should reach replies");
    }

    #[test]
    fn shared_stats_follow_the_responder() {
        let shared = Arc::new(Mutex::new(NetvscStats::default()));
        let factory = NetvscResponder::factory_with_shared_stats(Arc::clone(&shared));
        let spec = ProbeSpec::new(NETWORK_CLASS, [1; 16], "n").with_responder(factory);
        assert!(spec.responder.is_some());
        let mut r = NetvscResponder::with_shared_stats(Arc::clone(&shared));
        let _ = r.on_packet(&packet(6, 1, &init(0x60001, 0x60001)));
        assert_eq!(shared.lock().unwrap().init_accepted, 1);
    }
}
