//! Seeded hostile-guest tests for the probe channel: the guest chooses ring indices, descriptors, GPADL ranges and
//! packet bytes, and none of it may panic, hang or make the probe hold more than its caps.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]
#![allow(
    clippy::assert_is_empty,
    clippy::items_after_statements,
    clippy::single_char_pattern
)]
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::range_plus_one
)]

mod common;

use common::{INSTANCE, SCSI_LIKE, guest};
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::host::MAX_GPADLS;
use hypervkit_vmbus::probe::{
    MAX_PROBE_BYTES, MAX_PROBE_EVENTS, MAX_PROBE_PACKETS, MAX_PROBE_PACKETS_PER_POLL, ProbeEvent,
};
use hypervkit_vmbus::{Host, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::message::GPADL_FAILED;
use hypervkit_vmbus_protocol::message::{self, Open};
use hypervkit_vmbus_protocol::{Packet, SparseMemory};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
    fn edge32(&mut self) -> u32 {
        match self.below(8) {
            0 => 0,
            1 => u32::MAX,
            2 => 0x8000_0000,
            3 => 8,
            4 => self.below(64) as u32 * 8,
            _ => self.next() as u32,
        }
    }
}

/// Everything a probe may hold, checked after each step.
fn check(h: &mut Host, id: hypervkit_vmbus::ChannelId, last_seq: &mut Option<u64>) {
    let recs = h.drain_probe(id);
    let mut packets = 0;
    let mut bytes = 0;
    let mut events = 0;
    for r in &recs {
        assert!(last_seq.is_none_or(|l| r.seq > l), "sequence numbers rise");
        *last_seq = Some(r.seq);
        match &r.event {
            ProbeEvent::Packet(p) => {
                packets += 1;
                bytes += p.bytes.len();
                assert!(p.bytes.len() >= 16);
                let _ = p.payload();
                let _ = p.kind();
            }
            ProbeEvent::Stalled { bytes: b, .. } => {
                events += 1;
                bytes += b.len();
            }
            ProbeEvent::Reply { reply, .. } => {
                events += 1;
                bytes += reply.payload.len();
            }
            _ => events += 1,
        }
        assert!(!r.to_string().is_empty());
    }
    assert!(packets <= MAX_PROBE_PACKETS);
    assert!(events <= MAX_PROBE_EVENTS);
    assert!(bytes <= MAX_PROBE_BYTES);
}

#[test]
fn random_ring_bytes_never_panic_and_stay_bounded() {
    let mut rng = Rng::new(0x5eed_0001_0203_0405);
    for round in 0..400 {
        let mut g = guest(4 + 2 * rng.below(20));
        g.host.drain_probe(g.id);
        let mut last = None;
        for _ in 0..6 {
            // Random bytes over the first data pages and a random header.
            for ring in [g.send.clone(), g.recv.clone()] {
                let n = (rng.below(3 * 4096)) as usize;
                let _ = g
                    .mem
                    .write(ring.byte_gpa(0), &rng.bytes(n.min(ring.data_size())));
                if rng.below(2) == 0 {
                    let mut head = Vec::new();
                    head.extend_from_slice(&rng.edge32().to_le_bytes());
                    head.extend_from_slice(&rng.edge32().to_le_bytes());
                    let _ = g.mem.write(ring.pages()[0] << 12, &head);
                }
            }
            if round % 3 == 0 {
                g.host.set_probe_responder(g.id, Box::new(EchoAll));
            }
            let polled = g.poll();
            assert!(polled <= MAX_PROBE_PACKETS_PER_POLL);
            check(&mut g.host, g.id, &mut last);
        }
    }
}

struct EchoAll;
impl ProbeResponder for EchoAll {
    fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
        vec![Reply {
            packet_type: p.packet_type,
            flags: p.flags,
            transaction_id: p.transaction_id,
            payload: p.payload().iter().copied().take(64).collect(),
        }]
    }
}

#[test]
fn random_descriptors_over_valid_framing_never_panic() {
    // Valid indices and trailers, hostile descriptor fields: the probe must record or stall, never loop.
    let mut rng = Rng::new(0xabad_1dea);
    for _ in 0..300 {
        let mut g = guest(16);
        g.host.drain_probe(g.id);
        let mut last = None;
        for _ in 0..40 {
            let extra = rng.below(5) as usize * 8;
            let mut d = rng.bytes(16 + extra);
            if rng.below(2) == 0 {
                // A plausible length with random type, flags, transaction id and data offset.
                let units = (d.len() / 8) as u16;
                d[4..6].copy_from_slice(&units.to_le_bytes());
            }
            let before = g.send.indices(&g.mem).unwrap();
            let size = g.send.data_size();
            let at = before.0;
            let mut framed = d.clone();
            framed.extend_from_slice(&((at as u64) << 32).to_le_bytes());
            for (i, chunk) in framed.chunks(1).enumerate() {
                let _ = g.mem.write(g.send.byte_gpa((at + i) % size), chunk);
            }
            let next = ((at + framed.len()) % size) as u32;
            let _ = g.mem.write(g.send.pages()[0] << 12, &next.to_le_bytes());
            g.poll();
            check(&mut g.host, g.id, &mut last);
            // Guest resynchronises by catching the read index up, as a reset ring would.
            let w = g.send.indices(&g.mem).unwrap().0 as u32;
            let _ = g.mem.write((g.send.pages()[0] << 12) + 4, &w.to_le_bytes());
        }
    }
}

#[test]
fn hostile_gpadls_for_a_probe_are_bounded() {
    let mut rng = Rng::new(0x6a_9ad1_5eed);
    let mut h = Host::default();
    let id = h.offer_probe(SCSI_LIKE, INSTANCE, "p");
    // More GPADL handles than the host tracks: the rest are refused.
    let mut failed = 0;
    for gpadl in 0..(MAX_GPADLS as u32 + 40) {
        let out = h.handle(&message::gpadl_header(
            id.0,
            gpadl,
            0xffff,
            0xffff,
            &rng.bytes(200),
        ));
        for m in out {
            if m.payload == message::gpadl_created(id.0, gpadl, GPADL_FAILED) {
                failed += 1;
            }
        }
    }
    assert!(failed >= 40);
    // A header with the largest counts and a body claiming a huge fill never allocates past the range length.
    for _ in 0..200 {
        let gpadl = rng.below(300) as u32;
        let _ = h.handle(&message::gpadl_body(1, gpadl, &rng.bytes(220)));
    }
    let recs = h.drain_probe(id);
    assert!(recs.len() <= MAX_PROBE_EVENTS + MAX_PROBE_PACKETS);
    // Opening on a GPADL that parsed to garbage does not give rings, and polling is a no-op.
    h.handle(
        &Open {
            relid: id.0,
            open_id: 1,
            ring_gpadl: 3,
            target_vcpu: 0,
            downstream_offset: 1,
            user_data: vec![],
        }
        .to_message(),
    );
    let mut mem = SparseMemory::new();
    assert_eq!(h.poll_probes(&mut mem), 0);
}

#[test]
fn open_close_churn_is_bounded() {
    let mut g = guest(8);
    for i in 0..(MAX_PROBE_EVENTS as u32 * 3) {
        g.host.handle(&message::close(g.id.0));
        g.host.handle(
            &Open {
                relid: g.id.0,
                open_id: i,
                ring_gpadl: 0xe100,
                target_vcpu: 0,
                downstream_offset: 4,
                user_data: vec![0; 120],
            }
            .to_message(),
        );
    }
    let recs = g.host.drain_probe(g.id);
    assert!(recs.len() <= MAX_PROBE_EVENTS);
    assert!(g.host.probe_stats(g.id).unwrap().events_overflowed > 0);
}

#[test]
fn unmapped_ring_pages_read_as_nothing() {
    // Rings whose pages the guest never backed: the header cannot be read, so the probe does nothing.
    let mut g = guest(8);
    let mut empty = SparseMemory::new();
    assert_eq!(g.host.poll_probes(&mut empty), 0);
    // A mapped header over unmapped data pages: the descriptor reads as zeros and stalls, once.
    let head = g.send.pages()[0];
    empty.map_page(head);
    assert!(empty.write(head << 12, &32u32.to_le_bytes()));
    assert_eq!(g.host.poll_probes(&mut empty), 0);
    assert_eq!(g.host.poll_probes(&mut empty), 0);
    let stalls: Vec<_> = g
        .host
        .drain_probe(g.id)
        .into_iter()
        .filter(|r| matches!(r.event, ProbeEvent::Stalled { .. }))
        .collect();
    assert_eq!(stalls.len(), 1);
}
