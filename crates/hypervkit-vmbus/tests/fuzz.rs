//! Property fuzz tests for the VMBus model, written after `hardening.rs` and the probe tests. Those feed random
//! messages and ring bytes and check "no panic, bounded state"; this file adds the properties they do not state:
//! the ring writer and reader follow a FIFO model through wraparound (including exactly when the ring is `Full`),
//! a refused write changes no byte of guest memory, a corrupted ring is drained within the bytes its indices claim,
//! message codecs are idempotent, and a GPADL assembled from random page lists comes back exactly or not at all.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::missing_panics_doc,
    clippy::unreadable_literal
)]

use std::collections::VecDeque;

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::message::{
    self, GuestMessage, HostMessage, Offer, Open, gpadl_messages,
};
use hypervkit_vmbus_protocol::ring::{WriteOutcome, split_gpadl};
use hypervkit_vmbus_protocol::synic::{MAX_PAYLOAD, SLOT_SIZE};
use hypervkit_vmbus_protocol::{HvMessage, Ring, SparseMemory};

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
    fn blob(&mut self, max: u64) -> Vec<u8> {
        let n = self.below(max) as usize;
        self.bytes(n)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

/// A ring of `pages` pages (header first) on discontiguous frame numbers, all backed.
fn ring(pages: u64, base: u64) -> (Ring, SparseMemory) {
    let pfns: Vec<u64> = (0..pages).map(|i| base + i * 3).collect();
    let mut mem = SparseMemory::new();
    for p in &pfns {
        mem.map_page(*p);
    }
    (Ring::new(pfns).unwrap(), mem)
}

/// Every byte of the ring's pages, for before/after comparison.
fn image(ring: &Ring, mem: &SparseMemory) -> Vec<Vec<u8>> {
    ring.pages()
        .iter()
        .map(|p| mem.read(p << 12, 4096).unwrap())
        .collect()
}

/// The writer and reader follow a FIFO model for rings of one to four data pages, through hundreds of wraps: a write
/// is `Written` exactly when the model has room (`size - used > total`), `Full` when it has not but the packet would fit
/// an empty ring, `Refused` when it could never fit; the reader returns packets in order, byte for byte, honouring
/// `max_packets` and `max_len`; both indices stay inside the data area and `(write - read) mod size` equals the bytes
/// the model holds.
#[test]
fn ring_writer_and_reader_follow_a_fifo_model_through_wraparound() {
    let mut total_wraps = 0u64;
    let mut ops = 0u64;
    for seed in 1..=6u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let data_pages = 1 + (seed - 1) % 4;
        let (ring, mut mem) = ring(data_pages + 1, 0x100 * seed);
        let size = ring.data_size();
        let mut fifo: VecDeque<Vec<u8>> = VecDeque::new();
        let mut used = 0usize;
        let mut written_bytes = 0usize;
        for step in 0..1_500u32 {
            ops += 1;
            if rng.below(3) != 0 {
                // Mostly small payloads, sometimes ones that approach or exceed the ring.
                let len = match rng.below(10) {
                    0 => rng.below(size as u64 + 64) as usize,
                    1 => 0,
                    _ => rng.below(300) as usize,
                };
                let payload = rng.bytes(len);
                let padded = len.div_ceil(8) * 8;
                let total = 16 + padded + 8;
                let before = image(&ring, &mem);
                let out = ring.try_write_packet_at(
                    &mut mem,
                    6,
                    rng.next(),
                    rng.next() as u16,
                    2,
                    &payload,
                );
                let expect = if total >= size {
                    WriteOutcome::Refused
                } else if size - used <= total {
                    WriteOutcome::Full
                } else {
                    WriteOutcome::Written
                };
                assert_eq!(
                    out, expect,
                    "seed {seed} step {step} len {len} used {used} size {size}"
                );
                if out == WriteOutcome::Written {
                    // Read back the packet bytes the model should see: header plus payload (no trailer).
                    let write_before = used; // only the count matters; content is checked on read
                    let _ = write_before;
                    used += total;
                    written_bytes += total;
                    let (w, r) = ring.indices(&mem).unwrap();
                    assert_eq!((w + size - r) % size, used % size);
                    let mut full = ring.peek(&mem, (w + size - total) % size, total - 8);
                    full.truncate(16 + len);
                    fifo.push_back(full);
                } else {
                    assert_eq!(
                        image(&ring, &mem),
                        before,
                        "a refused or full write changed memory"
                    );
                }
            } else {
                let max_packets = 1 + rng.below(4) as usize;
                let max_len = if rng.below(3) == 0 {
                    16 + rng.below(200) as usize
                } else {
                    usize::MAX
                };
                let got = ring.read_limited(&mut mem, max_packets, max_len);
                assert!(got.len() <= max_packets);
                let mut taken = 0;
                for p in &got {
                    let want = fifo
                        .pop_front()
                        .expect("reader returned a packet the model does not hold");
                    let padded_len = want.len().div_ceil(8) * 8;
                    assert_eq!(
                        p.len(),
                        padded_len,
                        "packet length is the header's length field"
                    );
                    assert_eq!(&p[..want.len()], &want[..]);
                    assert!(p.len() <= max_len);
                    used -= p.len() + 8;
                    taken += 1;
                }
                // Nothing was left unread that the limits allowed.
                if taken < max_packets {
                    match fifo.front() {
                        None => {}
                        Some(next) => assert!(
                            next.len().div_ceil(8) * 8 > max_len,
                            "stopped early at step {step}"
                        ),
                    }
                }
            }
            let (w, r) = ring.indices(&mem).unwrap();
            assert!(w < size && r < size, "indices left the data area");
            assert_eq!((w + size - r) % size, used % size);
            assert!(used < size, "8 bytes must stay free");
        }
        total_wraps += (written_bytes / size) as u64;
        // Drain what is left.
        while !fifo.is_empty() {
            let got = ring.read(&mut mem);
            assert!(!got.is_empty(), "model holds packets the reader cannot see");
            for p in got {
                let want = fifo.pop_front().unwrap();
                assert_eq!(&p[..want.len()], &want[..]);
            }
        }
    }
    assert!(total_wraps > 200, "wraps {total_wraps} in {ops} ops");
}

/// With random data in the ring and random indices (including equal, huge and past-the-end), a read consumes no more
/// than the bytes its indices claimed were pending, returns packets whose lengths are multiples of 8 within
/// `[16, size]`, leaves the read index at `(read + consumed) mod size`, and terminates; a write against the same
/// indices either succeeds with both indices inside the area or changes nothing at all.
#[test]
fn a_ring_with_random_contents_and_indices_is_drained_within_what_its_indices_claim() {
    let mut rng = Rng::new(0x1BAD_B002);
    let mut drained = 0u64;
    for iter in 0..3_000u32 {
        let pages = 2 + rng.below(3);
        let (ring, mut mem) = ring(pages, 0x40);
        let size = ring.data_size();
        // Random data area, but with plausible packet headers planted often so the reader gets past its first check.
        for (i, pfn) in ring.pages().iter().enumerate().skip(1) {
            let mut page = rng.bytes(4096);
            if rng.below(2) == 0 {
                for at in (0..4096).step_by(8 * (1 + rng.below(8) as usize)) {
                    let len8 = 2 + rng.below(40) as u16;
                    page[at + 2..at + 4].copy_from_slice(&2u16.to_le_bytes());
                    page[at + 4..at + 6].copy_from_slice(&len8.to_le_bytes());
                }
            }
            assert!(mem.write(pfn << 12, &page), "page {i}");
        }
        let (w, r) = match rng.below(4) {
            0 => (rng.next() as u32, rng.next() as u32),
            1 => (rng.below(size as u64) as u32, rng.below(size as u64) as u32),
            2 => (size as u32, rng.below(size as u64) as u32),
            _ => (0, rng.below(size as u64) as u32),
        };
        let mut head = Vec::new();
        head.extend_from_slice(&w.to_le_bytes());
        head.extend_from_slice(&r.to_le_bytes());
        assert!(mem.write(ring.pages()[0] << 12, &head));

        let w = w as usize;
        let r = r as usize;
        let before = image(&ring, &mem);
        if w < size && r < size {
            let pending = (w + size - r) % size;
            let packets = ring.read_limited(&mut mem, 64, 4096);
            let consumed: usize = packets.iter().map(|p| p.len() + 8).sum();
            assert!(
                consumed <= pending,
                "iter {iter}: consumed {consumed} of {pending}"
            );
            assert!(packets.len() <= 64);
            for p in &packets {
                assert!(p.len() >= 16 && p.len() % 8 == 0 && p.len() <= 4096.min(size));
            }
            let (w2, r2) = ring.indices(&mem).unwrap();
            assert_eq!(w2, w, "the reader must not move the write index");
            assert_eq!(r2, (r + consumed) % size);
            drained += consumed as u64;
        } else {
            assert!(
                ring.read(&mut mem).is_empty(),
                "iter {iter}: out-of-range indices must stop the reader"
            );
            assert_eq!(
                image(&ring, &mem),
                before,
                "a stopped reader changed memory"
            );
        }

        // The writer against whatever the indices are now.
        let snapshot = image(&ring, &mem);
        let payload = rng.blob(200);
        match ring.try_write_packet_at(&mut mem, 6, 1, 0, 2, &payload) {
            WriteOutcome::Written => {
                let (w3, r3) = ring.indices(&mem).unwrap();
                assert!(w3 < size && r3 < size);
            }
            WriteOutcome::Full | WriteOutcome::Refused => {
                assert_eq!(
                    image(&ring, &mem),
                    snapshot,
                    "iter {iter}: a refused write changed memory"
                );
            }
        }
    }
    assert!(drained > 0);
}

/// Splitting a page list at any offset yields two rings that are a partition of it (same pages, same order), and only
/// when each half has at least two pages.
#[test]
fn split_gpadl_partitions_the_pages_exactly() {
    let mut rng = Rng::new(0x5151);
    for _ in 0..4_000 {
        let n = rng.below(12) as usize;
        let pfns: Vec<u64> = (0..n).map(|_| rng.below(1 << 40)).collect();
        let off = match rng.below(4) {
            0 => u32::MAX,
            _ => rng.below(14) as u32,
        };
        match split_gpadl(&pfns, off) {
            Some((a, b)) => {
                let off = off as usize;
                assert!(off >= 2 && n - off >= 2);
                assert_eq!([a.pages(), b.pages()].concat(), pfns);
                assert_eq!(a.pages().len(), off);
            }
            None => assert!(off == 0 || off as usize + 2 > n || off < 2 || n < 4),
        }
    }
    // A frame number whose address does not fit u64 is refused, never wrapped.
    assert!(Ring::new(vec![1 << 52, 5]).is_none());
    assert!(Ring::new(vec![(1 << 52) - 1, 5]).is_some());
}

/// Guest messages that parse re-serialise to something that parses to the same value, and every host message built
/// by the host's own builders parses back to what built it; an `Offer` survives its own wire form for random fields.
#[test]
fn message_codecs_are_idempotent_over_random_bytes_and_round_trip_over_random_fields() {
    let mut rng = Rng::new(0xF00D);
    let mut parsed = 0u32;
    for _ in 0..30_000 {
        let len = rng.below(260) as usize;
        let mut m = rng.bytes(len);
        if len >= 4 && rng.below(4) != 0 {
            m[..4].copy_from_slice(&(rng.below(20) as u32).to_le_bytes());
        }
        if let Some(g) = GuestMessage::parse(&m) {
            parsed += 1;
            let again = g.to_message();
            let g2 = GuestMessage::parse(&again).expect("a message built from a parse must parse");
            // An OPEN is zero padded to its 120 user-data bytes on the wire, so only its fixed fields and the bytes
            // it carried are preserved; every other message is equal, and the second pass is a fixed point.
            if !matches!(g, GuestMessage::Open(_)) {
                assert_eq!(g2, g, "{m:02x?}");
            }
            assert_eq!(g2.to_message(), again);
        }
        let _ = HostMessage::parse(&m);
    }
    assert!(parsed > 10_000);

    for _ in 0..3_000 {
        let mut o = Offer::new(
            rng.bytes(16).try_into().unwrap(),
            rng.bytes(16).try_into().unwrap(),
            rng.next() as u32,
        );
        o.flags = rng.next() as u16;
        o.user_data.copy_from_slice(&rng.bytes(120));
        o.sub_channel_index = rng.next() as u16;
        o.monitor_id = rng.next() as u8;
        o.monitor_allocated = rng.below(2) == 0;
        o.dedicated_interrupt = rng.below(2) == 0;
        o.connection_id = rng.next() as u32;
        let m = o.to_message();
        assert_eq!(m.len(), message::OFFER_SIZE);
        assert_eq!(
            HostMessage::parse(&m),
            Some(HostMessage::Offer(Box::new(o)))
        );

        let open = Open {
            relid: rng.next() as u32,
            open_id: rng.next() as u32,
            ring_gpadl: rng.next() as u32,
            target_vcpu: rng.next() as u32,
            downstream_offset: rng.next() as u32,
            user_data: rng.blob(120),
        };
        let back = GuestMessage::parse(&open.to_message()).unwrap();
        let GuestMessage::Open(b) = back else {
            panic!("not an open")
        };
        // User data is zero padded to 120 bytes on the wire.
        assert_eq!(&b.user_data[..open.user_data.len()], &open.user_data[..]);
        assert!(b.user_data.len() <= message::USER_DATA_SIZE);
        assert_eq!(
            (b.relid, b.open_id, b.ring_gpadl, b.downstream_offset),
            (
                open.relid,
                open.open_id,
                open.ring_gpadl,
                open.downstream_offset
            )
        );
    }
}

/// A SynIC slot image of up to one slot (256 bytes): when it parses, the payload is at most 240 bytes and the image
/// re-serialises to the same message.
#[test]
fn a_parsed_synic_slot_never_carries_more_than_a_slots_payload() {
    let mut rng = Rng::new(0x5107);
    for _ in 0..30_000 {
        let len = rng.below(SLOT_SIZE as u64 + 1) as usize;
        let mut slot = rng.bytes(len);
        if len > 5 && rng.below(2) == 0 {
            slot[4] = 200 + rng.below(56) as u8;
        }
        if let Some(m) = HvMessage::from_bytes(&slot) {
            assert!(
                m.payload.len() <= MAX_PAYLOAD,
                "{len}-byte slot, size byte {}",
                slot[4]
            );
            assert_eq!(HvMessage::from_bytes(&m.to_bytes()), Some(m));
        }
    }
}

/// Reproducer of a bug fixed in `synic.rs` (the size byte is now refused above `MAX_PAYLOAD`): `HvMessage::from_bytes` bounds the size
/// byte only by the length of the slice it is given, so a slice longer than one slot (here 315 bytes, size byte 254)
/// parses to a 254-byte payload, over the 240-byte maximum the type documents, and `to_bytes` then truncates it.
/// The fix is one line in `synic.rs`: refuse `len > MAX_PAYLOAD`. Nothing in `src` calls `from_bytes` today.
#[test]
fn a_slice_longer_than_a_slot_cannot_make_an_oversized_payload() {
    let mut slot = vec![0u8; 315];
    slot[4] = 254;
    match HvMessage::from_bytes(&slot) {
        None => {}
        Some(m) => assert!(
            m.payload.len() <= MAX_PAYLOAD,
            "payload of {} bytes",
            m.payload.len()
        ),
    }
}

/// A GPADL sent as its header and bodies in order comes back byte-exact with exactly one `GPADL_CREATED` (status 0)
/// on the message that completes it; with any one body message dropped it is never created; and the stored page list
/// is never longer than the range bytes could carry.
#[test]
fn a_gpadl_assembles_exactly_or_not_at_all() {
    let mut rng = Rng::new(0x6AD1);
    for iter in 0..400u32 {
        let n = 1 + rng.below(300) as usize;
        let pfns: Vec<u64> = (0..n).map(|_| rng.below(1 << 36)).collect();
        let gpadl = 0xe000_0000 | iter;
        let msgs = gpadl_messages(1, gpadl, &pfns).unwrap();

        let mut h = Host::new(vec![Offer::new([1; 16], [2; 16], 1)]);
        let mut created = 0;
        for (i, m) in msgs.iter().enumerate() {
            let out = h.handle(m);
            for r in &out {
                assert_eq!(r.payload, message::gpadl_created(1, gpadl, 0));
                created += 1;
                assert_eq!(i, msgs.len() - 1, "created before the last message");
            }
        }
        assert_eq!(created, 1);
        assert_eq!(h.gpadl_pfns(gpadl), Some(&pfns[..]));
        // Teardown forgets it.
        h.handle(&message::gpadl_teardown(1, gpadl));
        assert!(h.gpadl_pfns(gpadl).is_none());

        if msgs.len() > 1 {
            let drop_at = 1 + rng.below(msgs.len() as u64 - 1) as usize;
            let mut h = Host::new(vec![Offer::new([1; 16], [2; 16], 1)]);
            for (i, m) in msgs.iter().enumerate() {
                if i != drop_at {
                    assert!(
                        h.handle(m).is_empty(),
                        "iter {iter}: a reply to an incomplete GPADL"
                    );
                }
            }
            assert!(h.gpadl_pfns(gpadl).is_none());
        }
    }
}

/// Random sequences over a small alphabet of relids, GPADL handles and offsets, each message built well enough to
/// reach deep: every reply the host makes parses, an `OPEN` that is accepted always has two rings of at least two
/// pages that are slices of a completed GPADL, and the host's tables never exceed their caps.
#[test]
fn random_sessions_over_a_small_alphabet_keep_the_host_consistent() {
    let mut rng = Rng::new(0xC0DE);
    let mut accepted = 0u32;
    for _ in 0..40 {
        let mut h = Host::new(vec![
            Offer::new([1; 16], [2; 16], 1),
            Offer::new([3; 16], [4; 16], 2),
        ]);
        for step in 0..400u32 {
            let relid = 1 + rng.below(3) as u32;
            let gpadl = 0xe0 + rng.below(4) as u32;
            let msg = match rng.below(8) {
                0 => message::InitiateContact {
                    version: 5 << 16 | rng.below(5) as u32,
                    ..Default::default()
                }
                .to_message(),
                1 | 2 => {
                    let pfns: Vec<u64> = (0..2 + rng.below(30)).map(|i| 0x1000 + i).collect();
                    let msgs = gpadl_messages(relid, gpadl, &pfns).unwrap();
                    msgs[rng.below(msgs.len() as u64) as usize].clone()
                }
                3 | 4 => Open {
                    relid,
                    open_id: step,
                    ring_gpadl: gpadl,
                    target_vcpu: 0,
                    downstream_offset: rng.below(34) as u32,
                    user_data: Vec::new(),
                }
                .to_message(),
                5 => message::close(relid),
                6 => message::gpadl_teardown(relid, gpadl),
                _ => message::request_offers(),
            };
            let is_open = message::message_kind(&msg) == Some(message::kind::OPEN);
            let out = h.handle(&msg);
            for r in &out {
                assert!(HostMessage::parse(&r.payload).is_some());
            }
            if is_open {
                if let Some(HostMessage::OpenResult(res)) =
                    out.first().and_then(|m| HostMessage::parse(&m.payload))
                {
                    if res.status == 0 {
                        accepted += 1;
                        let (a, b) = h.rings(res.relid).expect("an accepted open has rings");
                        let all = h.gpadl_pfns(gpadl).expect("its GPADL exists");
                        assert!(a.pages().len() >= 2 && b.pages().len() >= 2);
                        assert_eq!([a.pages(), b.pages()].concat(), all);
                    }
                }
            }
            assert!(h.channels().len() <= hypervkit_vmbus::host::MAX_CHANNELS);
            let mut relids: Vec<u32> = h.channels().iter().map(|c| c.open.relid).collect();
            relids.sort_unstable();
            relids.dedup();
            assert_eq!(
                relids.len(),
                h.channels().len(),
                "two open channels share a relid"
            );
        }
    }
    assert!(
        accepted > 20,
        "only {accepted} opens were accepted: the generator is too weak"
    );
}
