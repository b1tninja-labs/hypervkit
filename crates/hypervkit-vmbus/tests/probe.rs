//! The probe channel through the host API, with a scripted fake guest.
#![allow(
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::cast_possible_truncation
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
use hypervkit_vmbus::probe::{
    MAX_PROBE_BYTES, MAX_PROBE_PACKETS, MAX_REPLIES_PER_PACKET, ProbeEvent,
};
use hypervkit_vmbus::{Host, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::Packet;
use hypervkit_vmbus_protocol::message::{self, Offer};
use hypervkit_vmbus_protocol::packet::PacketKind;

fn packets(records: &[hypervkit_vmbus::ProbeRecord]) -> Vec<&Packet> {
    records
        .iter()
        .filter_map(|r| match &r.event {
            ProbeEvent::Packet(p) => Some(p),
            _ => None,
        })
        .collect()
}

#[test]
fn offers_are_appended_and_existing_ones_are_byte_identical() {
    let ic = Offer::new(common::IC_CLASS, [0x11; 16], 1);
    let mut plain = Host::new(vec![ic.clone()]);
    let before = plain.handle(&message::request_offers());
    let mut h = Host::new(vec![ic.clone()]);
    let id = h.offer_probe(SCSI_LIKE, INSTANCE, "p");
    assert_eq!(id.0, 2);
    let after = h.handle(&message::request_offers());
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after[0], before[0]);
    assert_eq!(after[0].payload, ic.to_message());
    assert_eq!(
        after[1].payload,
        Offer::new(SCSI_LIKE, INSTANCE, 2).to_message()
    );
    assert_eq!(after[2], before[1]);
    assert_eq!(h.probe_name(id), Some("p"));
    assert_eq!(h.probe_guids(id), Some((SCSI_LIKE, INSTANCE)));
    // A second probe gets the next relid.
    assert_eq!(h.offer_probe([1; 16], [2; 16], "q").0, 3);
    // An empty host numbers from 1.
    assert_eq!(Host::default().offer_probe([0; 16], [0; 16], "x").0, 1);
}

#[test]
fn offer_gpadl_and_open_are_recorded_and_answered() {
    let mut g = guest(16);
    let recs = g.host.drain_probe(g.id);
    assert!(matches!(
        recs[0].event,
        ProbeEvent::Gpadl {
            gpadl: 0xe100,
            created: true,
            pages: 16
        }
    ));
    match &recs[1].event {
        ProbeEvent::Opened {
            open_id,
            ring_gpadl,
            downstream_offset,
            user_data,
            ..
        } => {
            assert_eq!((*open_id, *ring_gpadl, *downstream_offset), (7, 0xe100, 8));
            assert_eq!(
                user_data.len(),
                120,
                "the parsed OPEN pads user data to 120 bytes"
            );
            assert_eq!(&user_data[..8], &[0xab; 8]);
        }
        other => panic!("{other:?}"),
    }
    g.host.handle(&message::close(g.id.0));
    let recs = g.host.drain_probe(g.id);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].event, ProbeEvent::Closed);
    assert_eq!(g.poll(), 0, "a closed channel is not read");
}

#[test]
fn a_hundred_packets_are_recorded_in_order_and_verbatim() {
    let mut g = guest(16);
    g.host.drain_probe(g.id);
    for i in 0..100u64 {
        let payload: Vec<u8> = (0..(i % 23) as u8).map(|b| b ^ i as u8).collect();
        assert!(g.put(
            if i % 2 == 0 { 6 } else { 9 },
            1000 + i,
            (i % 4) as u16,
            &payload
        ));
    }
    assert_eq!(g.poll(), 100);
    let recs = g.host.drain_probe(g.id);
    let seqs: Vec<u64> = recs.iter().map(|r| r.seq).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    let ps = packets(&recs);
    assert_eq!(ps.len(), 100);
    for (i, p) in ps.iter().enumerate() {
        let i = i as u64;
        assert_eq!(p.transaction_id, 1000 + i);
        assert_eq!(p.flags, (i % 4) as u16);
        assert_eq!(
            p.kind(),
            if i % 2 == 0 {
                PacketKind::Inband
            } else {
                PacketKind::GpaDirect
            }
        );
        let want: Vec<u8> = (0..(i % 23) as u8).map(|b| b ^ i as u8).collect();
        assert_eq!(&p.payload()[..want.len()], &want[..]);
        assert!(
            p.payload()[want.len()..].iter().all(|b| *b == 0),
            "padding only"
        );
        assert_eq!(p.completion_requested(), (i % 4) & 1 == 1);
        assert_eq!(usize::from(p.length) * 8, p.bytes.len());
    }
    assert_eq!(g.host.probe_stats(g.id).unwrap().packets_seen, 100);
    // The guest's ring was consumed.
    assert!(g.put(6, 1, 0, b"more"));
}

#[test]
fn nothing_is_written_to_the_guest_without_a_responder() {
    let mut g = guest(16);
    for i in 0..10 {
        g.put(6, i, 1, b"hello");
    }
    g.poll();
    assert!(g.recv.read(&mut g.mem).is_empty());
    assert_eq!(g.recv.indices(&g.mem), Some((0, 0)));
}

#[test]
fn a_packet_cap_overflow_is_counted_not_stored() {
    let mut g = guest(130);
    let n = MAX_PROBE_PACKETS + 104;
    for i in 0..n {
        assert!(g.put(6, i as u64, 0, b"12345678"), "{i}");
    }
    assert_eq!(g.poll(), MAX_PROBE_PACKETS);
    assert_eq!(g.poll(), 104);
    let recs = g.host.drain_probe(g.id);
    assert_eq!(packets(&recs).len(), MAX_PROBE_PACKETS);
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.packets_seen, n as u64);
    assert_eq!(s.packets_overflowed, 104);
    // Sequence numbers show the gap: the last stored is not the last seen.
    let last = recs.last().unwrap().seq;
    assert!(last < recs.len() as u64 + 104 + 2);
    // After a drain there is room again.
    g.put(6, 9999, 0, b"x");
    g.poll();
    assert_eq!(packets(&g.host.drain_probe(g.id)).len(), 1);
}

#[test]
fn a_byte_cap_overflow_is_counted_not_stored() {
    let mut g = guest(802);
    let big = vec![0x5a; 100_000];
    for i in 0..12 {
        assert!(g.put(6, i, 0, &big));
    }
    assert_eq!(g.poll(), 12);
    let recs = g.host.drain_probe(g.id);
    let kept = packets(&recs);
    let stored: usize = kept.iter().map(|p| p.bytes.len()).sum();
    assert!(stored <= MAX_PROBE_BYTES);
    assert_eq!(kept.len(), 10);
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.packets_overflowed, 2);
    assert_eq!(s.bytes_overflowed, 2 * (100_000 + 16) as u64);
}

#[test]
fn wrapped_packets_read_back_exactly() {
    let mut g = guest(8); // 3 data pages each way
    for i in 0..60u64 {
        let payload = vec![i as u8; 1000 + (i as usize % 7)];
        assert!(g.put(6, i, 0, &payload), "{i}");
        assert!(g.put(7, i + 500, 0, &payload[..10]));
        assert_eq!(g.poll(), 2);
        let ps = g.host.drain_probe(g.id);
        let ps = packets(&ps);
        assert_eq!(ps[0].payload()[..payload.len()], payload[..]);
        assert_eq!(ps[1].kind(), PacketKind::TransferPages);
    }
}

struct Echo;
impl ProbeResponder for Echo {
    fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
        if p.completion_requested() {
            vec![Reply {
                packet_type: 0xb,
                flags: 0,
                transaction_id: p.transaction_id,
                payload: p.payload().to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn responder_replies_appear_in_the_guests_receive_ring() {
    let mut g = guest(16);
    assert!(g.host.set_probe_responder(g.id, Box::new(Echo)));
    assert!(
        !g.host
            .set_probe_responder(hypervkit_vmbus::ChannelId(99), Box::new(Echo))
    );
    g.put(6, 11, 1, b"abcdefgh");
    g.put(6, 12, 0, b"quiet...");
    g.put(6, 13, 1, b"12345678");
    g.poll();
    let got = g.recv.read(&mut g.mem);
    assert_eq!(got.len(), 2);
    for (pkt, (txid, body)) in got.iter().zip([(11u64, b"abcdefgh"), (13, b"12345678")]) {
        let p = Packet::from_bytes(0, pkt.clone()).unwrap();
        assert_eq!((p.kind(), p.transaction_id), (PacketKind::Completion, txid));
        assert_eq!(&p.payload()[..8], body);
    }
    let recs = g.host.drain_probe(g.id);
    let replies = recs
        .iter()
        .filter(|r| matches!(r.event, ProbeEvent::Reply { written: true, .. }))
        .count();
    assert_eq!(replies, 2);
    assert_eq!(g.host.probe_stats(g.id).unwrap().replies_sent, 2);
}

struct Flood;
impl ProbeResponder for Flood {
    fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
        (0..100)
            .map(|_| Reply::inband(p.transaction_id, vec![0; 64]))
            .collect()
    }
}

#[test]
fn replies_are_bounded_and_a_full_ring_is_counted() {
    let mut g = guest(8);
    g.host.set_probe_responder(g.id, Box::new(Flood));
    g.put(6, 1, 0, b"x");
    g.poll();
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.replies_sent + s.replies_dropped, 100);
    assert!(s.replies_sent <= MAX_REPLIES_PER_PACKET as u64);
    // Keep going until the guest ring (never read) is full: refusals are counted, nothing panics.
    for i in 0..200 {
        g.put(6, i, 0, b"x");
        g.poll();
    }
    let s = g.host.probe_stats(g.id).unwrap();
    // `replies_dropped` stays above zero here because `Flood` returns more than MAX_REPLIES_PER_PACKET replies each
    // time. This test used to pin a second thing: that a full ring turned replies into `written: false` records, i.e.
    // that a reply the ring had no room for was silently lost (the guest then hangs on that command). That behaviour
    // was the bug; a full ring now defers the reply instead (`a_full_receive_ring_defers_*` below), so the assertion
    // is that the full ring was noticed and nothing was written past it.
    assert!(s.replies_dropped > 0);
    assert!(s.replies_deferred > 0, "{s:?}");
    assert!(s.backpressure_polls > 0, "{s:?}");
    let recs = g.host.drain_probe(g.id);
    assert!(
        !recs
            .iter()
            .any(|r| matches!(r.event, ProbeEvent::Reply { written: false, .. })),
        "a reply the ring merely had no room for is deferred, not recorded as lost"
    );
}

/// One 64-byte reply (88 bytes in the ring) per packet.
struct Answer;
impl ProbeResponder for Answer {
    fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
        vec![Reply::inband(p.transaction_id, vec![7; 64])]
    }
}

#[test]
fn a_full_receive_ring_defers_replies_until_the_guest_reads() {
    // Two pages each way: a 4096-byte receive data area holds 46 replies of 88 bytes and keeps 8 bytes free.
    let mut g = guest(4);
    g.host.set_probe_responder(g.id, Box::new(Answer));
    for txid in 0..100u64 {
        assert!(g.put(6, txid, 1, &[0; 8]), "request {txid}");
    }
    let mut seen: Vec<u64> = Vec::new();
    let first = g.poll();
    assert_eq!(first, 47, "the 47th request was read and its reply waits");
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(
        (s.replies_sent, s.replies_deferred, s.replies_dropped),
        (46, 1, 0)
    );
    assert_eq!(s.backpressure_polls, 1);
    // The guest has not read: nothing more is read or answered, and the wait is counted again.
    assert_eq!(g.poll(), 0);
    assert_eq!(g.poll(), 0);
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.packets_seen, 47);
    assert_eq!(s.replies_sent, 46);
    assert_eq!(s.replies_deferred, 1, "one reply, counted once");
    assert_eq!(s.backpressure_polls, 3);
    // Now the guest reads, and the host catches up round by round; no reply is lost and the order is kept.
    for _ in 0..20 {
        for pkt in g.recv.read(&mut g.mem) {
            seen.push(Packet::from_bytes(0, pkt).unwrap().transaction_id);
        }
        g.poll();
    }
    for pkt in g.recv.read(&mut g.mem) {
        seen.push(Packet::from_bytes(0, pkt).unwrap().transaction_id);
    }
    assert_eq!(seen, (0..100u64).collect::<Vec<_>>());
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(
        (s.packets_seen, s.replies_sent, s.replies_dropped),
        (100, 100, 0)
    );
}

#[test]
fn a_reply_larger_than_the_ring_is_dropped_not_waited_for_forever() {
    struct Huge;
    impl ProbeResponder for Huge {
        fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
            vec![Reply::inband(p.transaction_id, vec![0; 8000])]
        }
    }
    let mut g = guest(4);
    g.host.set_probe_responder(g.id, Box::new(Huge));
    assert!(g.put(6, 1, 1, &[0; 8]));
    assert!(g.put(6, 2, 1, &[0; 8]));
    assert_eq!(g.poll(), 2, "never waits on a reply that cannot fit");
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(
        (s.replies_sent, s.replies_dropped, s.replies_deferred),
        (0, 2, 0)
    );
}

/// Makes `ops` reads of `len` bytes at an unbacked address for every packet.
struct Greedy {
    ops: usize,
    len: usize,
}
impl ProbeResponder for Greedy {
    fn on_packet(&mut self, _p: &Packet) -> Vec<Reply> {
        Vec::new()
    }
    fn on_packet_with_memory(
        &mut self,
        _p: &Packet,
        memory: &mut hypervkit_vmbus::ProbeMemory<'_>,
    ) -> Vec<Reply> {
        for _ in 0..self.ops {
            let _ = memory.read_gpa(0x9000_0000, self.len);
        }
        Vec::new()
    }
}

#[test]
fn the_memory_operations_of_one_poll_are_capped_across_packets() {
    let mut g = guest(16);
    g.host
        .set_probe_responder(g.id, Box::new(Greedy { ops: 60, len: 1 }));
    for txid in 0..100u64 {
        assert!(g.put(6, txid, 0, &[0; 8]));
    }
    // 60 operations per packet against 1024 per poll: the poll stops once another call could not be covered.
    let first = g.poll();
    assert!(
        (16..=18).contains(&first),
        "the first poll read {first} of 100 packets"
    );
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.budget_limited_polls, 1);
    let mut total = first;
    while total < 100 {
        let n = g.poll();
        assert!(n > 0, "the rest is read by later polls");
        total += n;
    }
    assert_eq!(total, 100);
    let s = g.host.probe_stats(g.id).unwrap();
    assert_eq!(s.packets_seen, 100);
    // Every refused read is counted, by reason; the budget itself never refused one (the poll stopped first).
    assert_eq!(s.memory_failures, 6000);
    assert_eq!(s.memory_failure_reasons.unbacked, 6000);
    assert_eq!(s.memory_failure_reasons.total(), 6000);
    assert_eq!(s.memory_failure_reasons.poll_budget, 0);
}

#[test]
fn the_memory_bytes_of_one_poll_are_capped_across_packets() {
    let mut g = guest(16);
    // 64 operations of 64 KiB: 4 MiB charged per packet against 16 MiB per poll.
    g.host.set_probe_responder(
        g.id,
        Box::new(Greedy {
            ops: 64,
            len: 64 * 1024,
        }),
    );
    for txid in 0..10u64 {
        assert!(g.put(6, txid, 0, &[0; 8]));
    }
    let first = g.poll();
    assert!(
        (3..=5).contains(&first),
        "the first poll read {first} of 10"
    );
    assert_eq!(g.host.probe_stats(g.id).unwrap().budget_limited_polls, 1);
}

#[test]
fn drain_is_idempotent_and_sequence_numbers_continue() {
    let mut g = guest(16);
    g.put(6, 1, 0, b"a");
    g.poll();
    let first = g.host.drain_probe(g.id);
    assert!(!first.is_empty());
    assert!(g.host.drain_probe(g.id).is_empty());
    assert!(g.host.drain_probe(g.id).is_empty());
    assert_eq!(g.poll(), 0, "a second poll sees nothing new");
    assert!(g.host.drain_probe(g.id).is_empty());
    g.put(6, 2, 0, b"b");
    g.poll();
    let second = g.host.drain_probe(g.id);
    assert_eq!(second.len(), 1);
    assert!(second[0].seq > first.last().unwrap().seq);
    assert!(
        g.host
            .drain_probe(hypervkit_vmbus::ChannelId(77))
            .is_empty()
    );
}

#[test]
fn display_is_a_hexdump_with_ring_offsets() {
    let mut g = guest(16);
    g.host.drain_probe(g.id);
    g.put(6, 0x77, 1, b"Hello, ring!");
    g.poll();
    let text = g.host.drain_probe(g.id)[0].to_string();
    assert!(text.starts_with("#"), "{text}");
    assert!(
        text.contains("packet @0x0 type=0x6(inband) flags=0x0001 txid=0x77"),
        "{text}"
    );
    assert!(text.contains("000000  06 00 02 00"), "{text}");
    assert!(text.contains("|Hello, ring!"), "{text}");
    // The second packet starts after the first plus its 8-byte trailer.
    g.put(6, 1, 0, b"z");
    g.poll();
    let text = g.host.drain_probe(g.id)[0].to_string();
    assert!(text.contains("@0x30 ") || text.contains("@0x28 "), "{text}");
}

#[test]
fn hostile_ring_contents_stall_without_a_panic_and_are_recorded_once() {
    let mut g = guest(16);
    g.host.drain_probe(g.id);
    // A descriptor whose length field is 0xffff units (past the ring), with a write index that says it is pending.
    let head = g.send.pages()[0] << 12;
    use hypervkit_mem::GuestMemory;
    let mut d = vec![0u8; 16];
    d[0] = 6;
    d[2] = 2;
    d[4] = 0xff;
    d[5] = 0xff;
    assert!(g.mem.write(g.send.byte_gpa(0), &d));
    assert!(g.mem.write(head, &64u32.to_le_bytes()));
    assert_eq!(g.poll(), 0);
    assert_eq!(g.poll(), 0);
    let recs = g.host.drain_probe(g.id);
    assert_eq!(recs.len(), 1, "one stall record, not one per poll");
    match &recs[0].event {
        ProbeEvent::Stalled {
            write, read, bytes, ..
        } => {
            assert_eq!((*write, *read), (64, 0));
            assert_eq!(&bytes[..6], &d[..6]);
        }
        other => panic!("{other:?}"),
    }
    assert!(recs[0].to_string().contains("stalled"));
    // Indices past the ring.
    assert!(g.mem.write(head, &0xffff_ffffu32.to_le_bytes()));
    assert_eq!(g.poll(), 0);
    assert!(matches!(
        g.host.drain_probe(g.id)[0].event,
        ProbeEvent::Stalled { bytes: ref b, .. } if b.is_empty()
    ));
    assert_eq!(g.host.probe_stats(g.id).unwrap().stalls, 2);
}

/// A memory whose contents become `future` at the `switch_at`-th read of the send ring's header page: the guest writing
/// while the host reads.
struct Racy {
    now: std::cell::RefCell<hypervkit_vmbus_protocol::SparseMemory>,
    future: std::cell::RefCell<Option<hypervkit_vmbus_protocol::SparseMemory>>,
    head: u64,
    head_reads: std::cell::Cell<u32>,
    switch_at: u32,
}

impl hypervkit_mem::GuestMemory for Racy {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        if gpa == self.head {
            self.head_reads.set(self.head_reads.get() + 1);
            if self.head_reads.get() == self.switch_at {
                if let Some(next) = self.future.borrow_mut().take() {
                    *self.now.borrow_mut() = next;
                }
            }
        }
        hypervkit_mem::GuestMemory::read(&*self.now.borrow(), gpa, buf)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        hypervkit_mem::GuestMemory::write(&mut *self.now.borrow_mut(), gpa, bytes)
    }
}

#[test]
fn a_packet_the_guest_writes_while_the_host_reads_is_not_recorded_as_a_stall() {
    // `switch_at` 4 lands the write inside the read, 5 between the read and the check that follows it.
    for switch_at in [4, 5] {
        let mut g = guest(16);
        g.host.drain_probe(g.id);
        let mut future = g.mem.clone();
        assert!(g.send.write_packet(&mut future, 6, 9, 0, b"late"));
        let mut racy = Racy {
            now: std::cell::RefCell::new(g.mem.clone()),
            future: std::cell::RefCell::new(Some(future)),
            head: g.send.pages()[0] << 12,
            head_reads: std::cell::Cell::new(0),
            switch_at,
        };
        g.host.poll_probes(&mut racy);
        // Whatever this poll took, the next one takes the rest; and nothing was ever a stall.
        g.host.poll_probes(&mut racy);
        let recs = g.host.drain_probe(g.id);
        assert!(
            recs.iter()
                .all(|r| !matches!(r.event, ProbeEvent::Stalled { .. })),
            "switch_at {switch_at}: {recs:?}"
        );
        assert_eq!(packets(&recs).len(), 1, "switch_at {switch_at}");
        assert_eq!(g.host.probe_stats(g.id).unwrap().stalls, 0);
    }
}
