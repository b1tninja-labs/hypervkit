//! Seeded, deterministic, dependency-free fuzz of the guest-facing surface of `hypervkit-monitor` that no seeded loop
//! of 20,000 or more iterations covered: the hypercall dispatcher, the absent-target SRB answer and the storvsc
//! responder's packet parser, in both profiles, through the public API only.
//!
//! Per case: no panic; every status, reply and log is inside the crate's named caps; accepted inputs satisfy their
//! invariants (a completion echoes the guest's transaction id, the bytes handed to guest memory are a prefix of
//! the fixed answer, never cross a page and never exceed what the guest announced, the counters add up).
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use hypervkit_mem::GuestMemory;
use hypervkit_monitor::hypercall::LOG_LIMIT;
use hypervkit_monitor::storvsc::{
    GuestWrite, MAX_DMA_BYTES, StorProfile, StorvscResponder, answer_srb_for,
};
use hypervkit_monitor::{Effect, HypercallHandler};
use hypervkit_storvsc_protocol::{VSTOR_PACKET_LEN, op};
use hypervkit_vmbus::Host;
use hypervkit_vmbus::probe::ProbeResponder;
use hypervkit_vmbus_protocol::message::Offer;
use hypervkit_vmbus_protocol::packet::Packet;
use hypervkit_vmbus_protocol::{SparseMemory, synic};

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
        self.next() % n
    }
    fn len(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn u32(&mut self) -> u32 {
        (self.next() >> 20) as u32
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.len(v.len())]
    }
}

// ---- hypercalls ----

const HV_POST_MESSAGE: u64 = 0x5c;
const HV_SIGNAL_EVENT: u64 = 0x5d;

fn hypercall_run(seed: u64, iterations: u32) {
    let mut rng = Rng::new(seed);
    let mut mem = SparseMemory::new();
    for pfn in 0x10..0x18u64 {
        mem.map_page(pfn);
    }
    let mut host = Host::new(vec![Offer::new([1; 16], [2; 16], 1)]);
    let mut h = HypercallHandler::new();
    let mut calls = 0u64;
    let (mut posts, mut max_replies) = (0u32, 0usize);
    for i in 0..iterations {
        // A message page: connection id, type, size, then a channel message. Rewritten most iterations.
        if rng.below(4) != 0 {
            let base = (0x10 + rng.below(8)) << 12;
            let size = rng.pick(&[0u32, 8, 16, 24, 40, 240, 241, 4096, u32::MAX]);
            let mut page = vec![0u8; 16 + 240];
            let conn = rng.u32();
            let conn = rng.pick(&[1u32, 0x10, 0x11, 0xffff, conn]);
            page[0..4].copy_from_slice(&conn.to_le_bytes());
            page[8..12].copy_from_slice(&1u32.to_le_bytes());
            page[12..16].copy_from_slice(&size.to_le_bytes());
            for b in &mut page[16..] {
                *b = if rng.below(3) == 0 { rng.byte() } else { 0 };
            }
            // The channel message type: mostly a real one (1..=17), now and then anything.
            let kind = if rng.below(8) == 0 {
                rng.u32()
            } else {
                1 + rng.below(17) as u32
            };
            page[16..20].copy_from_slice(&kind.to_le_bytes());
            let _ = mem.write(base, &page);
        }
        let code = match rng.below(10) {
            0..=3 => HV_POST_MESSAGE,
            4..=5 => HV_SIGNAL_EVENT,
            6 => rng.below(0x200),
            7 => 0x8001,
            _ => rng.below(0x10000),
        };
        let fast = if rng.below(3) == 0 { 1u64 << 16 } else { 0 };
        let control = code
            | fast
            | if rng.below(6) == 0 {
                rng.next() & !0x1_ffff
            } else {
                0
            };
        let gpa = match rng.below(8) {
            0 => u64::MAX - rng.below(32),
            1 => rng.next(),
            2 => 0x30 << 12, // unmapped
            3 => ((0x10 + rng.below(8)) << 12) + rng.below(4096),
            4 => ((0x17) << 12) + 4096 - rng.below(32), // straddles the end of the mapped range
            _ => (0x10 + rng.below(8)) << 12,
        };
        let out = h.handle(control, gpa, &mem, &mut host);
        calls += 1;
        let served = matches!(control & 0xffff, HV_POST_MESSAGE | HV_SIGNAL_EVENT);
        assert_eq!(
            out.status,
            if served { 0 } else { 2 },
            "iteration {i}: control {control:#x}"
        );
        match &out.effect {
            Effect::None => {}
            Effect::SignalEvent { .. } => assert_eq!(control & 0xffff, HV_SIGNAL_EVENT),
            Effect::PostMessage { replies, size, .. } => {
                assert_eq!(control & 0xffff, HV_POST_MESSAGE);
                assert!(
                    control & (1 << 16) == 0,
                    "the fast form posts nothing to the host"
                );
                posts += 1;
                max_replies = max_replies.max(replies.len());
                assert!(
                    replies.len() <= 16,
                    "iteration {i}: {} replies",
                    replies.len()
                );
                for r in replies {
                    assert!(
                        r.payload.len() <= synic::MAX_PAYLOAD,
                        "reply payload {}",
                        r.payload.len()
                    );
                }
                let _ = size;
            }
        }
        let total: u64 = h.counts().values().map(|&c| u64::from(c)).sum();
        assert_eq!(total, calls);
        assert!(h.log().len() <= 2 * LOG_LIMIT, "log {}", h.log().len());
    }
    assert!(
        posts > iterations / 20,
        "only {posts} posts reached the host"
    );
    assert!(max_replies >= 1, "no post ever drew a reply");
}

#[test]
fn random_hypercalls_stay_inside_their_caps() {
    hypercall_run(0x564D_0001, 20_000);
    hypercall_run(0x564D_0002, 20_000);
}

// ---- the absent-target SRB answer ----

/// Remembers every write; refuses the ones the test says to.
struct Ram {
    writes: Vec<(u64, Vec<u8>)>,
    refuse_after: Option<usize>,
}

impl GuestWrite for Ram {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        if self.refuse_after.is_some_and(|n| self.writes.len() >= n) {
            return false;
        }
        self.writes.push((gpa, data.to_vec()));
        true
    }
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// A type-6 or type-9 packet carrying a 64-byte storvsc message of `operation`.
fn srb_packet(rng: &mut Rng, operation: u32) -> (Vec<u8>, u64, usize, u32) {
    let kind = match rng.below(12) {
        0 => u16::from(rng.byte()),
        1..=3 => 6u16,
        _ => 9,
    };
    let npfns = rng.pick(&[0usize, 1, 1, 1, 2, 3, 5, 17]);
    let array_end = 32 + 8 * npfns;
    let data_start = if kind == 9 { array_end } else { 16 };
    let mut b = vec![0u8; data_start + VSTOR_PACKET_LEN];
    put16(&mut b, 0, kind);
    let data_units = match rng.below(20) {
        0 => rng.below(40) as u16,
        _ => (data_start / 8) as u16,
    };
    put16(&mut b, 2, data_units);
    let blen = (b.len() / 8) as u16;
    put16(&mut b, 4, blen);
    put16(&mut b, 6, rng.pick(&[1u16, 1, 0]));
    let txid = rng.next();
    put64(&mut b, 8, txid);
    let range_len = rng.pick(&[
        0u32,
        8,
        36,
        255,
        4096,
        4097,
        0x1_0000,
        MAX_DMA_BYTES,
        MAX_DMA_BYTES + 1,
        u32::MAX,
    ]);
    let range_off = rng.pick(&[0u32, 0, 1, 4090, 4095, 4096, u32::MAX]);
    if kind == 9 {
        put32(&mut b, 20, rng.pick(&[1u32, 1, 1, 0, 2]));
        put32(&mut b, 24, range_len);
        put32(&mut b, 28, range_off);
        for i in 0..npfns {
            let pfn = match rng.below(10) {
                0 => u64::MAX,
                1 => 1 << 52,
                _ => 0x4000 + rng.below(64),
            };
            put64(&mut b, 32 + 8 * i, pfn);
        }
    }
    let v = &mut b[data_start..];
    put32(v, 0, operation);
    let dtl = rng.pick(&[0u32, 1, 8, 36, 255, 4096, u32::MAX]);
    v[20] = rng.pick(&[0u8, 6, 10, 12, 16, 16, 255]);
    put32(v, 24, dtl);
    let rb = rng.byte();
    v[28] = rng.pick(&[
        0x12u8, 0x12, 0xa0, 0xa0, 0x00, 0x28, 0x88, 0x25, 0x1a, 0x9e, rb,
    ]);
    for x in &mut v[29..] {
        *x = rng.byte();
    }
    (b, txid, data_start, dtl)
}

fn answer_run(profile: StorProfile, seed: u64, iterations: u32) {
    let mut rng = Rng::new(seed);
    let (mut some, mut wrote) = (0u32, 0u32);
    for i in 0..iterations {
        let operation = if rng.below(10) == 0 {
            rng.u32()
        } else {
            op::EXECUTE_SRB
        };
        let (mut b, txid, data_start, dtl) = srb_packet(&mut rng, operation);
        if rng.below(15) == 0 {
            let cut = rng.len(b.len() + 1);
            b.truncate(cut);
        }
        let mut ram = Ram {
            writes: Vec::new(),
            refuse_after: (rng.below(12) == 0).then(|| rng.len(3)),
        };
        let reply = answer_srb_for(&b, &mut ram, profile);
        let total: usize = ram.writes.iter().map(|(_, d)| d.len()).sum();
        // The caller never asks for a range that crosses a 4 KiB page, and nothing is longer than the fixed answers.
        for (gpa, d) in &ram.writes {
            assert!(
                !d.is_empty() && (gpa & 0xfff) + d.len() as u64 <= 4096,
                "iteration {i}: write across a page"
            );
        }
        assert!(total <= 36, "iteration {i}: {total} bytes");
        if profile == StorProfile::WindowsShaped {
            assert!(
                total as u64 <= u64::from(dtl) || b.len() < data_start + 28,
                "iteration {i}: more than the request announced"
            );
        }
        let Some(r) = reply else { continue };
        some += 1;
        assert_eq!(r.packet_type, 0xb, "iteration {i}");
        assert_eq!(r.transaction_id, txid, "iteration {i}");
        assert_eq!(r.payload.len(), VSTOR_PACKET_LEN);
        assert_eq!(
            u32::from_le_bytes(r.payload[0..4].try_into().unwrap()),
            op::COMPLETE_IO
        );
        let reported = u32::from_le_bytes(r.payload[24..28].try_into().unwrap());
        match r.payload[14] {
            1 => {
                assert_eq!(
                    u64::from(reported),
                    total as u64,
                    "iteration {i}: the length reported is what was written"
                );
                assert!(total > 0);
                wrote += 1;
                // What was written is the front of one of the two fixed answers.
                let all: Vec<u8> = ram.writes.iter().flat_map(|(_, d)| d.clone()).collect();
                let inquiry = {
                    let mut d = [0u8; 36];
                    d[0] = 0x7f;
                    d[4] = 0x1f;
                    d
                };
                assert!(
                    all == inquiry[..all.len()] || all.iter().all(|&x| x == 0) && all.len() <= 8,
                    "iteration {i}: {all:02x?}"
                );
            }
            0x20 => {
                assert_eq!(reported, 0);
                assert!(
                    ram.writes.is_empty(),
                    "an INVALID LUN answer writes nothing"
                );
            }
            s => panic!("iteration {i}: srb_status {s:#x}"),
        }
    }
    assert!(some > iterations / 10, "only {some} answered");
    assert!(wrote > iterations / 100, "only {wrote} wrote data");
}

#[test]
fn random_srb_packets_write_only_a_page_bounded_prefix_of_the_fixed_answers_linux() {
    answer_run(StorProfile::LinuxObserved, 0x564D_0003, 30_000);
}

#[test]
fn random_srb_packets_write_only_a_page_bounded_prefix_of_the_fixed_answers_windows() {
    answer_run(StorProfile::WindowsShaped, 0x564D_0004, 30_000);
}

// ---- the storvsc responder's packet parser ----

fn responder_run(profile: StorProfile, seed: u64, iterations: u32) {
    let mut rng = Rng::new(seed);
    let shared = Arc::new(Mutex::new(
        hypervkit_monitor::storvsc::StorvscStats::default(),
    ));
    let mut r = StorvscResponder::with_shared_stats(Arc::clone(&shared))
        .with_profile(profile)
        .with_guest_write(Box::new(|_gpa: u64, _d: &[u8]| true));
    let max = r.max_packet_len();
    let mut seen: BTreeMap<u32, u32> = BTreeMap::new();
    for i in 0..iterations {
        let operation = match rng.below(10) {
            0 => rng.u32(),
            _ => rng.pick(&[1u32, 3, 3, 7, 8, 9, 10, 0xb, 0, 2, 4, 5, 6]),
        };
        let (mut b, txid, data_start, _) = srb_packet(&mut rng, operation);
        // Cut the message to a length the protocol does not expect now and then, or turn it into another type.
        match rng.below(12) {
            0 => b.truncate(data_start + rng.len(VSTOR_PACKET_LEN + 16)),
            1 => b[0] = rng.byte(),
            _ => {}
        }
        // Version words for QUERY_PROTOCOL_VERSION at the start of the message.
        if b.len() >= data_start + 8 {
            let ver = rng.pick(&[0x0602u16, 0x0600, 0x0501, 0x0100, 0, 0xffff]);
            put16(&mut b, data_start + 4, ver);
        }
        let Some(p) = Packet::from_bytes(0, b) else {
            continue;
        };
        *seen.entry(operation).or_default() += 1;
        let replies = r.on_packet(&p);
        assert!(replies.len() <= 1, "iteration {i}");
        for rep in &replies {
            assert!(
                rep.payload.len() <= max.max(VSTOR_PACKET_LEN),
                "iteration {i}: {} bytes over {max}",
                rep.payload.len()
            );
            assert_eq!(rep.transaction_id, txid, "iteration {i}");
        }
        let s = r.stats();
        assert_eq!(
            s.replies() + s.dropped(),
            s.packets + s.refused_oversize,
            "iteration {i}: every packet is a reply or a drop exactly once"
        );
        assert_eq!(shared.lock().unwrap().packets, s.packets);
    }
    let s = r.stats();
    assert!(
        s.replies() > u64::from(iterations) / 50,
        "only {} replies",
        s.replies()
    );
    assert!(s.dropped() > 0);
    assert!(seen.len() > 5);
}

#[test]
fn random_storvsc_packets_are_answered_or_dropped_exactly_once_linux() {
    responder_run(StorProfile::LinuxObserved, 0x564D_0005, 20_000);
}

#[test]
fn random_storvsc_packets_are_answered_or_dropped_exactly_once_windows() {
    responder_run(StorProfile::WindowsShaped, 0x564D_0006, 20_000);
}
