#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::range_plus_one
)]
use super::*;
use hypervkit_netvsc_protocol::{DataError, NETWORK_CLASS, parse_rndis_data};
use hypervkit_vmbus::probe::{ProbeResponder, Reply};
use hypervkit_vmbus::probe_spec::ProbeSpec;
use hypervkit_vmbus_protocol::packet::Packet;
use std::sync::{Arc, Mutex};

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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    let mut r = NetVspResponder::new();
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
    assert!(r.on_packet(&packet(6, 1, &msg(&[(0, 0x6d)]))).is_empty());
    assert!(
        r.on_packet(&packet(6, 1, &msg(&[(0, 0xffff_ffff)])))
            .is_empty()
    );
    let s = r.stats();
    assert_eq!((s.dropped_length, s.dropped_other_type), (3, 2));
}

#[test]
fn garbage_never_panics_and_counters_stay_consistent() {
    let mut r = NetVspResponder::new();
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
    let shared = Arc::new(Mutex::new(NetVspStats::default()));
    let factory = NetVspResponder::factory_with_shared_stats(Arc::clone(&shared));
    let spec = ProbeSpec::new(NETWORK_CLASS, [1; 16], "n").with_responder(factory);
    assert!(spec.responder.is_some());
    let mut r = NetVspResponder::with_shared_stats(Arc::clone(&shared));
    let _ = r.on_packet(&packet(6, 1, &init(0x60001, 0x60001)));
    assert_eq!(shared.lock().unwrap().init_accepted, 1);
}

// ---- Stage 2: RNDIS ----

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::probe::ProbeMemory;
use hypervkit_vmbus_protocol::SparseMemory;
use std::collections::BTreeMap;

const RECV_HANDLE: u32 = 0xe1e11;
const RECV_PFN0: u64 = 0x2000;
const REQ_PFN: u64 = 0x100;

struct World {
    mem: SparseMemory,
    table: BTreeMap<u32, Vec<u64>>,
    r: NetVspResponder,
}

impl World {
    fn new() -> Self {
        let mut mem = SparseMemory::new();
        // An 8-page receive buffer whose pages are not adjacent, and two request pages.
        let pfns = vec![
            RECV_PFN0, 0x3000, 0x2001, 0x4000, 0x5000, 0x2002, 0x6000, 0x2003,
        ];
        for p in pfns.iter().chain([REQ_PFN, REQ_PFN + 1].iter()) {
            mem.map_page(*p);
        }
        let mut table = BTreeMap::new();
        table.insert(RECV_HANDLE, pfns);
        let mut r = NetVspResponder::new();
        let _ = r.on_packet(&packet(
            6,
            2,
            &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
        ));
        Self { mem, table, r }
    }

    /// The guest's type-0xb `{0x6c, 1}` completion of a host packet.
    fn guest_completes(&mut self, host: &Reply) {
        let _ = self.r.on_packet(&packet(
            0xb,
            host.transaction_id,
            &msg(&[(0, 0x6c), (4, 1)])[..8],
        ));
    }

    fn send(&mut self, p: &Packet) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
        self.r.on_packet_with_memory(p, &mut pm)
    }

    /// Puts `rndis` at byte `offset` of the request page and returns the type-9 packet naming it.
    fn request(&mut self, txid: u64, offset: usize, rndis: &[u8]) -> Packet {
        assert!(self.mem.write(REQ_PFN * 4096 + offset as u64, rndis));
        gpa_direct(
            txid,
            &[(rndis.len() as u32, offset as u32, &[REQ_PFN])],
            &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        )
    }
}

/// A type-9 packet: ranges are `(len, offset, pfns)`, then the NVSP message at the data offset.
fn gpa_direct(txid: u64, ranges: &[(u32, u32, &[u64])], nvsp: &[u8]) -> Packet {
    let mut body = vec![0u8; 8]; // reserved, range count
    body[4..8].copy_from_slice(&(ranges.len() as u32).to_le_bytes());
    for (len, off, pfns) in ranges {
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        for pfn in *pfns {
            body.extend_from_slice(&pfn.to_le_bytes());
        }
    }
    let data_offset = 16 + body.len();
    body.extend_from_slice(nvsp);
    let padded = body.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&9u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&u16::try_from(data_offset / 8).unwrap().to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + body.len()].copy_from_slice(&body);
    Packet::from_bytes(0, bytes).unwrap()
}

fn rndis_req(kind: u32, req_id: u32, rest: &[u32]) -> Vec<u8> {
    let mut m = vec![0u8; 12 + 4 * rest.len()];
    m[0..4].copy_from_slice(&kind.to_le_bytes());
    let l = u32::try_from(m.len()).unwrap();
    m[4..8].copy_from_slice(&l.to_le_bytes());
    m[8..12].copy_from_slice(&req_id.to_le_bytes());
    for (i, v) in rest.iter().enumerate() {
        m[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    m
}

fn query(req_id: u32, oid: u32, info: &[u8]) -> Vec<u8> {
    let mut m = rndis_req(
        4,
        req_id,
        &[oid, u32::try_from(info.len()).unwrap(), 0x14, 0],
    );
    m.extend_from_slice(info);
    let l = u32::try_from(m.len()).unwrap();
    m[4..8].copy_from_slice(&l.to_le_bytes());
    m
}

/// The RNDIS bytes a reply pair put into the receive buffer, found through the type-7 range.
fn written(w: &World, replies: &[Reply]) -> Vec<u8> {
    assert_eq!(replies.len(), 2, "{replies:?}");
    let t = &replies[0];
    assert_eq!((t.packet_type, t.flags), (7, 1));
    assert_eq!(&t.payload[0..2], &0xcafe_u16.to_le_bytes());
    assert_eq!(&t.payload[4..8], &1u32.to_le_bytes(), "one range");
    let len = u32::from_le_bytes(t.payload[8..12].try_into().unwrap()) as usize;
    let off = u32::from_le_bytes(t.payload[12..16].try_into().unwrap()) as usize;
    assert_eq!(&t.payload[16..20], &0x6bu32.to_le_bytes());
    let pfns = &w.table[&RECV_HANDLE];
    let mut out = Vec::new();
    for i in off..off + len {
        let gpa = pfns[i / 4096] * 4096 + (i % 4096) as u64;
        out.push(w.mem.read(gpa, 1).unwrap()[0]);
    }
    let c = &replies[1];
    assert_eq!(c.packet_type, 0xb);
    assert_eq!(&c.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
    out
}

fn w32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

#[test]
fn initialize_is_answered_with_initialize_c_in_the_receive_buffer() {
    let mut w = World::new();
    let p = w.request(0x44, 0x88, &rndis_req(2, 1, &[1, 0, 0x4000]));
    let replies = w.send(&p);
    assert_eq!(
        replies[1].transaction_id, 0x44,
        "completion echoes the guest txid"
    );
    let m = written(&w, &replies);
    assert_eq!(m.len(), 0x34);
    assert_eq!(w32(&m, 0), 0x8000_0002);
    assert_eq!(w32(&m, 4), 0x34);
    assert_eq!(w32(&m, 8), 1, "req id");
    assert_eq!(w32(&m, 0xc), 0, "status");
    assert_eq!((w32(&m, 0x10), w32(&m, 0x14)), (1, 0));
    assert_eq!((w32(&m, 0x18), w32(&m, 0x1c)), (1, 0));
    assert_eq!(w32(&m, 0x20), RNDIS_MAX_PACKETS);
    assert_eq!(w32(&m, 0x24), RNDIS_MAX_TRANSFER);
    assert_eq!(w32(&m, 0x28), 0);
    let t = &replies[0];
    assert_eq!(&t.payload[8..12], &0x34u32.to_le_bytes());
    assert_eq!(&t.payload[12..16], &0u32.to_le_bytes(), "section 0");
    let s = w.r.stats();
    assert_eq!((s.rndis_init, s.rndis_answered, s.rndis_dropped), (1, 1, 0));
}

#[test]
fn queries_get_the_values_the_note_says_the_guest_needs() {
    let mut w = World::new();
    for (i, (oid, info_len, first)) in [
        (0x0001_0106u32, 4usize, 1500u32),
        (0x0101_0101, 6, 0x0057_4802),
        (0x0001_0114, 4, 0),
        (0x0001_0107, 4, 10_000_000),
    ]
    .into_iter()
    .enumerate()
    {
        let p = w.request(i as u64 + 5, 0, &query(i as u32 + 10, oid, &[]));
        let replies = w.send(&p);
        let m = written(&w, &replies);
        assert_eq!(w32(&m, 0), 0x8000_0004);
        assert_eq!(w32(&m, 8), i as u32 + 10);
        assert_eq!(w32(&m, 0xc), 0, "status");
        assert_eq!(w32(&m, 0x10) as usize, info_len);
        assert_eq!(w32(&m, 0x14), 0x10);
        assert_eq!(m.len(), 0x18 + info_len);
        // The guest's own checks (section 6).
        let msg_len = m.len() - 8 + 8;
        assert!(msg_len - 8 >= 0x10 && msg_len - 8 - 0x10 >= info_len);
        let mut v = [0u8; 4];
        v[..info_len.min(4)].copy_from_slice(&m[0x18..0x18 + info_len.min(4)]);
        assert_eq!(u32::from_le_bytes(v), first, "oid {oid:#x}");
        if info_len == 6 {
            assert_eq!(&m[0x18..0x1e], &MAC);
        }
    }
    // Each answer went to the next section of the ring.
    assert_eq!(w.r.stats().rndis_query, 4);
    assert_eq!(w.r.stats().last_query_oid, 0x0001_0107);
}

#[test]
fn the_offload_query_gets_a_valid_object_header_of_the_requested_size() {
    for (rev, size) in [(1u8, 0x70u16), (2, 0x90), (3, 0x9c)] {
        let mut w = World::new();
        let mut info = vec![0u8; usize::from(size)];
        info[0] = 0xa7;
        info[1] = rev;
        info[2..4].copy_from_slice(&size.to_le_bytes());
        let p = w.request(9, 0x10, &query(77, 0xfc01_020d, &info));
        let replies = w.send(&p);
        let m = written(&w, &replies);
        assert_eq!(w32(&m, 0xc), 0);
        let n = w32(&m, 0x10) as usize;
        assert_eq!(n, usize::from(size));
        assert_eq!(m[0x18], 0xa7);
        assert_eq!(m[0x19], rev);
        assert_eq!(u16::from_le_bytes([m[0x1a], m[0x1b]]), size);
        assert!(m[0x1c..].iter().all(|b| *b == 0), "no offload");
    }
    // A request with no header still gets a valid one.
    let mut w = World::new();
    let p = w.request(9, 0, &query(78, 0xfc01_020d, &[]));
    let replies = w.send(&p);
    let m = written(&w, &replies);
    assert_eq!((m[0x18], m[0x19]), (0xa7, 1));
    assert_eq!(u16::from_le_bytes([m[0x1a], m[0x1b]]), 0x70);
    assert_eq!(w32(&m, 0x10), 0x70);
}

#[test]
fn unsupported_queries_get_an_empty_answer_that_passes_the_guest_checks() {
    let mut w = World::new();
    for oid in [0x0002_0216u32, 0x0001_0203, 0xdead_beef] {
        let p = w.request(3, 0, &query(5, oid, &[]));
        let replies = w.send(&p);
        let m = written(&w, &replies);
        assert_eq!(m.len(), 0x18);
        assert_eq!((w32(&m, 0x10), w32(&m, 0x14)), (0, 0x10));
        assert_eq!(w32(&m, 0xc), STATUS_NOT_SUPPORTED);
    }
}

#[test]
fn sets_get_set_c_with_status_zero_for_offload_and_filter() {
    let mut w = World::new();
    for (oid, status) in [
        (0xfc01_020cu32, 0),
        (0x0001_010e, 0),
        (0x1234, STATUS_NOT_SUPPORTED),
    ] {
        let p = w.request(3, 0, &rndis_req(5, 6, &[oid, 4, 0x14, 0, 0x0d]));
        let replies = w.send(&p);
        let m = written(&w, &replies);
        assert_eq!(m.len(), 0x10);
        assert_eq!((w32(&m, 0), w32(&m, 4), w32(&m, 8)), (0x8000_0005, 0x10, 6));
        assert_eq!(w32(&m, 0xc), status);
    }
    assert_eq!(w.r.stats().rndis_set, 3);
    assert_eq!(w.r.stats().last_set_oid, 0x1234);
}

#[test]
fn sections_rotate_over_a_receive_buffer_of_non_adjacent_pages() {
    let mut w = World::new();
    let mut offsets = Vec::new();
    for i in 0..(RECV_SECTION_RING + 1) {
        let p = w.request(u64::from(i), 0, &query(i, 0x0001_0106, &[]));
        let replies = w.send(&p);
        offsets.push(w32(&replies[0].payload, 12));
        let m = written(&w, &replies);
        assert_eq!(w32(&m, 8), i);
        // The guest completes the type-7 packet, which frees its section. Changed (review finding #3): without
        // this the 17th request is refused; the test used to rotate over sections nobody had released.
        w.guest_completes(&replies[0]);
    }
    assert_eq!(offsets[0], 0);
    assert_eq!(offsets[1], 1728);
    assert_eq!(
        offsets[usize::try_from(RECV_SECTION_RING).unwrap()],
        0,
        "wrapped"
    );
}

#[test]
fn a_request_may_cross_a_page_in_two_ranges_or_one_range_with_two_pfns() {
    let mut w = World::new();
    let q = query(31, 0x0001_0106, &[]);
    // Two ranges, one page each (the netvsc form): the request's tail starts the second page.
    let (head, tail) = q.split_at(0x10);
    assert!(w.mem.write(REQ_PFN * 4096 + 0xff0, head));
    assert!(w.mem.write((REQ_PFN + 1) * 4096, tail));
    let p = gpa_direct(
        7,
        &[
            (0x10, 0xff0, &[REQ_PFN]),
            (u32::try_from(tail.len()).unwrap(), 0, &[REQ_PFN + 1]),
        ],
        &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
    );
    let replies = w.send(&p);
    assert_eq!(w32(&written(&w, &replies), 8), 31);
    // One range with a pfn array (the storvsc form).
    let p = gpa_direct(
        8,
        &[(
            u32::try_from(q.len()).unwrap(),
            0xff0,
            &[REQ_PFN, REQ_PFN + 1],
        )],
        &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
    );
    let replies = w.send(&p);
    assert_eq!(w32(&written(&w, &replies), 8), 31);
}

#[test]
fn an_inband_send_rndis_pkt_is_completed_without_being_read() {
    let mut r = NetVspResponder::new();
    let replies = r.on_packet(&packet(
        6,
        0x77,
        &msg(&[(0, 0x6b), (4, 0), (8, 3), (12, 60)]),
    ));
    assert_eq!(replies.len(), 1);
    assert_eq!(
        (replies[0].packet_type, replies[0].transaction_id),
        (0xb, 0x77)
    );
    assert_eq!(&replies[0].payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
    let s = r.stats();
    assert_eq!((s.data_completed, s.accounted(), s.packets), (1, 1, 1));
}

#[test]
fn halt_data_and_unknown_messages_are_only_completed() {
    let mut w = World::new();
    let p = w.request(1, 0, &rndis_req(3, 1, &[]));
    let replies = w.send(&p);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].packet_type, 0xb);
    // Channel type 0 (data) with a valid INIT inside: no RNDIS answer.
    assert!(
        w.mem
            .write(REQ_PFN * 4096, &rndis_req(2, 1, &[1, 0, 0x4000]))
    );
    let p = gpa_direct(2, &[(0x18, 0, &[REQ_PFN])], &msg(&[(0, 0x6b), (4, 0)]));
    let replies = w.send(&p);
    assert_eq!(replies.len(), 1);
    // Changed (review finding #6): the data-channel completion is no longer counted in `rndis_completed_only` or
    // `rndis_answered` (it was `(2, 2, 0)`); it has its own counter.
    let s = w.r.stats();
    assert_eq!(
        (
            s.rndis_completed_only,
            s.rndis_answered,
            s.rndis_data_completed,
            s.rndis_dropped
        ),
        (1, 1, 1, 0)
    );
}

/// Exactly one reply: the type-0xb `{0x6c, 1}` completion of guest transaction `txid`.
fn assert_completion_only(replies: &[Reply], txid: u64, what: &str) {
    assert_eq!(replies.len(), 1, "{what}: {replies:?}");
    let c = &replies[0];
    assert_eq!((c.packet_type, c.transaction_id), (0xb, txid), "{what}");
    assert_eq!(&c.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0], "{what}");
}

#[test]
fn hostile_type_9_packets_are_completed_and_counted() {
    let mut w = World::new();
    let ok_nvsp = msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]);
    let init = rndis_req(2, 1, &[1, 0, 0x4000]);
    assert!(w.mem.write(REQ_PFN * 4096, &init));
    let cases: Vec<(&str, Packet)> = vec![
        ("no ranges", gpa_direct(1, &[], &ok_nvsp)),
        (
            "too many ranges",
            gpa_direct(1, &[(8u32, 0u32, &[REQ_PFN][..]); 9], &ok_nvsp),
        ),
        (
            "zero length",
            gpa_direct(1, &[(0, 0, &[REQ_PFN])], &ok_nvsp),
        ),
        (
            "offset 4096",
            gpa_direct(1, &[(0x18, 4096, &[REQ_PFN, REQ_PFN + 1])], &ok_nvsp),
        ),
        (
            "offset wraps",
            gpa_direct(1, &[(0x18, u32::MAX, &[REQ_PFN])], &ok_nvsp),
        ),
        (
            "oversize length",
            gpa_direct(1, &[(u32::MAX, 0, &[REQ_PFN])], &ok_nvsp),
        ),
        (
            "over the request cap",
            gpa_direct(1, &[(0x2001, 0, &[REQ_PFN, REQ_PFN, REQ_PFN])], &ok_nvsp),
        ),
        (
            "pfn array short",
            gpa_direct(1, &[(0x1000, 0xff0, &[REQ_PFN])], &ok_nvsp),
        ),
        (
            "pfn out of range",
            gpa_direct(1, &[(0x18, 0, &[u64::MAX])], &ok_nvsp),
        ),
        (
            "pfn unbacked",
            gpa_direct(1, &[(0x18, 0, &[0x7fff_ffff])], &ok_nvsp),
        ),
        (
            "pfn wraps shift",
            gpa_direct(1, &[(0x18, 0, &[1 << 52])], &ok_nvsp),
        ),
        (
            "not a rndis nvsp",
            gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &msg(&[(0, 0x65)])),
        ),
        (
            "nvsp too short",
            gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &[0x6b, 0, 0, 0]),
        ),
    ];
    // Changed (review finding #4): an error is still completed with `{0x6c, 1}` (it was "no reply").
    for (name, p) in &cases {
        assert_completion_only(&w.send(p), 1, name);
    }
    // A RNDIS length larger than what the range holds, and one under 12.
    for bad in [0x1000u32, 11, 0] {
        let mut m = init.clone();
        m[4..8].copy_from_slice(&bad.to_le_bytes());
        assert!(w.mem.write(REQ_PFN * 4096, &m));
        let p = gpa_direct(1, &[(0x18, 0, &[REQ_PFN])], &ok_nvsp);
        assert_completion_only(&w.send(&p), 1, &format!("rndis length {bad:#x}"));
    }
    let s = w.r.stats();
    assert_eq!(s.rndis_error_completed, cases.len() as u64 + 3);
    assert_eq!((s.rndis_dropped, s.rndis_answered), (0, 0));
    assert_eq!(
        s.rndis_bad_layout + s.rndis_memory_errors,
        s.rndis_error_completed
    );
    assert!(
        s.rndis_memory_errors >= 1 && s.rndis_bad_layout >= 8,
        "{s:?}"
    );
}

#[test]
fn without_a_receive_buffer_or_with_a_bad_one_the_answer_is_not_written_but_the_packet_is_completed()
 {
    // No RECV_BUF seen.
    let mut w = World::new();
    w.r = NetVspResponder::new();
    let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
    assert_completion_only(&w.send(&p), 1, "no receive buffer");
    assert_eq!(w.r.stats().rndis_memory_errors, 1);
    // A RECV_BUF whose GPADL is unknown, or too small for the section.
    let mut w = World::new();
    let _ =
        w.r.on_packet(&packet(6, 2, &msg(&[(0, 0x65), (4, 0x99), (8, 0xcafe)])));
    let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
    assert_completion_only(&w.send(&p), 1, "unknown gpadl");
    w.table.insert(0x99, vec![RECV_PFN0]);
    w.r.next_section = 1; // section 1 is at 1728, inside the one page
    assert_eq!(w.send(&p).len(), 2);
    w.r.next_section = 3; // section 3 is at 5184, past the one page
    assert_completion_only(&w.send(&p), 1, "past the one page");
    assert_eq!(w.r.stats().rndis_memory_errors, 2);
}

#[test]
fn without_memory_a_type_9_packet_is_still_dropped() {
    let mut w = World::new();
    let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
    assert!(w.r.on_packet(&p).is_empty());
    assert_eq!(w.r.stats().rndis_dropped, 1);
}

#[test]
fn the_full_probe_sequence_is_answered_in_order_and_accounting_holds() {
    let mut w = World::new();
    let mut info = vec![0u8; 0x9c];
    info[0] = 0xa7;
    info[1] = 3;
    info[2..4].copy_from_slice(&0x9cu16.to_le_bytes());
    let seq: Vec<Vec<u8>> = vec![
        rndis_req(2, 1, &[1, 0, 0x4000]),
        query(2, 0x0001_0106, &[]),
        query(3, 0x0101_0101, &[]),
        query(4, 0x0002_0216, &[]),
        query(5, 0xfc01_020d, &info),
        rndis_req(5, 6, &[0xfc01_020c, 0x1c, 0x14, 0]),
        query(7, 0x0001_0114, &[]),
        query(8, 0x0001_0107, &[]),
        query(9, 0x0001_0203, &[]),
    ];
    let mut n = 1;
    for (i, m) in seq.iter().enumerate() {
        let p = w.request(i as u64 + 4, 0, m);
        let replies = w.send(&p);
        let out = written(&w, &replies);
        assert_eq!(
            w32(&out, 8),
            u32::try_from(i + 1).unwrap(),
            "req id echoed, step {i}"
        );
        n += 1;
    }
    let s = w.r.stats();
    assert_eq!(s.rndis_answered, seq.len() as u64);
    assert_eq!(s.packets, n);
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn rndis_garbage_never_panics_and_counters_stay_consistent() {
    let mut w = World::new();
    let mut seed = 0x1234_5678_9abc_def1_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut sent = 1u64; // the RECV_BUF of `World::new`
    for _ in 0..3000 {
        let n = 40 + usize::try_from(next() % 160).unwrap();
        let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
        bytes[0] = 9;
        bytes[1] = 0;
        if next() % 2 == 0 {
            // Plausible: a short range list and a 0x6b NVSP message where the data offset points.
            bytes[2] = 5;
            bytes[3] = 0;
            bytes[20..24].copy_from_slice(&(u32::try_from(next() % 12).unwrap()).to_le_bytes());
            if bytes.len() >= 44 {
                bytes[40..44].copy_from_slice(&0x6bu32.to_le_bytes());
            }
            bytes[28..32].copy_from_slice(&(u32::try_from(next() % 6000).unwrap()).to_le_bytes());
            bytes[24..28].copy_from_slice(&(u32::try_from(next() % 20000).unwrap()).to_le_bytes());
            bytes[32..40].copy_from_slice(&(next() % 0x5000).to_le_bytes());
        }
        let p = Packet::from_bytes(0, bytes).unwrap();
        let _ = w.send(&p);
        sent += 1;
    }
    let s = w.r.stats();
    assert_eq!(s.packets, sent);
    assert_eq!(s.accounted(), sent);
}

// ---- Review fixes ----

fn flags0(mut p: Packet) -> Packet {
    p.flags = 0;
    p.bytes[6..8].copy_from_slice(&0u16.to_le_bytes());
    p
}

fn recv_buf_msg(handle: u32, id: u16) -> Vec<u8> {
    msg(&[(0, 0x65), (4, handle), (8, u32::from(id))])
}

fn status_of(r: &Reply) -> u32 {
    w32(&r.payload, 4)
}

/// Sends a RECV_BUF with memory access (so the GPADL is validated) and returns the reply.
fn recv_buf(w: &mut World, txid: u64, handle: u32, id: u16) -> Reply {
    let p = packet(6, txid, &recv_buf_msg(handle, id));
    let mut replies = w.send(&p);
    assert_eq!(replies.len(), 1);
    replies.remove(0)
}

#[test]
fn a_recv_buf_whose_gpadl_is_unknown_or_too_small_is_refused_and_forgets_the_old_buffer() {
    // Finding #1.
    let mut w = World::new();
    assert_eq!(w.r.recv_gpadl(), Some(RECV_HANDLE));
    // Unknown handle: status NVSP_STATUS_FAIL, the previous buffer is forgotten, nothing is written afterwards.
    let r = recv_buf(&mut w, 3, 0xbad, 0xcafe);
    assert_eq!((r.packet_type, r.transaction_id), (0xb, 3));
    assert_eq!(&r.payload[0..4], &0x66u32.to_le_bytes());
    assert_eq!(status_of(&r), NVSP_STATUS_FAIL);
    assert_ne!(NVSP_STATUS_FAIL, 1);
    assert_eq!(w32(&r.payload, 8), 0, "no sections");
    assert_eq!(w.r.recv_gpadl(), None);
    let p = w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000]));
    assert_completion_only(&w.send(&p), 1, "no buffer after a refused RECV_BUF");
    // One page short of the ring: refused; exactly the ring: accepted.
    assert_eq!(RECV_RING_PAGES, 7);
    for (handle, pages, ok) in [(0x71, 6usize, false), (0x72, 7, true), (0x73, 4096, true)] {
        let pfns: Vec<u64> = (0..pages as u64).map(|i| 0x3_0000 + i).collect();
        for p in &pfns {
            w.mem.map_page(*p);
        }
        w.table.insert(handle, pfns);
        let r = recv_buf(&mut w, 4, handle, 0xcafe);
        assert_eq!(status_of(&r) == 1, ok, "{pages} pages");
        assert_eq!(w.r.recv_gpadl(), ok.then_some(handle));
    }
    let s = w.r.stats();
    assert_eq!((s.recv_buf, s.recv_buf_refused), (3, 2));
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn a_second_recv_buf_replaces_the_first_and_its_id_is_echoed_as_the_set_id() {
    // Findings #1 (replacement) and #8.
    let mut w = World::new();
    let pfns: Vec<u64> = (0..8u64).map(|i| 0x5_0000 + i).collect();
    for p in &pfns {
        w.mem.map_page(*p);
    }
    w.table.insert(0x222, pfns);
    let r = recv_buf(&mut w, 9, 0x222, 0x1234);
    assert_eq!(status_of(&r), 1);
    let p = w.request(5, 0, &query(1, 0x0001_0106, &[]));
    let replies = w.send(&p);
    let t = &replies[0];
    assert_eq!(&t.payload[0..2], &0x1234u16.to_le_bytes(), "echoed id");
    // The answer went to the second buffer (page 0 at 0x5_0000), not the first (0x2000).
    assert_eq!(
        w.mem.read(0x5_0000 << 12, 4).unwrap()[0..4],
        0x8000_0004u32.to_le_bytes()
    );
    assert_eq!(w.mem.read(RECV_PFN0 << 12, 4).unwrap(), vec![0; 4]);
    // A different id on a later RECV_BUF is echoed from then on.
    w.guest_completes(&replies[0]);
    let _ = recv_buf(&mut w, 10, 0x222, 0x0042);
    let replies = w.send(&p);
    assert_eq!(&replies[0].payload[0..2], &0x0042u16.to_le_bytes());
}

#[test]
fn a_send_buf_and_the_revokes_are_tracked_counted_and_unanswered() {
    // Finding #5.
    let mut w = World::new();
    let replies = w.send(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
    assert_eq!(replies.len(), 1);
    assert_eq!(w.r.send_gpadl(), Some(0x77));
    // Fill two sections, then revoke the receive buffer mid-stream.
    for i in 0..2 {
        let p = w.request(i, 0, &query(1, 0x0001_0106, &[]));
        assert_eq!(w.send(&p).len(), 2);
    }
    assert_eq!(w.r.sections_in_flight(), 2);
    assert!(
        w.send(&packet(6, 11, &msg(&[(0, 0x67), (4, 0xcafe)])))
            .is_empty()
    );
    assert_eq!((w.r.recv_gpadl(), w.r.sections_in_flight()), (None, 0));
    let p = w.request(2, 0, &query(1, 0x0001_0106, &[]));
    assert_completion_only(&w.send(&p), 2, "after REVOKE_RECV_BUF");
    assert!(w.send(&packet(6, 12, &msg(&[(0, 0x6a)]))).is_empty());
    assert_eq!(w.r.send_gpadl(), None);
    let s = w.r.stats();
    assert_eq!((s.revoke_recv_buf, s.revoke_send_buf), (1, 1));
    assert_eq!(s.dropped_other_type, 0, "no longer an unknown type");
    assert_eq!(s.accounted(), s.packets);
    // A new RECV_BUF after the revoke works again, starting at section 0.
    let r = recv_buf(&mut w, 13, RECV_HANDLE, 0xcafe);
    assert_eq!(status_of(&r), 1);
    let p = w.request(3, 0, &query(1, 0x0001_0106, &[]));
    let replies = w.send(&p);
    assert_eq!(w32(&replies[0].payload, 12), 0);
}

#[test]
fn a_new_init_resets_the_session() {
    // Finding #5.
    let mut w = World::new();
    let _ = w.r.on_packet(&packet(6, 8, &msg(&[(0, 0x68), (4, 0x77)])));
    let p = w.request(1, 0, &query(1, 0x0001_0106, &[]));
    assert_eq!(w.send(&p).len(), 2);
    w.r.next_section = 5;
    assert_eq!(w.r.sections_in_flight(), 1);
    let replies = w.send(&packet(6, 20, &init(0x60001, 0x60001)));
    assert_eq!(replies.len(), 1);
    assert_eq!((w.r.recv_gpadl(), w.r.send_gpadl()), (None, None));
    assert_eq!((w.r.sections_in_flight(), w.r.next_section), (0, 0));
    assert_completion_only(&w.send(&p), 1, "no buffer after INIT");
    // The completion the guest still owes for the old type-7 packet matches nothing now.
    let before = w.r.stats().completions_unmatched;
    let _ =
        w.r.on_packet(&packet(0xb, HOST_TXID_BASE, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
    assert_eq!(w.r.stats().completions_unmatched, before + 1);
}

#[test]
fn a_section_stays_the_guests_until_it_completes_the_type_7_packet() {
    // Finding #3, and the "more than 16 unconsumed replies" gap.
    let mut w = World::new();
    let mut sent = Vec::new();
    for i in 0..RECV_SECTION_RING {
        let p = w.request(u64::from(i), 0, &query(i, 0x0001_0106, &[]));
        let replies = w.send(&p);
        assert_eq!(replies.len(), 2, "request {i}");
        sent.push((replies[0].transaction_id, w32(&replies[0].payload, 12)));
    }
    let mut offsets: Vec<u32> = sent.iter().map(|s| s.1).collect();
    offsets.sort_unstable();
    offsets.dedup();
    assert_eq!(offsets.len(), 16, "sixteen distinct sections");
    let mut txids: Vec<u64> = sent.iter().map(|s| s.0).collect();
    txids.dedup();
    assert_eq!(txids.len(), 16, "distinct host transaction ids");
    assert_eq!(w.r.sections_in_flight(), 16);
    // The 17th is refused, counted, and its packet is completed; nothing in the buffer changes.
    let snapshot = w.mem.read(RECV_PFN0 << 12, 16).unwrap();
    let p = w.request(99, 0, &query(77, 0x0001_0107, &[]));
    assert_completion_only(&w.send(&p), 99, "no free section");
    assert_eq!(w.mem.read(RECV_PFN0 << 12, 16).unwrap(), snapshot);
    assert_eq!(w.r.stats().rndis_no_section, 1);
    // The guest completes the packet that holds section 5; the next answer takes exactly that section.
    let (txid, offset) = sent[5];
    let _ =
        w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
    assert_eq!(w.r.sections_in_flight(), 15);
    let replies = w.send(&p);
    assert_eq!(replies.len(), 2);
    assert_eq!(w32(&replies[0].payload, 12), offset);
    assert_ne!(replies[0].transaction_id, txid, "a fresh host txid");
    // A completion of an unknown id, or the same one twice, frees nothing.
    let unmatched = w.r.stats().completions_unmatched;
    for txid in [txid, 0xdead_beef, u64::MAX] {
        let _ =
            w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, 1, 0, 0, 0]));
    }
    assert_eq!(w.r.stats().completions_unmatched, unmatched + 3);
    assert_eq!(w.r.sections_in_flight(), 16);
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
    assert_eq!(s.completions_matched, 1);
}

#[test]
fn a_packet_without_the_completion_flag_gets_no_completion() {
    // Finding #7.
    let mut w = World::new();
    // A control request still gets its answer (the type-7 packet), without the completion.
    let p = flags0(w.request(1, 0, &rndis_req(2, 1, &[1, 0, 0x4000])));
    assert!(!p.completion_requested());
    let replies = w.send(&p);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].packet_type, 7);
    // HALT, a data-channel packet and an unparseable packet get nothing at all.
    let halt = flags0(w.request(2, 0, &rndis_req(3, 2, &[])));
    assert!(w.send(&halt).is_empty());
    assert!(
        w.mem
            .write(REQ_PFN * 4096, &rndis_req(2, 1, &[1, 0, 0x4000]))
    );
    let data = flags0(gpa_direct(
        3,
        &[(0x18, 0, &[REQ_PFN])],
        &msg(&[(0, 0x6b), (4, 0)]),
    ));
    assert!(w.send(&data).is_empty());
    let bad = flags0(gpa_direct(4, &[], &msg(&[(0, 0x6b), (4, 1)])));
    assert!(w.send(&bad).is_empty());
    // Inband data in a send-buffer section.
    let inband = flags0(packet(6, 5, &msg(&[(0, 0x6b), (4, 0), (8, 3), (12, 60)])));
    assert!(w.send(&inband).is_empty());
    let s = w.r.stats();
    assert_eq!((s.rndis_answered, s.completions_not_requested), (1, 3));
    assert_eq!((s.rndis_dropped, s.data_completed), (1, 0));
    assert_eq!(s.accounted(), s.packets);
    // The INIT-family messages are answered whatever the flags: the completion is their reply.
    let init_p = flags0(packet(6, 6, &init(0x60001, 0x60001)));
    assert_eq!(w.send(&init_p).len(), 1);
}

#[test]
fn a_truncated_query_or_set_is_not_counted_as_one() {
    // Finding #10: the OID is read before the counter moves.
    let mut w = World::new();
    for kind in [4u32, 5] {
        let p = w.request(1, 0, &rndis_req(kind, 1, &[]));
        assert_eq!(w.send(&p).len(), 1, "completed only");
    }
    let s = w.r.stats();
    assert_eq!(
        (s.rndis_query, s.rndis_set, s.last_query_oid, s.last_set_oid),
        (0, 0, 0, 0)
    );
    assert_eq!(s.rndis_completed_only, 2);
    let p = w.request(2, 0, &query(2, 0x0001_0106, &[]));
    let _ = w.send(&p);
    assert_eq!(w.r.stats().rndis_query, 1);
}

#[test]
fn errors_with_a_missing_completion_flag_are_dropped_not_completed() {
    // Finding #4, other side: no flag, no completion.
    let mut w = World::new();
    let p = flags0(gpa_direct(1, &[], &msg(&[(0, 0x6b), (4, 1)])));
    assert!(w.send(&p).is_empty());
    let s = w.r.stats();
    assert_eq!(
        (s.rndis_dropped, s.rndis_error_completed, s.rndis_bad_layout),
        (1, 0, 1)
    );
}

#[test]
fn counters_stay_consistent_over_a_mixed_session() {
    let mut w = World::new();
    let mut sent = 1u64;
    let mut go = |w: &mut World, p: &Packet| {
        sent += 1;
        w.send(p)
    };
    let p = w.request(1, 0, &query(1, 0x0001_0106, &[]));
    let r = go(&mut w, &p);
    let t = r[0].clone();
    let _ = go(
        &mut w,
        &packet(0xb, t.transaction_id, &[0x6c, 0, 0, 0, 1, 0, 0, 0]),
    );
    let _ = go(&mut w, &packet(6, 2, &msg(&[(0, 0x67)])));
    let _ = go(&mut w, &p);
    let _ = go(&mut w, &packet(6, 3, &msg(&[(0, 0x6a)])));
    let _ = go(&mut w, &flags0(p.clone()));
    let s = w.r.stats();
    assert_eq!(s.packets, sent);
    assert_eq!(s.accounted(), sent);
}

// ---- Stage 3: the frame path ----

const SEND_HANDLE: u32 = 0x5e0d;
const SEND_PFN0: u64 = 0x1_0000;
const SEND_PAGES: u64 = 255;
/// Sections of a 255-page send buffer at 6144 bytes: `255 * 4096 / 6144`.
const SEND_SECTIONS: usize = 170;
const DATA_PFN: u64 = 0x200;

/// A [`World`] whose guest also registered a send buffer, with a [`NetVspLink`] to read the sink and feed the queue.
fn data_world() -> (World, NetVspLink) {
    let mut w = World::new();
    let link = NetVspLink::new();
    w.r = NetVspResponder::with_link(link.clone());
    let _ = w.r.on_packet(&packet(
        6,
        2,
        &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
    ));
    map(&mut w, SEND_PFN0, SEND_PAGES);
    w.table
        .insert(SEND_HANDLE, (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect());
    map(&mut w, DATA_PFN, 16);
    let r = w.send(&packet(6, 3, &msg(&[(0, 0x68), (4, SEND_HANDLE)])));
    assert_eq!(r.len(), 1);
    (w, link)
}

fn map(w: &mut World, first: u64, n: u64) {
    for p in first..first + n {
        w.mem.map_page(p);
    }
}

/// An Ethernet frame of `len` bytes: destination `02:00:00:00:00:<last>`, a source, the EtherType, a payload.
fn eth(last: u8, ethertype: u16, len: usize) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, last, 2, 0x48, 0x57, 0, 0, 9];
    f.extend_from_slice(&ethertype.to_be_bytes());
    let mut i = 0u8;
    while f.len() < len {
        f.push(i);
        i = i.wrapping_add(7);
    }
    f.truncate(len);
    f
}

/// A RNDIS `PACKET_MSG` with `ppi` bytes of per-packet information between the header and the frame.
fn rndis_data(frame: &[u8], ppi: usize) -> Vec<u8> {
    let mut m = vec![0u8; 44];
    m[0..4].copy_from_slice(&1u32.to_le_bytes());
    m[4..8].copy_from_slice(&((44 + ppi + frame.len()) as u32).to_le_bytes());
    m[8..12].copy_from_slice(&((36 + ppi) as u32).to_le_bytes());
    m[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
    if ppi > 0 {
        m[0x1c..0x20].copy_from_slice(&36u32.to_le_bytes());
        m[0x20..0x24].copy_from_slice(&(ppi as u32).to_le_bytes());
    }
    m.extend(std::iter::repeat_n(0xee, ppi));
    m.extend_from_slice(frame);
    m
}

/// Puts `bytes` at byte `at` of the send buffer.
fn put_send(w: &mut World, at: usize, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        let o = at + i;
        let gpa = (SEND_PFN0 + (o / 4096) as u64) * 4096 + (o % 4096) as u64;
        assert!(w.mem.write(gpa, &[*b]));
    }
}

fn put_section(w: &mut World, section: usize, bytes: &[u8]) {
    put_send(w, section * 6144, bytes);
}

fn inband_send(txid: u64, channel: u32, section: u32, size: u32) -> Packet {
    packet(
        6,
        txid,
        &msg(&[(0, 0x6b), (4, channel), (8, section), (12, size)]),
    )
}

#[test]
fn a_frame_in_a_send_section_reaches_the_sink_with_its_macs_and_ethertype() {
    let (mut w, link) = data_world();
    let frame = eth(2, 0x88b5, 60);
    // Per-packet information between the header and the frame is ignored.
    for (i, ppi) in [0usize, 20, 40].into_iter().enumerate() {
        let m = rndis_data(&frame, ppi);
        put_section(&mut w, i, &m);
        let replies = w.send(&inband_send(0x70 + i as u64, 0, i as u32, m.len() as u32));
        assert_completion_only(&replies, 0x70 + i as u64, "inband data");
    }
    let sink = link.sink().snapshot();
    assert_eq!((sink.frames, sink.bytes), (3, 180));
    let want = FrameSummary {
        dst: [2, 0, 0, 0, 0, 2],
        src: [2, 0x48, 0x57, 0, 0, 9],
        ethertype: 0x88b5,
        len: 60,
    };
    assert_eq!(sink.recent, vec![want; 3]);
    let s = w.r.stats();
    assert_eq!((s.data_frames, s.data_bytes, s.data_completed), (3, 180, 3));
    assert_eq!((s.data_malformed, s.accounted()), (0, s.packets));
}

/// `INITIALIZE_C` allows `RNDIS_MAX_PACKETS` messages per transfer, so every one of them is a frame the guest sent.
#[test]
fn every_packet_msg_of_one_transfer_reaches_the_sink() {
    let (mut w, link) = data_world();
    let two = [
        rndis_data(&eth(1, 0x0800, 60), 0),
        rndis_data(&eth(2, 0x0806, 42), 12),
    ]
    .concat();
    put_section(&mut w, 0, &two);
    assert_completion_only(
        &w.send(&inband_send(1, 0, 0, two.len() as u32)),
        1,
        "inband",
    );
    put_gpa(&mut w, &[DATA_PFN], 0, &two);
    assert_completion_only(&w.send(&data_gpa(2, two.len(), 0, &[DATA_PFN])), 2, "gpa");
    let sink = link.sink().snapshot();
    assert_eq!((sink.frames, sink.bytes), (4, 2 * (60 + 42)));
    let s = w.r.stats();
    assert_eq!((s.data_frames, s.data_malformed), (4, 0));
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn what_follows_the_first_packet_msg_is_padding_or_counted() {
    let (mut w, link) = data_world();
    let one = rndis_data(&eth(1, 0x0800, 60), 0);
    let send = |w: &mut World, bytes: &[u8]| {
        put_section(w, 0, bytes);
        assert_completion_only(
            &w.send(&inband_send(1, 0, 0, bytes.len() as u32)),
            1,
            "send",
        );
        let s = w.r.stats();
        assert_eq!(s.accounted(), s.packets);
        (s.data_frames, s.data_malformed)
    };
    // Zero bytes after a message are padding.
    assert_eq!(send(&mut w, &[one.clone(), vec![0; 100]].concat()), (1, 0));
    // A second message that does not parse is counted; the first one is delivered.
    assert_eq!(
        send(&mut w, &[one.clone(), vec![0xee; 100]].concat()),
        (2, 1)
    );
    // No more messages are delivered than `INITIALIZE_C` allows.
    let many = one.repeat(RNDIS_MAX_PACKETS as usize + 1);
    assert_eq!(send(&mut w, &many), (2 + u64::from(RNDIS_MAX_PACKETS), 2));
    assert_eq!(
        link.sink().snapshot().frames,
        2 + u64::from(RNDIS_MAX_PACKETS)
    );
}

#[test]
fn a_send_section_is_checked_against_the_buffer_the_guest_registered() {
    let (mut w, link) = data_world();
    let m = rndis_data(&eth(1, 0x0800, 60), 0);
    let size = m.len() as u32;
    put_section(&mut w, SEND_SECTIONS - 1, &m);
    // The last section is inside the buffer; the one after it, and a huge index, are not.
    let ok = w.send(&inband_send(1, 0, SEND_SECTIONS as u32 - 1, size));
    assert_completion_only(&ok, 1, "last section");
    assert_eq!(link.sink().snapshot().frames, 1);
    let mut bad = 0;
    for (i, (channel, section, size)) in [
        (0, SEND_SECTIONS as u32, size),
        (0, u32::MAX, size),
        (0, 0x8000_0000, size),
        (1, 0, size),
        (0xffff_ffff, 0, size),
        (0, 0, 0),
        (0, 0, 43),
        (0, 0, 6145),
        (0, 0, 0xffff),
        (0, 0, u32::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let replies = w.send(&inband_send(100 + i as u64, channel, section, size));
        assert_completion_only(&replies, 100 + i as u64, "bad section");
        bad += 1;
    }
    let s = w.r.stats();
    assert_eq!((s.data_frames, s.data_malformed), (1, bad));
    assert_eq!(s.data_bad_section, bad);
    assert_eq!(link.sink().snapshot().frames, 1);
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn malformed_rndis_data_is_counted_by_reason_and_completed() {
    let (mut w, link) = data_world();
    let good = rndis_data(&eth(1, 0x0806, 42), 0);
    let patch = |at: usize, v: u32| {
        let mut m = good.clone();
        m[at..at + 4].copy_from_slice(&v.to_le_bytes());
        m
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a packet message", patch(0, 2)),
        ("msg_len under the header", patch(4, 43)),
        ("msg_len over the bytes", patch(4, 0x1_0000)),
        ("data offset wraps", patch(8, u32::MAX)),
        ("data length wraps", patch(0xc, u32::MAX)),
        ("data length past msg_len", patch(0xc, 43)),
        ("data inside the header", patch(8, 8)),
        (
            "frame of 13 bytes",
            rndis_data(&eth(1, 0x0806, 14)[..13], 0),
        ),
        ("frame of 0 bytes", rndis_data(&[], 0)),
        ("header only", good[..43].to_vec()),
    ];
    for (i, (name, m)) in cases.iter().enumerate() {
        put_section(&mut w, i, m);
        let replies = w.send(&inband_send(i as u64, 0, i as u32, m.len() as u32));
        assert_completion_only(&replies, i as u64, name);
    }
    assert_eq!(link.sink().snapshot().frames, 0);
    let s = w.r.stats();
    assert_eq!(s.data_malformed, cases.len() as u64);
    assert_eq!(s.data_not_packet_msg, 1);
    assert_eq!(s.data_frame_too_short, 2);
    // The 43-byte message is refused by its size (under a RNDIS header) before it is read: a section error.
    assert_eq!(s.data_bad_section, 1);
    assert_eq!(s.data_bad_layout, cases.len() as u64 - 1 - 2 - 1);
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn parse_rndis_data_returns_only_a_frame_wholly_inside_the_message() {
    let frame = eth(1, 0x86dd, 70);
    assert_eq!(parse_rndis_data(&rndis_data(&frame, 0)), Ok(&frame[..]));
    assert_eq!(parse_rndis_data(&rndis_data(&frame, 30)), Ok(&frame[..]));
    // Bytes after msg_len are not the frame's and not read.
    let mut m = rndis_data(&frame, 0);
    m.extend_from_slice(&[0xaa; 9]);
    assert_eq!(parse_rndis_data(&m), Ok(&frame[..]));
    assert_eq!(parse_rndis_data(&[]), Err(DataError::Truncated));
    assert_eq!(parse_rndis_data(&[1; 43]), Err(DataError::Truncated));
    assert_eq!(
        parse_rndis_data(&rndis_data(&eth(1, 1, 14), 0)).map(<[u8]>::len),
        Ok(14)
    );
    assert_eq!(
        parse_rndis_data(&rndis_data(&vec![0; 9014], 0)).map(<[u8]>::len),
        Ok(9014)
    );
    assert_eq!(
        parse_rndis_data(&rndis_data(&vec![0; 9015], 0)),
        Err(DataError::FrameTooLong)
    );
    // Over a small set of field values: no panic, and an answer is always a frame inside the message.
    for at in [0usize, 4, 8, 0xc] {
        for v in [
            0u32,
            1,
            7,
            8,
            35,
            36,
            37,
            43,
            44,
            45,
            100,
            0xffff,
            u32::MAX - 7,
            u32::MAX,
        ] {
            let mut m = rndis_data(&frame, 0);
            m[at..at + 4].copy_from_slice(&v.to_le_bytes());
            if let Ok(f) = parse_rndis_data(&m) {
                let lo = f.as_ptr() as usize - m.as_ptr() as usize;
                assert!(lo >= 44 && lo + f.len() <= m.len());
                assert!((14..=9014).contains(&f.len()));
            }
        }
    }
}

#[test]
fn inband_data_without_memory_or_a_send_buffer_is_completed_and_counted() {
    // No memory access: the packet is completed as before.
    let mut r = NetVspResponder::new();
    let replies = r.on_packet(&inband_send(5, 0, 0, 104));
    assert_completion_only(&replies, 5, "no memory");
    assert_eq!(
        (r.stats().data_unreadable, r.stats().data_completed),
        (1, 1)
    );
    // Memory, but no SEND_BUF yet.
    let mut w = World::new();
    let replies = w.send(&inband_send(6, 0, 0, 104));
    assert_completion_only(&replies, 6, "no send buffer");
    // A send buffer whose GPADL the host does not know.
    let _ = w.send(&packet(6, 7, &msg(&[(0, 0x68), (4, 0x4444)])));
    let replies = w.send(&inband_send(8, 0, 0, 104));
    assert_completion_only(&replies, 8, "unknown gpadl");
    let s = w.r.stats();
    assert_eq!((s.data_unreadable, s.data_frames), (2, 0));
    assert_eq!(s.accounted(), s.packets);
    // A revoke forgets the buffer.
    let (mut w, link) = data_world();
    let _ = w.send(&packet(6, 9, &msg(&[(0, 0x6a)])));
    let replies = w.send(&inband_send(10, 0, 0, 104));
    assert_completion_only(&replies, 10, "after the revoke");
    assert_eq!(link.sink().snapshot().frames, 0);
}

#[test]
fn an_unbacked_send_page_is_unreadable_not_a_panic() {
    let (mut w, link) = data_world();
    let mut pfns: Vec<u64> = (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect();
    pfns[1] = 0x7fff_ffff; // never mapped
    pfns[3] = u64::MAX; // not an address
    w.table.insert(SEND_HANDLE, pfns);
    let m = rndis_data(&eth(1, 0x0800, 60), 0);
    // Section 0 is page 0 only; section 1 starts in page 1 (unbacked); section 2 starts at 12288, page 3.
    put_section(&mut w, 0, &m);
    for section in [0u32, 1, 2] {
        let replies = w.send(&inband_send(u64::from(section), 0, section, m.len() as u32));
        assert_completion_only(&replies, u64::from(section), "unbacked");
    }
    let s = w.r.stats();
    assert_eq!((s.data_frames, s.data_unreadable), (1, 2), "{s:?}");
    assert_eq!(link.sink().snapshot().frames, 1);
    assert_eq!(s.accounted(), s.packets);
}

/// A type-9 data packet: the RNDIS message at `offset` of `pfns[0]`, spread over `pfns`.
fn data_gpa(txid: u64, len: usize, offset: usize, pfns: &[u64]) -> Packet {
    gpa_direct(
        txid,
        &[(len as u32, offset as u32, pfns)],
        &msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]),
    )
}

fn put_gpa(w: &mut World, pfns: &[u64], offset: usize, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        let o = offset + i;
        let gpa = pfns[o / 4096] * 4096 + (o % 4096) as u64;
        assert!(w.mem.write(gpa, &[*b]));
    }
}

#[test]
fn a_frame_in_gpa_direct_ranges_reaches_the_sink() {
    let (mut w, link) = data_world();
    // The netvsc form: one range for the header, one for the frame.
    let frame = eth(3, 0x0806, 42);
    let m = rndis_data(&frame, 0);
    put_gpa(&mut w, &[DATA_PFN], 0x40, &m[..44]);
    put_gpa(&mut w, &[DATA_PFN + 1], 0x10, &m[44..]);
    let p = gpa_direct(
        0x30,
        &[
            (44, 0x40, &[DATA_PFN][..]),
            ((m.len() - 44) as u32, 0x10, &[DATA_PFN + 1][..]),
        ],
        &msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]),
    );
    assert_completion_only(&w.send(&p), 0x30, "two ranges");
    // The largest frame, over three pages in one range.
    let big = eth(4, 0x0800, 9014);
    let m = rndis_data(&big, 12);
    let pfns = [DATA_PFN + 4, DATA_PFN + 5, DATA_PFN + 6, DATA_PFN + 7];
    put_gpa(&mut w, &pfns, 0xf00, &m);
    assert_completion_only(
        &w.send(&data_gpa(0x31, m.len(), 0xf00, &pfns)),
        0x31,
        "9014",
    );
    let sink = link.sink().snapshot();
    assert_eq!((sink.frames, sink.bytes), (2, 42 + 9014));
    assert_eq!(
        (sink.recent[0].ethertype, sink.recent[1].ethertype),
        (0x0806, 0x0800)
    );
    assert_eq!(sink.recent[1].len, 9014);
    let s = w.r.stats();
    assert_eq!((s.data_frames, s.rndis_data_completed), (2, 2));
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn hostile_gpa_direct_data_is_completed_and_bounded() {
    let (mut w, link) = data_world();
    let nvsp = msg(&[(0, 0x6b), (4, 0), (8, 0xffff_ffff)]);
    let good = rndis_data(&eth(1, 0x0800, 100), 0);
    put_gpa(&mut w, &[DATA_PFN], 0, &good);
    let one = |len: u32, off: u32, pfns: &[u64]| gpa_direct(1, &[(len, off, pfns)], &nvsp);
    let many = |n: usize| {
        gpa_direct(
            1,
            &vec![(good.len() as u32, 0u32, &[DATA_PFN][..]); n],
            &nvsp,
        )
    };
    let cases: Vec<(&str, Packet)> = vec![
        ("no ranges", gpa_direct(1, &[], &nvsp)),
        ("too many ranges", many(MAX_DATA_RANGES + 1)),
        ("zero length", one(0, 0, &[DATA_PFN])),
        ("offset 4096", one(100, 4096, &[DATA_PFN, DATA_PFN + 1])),
        ("offset wraps", one(100, u32::MAX, &[DATA_PFN])),
        ("length wraps", one(u32::MAX, 0, &[DATA_PFN])),
        (
            "over the 16 KiB cap",
            one((MAX_DATA_MESSAGE + 1) as u32, 0, &[DATA_PFN; 5]),
        ),
        (
            "more pages than a range may name",
            one(0x5001, 0, &[DATA_PFN; 6]),
        ),
        ("pfn array short", one(0x2000, 0xff0, &[DATA_PFN])),
        ("pfn unbacked", one(100, 0, &[0x7fff_ffff])),
        ("pfn not an address", one(100, 0, &[u64::MAX])),
        ("pfn shift wraps", one(100, 0, &[1 << 52])),
        (
            "nvsp too short",
            gpa_direct(1, &[(100, 0, &[DATA_PFN][..])], &[0x6b, 0, 0, 0]),
        ),
        ("message shorter than a header", one(20, 0, &[DATA_PFN])),
    ];
    for (name, p) in &cases {
        assert_completion_only(&w.send(p), 1, name);
    }
    let s = w.r.stats();
    assert_eq!(s.data_frames, 0, "{s:?}");
    assert_eq!(link.sink().snapshot().frames, 0);
    // The two "nvsp" cases are not data packets at all (the NVSP type decides), so they are layout errors of the
    // control layer; every other case is a data message that failed.
    assert_eq!(
        s.data_malformed + s.rndis_bad_layout,
        cases.len() as u64,
        "{s:?}"
    );
    // Twenty valid ranges of the same message: more reads than one call may make or a message over the cap.
    assert_completion_only(&w.send(&many(MAX_DATA_RANGES)), 1, "20 ranges");
    let s = w.r.stats();
    assert_eq!((s.rndis_dropped, s.rndis_answered), (0, 0));
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn data_packets_without_the_completion_flag_get_no_completion_but_are_read() {
    let (mut w, link) = data_world();
    let m = rndis_data(&eth(1, 0x0800, 60), 0);
    put_section(&mut w, 0, &m);
    assert!(
        w.send(&flags0(inband_send(1, 0, 0, m.len() as u32)))
            .is_empty()
    );
    put_gpa(&mut w, &[DATA_PFN], 0, &m);
    assert!(
        w.send(&flags0(data_gpa(2, m.len(), 0, &[DATA_PFN])))
            .is_empty()
    );
    assert_eq!(link.sink().snapshot().frames, 2);
    let s = w.r.stats();
    assert_eq!(s.completions_not_requested, 2);
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn the_default_sink_keeps_the_last_sixteen_frames_and_a_custom_sink_sees_every_frame() {
    #[derive(Debug)]
    struct Collect(Arc<Mutex<Vec<usize>>>);
    impl FrameSink for Collect {
        fn on_frame(&mut self, frame: &[u8]) {
            self.0.lock().unwrap().push(frame.len());
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (mut w, link) = data_world();
    w.r = NetVspResponder::with_link(link.clone()).with_sink(Box::new(Collect(Arc::clone(&seen))));
    let _ =
        w.r.on_packet(&packet(6, 2, &msg(&[(0, 0x68), (4, SEND_HANDLE)])));
    for i in 0..40usize {
        let m = rndis_data(&eth(i as u8, 0x88b5 + i as u16, 60 + i), 0);
        put_section(&mut w, i, &m);
        let _ = w.send(&inband_send(i as u64, 0, i as u32, m.len() as u32));
    }
    let sink = link.sink().snapshot();
    assert_eq!(sink.frames, 40);
    assert_eq!(sink.recent.len(), RECENT_FRAMES);
    let lens: Vec<usize> = sink.recent.iter().map(|f| f.len).collect();
    assert_eq!(lens, (24..40).map(|i| 60 + i).collect::<Vec<_>>());
    assert_eq!(sink.recent[0].ethertype, 0x88b5 + 24);
    assert_eq!(seen.lock().unwrap().len(), 40);
}

// ---- Stage 3: host to guest ----

fn inject(link: &NetVspLink, frame: &[u8]) {
    link.inject_frame(frame).unwrap();
}

/// One poll of the responder with memory access.
fn poll(w: &mut World) -> Vec<Reply> {
    let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
    w.r.on_poll(&mut pm)
}

fn guest_completes_with(w: &mut World, txid: u64, status: u8) {
    let _ =
        w.r.on_packet(&packet(0xb, txid, &[0x6c, 0, 0, 0, status, 0, 0, 0]));
}

/// The bytes the type-7 packet `t` names in the receive buffer.
fn published(w: &World, t: &Reply) -> Vec<u8> {
    assert_eq!((t.packet_type, t.flags), (7, 1));
    assert_eq!(&t.payload[0..2], &0xcafe_u16.to_le_bytes());
    assert_eq!(&t.payload[4..8], &1u32.to_le_bytes(), "one range");
    let len = w32(&t.payload, 8) as usize;
    let off = w32(&t.payload, 12) as usize;
    assert_eq!(w32(&t.payload, 16), 0x6b);
    assert_eq!(w32(&t.payload, 20), 0, "channel type: data");
    assert!(off % 1728 == 0 && len <= 1728);
    let pfns = &w.table[&RECV_HANDLE];
    (off..off + len)
        .map(|i| {
            w.mem
                .read(pfns[i / 4096] * 4096 + (i % 4096) as u64, 1)
                .unwrap()[0]
        })
        .collect()
}

#[test]
fn inject_frame_refuses_what_cannot_be_delivered_and_counts_each_refusal() {
    let link = NetVspLink::new();
    assert_eq!(link.inject_frame(&[]), Err(InjectRefused::TooShort));
    assert_eq!(link.inject_frame(&[0; 13]), Err(InjectRefused::TooShort));
    assert_eq!(
        link.inject_frame(&vec![0; MAX_INJECT_FRAME + 1]),
        Err(InjectRefused::TooLong)
    );
    assert_eq!(MAX_INJECT_FRAME, 1684);
    assert_eq!(link.inject_frame(&[0; 14]), Ok(()));
    assert_eq!(link.inject_frame(&vec![0; MAX_INJECT_FRAME]), Ok(()));
    let r = NetVspResponder::with_link(link.clone());
    assert_eq!(
        r.inject_frame(&[0; 60]),
        Ok(()),
        "the responder's own method"
    );
    let s = r.stats();
    assert_eq!((s.inject_queued, s.inject_refused_size), (3, 3));
    assert_eq!(link.queue_len(), 3);
}

#[test]
fn the_inject_queue_holds_sixty_four_frames_and_refuses_the_sixty_fifth() {
    let link = NetVspLink::new();
    for i in 0..MAX_INJECT_QUEUE {
        link.inject_frame(&eth(i as u8, 0x0800, 60)).unwrap();
    }
    for _ in 0..3 {
        assert_eq!(
            link.inject_frame(&eth(0xff, 0x0800, 60)),
            Err(InjectRefused::QueueFull)
        );
    }
    assert_eq!(link.queue_len(), 64);
    let r = NetVspResponder::with_link(link);
    let s = r.stats();
    assert_eq!((s.inject_queued, s.inject_refused_full), (64, 3));
}

#[test]
fn a_reset_between_the_responders_read_and_pop_does_not_cost_the_next_frame() {
    let link = NetVspLink::new();
    link.inject_frame(&eth(1, 0x0800, 60)).unwrap();
    link.inject_frame(&eth(2, 0x0800, 60)).unwrap();
    let (read, epoch) = link.front().unwrap();
    assert_eq!(read, eth(1, 0x0800, 60));
    // The host's reset takes the first frame after the responder read it.
    assert_eq!(link.pop_injected(), Some(eth(1, 0x0800, 60)));
    // The responder's pop must not take the second frame, which it never read.
    assert!(!link.pop_claimed(epoch));
    assert_eq!(link.queue_len(), 1);
    let (next, epoch) = link.front().unwrap();
    assert_eq!(next, eth(2, 0x0800, 60));
    assert!(link.pop_claimed(epoch));
    assert!(!link.pop_claimed(epoch), "nothing left to claim");
    assert_eq!(link.popped(), 2);
    assert_eq!(link.counters().0, link.popped() + link.queue_len() as u64);
}

#[test]
fn concurrent_responder_pops_and_resets_account_for_every_frame_exactly_once() {
    use std::sync::{Barrier, atomic::AtomicBool, atomic::Ordering};
    const N: usize = 3000;
    let link = NetVspLink::new();
    let barrier = Arc::new(Barrier::new(3));
    let done = Arc::new(AtomicBool::new(false));
    let tag = |f: &[u8]| usize::from(f[5]) | (usize::from(f[4]) << 8);
    let mk = |i: usize| {
        eth(i as u8, 0x0800, 60)
            .into_iter()
            .enumerate()
            .map(|(k, b)| match k {
                4 => (i >> 8) as u8,
                _ => b,
            })
            .collect::<Vec<u8>>()
    };
    let producer = {
        let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
        std::thread::spawn(move || {
            barrier.wait();
            for i in 0..N {
                while link.inject_frame(&mk(i)).is_err() {
                    std::thread::yield_now();
                }
            }
            done.store(true, Ordering::SeqCst);
        })
    };
    let responder = {
        let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
        std::thread::spawn(move || {
            barrier.wait();
            let mut got = Vec::new();
            loop {
                let finished = done.load(Ordering::SeqCst);
                match link.front() {
                    Some((f, epoch)) => {
                        if link.pop_claimed(epoch) {
                            got.push(tag(&f));
                        }
                    }
                    None if finished => break,
                    None => std::thread::yield_now(),
                }
            }
            got
        })
    };
    let reset = {
        let (link, barrier, done) = (link.clone(), barrier.clone(), done.clone());
        std::thread::spawn(move || {
            barrier.wait();
            let mut got = Vec::new();
            loop {
                let finished = done.load(Ordering::SeqCst);
                match link.pop_injected() {
                    Some(f) => got.push(tag(&f)),
                    None if finished => break,
                    None => std::thread::yield_now(),
                }
            }
            got
        })
    };
    producer.join().unwrap();
    let mut all = responder.join().unwrap();
    all.extend(reset.join().unwrap());
    all.sort_unstable();
    // Every frame was taken by exactly one of the two, none lost and none twice.
    assert_eq!(all, (0..N).collect::<Vec<_>>());
    assert_eq!(link.popped(), N as u64);
    assert_eq!(link.queue_len(), 0);
}

#[test]
fn an_injected_frame_is_wrapped_in_a_packet_msg_in_a_free_section_and_published() {
    let (mut w, link) = data_world();
    let frame = eth(7, 0x0806, 42);
    inject(&link, &frame);
    let replies = poll(&mut w);
    assert_eq!(replies.len(), 1);
    let m = published(&w, &replies[0]);
    assert_eq!(m.len(), 44 + 42);
    assert_eq!(parse_rndis_data(&m), Ok(&frame[..]));
    assert_eq!((w32(&m, 0x10), w32(&m, 0x1c), w32(&m, 0x20)), (0, 0, 0));
    assert_eq!(w32(&replies[0].payload, 12), 0, "first section");
    assert_eq!(w.r.sections_in_flight(), 1);
    assert_eq!(link.queue_len(), 0);
    // Nothing more to say until another frame comes.
    assert!(poll(&mut w).is_empty());
    let s = w.r.stats();
    assert_eq!((s.inject_published, s.inject_no_section), (1, 0));
    // The guest's completion frees the section and its status is recorded.
    guest_completes_with(&mut w, replies[0].transaction_id, 1);
    assert_eq!(w.r.sections_in_flight(), 0);
    let s = w.r.stats();
    assert_eq!(
        (
            s.inject_completed_ok,
            s.inject_completed_other,
            s.last_inject_status
        ),
        (1, 0, Some(1))
    );
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn a_guest_completion_with_another_status_is_counted_as_such() {
    let (mut w, link) = data_world();
    inject(&link, &eth(7, 0x0806, 42));
    let t = poll(&mut w).remove(0);
    guest_completes_with(&mut w, t.transaction_id, 2);
    let s = w.r.stats();
    assert_eq!(
        (
            s.inject_completed_ok,
            s.inject_completed_other,
            s.last_inject_status
        ),
        (0, 1, Some(2))
    );
    // A completion too short for a status still frees the section.
    inject(&link, &eth(7, 0x0806, 42));
    let t = poll(&mut w).remove(0);
    let _ =
        w.r.on_packet(&packet(0xb, t.transaction_id, &[0x6c, 0, 0, 0]));
    assert_eq!(w.r.sections_in_flight(), 0);
    // (The harness pads a short payload to eight bytes, so the missing status reads as 0: not a success.)
    assert_eq!(w.r.stats().inject_completed_other, 2);
}

#[test]
fn with_every_section_in_flight_a_frame_stays_queued_and_the_poll_is_counted() {
    let (mut w, link) = data_world();
    for i in 0..20u8 {
        inject(&link, &eth(i, 0x0800, 60 + usize::from(i)));
    }
    let first = poll(&mut w);
    assert_eq!(first.len(), RECV_SECTION_RING as usize);
    assert_eq!(w.r.sections_in_flight(), 16);
    assert_eq!(link.queue_len(), 4);
    let before = w.mem.read(RECV_PFN0 << 12, 64).unwrap();
    assert!(poll(&mut w).is_empty());
    assert_eq!(
        w.mem.read(RECV_PFN0 << 12, 64).unwrap(),
        before,
        "nothing overwritten"
    );
    // The first poll stopped at its sixteen replies; only the second found every section with the guest.
    assert_eq!(w.r.stats().inject_no_section, 1);
    // The guest completes the packet of section 5: the next frame (the 17th, in order) takes that section.
    let freed = first[5].clone();
    guest_completes_with(&mut w, freed.transaction_id, 1);
    let next = poll(&mut w);
    assert_eq!(next.len(), 1);
    assert_eq!(w32(&next[0].payload, 12), w32(&freed.payload, 12));
    let m = published(&w, &next[0]);
    assert_eq!(
        parse_rndis_data(&m).unwrap(),
        &eth(16, 0x0800, 76)[..],
        "FIFO order"
    );
    assert_eq!(link.queue_len(), 3);
    let s = w.r.stats();
    assert_eq!((s.inject_published, s.accounted()), (17, s.packets));
}

#[test]
fn queued_frames_are_delivered_in_order_across_polls_as_the_guest_completes_them() {
    let (mut w, link) = data_world();
    let mut want = Vec::new();
    let mut got = Vec::new();
    for round in 0..12u8 {
        for k in 0..5u8 {
            let f = eth(round * 5 + k, 0x88b5, 60 + usize::from(k));
            if link.inject_frame(&f).is_ok() {
                want.push(f);
            }
        }
        for t in poll(&mut w) {
            got.push(parse_rndis_data(&published(&w, &t)).unwrap().to_vec());
            guest_completes_with(&mut w, t.transaction_id, 1);
        }
    }
    assert_eq!(got, want);
    assert_eq!(want.len(), 60);
    assert_eq!(w.r.sections_in_flight(), 0);
}

#[test]
fn no_receive_buffer_keeps_the_frame_queued_and_a_revoke_stops_delivery() {
    let (mut w, link) = data_world();
    w.r = NetVspResponder::with_link(link.clone());
    inject(&link, &eth(1, 0x0800, 60));
    assert!(poll(&mut w).is_empty());
    assert_eq!((link.queue_len(), w.r.stats().inject_no_buffer), (1, 1));
    let r = recv_buf(&mut w, 4, RECV_HANDLE, 0xcafe);
    assert_eq!(status_of(&r), 1);
    assert_eq!(poll(&mut w).len(), 1);
    // A revoke while a frame waits: it stays queued, nothing is written.
    inject(&link, &eth(2, 0x0800, 60));
    let _ = w.send(&packet(6, 5, &msg(&[(0, 0x67)])));
    assert_eq!(w.r.sections_in_flight(), 0);
    assert!(poll(&mut w).is_empty());
    assert_eq!(link.queue_len(), 1);
}

#[test]
fn a_failed_write_drops_the_frame_without_leaking_the_section() {
    let (mut w, link) = data_world();
    // A receive buffer of seven pages, none mapped, replaces the real one.
    let pfns: Vec<u64> = (0..7u64).map(|i| 0x9_0000 + i).collect();
    w.table.insert(0x77, pfns);
    let r = recv_buf(&mut w, 4, 0x77, 0xcafe);
    assert_eq!(status_of(&r), 1);
    inject(&link, &eth(1, 0x0800, 60));
    inject(&link, &eth(2, 0x0800, 60));
    assert!(poll(&mut w).is_empty());
    let s = w.r.stats();
    assert_eq!((s.inject_write_errors, s.inject_published), (1, 0));
    assert_eq!(w.r.sections_in_flight(), 0, "no leak");
    assert_eq!(link.queue_len(), 1, "the poll stopped after the failure");
}

#[test]
fn a_new_init_forgets_in_flight_frames_but_keeps_the_queue() {
    let (mut w, link) = data_world();
    inject(&link, &eth(1, 0x0800, 60));
    let t = poll(&mut w).remove(0);
    inject(&link, &eth(2, 0x0800, 60));
    let _ = w.send(&packet(6, 20, &init(0x60001, 0x60001)));
    assert_eq!(w.r.sections_in_flight(), 0);
    assert!(poll(&mut w).is_empty(), "no receive buffer after INIT");
    assert_eq!(link.queue_len(), 1);
    guest_completes_with(&mut w, t.transaction_id, 1);
    assert_eq!(w.r.stats().completions_unmatched, 1);
}

#[test]
fn what_the_guest_sends_can_be_sent_back_as_a_received_frame() {
    let (mut w, link) = data_world();
    let frame = eth(5, 0x86dd, 90);
    let m = rndis_data(&frame, 20);
    put_section(&mut w, 9, &m);
    let _ = w.send(&inband_send(1, 0, 9, m.len() as u32));
    assert_eq!(link.sink().snapshot().recent.len(), 1);
    inject(&link, &frame);
    let t = poll(&mut w).remove(0);
    assert_eq!(parse_rndis_data(&published(&w, &t)), Ok(&frame[..]));
}

#[test]
fn data_and_injection_garbage_never_panics_and_counters_stay_consistent() {
    let (mut w, link) = data_world();
    let mut seed = 0x0bad_5eed_1234_5678_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    // Some real data to find now and then.
    let m = rndis_data(&eth(1, 0x0800, 60), 0);
    for s in 0..SEND_SECTIONS {
        put_section(&mut w, s, &m);
    }
    let mut sent = 2u64; // the RECV_BUF and SEND_BUF `data_world` sent to its fresh responder
    let mut live: Vec<u64> = Vec::new();
    for _ in 0..4000 {
        match next() % 6 {
            0 | 1 => {
                let size =
                    [m.len() as u32, 0, 44, 6144, 6145, next() as u32][(next() % 6) as usize];
                let words = [
                    (0, 0x6b),
                    (4, (next() % 3) as u32),
                    (8, (next() % 400) as u32),
                    (12, size),
                ];
                let _ = w.send(&packet(6, next(), &msg(&words)));
                sent += 1;
            }
            2 => {
                let n = 40 + (next() % 200) as usize;
                let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
                bytes[0] = 9;
                bytes[1] = 0;
                if next() % 2 == 0 {
                    bytes[2] = 5;
                    bytes[3] = 0;
                    bytes[20..24].copy_from_slice(&((next() % 24) as u32).to_le_bytes());
                    bytes[40..44].copy_from_slice(&0x6bu32.to_le_bytes());
                    bytes[44..48].copy_from_slice(&0u32.to_le_bytes());
                    bytes[28..32].copy_from_slice(&((next() % 6000) as u32).to_le_bytes());
                    bytes[24..28].copy_from_slice(&((next() % 20000) as u32).to_le_bytes());
                    bytes[32..40].copy_from_slice(&(DATA_PFN + next() % 20).to_le_bytes());
                }
                let _ = w.send(&Packet::from_bytes(0, bytes).unwrap());
                sent += 1;
            }
            3 => {
                let n = (next() % 2000) as usize;
                let f: Vec<u8> = (0..n).map(|_| next().to_le_bytes()[0]).collect();
                let _ = link.inject_frame(&f);
            }
            4 => live.extend(poll(&mut w).into_iter().map(|t| t.transaction_id)),
            _ => {
                // The guest completes a live packet, or a stranger.
                let txid = if live.is_empty() || next() % 4 == 0 {
                    next()
                } else {
                    let i = (next() % live.len() as u64) as usize;
                    live.swap_remove(i)
                };
                guest_completes_with(&mut w, txid, (next() % 4) as u8);
                sent += 1;
            }
        }
        assert!(w.r.sections_in_flight() <= RECV_SECTION_RING);
        assert!(link.queue_len() <= MAX_INJECT_QUEUE);
    }
    let s = w.r.stats();
    assert_eq!(s.packets, sent);
    assert_eq!(s.accounted(), sent);
    assert!(s.data_frames > 0 && s.inject_published > 0, "{s:?}");
    assert_eq!(link.sink().snapshot().frames, s.data_frames);
}

// ---- Through a real `Host`: the GPADL scope ----

mod host_scope {
    use super::*;
    use hypervkit_vmbus::Host;
    use hypervkit_vmbus_protocol::SparseMemory;
    use hypervkit_vmbus_protocol::message::{self, InitiateContact, Offer, Open, gpadl_messages};

    const RING_HANDLE: u32 = 0xe100;
    const OWN_HANDLE: u32 = 0xe200;
    const OTHER_HANDLE: u32 = 0xe300;

    /// A guest that has opened the netvsc probe on a real `Host`, plus a GPADL of its own channel and one made for
    /// the host's other offer; `RECV_BUF` is sent for each handle in turn.
    #[test]
    fn a_recv_buf_naming_the_channels_ring_or_another_channels_gpadl_is_refused() {
        let mut host = Host::new(vec![Offer::new([0x39; 16], [0x11; 16], 1)]);
        let id = host.offer_probe(NETWORK_CLASS, [0x42; 16], "net");
        host.set_probe_responder(id, Box::new(NetVspResponder::new()));
        let mut mem = SparseMemory::new();
        let make = |host: &mut Host, mem: &mut SparseMemory, relid, handle, first: u64, n: u64| {
            let pfns: Vec<u64> = (first..first + n).collect();
            for p in &pfns {
                mem.map_page(*p);
            }
            for m in gpadl_messages(relid, handle, &pfns).unwrap() {
                host.handle(&m);
            }
        };
        host.handle(
            &InitiateContact {
                version: 5 << 16 | 3,
                ..InitiateContact::default()
            }
            .to_message(),
        );
        host.handle(&message::request_offers());
        make(&mut host, &mut mem, id.0, RING_HANDLE, 0x8000, 16);
        make(&mut host, &mut mem, id.0, OWN_HANDLE, 0x9000, 8);
        make(&mut host, &mut mem, 1, OTHER_HANDLE, 0xa000, 8);
        let out = host.handle(
            &Open {
                relid: id.0,
                open_id: 7,
                ring_gpadl: RING_HANDLE,
                target_vcpu: 0,
                downstream_offset: 8,
                user_data: vec![0xab; 8],
            }
            .to_message(),
        );
        assert_eq!(out[0].payload, message::open_result(id.0, 7, 0));
        let (send, recv) = host.rings(id.0).unwrap();
        let mut results = Vec::new();
        for (txid, handle) in [(1, RING_HANDLE), (2, OTHER_HANDLE), (3, OWN_HANDLE)] {
            assert!(send.write_packet(&mut mem, 6, txid, 1, &recv_buf_msg(handle, 0xcafe)));
            assert_eq!(host.poll_probes(&mut mem), 1);
            let got = recv.read(&mut mem);
            assert_eq!(got.len(), 1);
            results.push(w32(&got[0], 20));
        }
        assert_eq!(results, [NVSP_STATUS_FAIL, NVSP_STATUS_FAIL, 1]);
    }

    /// An injected frame goes through a real `Host`: no guest packet asks for it, `poll_probes` runs the
    /// responder's `on_poll`, and the type-7 packet lands in the guest's receive ring with the frame in the buffer.
    #[test]
    fn an_injected_frame_reaches_the_guests_ring_through_a_real_host() {
        let mut host = Host::new(vec![Offer::new([0x39; 16], [0x11; 16], 1)]);
        let id = host.offer_probe(NETWORK_CLASS, [0x42; 16], "net");
        let link = NetVspLink::new();
        host.set_probe_responder(id, Box::new(NetVspResponder::with_link(link.clone())));
        let mut mem = SparseMemory::new();
        let make = |host: &mut Host, mem: &mut SparseMemory, handle, first: u64, n: u64| {
            let pfns: Vec<u64> = (first..first + n).collect();
            for p in &pfns {
                mem.map_page(*p);
            }
            for m in gpadl_messages(id.0, handle, &pfns).unwrap() {
                host.handle(&m);
            }
        };
        host.handle(
            &InitiateContact {
                version: 5 << 16 | 3,
                ..InitiateContact::default()
            }
            .to_message(),
        );
        host.handle(&message::request_offers());
        make(&mut host, &mut mem, RING_HANDLE, 0x8000, 16);
        make(&mut host, &mut mem, OWN_HANDLE, 0x9000, 8);
        host.handle(
            &Open {
                relid: id.0,
                open_id: 7,
                ring_gpadl: RING_HANDLE,
                target_vcpu: 0,
                downstream_offset: 8,
                user_data: vec![0xab; 8],
            }
            .to_message(),
        );
        let (send, recv) = host.rings(id.0).unwrap();
        let frame = eth(9, 0x0806, 42);
        link.inject_frame(&frame).unwrap();
        // No receive buffer yet: nothing is written and the frame waits.
        assert_eq!(host.poll_probes(&mut mem), 0);
        assert!(recv.read(&mut mem).is_empty());
        assert_eq!(link.queue_len(), 1);
        assert!(send.write_packet(&mut mem, 6, 1, 1, &recv_buf_msg(OWN_HANDLE, 0xcafe)));
        assert_eq!(host.poll_probes(&mut mem), 1);
        // The RECV_BUF completion, then the frame, in the same poll or the next.
        let mut got = recv.read(&mut mem);
        if got.len() < 2 {
            host.poll_probes(&mut mem);
            got.extend(recv.read(&mut mem));
        }
        assert_eq!(got.len(), 2, "{got:?}");
        let t = &got[1];
        assert_eq!(u16::from_le_bytes([t[0], t[1]]), 7, "a type-7 packet");
        let len = w32(t, 16 + 8) as usize;
        let off = w32(t, 16 + 12) as usize;
        let bytes = mem.read(0x9000 * 4096 + off as u64, len).unwrap();
        assert_eq!(parse_rndis_data(&bytes), Ok(&frame[..]));
        assert_eq!(link.queue_len(), 0);
        let stats = host.probe_stats(id).unwrap();
        assert!(stats.replies_sent >= 2, "{stats:?}");
    }
}
