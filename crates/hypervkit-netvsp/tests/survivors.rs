//! Tests for the survivors of the 2026-12-19 mutation audit (`docs/mutation-audit-2026-12-19.md`): each test is
//! named for the boundary it pins, and the comment above it names the mutant it kills. Only the public API is used;
//! the packet builders are the test's own.
#![allow(clippy::cast_possible_truncation)]

use std::collections::BTreeMap;

use hypervkit_mem::GuestMemory;
use hypervkit_netvsp::{
    MAX_RANGE_PAGES, MAX_RANGES, MAX_RNDIS_REQUEST, NetVspLink, NetVspResponder, SEND_SECTION_SIZE,
};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

const RECV_HANDLE: u32 = 0xe1e11;
const SEND_HANDLE: u32 = 0x5e0d;
const SEND_PFN0: u64 = 0x1_0000;
const SEND_PAGES: u64 = 255;
/// First of the pages the tests put guest request bytes in.
const REQ_PFN: u64 = 0x100;
const QUERY_FRAME_SIZE_OID: u32 = 0x0001_0106;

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

/// A type-9 packet: ranges are `(len, offset, pfns)`, then the NVSP message at the data offset.
fn gpa_direct(txid: u64, ranges: &[(u32, u32, &[u64])], nvsp: &[u8]) -> Packet {
    let mut body = vec![0u8; 8];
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

/// A RNDIS `QUERY` of the frame-size OID, 28 bytes.
fn query_frame_size() -> Vec<u8> {
    let mut m = vec![0u8; 28];
    m[0..4].copy_from_slice(&4u32.to_le_bytes());
    m[4..8].copy_from_slice(&28u32.to_le_bytes());
    m[8..12].copy_from_slice(&7u32.to_le_bytes());
    m[12..16].copy_from_slice(&QUERY_FRAME_SIZE_OID.to_le_bytes());
    m[20..24].copy_from_slice(&0x14u32.to_le_bytes());
    m
}

/// `query_frame_size()` zero-padded to `total` bytes (the responder reads the message length from the header).
fn padded_query(total: usize) -> Vec<u8> {
    let mut m = query_frame_size();
    m.resize(total, 0);
    m
}

struct World {
    mem: SparseMemory,
    table: BTreeMap<u32, Vec<u64>>,
    r: NetVspResponder,
    link: NetVspLink,
}

impl World {
    /// A responder whose guest registered an 8-page receive buffer (an accepted `RECV_BUF`) and, when `send`, a
    /// 255-page send buffer; pages `REQ_PFN..REQ_PFN + 0x40` are mapped for request bytes.
    fn new(send: bool) -> Self {
        let mut mem = SparseMemory::new();
        let recv: Vec<u64> = (0x2000..0x2008).collect();
        for p in &recv {
            mem.map_page(*p);
        }
        for p in REQ_PFN..REQ_PFN + 0x40 {
            mem.map_page(p);
        }
        let mut table = BTreeMap::new();
        table.insert(RECV_HANDLE, recv);
        let link = NetVspLink::new();
        let mut r = NetVspResponder::with_link(link.clone());
        let _ = r.on_packet(&packet(
            6,
            2,
            &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
        ));
        let mut w = Self {
            mem,
            table,
            r,
            link,
        };
        if send {
            for p in SEND_PFN0..SEND_PFN0 + SEND_PAGES {
                w.mem.map_page(p);
            }
            w.table
                .insert(SEND_HANDLE, (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect());
            let r = w.send(&packet(6, 3, &msg(&[(0, 0x68), (4, SEND_HANDLE)])));
            assert_eq!(r.len(), 1);
        }
        w
    }

    fn send(&mut self, p: &Packet) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
        self.r.on_packet_with_memory(p, &mut pm)
    }

    /// Writes `bytes` from byte `offset` of the first of `pfns`, continuing into the next.
    fn put(&mut self, pfns: &[u64], offset: usize, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            let o = offset + i;
            let gpa = pfns[o / 4096] * 4096 + (o % 4096) as u64;
            assert!(self.mem.write(gpa, &[*b]));
        }
    }

    /// A control-channel (type 1) type-9 packet with the given ranges.
    fn control(txid: u64, ranges: &[(u32, u32, &[u64])]) -> Packet {
        gpa_direct(txid, ranges, &msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]))
    }

    /// `ranges` as `n` ranges of 8 bytes, each on its own page, holding a padded query; sends it.
    fn query_in_ranges(&mut self, txid: u64, n: usize) -> Vec<Reply> {
        let buf = padded_query(8 * n);
        let pfns: Vec<[u64; 1]> = (0..n).map(|i| [REQ_PFN + i as u64]).collect();
        for (i, p) in pfns.iter().enumerate() {
            self.put(p, 0, &buf[8 * i..8 * i + 8]);
        }
        let ranges: Vec<(u32, u32, &[u64])> = pfns.iter().map(|p| (8, 0, &p[..])).collect();
        let p = Self::control(txid, &ranges);
        self.send(&p)
    }

    /// One range of `len` bytes at `offset` of the pages `REQ_PFN..`, holding a padded query; sends it.
    fn query_in_one_range(&mut self, txid: u64, offset: usize, len: usize) -> Vec<Reply> {
        let pages = (offset + len).div_ceil(4096).max(2);
        let pfns: Vec<u64> = (REQ_PFN..REQ_PFN + pages as u64).collect();
        let buf = padded_query(len);
        self.put(&pfns, offset, &buf);
        let p = Self::control(txid, &[(len as u32, offset as u32, &pfns[..])]);
        self.send(&p)
    }
}

/// Answered: the type-7 transfer packet and the completion.
fn assert_answered(w: &World, replies: &[Reply], what: &str) {
    let s = w.r.stats();
    assert_eq!(replies.len(), 2, "{what}: {replies:?} {s:?}");
    assert_eq!(replies[0].packet_type, 7, "{what}");
    assert_eq!((s.rndis_answered, s.rndis_bad_layout), (1, 0), "{what}");
}

/// Refused as a bad layout: only the guest's completion comes back.
fn assert_layout_refused(w: &World, replies: &[Reply], what: &str) {
    let s = w.r.stats();
    assert_eq!(replies.len(), 1, "{what}: {replies:?} {s:?}");
    assert_eq!(replies[0].packet_type, 0xb, "{what}");
    assert_eq!(
        (
            s.rndis_answered,
            s.rndis_bad_layout,
            s.rndis_error_completed
        ),
        (0, 1, 1),
        "{what}"
    );
}

#[test]
fn the_caps_are_what_these_tests_assume() {
    assert_eq!(MAX_RANGES, 8);
    assert_eq!(MAX_RANGE_PAGES, 3);
    assert_eq!(MAX_RNDIS_REQUEST, 0x2000);
    assert_eq!(SEND_SECTION_SIZE, 6144);
}

// netvsc responder.rs:404 `count > limits.ranges` -> `>=` (exactly MAX_RANGES ranges refused).
#[test]
fn exactly_the_range_cap_is_read_and_one_more_is_refused() {
    let mut w = World::new(false);
    let r = w.query_in_ranges(0x10, MAX_RANGES);
    assert_answered(&w, &r, "8 ranges");
    let mut w = World::new(false);
    let r = w.query_in_ranges(0x11, MAX_RANGES + 1);
    assert_layout_refused(&w, &r, "9 ranges");
}

// netvsc responder.rs:414 `offset >= 4096` -> `> 4096` (an offset of one whole page read as if it were in range).
#[test]
fn a_range_offset_of_4096_is_refused_and_4095_is_read() {
    let mut w = World::new(false);
    // Valid request bytes on the second page, where the mutant's walk (zero bytes of page one, then page two) lands.
    let pfns = [REQ_PFN, REQ_PFN + 1];
    w.put(&pfns, 4096, &query_frame_size());
    let p = World::control(0x20, &[(28, 4096, &pfns[..])]);
    let r = w.send(&p);
    assert_layout_refused(&w, &r, "offset 4096");

    let mut w = World::new(false);
    let r = w.query_in_one_range(0x21, 4095, 28);
    assert_answered(&w, &r, "offset 4095");
}

// netvsc responder.rs:414 `request.len() + len > limits.bytes` -> `>=` (exactly MAX_RNDIS_REQUEST bytes refused).
#[test]
fn a_request_of_exactly_the_byte_cap_is_read_and_one_byte_more_is_refused() {
    let mut w = World::new(false);
    let r = w.query_in_one_range(0x30, 0, MAX_RNDIS_REQUEST);
    assert_answered(&w, &r, "0x2000 bytes");
    let mut w = World::new(false);
    let r = w.query_in_one_range(0x31, 0, MAX_RNDIS_REQUEST + 1);
    assert_layout_refused(&w, &r, "0x2001 bytes");
    // The cap is on the sum over the ranges, not per range: 0x1000 + 0x1000 is the cap, one more byte is not.
    let mut w = World::new(false);
    let a = [REQ_PFN];
    let b = [REQ_PFN + 1];
    let buf = padded_query(0x2000);
    w.put(&a, 0, &buf[..0x1000]);
    w.put(&b, 0, &buf[0x1000..]);
    let r = w.send(&World::control(
        0x32,
        &[(0x1000, 0, &a[..]), (0x1000, 0, &b[..])],
    ));
    assert_answered(&w, &r, "two ranges summing to 0x2000");
    let mut w = World::new(false);
    let r = w.send(&World::control(
        0x33,
        &[(0x1000, 0, &a[..]), (0x1001, 0, &b[..])],
    ));
    assert_layout_refused(&w, &r, "two ranges summing to 0x2001");
}

// netvsc responder.rs:419 `pages > limits.pages` -> `>=` (a range of exactly MAX_RANGE_PAGES pages refused). With the
// 0x2000-byte cap a control range reaches three pages only with a non-zero offset: offset 1 and 0x2000 bytes.
#[test]
fn a_range_of_exactly_the_page_cap_is_read() {
    let mut w = World::new(false);
    let r = w.query_in_one_range(0x40, 1, MAX_RNDIS_REQUEST);
    assert_answered(&w, &r, "three pages");
}

// netvsc responder.rs:717 `size <= SEND_SECTION_SIZE` -> `<` (a send-section message of exactly 6144 bytes refused).
#[test]
fn an_inband_message_of_exactly_the_send_section_size_is_read() {
    let size = SEND_SECTION_SIZE as usize;
    let frame = {
        let mut f = vec![2, 0, 0, 0, 0, 3, 2, 0x48, 0x57, 0, 0, 9, 8, 0];
        f.resize(60, 0);
        f
    };
    // A PACKET_MSG whose msg_len covers the header and the frame, then zeros up to the section size.
    let mut m = vec![0u8; 44];
    m[0..4].copy_from_slice(&1u32.to_le_bytes());
    m[4..8].copy_from_slice(&((44 + frame.len()) as u32).to_le_bytes());
    m[8..12].copy_from_slice(&36u32.to_le_bytes());
    m[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
    m.extend_from_slice(&frame);
    m.resize(size, 0);

    let (mut w, link) = {
        let w = World::new(true);
        let link = w.link.clone();
        (w, link)
    };
    let pfns: Vec<u64> = (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect();
    w.put(&pfns, 0, &m);
    let inband = |size: usize| {
        packet(
            6,
            0x50,
            &msg(&[(0, 0x6b), (4, 0), (8, 0), (0xc, size as u32)]),
        )
    };
    let r = w.send(&inband(size));
    assert_eq!(r.len(), 1, "completed: {r:?}");
    let s = w.r.stats();
    assert_eq!(
        (s.data_frames, s.data_malformed, s.data_bad_section),
        (1, 0, 0),
        "{s:?}"
    );
    assert_eq!(link.sink().snapshot().frames, 1);

    // One byte over the section is refused by section size, not read.
    let r = w.send(&inband(size + 1));
    assert_eq!(r.len(), 1);
    let s = w.r.stats();
    assert_eq!(
        (s.data_frames, s.data_malformed, s.data_bad_section),
        (1, 1, 1),
        "{s:?}"
    );
}
