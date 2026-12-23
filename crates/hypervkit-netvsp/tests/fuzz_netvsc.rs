//! Seeded, deterministic, dependency-free fuzz of the netvsc probe responder and `parse_rndis_data`, through the
//! public API only (`ProbeResponder::on_packet`, `on_packet_with_memory`, `on_poll`).
//!
//! Random packet types, flags, transaction ids and NVSP and RNDIS bodies, random GPA-direct range tables (counts,
//! lengths, offsets and page frame numbers, including unmapped and out-of-range ones), run in both profiles over a
//! responder that is sometimes handshaken and sometimes not. Per packet: no panic, at most two replies, every reply
//! within the packet cap, a completion reply echoes the guest's transaction id; per run: every packet is accounted
//! exactly once (`NetVspStats::accounted() == packets`), the section ring never claims more than
//! `RECV_SECTION_RING`, the data counters stay inside the frame caps.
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

use hypervkit_mem::GuestMemory;
use hypervkit_netvsc_protocol::{
    DataError, MAX_FRAME, MIN_FRAME, RNDIS_PACKET_HEADER, RNDIS_PACKET_MSG, parse_rndis_data,
};
use hypervkit_netvsp::{
    HOST_TXID_BASE, NETVSC_MAX_PACKET_UNCONFIRMED, NetProfile, NetVspResponder, RECV_RING_PAGES,
    RECV_SECTION_RING,
};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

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
    fn u32(&mut self) -> u32 {
        (self.next() >> 20) as u32
    }
    /// One of the listed words, or now and then a fresh random one.
    fn pick_u32(&mut self, v: &[u32]) -> u32 {
        let r = self.u32();
        let i = self.len(v.len() + 1);
        v.get(i).copied().unwrap_or(r)
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.len(v.len())]
    }
}

const RECV_HANDLE: u32 = 0xe1e11;
const SEND_HANDLE: u32 = 0x5e0d;
const RECV_PFN0: u64 = 0x2000;
const SEND_PFN0: u64 = 0x1_0000;
const SEND_PAGES: u64 = 16;
const REQ_PFN0: u64 = 0x100;
const REQ_PAGES: u64 = 6;

fn raw_packet(kind: u16, flags: u16, txid: u64, data_offset: usize, body: &[u8]) -> Packet {
    let padded = body.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(
        &u16::try_from(data_offset / 8)
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    bytes[4..6].copy_from_slice(
        &u16::try_from(2 + padded / 8)
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + body.len()].copy_from_slice(body);
    Packet::from_bytes(0, bytes).unwrap()
}

fn words(len: usize, ws: &[(usize, u32)]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    for &(at, v) in ws {
        if at + 4 <= len {
            p[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    p
}

fn nvsp_message(rng: &mut Rng) -> Vec<u8> {
    let kind = match rng.below(10) {
        0 => rng.u32(),
        _ => rng.pick(&[
            1u32,
            0x64,
            0x65,
            0x66,
            0x67,
            0x68,
            0x69,
            0x6a,
            0x6b,
            0x6c,
            0x7d,
            0,
            2,
            0x8000_0000,
        ]),
    };
    let len = rng.pick(&[0usize, 4, 8, 12, 28, 39, 40, 40, 40, 41, 64]);
    let handle = rng.pick_u32(&[RECV_HANDLE, SEND_HANDLE, 0]);
    let id = rng.pick_u32(&[0x1981u32, 0xcafe, 0, 1, 0xffff]);
    let a = rng.pick_u32(&[0u32, 1, 0xffff_ffff, 5]);
    let b = rng.pick_u32(&[0u32, 0x1800, 0x40, 0xffff_ffff]);
    let mut m = words(
        len,
        &[
            (0, kind),
            (
                4,
                if kind == 1 {
                    0x6_0001
                } else if kind == 0x6b {
                    a
                } else {
                    handle
                },
            ),
            (
                8,
                if kind == 1 {
                    rng.pick(&[0x6_0001u32, 0x6_0000, 2, 0x7_0000])
                } else {
                    id
                },
            ),
            (0xc, b),
        ],
    );
    if rng.below(8) == 0 {
        for byte in m.iter_mut().skip(12) {
            *byte = rng.below(256) as u8;
        }
    }
    m
}

fn rndis_message(rng: &mut Rng) -> Vec<u8> {
    let kind = match rng.below(8) {
        0 => rng.u32(),
        1 => RNDIS_PACKET_MSG,
        _ => rng.pick(&[2u32, 3, 4, 5, 6, 7, 8, 9, 0x8000_0004]),
    };
    let oid = rng.pick_u32(&[
        0x0001_0101u32,
        0x0001_0106,
        0x0001_0107,
        0x0001_010e,
        0x0001_0114,
        0x0101_0101,
        0x0101_0102,
        0x0101_0103,
        0xfc01_020d,
        0xfc01_020c,
        0,
    ]);
    let buffer = rng.pick(&[0u32, 1, 4, 6, 0xdc, 0x100, 0x2000, u32::MAX]);
    let total = rng.pick(&[
        0usize, 8, 12, 16, 24, 32, 44, 48, 64, 200, 0x2000, 0x2001, 0x4000,
    ]);
    let mut m = words(
        total,
        &[
            (0, kind),
            (4, total as u32),
            (8, rng.u32()),
            (0xc, oid),
            (0x10, buffer),
            (0x14, 0x14),
        ],
    );
    match rng.below(5) {
        0 => {
            let l = rng.u32();
            if m.len() >= 8 {
                m[4..8].copy_from_slice(&l.to_le_bytes());
            }
        }
        1 => {
            for byte in m.iter_mut().skip(0x18) {
                *byte = rng.below(256) as u8;
            }
        }
        _ => {}
    }
    m
}

/// A range table: `(len, offset, pfns)` entries, random shapes.
fn ranges(rng: &mut Rng) -> Vec<u8> {
    let count = rng.pick(&[0u32, 1, 1, 1, 2, 3, 9, 20, 21, 0xffff_ffff]);
    let mut body = vec![0u8; 8];
    body[4..8].copy_from_slice(&count.to_le_bytes());
    for _ in 0..count.min(24) {
        let len = rng.pick(&[
            0u32,
            1,
            40,
            200,
            4096,
            4097,
            0x2000,
            0x3000,
            0x5000,
            0xffff_ffff,
        ]);
        let off = rng.pick(&[0u32, 0, 4, 4095, 4096, 0x1000_0000, 0xffff_ffff]);
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        for _ in 0..rng.pick(&[0usize, 1, 1, 1, 2, 3, 4, 6, 7]) {
            let pfn = match rng.below(8) {
                0 => rng.next(),
                1 => 1 << 52,
                2 => (1 << 52) - 1,
                3 => 0x7_0000 + rng.below(4), // unmapped
                _ => REQ_PFN0 + rng.below(REQ_PAGES),
            };
            body.extend_from_slice(&pfn.to_le_bytes());
        }
    }
    body
}

struct World {
    mem: SparseMemory,
    table: BTreeMap<u32, Vec<u64>>,
    r: NetVspResponder,
}

impl World {
    fn new(profile: NetProfile) -> Self {
        let mut mem = SparseMemory::new();
        let recv: Vec<u64> = (RECV_PFN0..RECV_PFN0 + RECV_RING_PAGES as u64).collect();
        let send: Vec<u64> = (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect();
        for p in recv
            .iter()
            .chain(&send)
            .chain(&(REQ_PFN0..REQ_PFN0 + REQ_PAGES).collect::<Vec<_>>())
        {
            mem.map_page(*p);
        }
        let mut table = BTreeMap::new();
        table.insert(RECV_HANDLE, recv);
        table.insert(SEND_HANDLE, send);
        Self {
            mem,
            table,
            r: NetVspResponder::new().with_profile(profile),
        }
    }
}

fn check_replies(replies: &[Reply], p: &Packet, max_replies: usize, what: &str) {
    assert!(
        replies.len() <= max_replies,
        "{what}: {} replies",
        replies.len()
    );
    for r in replies {
        assert!(
            r.payload.len() <= NETVSC_MAX_PACKET_UNCONFIRMED,
            "{what}: a reply of {} bytes",
            r.payload.len()
        );
        if r.packet_type == 0xb {
            assert_eq!(
                r.transaction_id, p.transaction_id,
                "{what}: a completion echoes the id"
            );
        }
    }
}

fn drive(profile: NetProfile, seed: u64, iterations: u32, with_memory: bool) {
    let mut rng = Rng::new(seed);
    let mut w = World::new(profile);
    let mut calls = 0u64;
    let mut answered = 0u32;
    let mut transfers = 0u32;
    for i in 0..iterations {
        // Handshake now and then so the deeper paths are reached; a reset (a fresh responder) now and then too.
        if i % 997 == 0 {
            w.r = NetVspResponder::new().with_profile(profile);
            calls = 0;
            let hs = [
                words(28, &[(0, 1), (4, 0x6_0001), (8, 0x6_0001)]),
                words(40, &[(0, 0x65), (4, RECV_HANDLE), (8, 0x1981)]),
                words(40, &[(0, 0x68), (4, SEND_HANDLE), (8, 0x1982)]),
            ];
            for m in &hs {
                let p = raw_packet(6, 1, rng.next(), 16, m);
                let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
                let r = w.r.on_packet_with_memory(&p, &mut pm);
                check_replies(&r, &p, 2, "handshake");
                calls += 1;
            }
        }
        let txid = if rng.below(6) == 0 {
            HOST_TXID_BASE + rng.below(40)
        } else {
            rng.next()
        };
        let flags = rng.pick(&[1u16, 1, 1, 0, 1, 0xffff, 2]);
        let p = match rng.below(10) {
            0 => {
                let mut body = vec![0u8; rng.len(64)];
                for b in &mut body {
                    *b = rng.below(256) as u8;
                }
                raw_packet(rng.next() as u16, flags, txid, rng.len(80), &body)
            }
            1 => raw_packet(
                0xb,
                flags,
                txid,
                16,
                &words(8, &[(0, 0x6c), (4, rng.pick_u32(&[1u32, 0, 2]))]),
            ),
            2..=4 => raw_packet(6, flags, txid, 16, &nvsp_message(&mut rng)),
            5 | 6 => {
                // A well-formed control request, so the answer path is exercised every run.
                let kind = rng.pick(&[2u32, 4, 4, 4, 5, 6, 8, 9, 3]);
                let oid = rng.pick_u32(&[
                    0x0001_0101,
                    0x0001_0106,
                    0x0001_0107,
                    0x0001_010e,
                    0x0001_0114,
                    0x0101_0101,
                    0x0101_0102,
                    0x0101_0103,
                    0xfc01_020d,
                    0xfc01_020c,
                ]);
                let buffer = rng.pick(&[0u32, 4, 6, 0xdc, 0x100]);
                let mut m = words(
                    24 + buffer as usize,
                    &[
                        (0, kind),
                        (8, rng.u32()),
                        (0xc, oid),
                        (0x10, buffer),
                        (0x14, 0x14),
                    ],
                );
                let l = m.len() as u32;
                m[4..8].copy_from_slice(&l.to_le_bytes());
                let _ = w.mem.write(REQ_PFN0 * 4096, &m);
                let mut body = vec![0u8; 8];
                body[4..8].copy_from_slice(&1u32.to_le_bytes());
                body.extend_from_slice(&l.to_le_bytes());
                body.extend_from_slice(&0u32.to_le_bytes());
                body.extend_from_slice(&REQ_PFN0.to_le_bytes());
                let data_offset = 16 + body.len();
                body.extend_from_slice(&words(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]));
                raw_packet(9, 1, txid, data_offset, &body)
            }
            _ => {
                // A GPA-direct control or data packet: ranges then the NVSP message.
                let mut body = ranges(&mut rng);
                let msg = match rng.below(6) {
                    0 => nvsp_message(&mut rng),
                    _ => words(
                        40,
                        &[
                            (0, 0x6b),
                            (4, rng.pick(&[1u32, 0, 0, 1])),
                            (8, rng.pick_u32(&[0xffff_ffffu32, 0xffff_ffff, 0, 1, 3])),
                            (0xc, rng.pick_u32(&[0u32, 0x100, 0x1800, 0x1801])),
                        ],
                    ),
                };
                let data_offset = 16 + body.len();
                body.extend_from_slice(&msg);
                let off = if rng.below(12) == 0 {
                    rng.len(100)
                } else {
                    data_offset
                };
                // Fill the request pages with something the RNDIS layer may parse.
                if rng.below(2) == 0 {
                    let m = rndis_message(&mut rng);
                    let page = REQ_PFN0 + rng.below(REQ_PAGES - 1);
                    let _ = w.mem.write(page * 4096, &m);
                }
                raw_packet(9, flags, txid, off, &body)
            }
        };
        let replies = if with_memory {
            let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
            let r = w.r.on_packet_with_memory(&p, &mut pm);
            if rng.below(16) == 0 {
                let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
                let extra = w.r.on_poll(&mut pm);
                assert!(extra.len() <= 16);
                for e in &extra {
                    assert!(e.payload.len() <= NETVSC_MAX_PACKET_UNCONFIRMED);
                }
            }
            r
        } else {
            w.r.on_packet(&p)
        };
        calls += 1;
        check_replies(&replies, &p, 2, "packet");
        answered += u32::from(!replies.is_empty());
        transfers += u32::from(replies.iter().any(|r| r.packet_type == 7));
        // Frame the guest completes: release a section the responder published, so the ring keeps moving.
        for r in &replies {
            if r.packet_type == 7 {
                let done = raw_packet(
                    0xb,
                    0,
                    r.transaction_id,
                    16,
                    &words(8, &[(0, 0x6c), (4, 1)]),
                );
                let mut pm = ProbeMemory::new(&mut w.mem, &w.table);
                calls += 1;
                let more = w.r.on_packet_with_memory(&done, &mut pm);
                check_replies(&more, &done, 2, "completion");
            }
        }
        let s = w.r.stats();
        assert_eq!(s.packets, calls, "iteration {i}");
        assert_eq!(
            s.accounted(),
            s.packets,
            "iteration {i}: every packet lands in one outcome"
        );
        assert!(
            w.r.sections_in_flight() <= RECV_SECTION_RING,
            "iteration {i}"
        );
        assert!(
            s.data_bytes <= s.data_frames.saturating_mul(MAX_FRAME as u64),
            "iteration {i}"
        );
        assert!(
            s.data_bytes >= s.data_frames.saturating_mul(MIN_FRAME as u64),
            "iteration {i}"
        );
    }
    assert!(
        answered > iterations / 50,
        "only {answered} answered: the generator is too hostile"
    );
    if with_memory {
        assert!(transfers > 0, "no control request ever reached an answer");
    }
}

#[test]
fn random_packets_with_memory_never_panic_and_stay_accounted_linux() {
    drive(NetProfile::LinuxObserved, 0x4E45_0001, 20_000, true);
}

#[test]
fn random_packets_with_memory_never_panic_and_stay_accounted_windows() {
    drive(NetProfile::WindowsShaped, 0x4E45_0002, 20_000, true);
}

#[test]
fn random_packets_without_memory_never_panic_and_stay_accounted() {
    drive(NetProfile::LinuxObserved, 0x4E45_0003, 20_000, false);
    drive(NetProfile::WindowsShaped, 0x4E45_0004, 20_000, false);
}

fn naive_parse(msg: &[u8]) -> Result<std::ops::Range<usize>, DataError> {
    let u32_at = |at: usize| {
        msg.get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    if msg.len() < RNDIS_PACKET_HEADER {
        return Err(DataError::Truncated);
    }
    if u32_at(0) != Some(RNDIS_PACKET_MSG) {
        return Err(DataError::NotPacketMsg);
    }
    let msg_len = u128::from(u32_at(4).unwrap());
    let off = u128::from(u32_at(8).unwrap());
    let len = u128::from(u32_at(0xc).unwrap());
    if msg_len < RNDIS_PACKET_HEADER as u128 || msg_len > msg.len() as u128 {
        return Err(DataError::BadLayout);
    }
    let start = off + 8;
    let end = start + len;
    if start < RNDIS_PACKET_HEADER as u128 || end > msg_len {
        return Err(DataError::BadLayout);
    }
    if len < MIN_FRAME as u128 {
        return Err(DataError::FrameTooShort);
    }
    if len > MAX_FRAME as u128 {
        return Err(DataError::FrameTooLong);
    }
    Ok(start as usize..end as usize)
}

#[test]
fn parse_rndis_data_agrees_with_a_wide_arithmetic_model() {
    let mut rng = Rng::new(0x4E45_0005);
    let (mut ok, mut bad) = (0u32, 0u32);
    for _ in 0..50_000 {
        let n = rng.pick(&[0usize, 8, 43, 44, 45, 60, 100, 1600, 9100, 9100]);
        let mut m = vec![0u8; n];
        for b in &mut m {
            *b = rng.below(256) as u8;
        }
        if n >= 16 && rng.below(5) != 0 {
            let msg_len = rng.pick_u32(&[n as u32, n as u32, 44, n as u32 + 1, u32::MAX]);
            let off = rng.pick_u32(&[36u32, 36, 0, 35, 37, 100, u32::MAX, u32::MAX - 7]);
            let len = rng.pick_u32(&[
                14u32,
                60,
                13,
                9014,
                9015,
                (n as u32).saturating_sub(44),
                u32::MAX,
            ]);
            m[0..4].copy_from_slice(
                &if rng.below(12) == 0 {
                    rng.u32()
                } else {
                    RNDIS_PACKET_MSG
                }
                .to_le_bytes(),
            );
            m[4..8].copy_from_slice(&msg_len.to_le_bytes());
            m[8..12].copy_from_slice(&off.to_le_bytes());
            m[12..16].copy_from_slice(&len.to_le_bytes());
        }
        let got = parse_rndis_data(&m);
        let want = naive_parse(&m);
        match (&got, &want) {
            (Ok(f), Ok(r)) => {
                assert_eq!(*f, &m[r.clone()]);
                assert!((MIN_FRAME..=MAX_FRAME).contains(&f.len()));
                ok += 1;
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b);
                bad += 1;
            }
            _ => panic!("{got:?} vs {want:?} for {m:02x?}"),
        }
    }
    assert!(ok > 500 && bad > 500, "ok {ok}, bad {bad}");
}
