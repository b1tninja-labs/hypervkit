//! Tests that kill the surviving mutant of `docs/mutation-audit-round2-2026-12-19.md` for `hypervkit-netvsc`.
//! Public API only; the packet builders are the test's own. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use std::collections::BTreeMap;

use hypervkit_mem::GuestMemory;
use hypervkit_netvsp::NetVspResponder;
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

const RECV_HANDLE: u32 = 0xe1e11;
const REQ_PFN: u64 = 0x100;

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

/// A RNDIS `QUERY` of the frame-size OID, 28 bytes.
fn query_frame_size() -> Vec<u8> {
    let mut m = vec![0u8; 28];
    m[0..4].copy_from_slice(&4u32.to_le_bytes());
    m[4..8].copy_from_slice(&28u32.to_le_bytes());
    m[8..12].copy_from_slice(&7u32.to_le_bytes());
    m[12..16].copy_from_slice(&0x0001_0106u32.to_le_bytes());
    m[20..24].copy_from_slice(&0x14u32.to_le_bytes());
    m
}

/// A type-9 packet with one range of 28 bytes at `REQ_PFN`, whose NVSP message is the first `nvsp_len` bytes of a
/// `SEND_RNDIS_PKT` message. The packet ends where the message does: it is not padded to 8 bytes.
fn control_packet(nvsp_len: usize) -> Packet {
    let nvsp = msg(&[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]);
    let mut body = vec![0u8; 8];
    body[4..8].copy_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&28u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&REQ_PFN.to_le_bytes());
    let data_offset = 16 + body.len();
    assert_eq!(data_offset % 8, 0);
    body.extend_from_slice(&nvsp[..nvsp_len]);
    let mut bytes = vec![0u8; 16 + body.len()];
    bytes[0..2].copy_from_slice(&9u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&u16::try_from(data_offset / 8).unwrap().to_le_bytes());
    bytes[4..6].copy_from_slice(
        &u16::try_from(2 + body.len().div_ceil(8))
            .unwrap()
            .to_le_bytes(),
    );
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&0x40u64.to_le_bytes());
    bytes[16..].copy_from_slice(&body);
    assert_eq!(bytes.len(), data_offset + nvsp_len);
    Packet::from_bytes(0, bytes).unwrap()
}

fn run(nvsp_len: usize) -> (NetVspResponder, Vec<Reply>) {
    let mut mem = SparseMemory::new();
    mem.map_page(REQ_PFN);
    let recv: Vec<u64> = (0x2000..0x2008).collect();
    for p in &recv {
        mem.map_page(*p);
    }
    assert!(mem.write(REQ_PFN * 4096, &query_frame_size()));
    let mut table = BTreeMap::new();
    table.insert(RECV_HANDLE, recv);
    let mut r = NetVspResponder::new();
    let _ = r.on_packet(&packet(
        6,
        2,
        &msg(&[(0, 0x65), (4, RECV_HANDLE), (8, 0xcafe)]),
    ));
    let mut pm = ProbeMemory::new(&mut mem, &table);
    let replies = r.on_packet_with_memory(&control_packet(nvsp_len), &mut pm);
    (r, replies)
}

// responder.rs:499 `nvsp.len() >= 12` -> `> 12` (read_request): the shortest NVSP message that holds the type, the
// channel type and the section index is 12 bytes; the request is answered. 11 bytes is a bad layout.
#[test]
fn a_send_rndis_packet_message_of_exactly_twelve_bytes_is_read() {
    let (r, replies) = run(12);
    let s = r.stats();
    assert_eq!(replies.len(), 2, "{replies:?} {s:?}");
    assert_eq!(replies[0].packet_type, 7, "the RNDIS answer");
    assert_eq!((s.rndis_answered, s.rndis_bad_layout), (1, 0), "{s:?}");

    let (r, replies) = run(11);
    let s = r.stats();
    assert_eq!(replies.len(), 1, "{replies:?} {s:?}");
    assert_eq!((s.rndis_answered, s.rndis_bad_layout), (0, 1), "{s:?}");
}
