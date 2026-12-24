//! The bytes the guest builds. NVSP messages are 40 bytes; RNDIS control messages start `type, length, request id`.

use alloc::vec::Vec;

use hypervkit_netvsc_protocol::{NVSP_REPLY_LEN, nvsp, rndis};

/// An NVSP message of `kind` with `words` at their byte offsets.
pub(crate) fn nvsp_message(kind: u32, words: &[(usize, u32)]) -> Vec<u8> {
    let mut m = vec![0u8; NVSP_REPLY_LEN];
    put(&mut m, 0, kind);
    for &(at, v) in words {
        put(&mut m, at, v);
    }
    m
}

/// `SEND_NDIS_CONFIG`: the MTU with the Ethernet header, and the capability bits a guest of this version sets.
pub(crate) fn ndis_config(version: u32, mtu: u32) -> Vec<u8> {
    let capabilities = match version {
        0x0006_0001 => 0xac,
        0x0005_0000 | 0x0006_0000 => 0x2c,
        _ => 0x08,
    };
    nvsp_message(
        nvsp::SEND_NDIS_CONFIG,
        &[(4, mtu.saturating_add(14)), (0xc, capabilities)],
    )
}

/// `SEND_NDIS_VER`: 6.30 from NVSP 5, 6.1 below.
pub(crate) fn ndis_version(version: u32) -> Vec<u8> {
    let minor = if version >= 0x0005_0000 { 30 } else { 1 };
    nvsp_message(nvsp::SEND_NDIS_VER, &[(4, 6), (8, minor)])
}

fn request(kind: u32, len: usize, request_id: u32) -> Vec<u8> {
    let mut m = vec![0u8; len];
    put(&mut m, 0, kind);
    put(&mut m, 4, u32::try_from(len).unwrap_or(u32::MAX));
    put(&mut m, 8, request_id);
    m
}

/// `INITIALIZE`: version 1.0, transfers of at most 0x4000 bytes.
pub(crate) fn rndis_init(request_id: u32) -> Vec<u8> {
    let mut m = request(rndis::INIT, 0x18, request_id);
    put(&mut m, 0xc, 1);
    put(&mut m, 0x14, 0x4000);
    m
}

/// `QUERY` of `oid` with no input; the answer may hold `room` bytes.
pub(crate) fn rndis_query(request_id: u32, oid: u32, room: u32) -> Vec<u8> {
    let mut m = request(rndis::QUERY, 0x1c, request_id);
    put(&mut m, 0xc, oid);
    put(&mut m, 0x10, room);
    put(&mut m, 0x14, 0x14);
    m
}

/// `SET` of `oid` to a 32-bit value.
pub(crate) fn rndis_set(request_id: u32, oid: u32, value: u32) -> Vec<u8> {
    let mut m = request(rndis::SET, 0x20, request_id);
    put(&mut m, 0xc, oid);
    put(&mut m, 0x10, 4);
    put(&mut m, 0x14, 0x14);
    put(&mut m, 0x1c, value);
    m
}

pub(crate) fn put(m: &mut [u8], at: usize, v: u32) {
    if let Some(s) = m.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

pub(crate) fn word(m: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        m.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
