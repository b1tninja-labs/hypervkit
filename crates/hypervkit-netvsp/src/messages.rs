use hypervkit_vmbus::probe::Reply;

use super::{RNDIS_MAX_TRANSFER, le32};
use hypervkit_netvsc_protocol::{NVSP_REPLY_LEN, rndis};

pub(super) fn completion(txid: u64, words: &[(usize, u32)]) -> Reply {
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

/// A RNDIS control response: `type`, `length`, `req_id`, then `body`.
fn rndis_message(kind: u32, req_id: u32, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 12 + body.len()];
    le32(&mut m, 0, kind);
    le32(
        &mut m,
        4,
        u32::try_from(12 + body.len()).unwrap_or(u32::MAX),
    );
    le32(&mut m, 8, req_id);
    m[12..].copy_from_slice(body);
    m
}

/// `QUERY_C`: `status @0xc`, `info_buflen @0x10`, `info_buf_offset @0x14` (0x10, from `req_id`), info at `0x18`.
pub(super) fn query_c(req_id: u32, status: u32, info: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    le32(&mut body, 0, status);
    le32(&mut body, 4, u32::try_from(info.len()).unwrap_or(0));
    le32(&mut body, 8, 0x10);
    body.extend_from_slice(info);
    rndis_message(rndis::QUERY_C, req_id, &body)
}

pub(super) fn set_c(req_id: u32, status: u32) -> Vec<u8> {
    rndis_message(rndis::SET_C, req_id, &status.to_le_bytes())
}

/// `INDICATE_STATUS` for a media change: `{7, 0x14, status, 0, 0}`, no status buffer. The Windows guest accepts a length
/// of exactly 0x14 whatever the size of the range that carries it (`docs/ghidra-netvsc-datapath-findings.md` F1, I1).
pub(super) fn media_indicate(up: bool) -> Vec<u8> {
    let mut m = vec![0u8; 0x14];
    le32(&mut m, 0, rndis::INDICATE);
    le32(&mut m, 4, 0x14);
    le32(
        &mut m,
        8,
        if up {
            rndis::STATUS_MEDIA_CONNECT
        } else {
            rndis::STATUS_MEDIA_DISCONNECT
        },
    );
    m
}

/// `KEEPALIVE_C`: type, length 0x10, `req_id`, status 0 (the shape the Windows driver itself sends for a host keepalive).
pub(super) fn keepalive_c(req_id: u32) -> Vec<u8> {
    rndis_message(rndis::KEEPALIVE_C, req_id, &0u32.to_le_bytes())
}

/// `RESET_C`: type, length 0x10, status 0, addressing-reset 0. **Inferred** (no guest code for it was read).
pub(super) fn reset_c() -> Vec<u8> {
    let mut m = vec![0u8; 16];
    le32(&mut m, 0, rndis::RESET_C);
    le32(&mut m, 4, 16);
    m
}

/// `INITIALIZE_C`, 0x34 bytes (section 6), advertising `max_packets` packets per message.
pub(super) fn init_c(req_id: u32, max_packets: u32) -> Vec<u8> {
    let mut body = vec![0u8; 0x34 - 12];
    // Offsets below are from the start of the message; the body starts at 12.
    let mut put = |at: usize, v: u32| le32(&mut body, at - 12, v);
    put(0x0c, 0); // status
    put(0x10, 1); // major
    put(0x14, 0); // minor
    put(0x18, 1); // device flags
    put(0x1c, 0); // medium: 802.3
    put(0x20, max_packets);
    put(0x24, RNDIS_MAX_TRANSFER);
    put(0x28, 0); // packet alignment factor
    rndis_message(rndis::INIT_C, req_id, &body)
}
