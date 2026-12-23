use alloc::vec;
use alloc::vec::Vec;

use crate::{MAX_FRAME, MIN_FRAME, RNDIS_PACKET_HEADER, RNDIS_PACKET_MSG};

/// Why a guest data message yielded no frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// Under [`RNDIS_PACKET_HEADER`] bytes.
    Truncated,
    /// The message type was not [`RNDIS_PACKET_MSG`].
    NotPacketMsg,
    /// `msg_len` under the header or over the bytes read, or the data range outside the message or inside the header.
    BadLayout,
    /// The frame is under [`MIN_FRAME`] bytes.
    FrameTooShort,
    /// The frame is over [`MAX_FRAME`] bytes.
    FrameTooLong,
}

/// The Ethernet frame inside a RNDIS `PACKET_MSG` (`docs/netvsc-from-kernel-image.md` section 6): `msg_len @4`,
/// `data_offset @8` (from byte 8) and `data_len @0xc`. Per-packet information is ignored. Every offset is checked.
///
/// # Errors
/// [`DataError`] for every input that is not a `PACKET_MSG` holding a frame of [`MIN_FRAME`]..=[`MAX_FRAME`] bytes
/// wholly inside `msg_len`.
pub fn parse_rndis_data(msg: &[u8]) -> Result<&[u8], DataError> {
    if msg.len() < RNDIS_PACKET_HEADER {
        return Err(DataError::Truncated);
    }
    if u32_at(msg, 0) != Some(RNDIS_PACKET_MSG) {
        return Err(DataError::NotPacketMsg);
    }
    let field = |at| u32_at(msg, at).and_then(|v| usize::try_from(v).ok());
    let (Some(msg_len), Some(data_offset), Some(data_len)) = (field(4), field(8), field(0xc))
    else {
        return Err(DataError::Truncated);
    };
    if msg_len < RNDIS_PACKET_HEADER || msg_len > msg.len() {
        return Err(DataError::BadLayout);
    }
    // `data_offset` counts from byte 8; the data may not start inside the 44-byte header.
    let start = data_offset.checked_add(8).ok_or(DataError::BadLayout)?;
    let end = start.checked_add(data_len).ok_or(DataError::BadLayout)?;
    if start < RNDIS_PACKET_HEADER || end > msg_len {
        return Err(DataError::BadLayout);
    }
    if data_len < MIN_FRAME {
        return Err(DataError::FrameTooShort);
    }
    if data_len > MAX_FRAME {
        return Err(DataError::FrameTooLong);
    }
    Ok(&msg[start..end])
}

/// A RNDIS `PACKET_MSG` carrying `frame`, no out-of-band data and no per-packet information, followed by
/// `trailing_pad` zero bytes that `MessageLength` counts and `DataLength` does not. `0` is the tight layout
/// (`MessageLength` = header + frame) the Linux profile keeps; the Windows profile passes at least `0x24` (check V2 of
/// `docs/netvsc-validator-ghidra-2026-12-20.md`; from decompile, no Windows guest run).
#[must_use]
pub fn rndis_packet_msg(frame: &[u8], trailing_pad: usize) -> Vec<u8> {
    let mut m = vec![0u8; RNDIS_PACKET_HEADER];
    le32(&mut m, 0, RNDIS_PACKET_MSG);
    le32(
        &mut m,
        4,
        u32::try_from(RNDIS_PACKET_HEADER + frame.len() + trailing_pad).unwrap_or(u32::MAX),
    );
    // Data starts right after the header; the offset counts from byte 8.
    le32(
        &mut m,
        8,
        u32::try_from(RNDIS_PACKET_HEADER - 8).unwrap_or(0),
    );
    le32(&mut m, 0xc, u32::try_from(frame.len()).unwrap_or(0));
    m.extend_from_slice(frame);
    m.resize(m.len() + trailing_pad, 0);
    m
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le32(buf: &mut [u8], at: usize, v: u32) {
    if let Some(s) = buf.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}
