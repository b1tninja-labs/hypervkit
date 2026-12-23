//! The body of a transfer-page packet (type 7), after the descriptor: the transfer-page set id (u16 at 0), sender-owns-set
//! (u8 at 2), the range count (u32 at 4), one `{byte count, byte offset}` pair per range from 8, and then the message.
//! The layout is **unconfirmed**: it was not read in a specification.

use alloc::vec;
use alloc::vec::Vec;

/// One range of a transfer-page set: `byte_count` bytes at `byte_offset` of the buffer the set names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// Bytes in the range.
    pub byte_count: u32,
    /// Where the range starts in the buffer.
    pub byte_offset: u32,
}

/// A body as [`parse`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body<'a> {
    /// The transfer-page set id.
    pub set_id: u16,
    /// Whether the sender owns the set.
    pub sender_owns: bool,
    /// The ranges, in order.
    pub ranges: Vec<Range>,
    /// What follows the ranges, any ring padding included.
    pub message: &'a [u8],
}

/// The body naming `ranges` of set `set_id`, with `message` after them.
#[must_use]
pub fn encode(set_id: u16, sender_owns: bool, ranges: &[Range], message: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    body[0..2].copy_from_slice(&set_id.to_le_bytes());
    body[2] = u8::from(sender_owns);
    let count = u32::try_from(ranges.len()).unwrap_or(u32::MAX);
    body[4..8].copy_from_slice(&count.to_le_bytes());
    for range in ranges {
        body.extend_from_slice(&range.byte_count.to_le_bytes());
        body.extend_from_slice(&range.byte_offset.to_le_bytes());
    }
    body.extend_from_slice(message);
    body
}

/// Reads a body; `None` when it is shorter than its range count says.
#[must_use]
pub fn parse(body: &[u8]) -> Option<Body<'_>> {
    let word = |at: usize| Some(u32::from_le_bytes(body.get(at..at + 4)?.try_into().ok()?));
    let count = usize::try_from(word(4)?).ok()?;
    let end = count.checked_mul(8)?.checked_add(8)?;
    let ranges = body
        .get(8..end)?
        .chunks_exact(8)
        .map(|r| Range {
            byte_count: u32::from_le_bytes([r[0], r[1], r[2], r[3]]),
            byte_offset: u32::from_le_bytes([r[4], r[5], r[6], r[7]]),
        })
        .collect();
    Some(Body {
        set_id: u16::from_le_bytes([body[0], body[1]]),
        sender_owns: body[2] != 0,
        ranges,
        message: &body[end..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bytes_are_fixed_and_read_back() {
        let ranges = [Range {
            byte_count: 0x2c,
            byte_offset: 0x6c0,
        }];
        let body = encode(0xcafe, true, &ranges, &[9, 8]);
        assert_eq!(
            body,
            [
                0xfe, 0xca, 1, 0, 1, 0, 0, 0, 0x2c, 0, 0, 0, 0xc0, 6, 0, 0, 9, 8
            ]
        );
        let read = parse(&body).expect("a whole body");
        assert_eq!((read.set_id, read.sender_owns), (0xcafe, true));
        assert_eq!(read.ranges, ranges);
        assert_eq!(read.message, [9, 8]);
        assert!(parse(&body[..15]).is_none());
        assert!(parse(&[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_none());
    }
}
