//! The body of a GPA-direct packet (type 9). Offsets are from the start of the packet, descriptor included: a reserved
//! u32 at 0x10, the range count u32 at 0x14, then each range from 0x18 as `{byte count u32, byte offset u32, one page
//! frame number u64 per page}`, and then the message, at the descriptor's data offset. The layout is **unconfirmed**: it
//! was not read in a specification.

use alloc::vec;
use alloc::vec::Vec;

/// Where the range count is.
const COUNT_AT: usize = 0x14;
/// Where the first range starts.
const RANGES_AT: usize = 0x18;
const PAGE: usize = 4096;

/// What a reader takes from one packet.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most ranges.
    pub ranges: usize,
    /// The most bytes over all ranges.
    pub bytes: usize,
    /// The most pages one range may name.
    pub pages: usize,
}

/// A count, a length or an offset the layout or the limits refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLayout;

/// One range of guest memory.
#[derive(Clone, Copy, Debug)]
pub struct Range<'a> {
    len: usize,
    offset: usize,
    frames: &'a [u8],
}

impl<'a> Range<'a> {
    /// The range as `(guest-physical address, length)` pieces, none crossing a page. A frame number that gives no address
    /// ends it with [`BadLayout`].
    pub fn pieces(self) -> impl Iterator<Item = Result<(u64, usize), BadLayout>> + 'a {
        let mut left = self.len;
        let offset = self.offset;
        self.frames
            .chunks_exact(8)
            .enumerate()
            .map(move |(i, frame)| {
                let start = if i == 0 { offset } else { 0 };
                let n = (PAGE - start).min(left);
                left -= n;
                let mut pfn = [0u8; 8];
                pfn.copy_from_slice(frame);
                u64::from_le_bytes(pfn)
                    .checked_mul(PAGE as u64)
                    .and_then(|g| g.checked_add(start as u64))
                    .map(|gpa| (gpa, n))
                    .ok_or(BadLayout)
            })
    }
}

/// The ranges of a packet, checked one at a time: a caller may use a range before the next one is looked at.
#[derive(Debug)]
pub struct Ranges<'a> {
    packet: &'a [u8],
    message_at: usize,
    limits: Limits,
    left: usize,
    at: usize,
    bytes: usize,
}

/// Reads the range count of `packet`, whose message starts at `message_at`.
///
/// # Errors
/// [`BadLayout`] when there is no count, or it is zero or over `limits.ranges`.
pub fn ranges(packet: &[u8], message_at: usize, limits: Limits) -> Result<Ranges<'_>, BadLayout> {
    let count = word(packet, COUNT_AT)?;
    if count == 0 || count > limits.ranges {
        return Err(BadLayout);
    }
    Ok(Ranges {
        packet,
        message_at,
        limits,
        left: count,
        at: RANGES_AT,
        bytes: 0,
    })
}

fn word(b: &[u8], at: usize) -> Result<usize, BadLayout> {
    let s = b.get(at..at + 4).ok_or(BadLayout)?;
    usize::try_from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])).map_err(|_| BadLayout)
}

impl<'a> Ranges<'a> {
    fn read(&mut self) -> Result<Range<'a>, BadLayout> {
        let len = word(self.packet, self.at)?;
        let offset = word(self.packet, self.at + 4)?;
        if len == 0 || offset >= PAGE || self.bytes + len > self.limits.bytes {
            return Err(BadLayout);
        }
        let pages = (offset + len).div_ceil(PAGE);
        let end = self.at + 8 + 8 * pages;
        if pages > self.limits.pages || end > self.message_at {
            return Err(BadLayout);
        }
        let frames = self.packet.get(self.at + 8..end).ok_or(BadLayout)?;
        self.at = end;
        self.bytes += len;
        Ok(Range {
            len,
            offset,
            frames,
        })
    }
}

impl<'a> Iterator for Ranges<'a> {
    type Item = Result<Range<'a>, BadLayout>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let range = self.read();
        if range.is_err() {
            self.left = 0;
        }
        Some(range)
    }
}

/// The body after the descriptor, up to the message: the reserved word, the count and each `(byte offset, length, page
/// frame numbers)` range. The caller gives one frame number for each page the range touches.
#[must_use]
pub fn encode(ranges: &[(u32, u32, &[u64])]) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    let count = u32::try_from(ranges.len()).unwrap_or(u32::MAX);
    body[4..8].copy_from_slice(&count.to_le_bytes());
    for &(offset, len, frames) in ranges {
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        for frame in frames {
            body.extend_from_slice(&frame.to_le_bytes());
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        ranges: 2,
        bytes: 0x2000,
        pages: 3,
    };

    fn packet(ranges_: &[(u32, u32, &[u64])]) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p.extend_from_slice(&encode(ranges_));
        p
    }

    #[test]
    fn what_is_encoded_is_read_back_as_pieces_that_stay_inside_pages() {
        let p = packet(&[(0xff0, 0x20, &[3, 9]), (0, 4, &[5])]);
        let mut all = ranges(&p, p.len(), LIMITS).expect("two ranges");
        let first: Vec<_> = all.next().unwrap().unwrap().pieces().collect();
        assert_eq!(first, [Ok((0x3ff0, 0x10)), Ok((0x9000, 0x10))]);
        let second: Vec<_> = all.next().unwrap().unwrap().pieces().collect();
        assert_eq!(second, [Ok((0x5000, 4))]);
        assert!(all.next().is_none());
    }

    #[test]
    fn a_count_a_length_or_a_frame_the_limits_refuse_is_bad_layout() {
        let none = packet(&[]);
        assert!(ranges(&none, none.len(), LIMITS).is_err());
        let many = packet(&[(0, 1, &[1]), (0, 1, &[1]), (0, 1, &[1])]);
        assert!(ranges(&many, many.len(), LIMITS).is_err());
        for bad in [
            (0x1000, 4, &[1u64][..]),
            (0, 0, &[]),
            (0, 0x2001, &[1, 2, 3]),
        ] {
            let p = packet(&[bad]);
            let first = ranges(&p, p.len(), LIMITS).unwrap().next().unwrap();
            assert!(first.is_err(), "{bad:?}");
        }
        let cut = packet(&[(0, 4, &[1])]);
        let first = ranges(&cut, cut.len() - 1, LIMITS).unwrap().next().unwrap();
        assert!(first.is_err());
        let high = packet(&[(0, 4, &[u64::MAX])]);
        let range = ranges(&high, high.len(), LIMITS).unwrap().next().unwrap();
        assert_eq!(range.unwrap().pieces().next(), Some(Err(BadLayout)));
    }
}
