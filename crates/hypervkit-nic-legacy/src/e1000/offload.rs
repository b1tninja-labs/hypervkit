//! Transmit checksum insertion, for legacy descriptors (IC, CSO, CSS) and for extended data descriptors whose
//! POPTS bits use the offsets of the last non-segmentation context descriptor (IPCSS, IPCSO, IPCSE, TUCSS, TUCSO,
//! TUCSE).
//!
//! Sources (`docs/sources.md` S14): Intel's 8254x software developer's manual, revision 4.0 (the "SDM" below).
//!
//! * Field layouts and bit values: SDM 3.3.3, 3.3.6, 3.3.6.1, 3.3.7, 3.3.7.1 and 3.3.7.3.
//! * An end offset is the last byte summed and zero means the end of the packet (SDM 3.3.6). CSS is taken from the
//!   first descriptor of a packet, IC and CSO from the last (SDM 3.3.3, 3.3.3.1), POPTS from the first data
//!   descriptor (SDM 3.3.7, 3.3.7.3).
//! * A context descriptor with TSE set loads the segmentation context, not this one (SDM 3.3.6.1, 3.5.5, 3.6).
//! * The sum covers the checksum field, so whatever the driver put there (the TCP or UDP pseudo-header sum) is part
//!   of the result (SDM 3.5.8).
//! * Offsets outside the packet: the SDM says IC is ignored (3.3.3.1) and the checksum is not inserted for IPCSO
//!   (3.3.6, 3.6; 3.6 calls the two checksums identical); the packet is still sent. It calls IPCSS outside the
//!   packet unpredictable and says nothing on an end offset beyond the packet or before the start: the model skips
//!   the insertion there too (its own choice).
//! * A computed zero is stored as all ones in a TCP/UDP or legacy insertion (RFC 768; equal in one's complement
//!   arithmetic). The SDM does not say what the chip stores: **unconfirmed**.

/// One insertion: sum the frame from `start` through `end` and store the complement at `offset`. All three are
/// guest-chosen byte offsets into the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Field {
    pub(super) start: u8,
    pub(super) offset: u8,
    /// Last byte summed; zero is the last byte of the frame.
    pub(super) end: u16,
}

impl Field {
    /// Whether the range and the two-byte store lie inside a frame of `len` bytes.
    fn fits(self, len: usize) -> bool {
        let (start, end) = (usize::from(self.start), usize::from(self.end));
        start < len
            && usize::from(self.offset) + 2 <= len
            && (end == 0 || (start <= end && end < len))
    }

    /// Store the checksum. The caller has checked [`Field::fits`].
    fn insert(self, frame: &mut [u8], zero_as_ones: bool) {
        let end = match self.end {
            0 => frame.len(),
            e => usize::from(e) + 1,
        };
        let mut sum = checksum(&frame[usize::from(self.start)..end]);
        if zero_as_ones && sum == 0 {
            sum = 0xffff;
        }
        let at = usize::from(self.offset);
        frame[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    }
}

/// The checksum fields of a context descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Context {
    ip: Field,
    tu: Field,
}

impl Context {
    pub(super) fn parse(d: &[u8; 16]) -> Self {
        let field = |at: usize| Field {
            start: d[at],
            offset: d[at + 1],
            end: u16::from_le_bytes([d[at + 2], d[at + 3]]),
        };
        Self {
            ip: field(0),
            tu: field(4),
        }
    }
}

/// The insertions one frame asks for, in the order they are made.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Request {
    pub(super) ip: Option<Field>,
    pub(super) tu: Option<Field>,
}

impl Request {
    pub(super) fn from_context(context: Context, ixsm: bool, txsm: bool) -> Self {
        Self {
            ip: ixsm.then_some(context.ip),
            tu: txsm.then_some(context.tu),
        }
    }

    /// Make each insertion that fits the frame, IP first; returns how many were made and how many were skipped.
    pub(super) fn apply(self, frame: &mut [u8]) -> (u64, u64) {
        let (mut made, mut skipped) = (0, 0);
        for (field, zero_as_ones) in [(self.ip, false), (self.tu, true)] {
            let Some(f) = field else { continue };
            if f.fits(frame.len()) {
                f.insert(frame, zero_as_ones);
                made += 1;
            } else {
                skipped += 1;
            }
        }
        (made, skipped)
    }
}

/// The Internet checksum of `data` (RFC 1071): the complement of the one's complement sum of its big-endian 16-bit
/// words, an odd last byte padded with zero.
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u64;
    let mut words = data.chunks_exact(2);
    for w in &mut words {
        sum += u64::from(u16::from_be_bytes([w[0], w[1]]));
    }
    if let [last] = words.remainder() {
        sum += u64::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // folded to 16 bits above
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checksum_of_the_rfc_1071_example() {
        // RFC 1071 section 3: the sum of these bytes is ddf2
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            !0xddf2
        );
        assert_eq!(checksum(&[0x12]), !0x1200);
        assert_eq!(checksum(&[]), 0xffff);
    }

    #[test]
    fn fits_at_the_edges() {
        let f = |start, offset, end| Field { start, offset, end };
        assert!(f(9, 8, 0).fits(10));
        assert!(!f(10, 0, 0).fits(10));
        assert!(!f(0, 9, 0).fits(10));
        assert!(f(0, 0, 9).fits(10));
        assert!(!f(0, 0, 10).fits(10));
        assert!(f(4, 0, 4).fits(10));
        assert!(!f(4, 0, 3).fits(10));
        assert!(!f(0, 0, 0).fits(0));
        assert!(!f(255, 255, u16::MAX).fits(10));
    }
}
