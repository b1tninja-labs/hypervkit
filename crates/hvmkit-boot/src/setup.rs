//! The x86 Linux bzImage setup header.
//!
//! Offsets are those read from the WSL2 kernel file on this host on 2026-12-17 (`C:\Program Files\WSL\tools\kernel`):
//! `setup_sects` at 0x1f1, `HdrS` at 0x202, the protocol version at 0x206, `loadflags` at 0x211, `xloadflags` at 0x236,
//! `payload_offset` at 0x248, `payload_length` at 0x24c, `pref_address` at 0x258, `init_size` at 0x260 and
//! `handover_offset` at 0x264, with the values the file holds. Observed in the binary, not catalogue-backed.

/// Why a kernel image could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    /// The image is shorter than the header, or (from a boot plan) its code and init area end before the 64-bit entry.
    TooShort,
    /// The `HdrS` magic at 0x202 is missing.
    BadMagic,
}

/// The fields of the setup header that a loader needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupHeader {
    /// Number of 512-byte setup sectors; zero means four. The protected-mode image starts after `setup_sects + 1`
    /// sectors.
    pub setup_sects: u8,
    /// Boot protocol version, `major << 8 | minor`.
    pub version: u16,
    /// `loadflags`.
    pub loadflags: u8,
    /// `xloadflags`.
    pub xloadflags: u16,
    /// Offset of the compressed payload inside the protected-mode image.
    pub payload_offset: u32,
    /// Length of the compressed payload.
    pub payload_length: u32,
    /// Preferred load address of the protected-mode image.
    pub pref_address: u64,
    /// Memory the kernel needs from its load address on, including its own decompression.
    pub init_size: u32,
    /// EFI handover offset.
    pub handover_offset: u32,
}

fn u16_at(image: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([image[at], image[at + 1]])
}

fn u32_at(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([image[at], image[at + 1], image[at + 2], image[at + 3]])
}

fn u64_at(image: &[u8], at: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&image[at..at + 8]);
    u64::from_le_bytes(bytes)
}

impl SetupHeader {
    /// Reads the header from the first 0x268 bytes of a bzImage.
    ///
    /// # Errors
    ///
    /// [`SetupError::TooShort`] or [`SetupError::BadMagic`].
    pub fn parse(image: &[u8]) -> Result<Self, SetupError> {
        if image.len() < 0x268 {
            return Err(SetupError::TooShort);
        }
        if &image[0x202..0x206] != b"HdrS" {
            return Err(SetupError::BadMagic);
        }
        Ok(Self {
            setup_sects: image[0x1f1],
            version: u16_at(image, 0x206),
            loadflags: image[0x211],
            xloadflags: u16_at(image, 0x236),
            payload_offset: u32_at(image, 0x248),
            payload_length: u32_at(image, 0x24c),
            pref_address: u64_at(image, 0x258),
            init_size: u32_at(image, 0x260),
            handover_offset: u32_at(image, 0x264),
        })
    }

    /// File offset of the protected-mode image.
    #[must_use]
    pub fn protected_mode_offset(&self) -> usize {
        let sects = if self.setup_sects == 0 {
            4
        } else {
            usize::from(self.setup_sects)
        };
        (sects + 1) * 512
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header values read from the kernel file on this host (2026-12-17), rebuilt byte by byte.
    fn observed() -> Vec<u8> {
        let mut image = vec![0u8; 0x300];
        image[0x1f1] = 31;
        image[0x202..0x206].copy_from_slice(b"HdrS");
        image[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        image[0x211] = 0x01;
        image[0x236..0x238].copy_from_slice(&0x003bu16.to_le_bytes());
        image[0x248..0x24c].copy_from_slice(&0x2ccu32.to_le_bytes());
        image[0x24c..0x250].copy_from_slice(&0x00f0_79f0u32.to_le_bytes());
        image[0x258..0x260].copy_from_slice(&0x0100_0000u64.to_le_bytes());
        image[0x260..0x264].copy_from_slice(&0x03bd_b000u32.to_le_bytes());
        image[0x264..0x268].copy_from_slice(&0x00f1_378bu32.to_le_bytes());
        image
    }

    #[test]
    fn reads_the_values_observed_in_the_host_kernel() {
        let header = SetupHeader::parse(&observed()).unwrap();
        assert_eq!(header.version, 0x020f);
        assert_eq!(header.setup_sects, 31);
        assert_eq!(header.protected_mode_offset(), 0x4000);
        assert_eq!(header.payload_offset, 0x2cc);
        assert_eq!(header.payload_length, 0x00f0_79f0);
        assert_eq!(header.pref_address, 0x0100_0000);
        assert_eq!(header.init_size, 0x03bd_b000);
        assert_eq!(header.xloadflags, 0x3b);
    }

    #[test]
    fn zero_setup_sectors_means_four() {
        let mut image = observed();
        image[0x1f1] = 0;
        assert_eq!(
            SetupHeader::parse(&image).unwrap().protected_mode_offset(),
            5 * 512
        );
    }

    #[test]
    fn refuses_a_short_image_and_a_wrong_magic() {
        assert_eq!(SetupHeader::parse(&[0; 16]), Err(SetupError::TooShort));
        let mut image = observed();
        image[0x202] = b'X';
        assert_eq!(SetupHeader::parse(&image), Err(SetupError::BadMagic));
    }
}
