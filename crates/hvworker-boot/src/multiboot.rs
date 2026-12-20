//! A Multiboot (version 1) header scanner: pure functions on a byte slice.
//!
//! **Every fact here is unconfirmed.** The Multiboot specification is not in the `primarysource` catalogue
//! (`docs/hurd-plan.md` 3.2, rung R0); the magic, the flag bits, the field order and the 8 KiB and 4-byte-alignment
//! rules below are from memory and need the specification text before anything relies on them.

use core::fmt;

/// Unconfirmed: the header magic.
pub const HEADER_MAGIC: u32 = 0x1BAD_B002;
/// Unconfirmed: the header must start within this many bytes of the image start.
pub const SEARCH_BYTES: usize = 8192;
/// Unconfirmed: bit 0, modules page aligned.
pub const FLAG_PAGE_ALIGN: u32 = 1 << 0;
/// Unconfirmed: bit 1, memory information wanted.
pub const FLAG_MEMORY_INFO: u32 = 1 << 1;
/// Unconfirmed: bit 2, video mode fields follow.
pub const FLAG_VIDEO_MODE: u32 = 1 << 2;
/// Unconfirmed: bit 16, the address fields follow.
pub const FLAG_ADDRESS_FIELDS: u32 = 1 << 16;
/// Unconfirmed: flag bits 0 to 15 a loader must understand, or refuse the kernel; the ones this scanner knows.
pub const KNOWN_REQUIRED_BITS: u32 = FLAG_PAGE_ALIGN | FLAG_MEMORY_INFO | FLAG_VIDEO_MODE;

/// Why no header was returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultibootError {
    /// No 4-byte-aligned magic with a valid checksum in the first 8 KiB.
    NotFound,
    /// A header was found whose address fields (flag bit 16) run past the image.
    TruncatedAddressFields,
    /// A header was found whose video fields (flag bit 2) run past the image.
    TruncatedVideoFields,
}

impl fmt::Display for MultibootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "multiboot header: {self:?}")
    }
}

impl std::error::Error for MultibootError {}

/// The address fields present when [`FLAG_ADDRESS_FIELDS`] is set (unconfirmed layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressFields {
    /// Address of the header itself in memory.
    pub header_addr: u32,
    /// Start of the text segment.
    pub load_addr: u32,
    /// End of the data segment (0: whole file).
    pub load_end_addr: u32,
    /// End of bss (0: none).
    pub bss_end_addr: u32,
    /// Entry point.
    pub entry_addr: u32,
}

/// The video fields present when [`FLAG_VIDEO_MODE`] is set (unconfirmed layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFields {
    /// 0 linear graphics, 1 text.
    pub mode_type: u32,
    /// Columns or pixels, 0 for no preference.
    pub width: u32,
    /// Lines or pixels, 0 for no preference.
    pub height: u32,
    /// Bits per pixel, or 0.
    pub depth: u32,
}

/// A found header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Byte offset of the magic in the image.
    pub offset: usize,
    /// The flags word.
    pub flags: u32,
    /// Address fields, if bit 16 is set.
    pub address: Option<AddressFields>,
    /// Video fields, if bit 2 is set.
    pub video: Option<VideoFields>,
}

impl Header {
    /// Flag bits 0 to 15 set that this scanner does not know; a loader should refuse a kernel that sets any.
    #[must_use]
    pub fn unknown_required_bits(&self) -> u32 {
        self.flags & 0xFFFF & !KNOWN_REQUIRED_BITS
    }
}

fn word(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Find the first valid header: magic at a 4-byte-aligned offset whose 12 bytes lie wholly within the first
/// 8192 bytes, with `magic + flags + checksum == 0` modulo 2^32. A magic with a bad checksum is skipped.
///
/// # Errors
/// [`MultibootError`].
pub fn find_header(image: &[u8]) -> Result<Header, MultibootError> {
    let limit = image.len().min(SEARCH_BYTES);
    let mut off = 0usize;
    while off + 12 <= limit {
        if word(image, off) == Some(HEADER_MAGIC) {
            if let (Some(flags), Some(sum)) = (word(image, off + 4), word(image, off + 8)) {
                if HEADER_MAGIC.wrapping_add(flags).wrapping_add(sum) == 0 {
                    return finish(image, off, flags);
                }
            }
        }
        off += 4;
    }
    Err(MultibootError::NotFound)
}

fn finish(image: &[u8], off: usize, flags: u32) -> Result<Header, MultibootError> {
    let mut next = off + 12;
    let address = if flags & FLAG_ADDRESS_FIELDS != 0 {
        let w = |i: usize| word(image, next + 4 * i).ok_or(MultibootError::TruncatedAddressFields);
        let a = AddressFields {
            header_addr: w(0)?,
            load_addr: w(1)?,
            load_end_addr: w(2)?,
            bss_end_addr: w(3)?,
            entry_addr: w(4)?,
        };
        next += 20;
        Some(a)
    } else {
        None
    };
    let video = if flags & FLAG_VIDEO_MODE != 0 {
        let w = |i: usize| word(image, next + 4 * i).ok_or(MultibootError::TruncatedVideoFields);
        Some(VideoFields {
            mode_type: w(0)?,
            width: w(1)?,
            height: w(2)?,
            depth: w(3)?,
        })
    } else {
        None
    };
    Ok(Header {
        offset: off,
        flags,
        address,
        video,
    })
}

/// The checksum word that makes a header with `flags` valid.
#[must_use]
pub fn checksum_for(flags: u32) -> u32 {
    0u32.wrapping_sub(HEADER_MAGIC).wrapping_sub(flags)
}
