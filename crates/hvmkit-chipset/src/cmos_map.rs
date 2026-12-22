//! The PC/AT CMOS RAM bytes a BIOS fills in and a legacy kernel reads at boot: the memory sizes, the floppy and equipment
//! bytes, the shutdown status and the checksum. A pure function from the guest RAM size to a 128-byte image that
//! [`crate::rtc::Rtc::load_nvram`] takes.
//!
//! **Every register address and encoding below is unconfirmed (from memory)**; no PC/AT CMOS map is in the `primarysource`
//! catalogue (the same gap as `rtc.rs`). The layout is the one common PC BIOSes and emulators present:
//!
//! - 0x0F shutdown status: 0 (a normal boot).
//! - 0x10 floppy drive types: 0 (no drive; the high nibble is drive A, the low one drive B).
//! - 0x14 equipment byte: bit 1 (a math coprocessor) set, nothing else (no floppy, display type 0).
//! - 0x15 and 0x16: base memory in KiB, little endian, 640.
//! - 0x17 and 0x18, and the copy in 0x30 and 0x31: extended memory above 1 MiB in KiB, little endian, at most 65535.
//! - 0x34 and 0x35: memory above 16 MiB in units of 64 KiB, little endian, at most 65535.
//! - 0x2E and 0x2F: the 16-bit sum of the bytes 0x10 to 0x2D, high byte first.
//!
//! Where the real BIOS differs (some cap the 0x17 pair at 15 MiB) is not modelled; a kernel that needs an exact map reads the
//! Multiboot memory map, which the loader builds, and uses these bytes only as a fallback or a cross-check.

use crate::rtc::CMOS_SIZE;

/// Shutdown status byte.
pub const REG_SHUTDOWN: u8 = 0x0F;
/// Floppy drive types.
pub const REG_FLOPPY: u8 = 0x10;
/// Equipment byte.
pub const REG_EQUIPMENT: u8 = 0x14;
/// Base memory in KiB, low byte (high byte at +1).
pub const REG_BASE_LO: u8 = 0x15;
/// Extended memory in KiB, low byte (high byte at +1).
pub const REG_EXT_LO: u8 = 0x17;
/// The extended memory copy, low byte (high byte at +1).
pub const REG_EXT2_LO: u8 = 0x30;
/// Memory above 16 MiB in 64 KiB units, low byte (high byte at +1).
pub const REG_ABOVE16_LO: u8 = 0x34;
/// Checksum, high byte (low byte at +1).
pub const REG_CHECKSUM_HI: u8 = 0x2E;
/// Base memory reported, in KiB.
pub const BASE_KIB: u16 = 640;

const MIB: u64 = 1 << 20;

/// Extended memory in KiB for `ram_bytes` of guest RAM: what lies above 1 MiB, at most 65535.
#[must_use]
pub fn extended_kib(ram_bytes: u64) -> u16 {
    u16::try_from((ram_bytes / 1024).saturating_sub(1024)).unwrap_or(u16::MAX)
}

/// Memory above 16 MiB in 64 KiB units, at most 65535.
#[must_use]
pub fn above_16m_units(ram_bytes: u64) -> u16 {
    u16::try_from(ram_bytes.saturating_sub(16 * MIB) / (64 * 1024)).unwrap_or(u16::MAX)
}

fn put16(image: &mut [u8; CMOS_SIZE], reg: u8, value: u16) {
    let [lo, hi] = value.to_le_bytes();
    image[usize::from(reg)] = lo;
    image[usize::from(reg) + 1] = hi;
}

/// The CMOS RAM image for a guest with `ram_bytes` of RAM. Registers below 0x0E are the clock's and stay zero here.
#[must_use]
pub fn image(ram_bytes: u64) -> [u8; CMOS_SIZE] {
    let mut image = [0u8; CMOS_SIZE];
    image[usize::from(REG_EQUIPMENT)] = 0x02;
    put16(&mut image, REG_BASE_LO, BASE_KIB);
    put16(&mut image, REG_EXT_LO, extended_kib(ram_bytes));
    put16(&mut image, REG_EXT2_LO, extended_kib(ram_bytes));
    put16(&mut image, REG_ABOVE16_LO, above_16m_units(ram_bytes));
    let sum: u16 = image[0x10..=0x2D]
        .iter()
        .fold(0u16, |s, b| s.wrapping_add(u16::from(*b)));
    let [lo, hi] = sum.to_le_bytes();
    image[usize::from(REG_CHECKSUM_HI)] = hi;
    image[usize::from(REG_CHECKSUM_HI) + 1] = lo;
    image
}

#[cfg(test)]
mod tests;
