use super::*;
use crate::clock::TimeSource;
use crate::rtc::{PORT_DATA, PORT_INDEX, Rtc};
use std::sync::Arc;

struct Fixed;
impl TimeSource for Fixed {
    fn unix_seconds(&self) -> i64 {
        1_800_000_000
    }
    fn subsec_nanos(&self) -> u32 {
        0
    }
}

fn word(image: &[u8; CMOS_SIZE], reg: u8) -> u16 {
    u16::from_le_bytes([image[usize::from(reg)], image[usize::from(reg) + 1]])
}

#[test]
fn sixty_four_mib_has_63_mib_of_extended_memory_and_nothing_above_16() {
    let img = image(64 * MIB);
    assert_eq!(word(&img, REG_BASE_LO), 640);
    assert_eq!(word(&img, REG_EXT_LO), 63 * 1024);
    assert_eq!(word(&img, REG_EXT2_LO), 63 * 1024);
    assert_eq!(word(&img, REG_ABOVE16_LO), 48 * 16);
}

#[test]
fn small_and_huge_sizes_saturate_instead_of_wrapping() {
    assert_eq!(extended_kib(0), 0);
    assert_eq!(extended_kib(MIB), 0);
    assert_eq!(extended_kib(2 * MIB), 1024);
    assert_eq!(extended_kib(1 << 40), u16::MAX);
    assert_eq!(above_16m_units(16 * MIB), 0);
    assert_eq!(above_16m_units(8 * MIB), 0);
    assert_eq!(above_16m_units(17 * MIB), 16);
    assert_eq!(above_16m_units(1 << 40), u16::MAX);
}

#[test]
fn shutdown_status_and_floppy_are_zero_and_the_equipment_byte_has_only_the_coprocessor() {
    let img = image(64 * MIB);
    assert_eq!(img[usize::from(REG_SHUTDOWN)], 0);
    assert_eq!(img[usize::from(REG_FLOPPY)], 0);
    assert_eq!(img[usize::from(REG_EQUIPMENT)], 0x02);
}

#[test]
fn the_checksum_is_the_sum_of_0x10_to_0x2d_high_byte_first() {
    let img = image(64 * MIB);
    let sum: u32 = img[0x10..=0x2D].iter().map(|b| u32::from(*b)).sum();
    assert_eq!(
        u32::from(img[0x2E]) << 8 | u32::from(img[0x2F]),
        sum & 0xFFFF
    );
    assert_ne!(sum, 0);
}

#[test]
fn the_clock_registers_stay_zero() {
    let img = image(64 * MIB);
    assert!(img[..0x0E].iter().all(|b| *b == 0));
}

#[test]
fn a_guest_reads_the_image_through_the_rtc_ports() {
    let mut rtc = Rtc::new(Arc::new(Fixed));
    rtc.load_nvram(&image(64 * MIB));
    let mut read = |reg: u8| {
        rtc.write(PORT_INDEX, reg);
        rtc.read(PORT_DATA).unwrap()
    };
    assert_eq!(read(REG_BASE_LO), 0x80);
    assert_eq!(read(REG_BASE_LO + 1), 0x02);
    let ext = u16::from(read(REG_EXT_LO)) | u16::from(read(REG_EXT_LO + 1)) << 8;
    assert_eq!(ext, 63 * 1024);
    assert_eq!(read(REG_SHUTDOWN), 0);
}
