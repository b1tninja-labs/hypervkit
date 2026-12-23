//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for the ATA disk of
//! `hypervkit-virtio`. Public API only. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc)]

use hypervkit_virtio::ata::{
    AtaDisk, CMD_WRITE, CTL_SRST, REG_ALT_STATUS, REG_COUNT, REG_DATA, REG_DRIVE, REG_LBA_HIGH,
    REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_DRQ,
};
use hypervkit_virtio::{BlockBackend, MemBackend};

fn disk() -> AtaDisk<MemBackend> {
    AtaDisk::new(MemBackend::new(8))
}

/// Starts a one-sector `WRITE SECTORS` at `lba`; the disk then wants 256 words.
fn start_write(d: &mut AtaDisk<MemBackend>, lba: u8) {
    d.write_reg(REG_COUNT, 1);
    d.write_reg(REG_LBA_LOW, lba);
    d.write_reg(REG_LBA_MID, 0);
    d.write_reg(REG_LBA_HIGH, 0);
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, CMD_WRITE);
    assert_ne!(d.read_reg(REG_STATUS) & ST_DRQ, 0, "DRQ for the data");
}

// ata.rs:260 `size == 4` -> `size != 4` in port_write: a 32-bit write to the data port is two words, a 16-bit write one.
#[test]
fn a_dword_to_the_data_port_writes_two_words_and_a_word_writes_one() {
    let mut d = disk();
    start_write(&mut d, 1);
    // 128 dwords make the 256 words of the sector.
    for i in 0..128u32 {
        let lo = 2 * i;
        let hi = 2 * i + 1;
        d.port_write(REG_DATA, 4, (hi & 0xFFFF) << 16 | (lo & 0xFFFF));
    }
    let s = d.stats();
    assert_eq!((s.data_words, s.sectors_written, s.stray_data), (256, 1, 0));
    assert_eq!(d.read_reg(REG_STATUS) & ST_DRQ, 0, "the sector is complete");
    // The words landed in order: the sector holds the little-endian words 0, 1, 2, ...
    let mut buf = [0u8; 512];
    d.backend_mut().read(1, &mut buf).unwrap();
    assert_eq!(&buf[..6], &[0, 0, 1, 0, 2, 0]);
    assert_eq!(&buf[508..], &[0xFE, 0, 0xFF, 0]);

    // 256 single-word writes make the same sector, with no word left over.
    let mut d = disk();
    start_write(&mut d, 2);
    for w in 0..256u32 {
        d.port_write(REG_DATA, 2, w);
    }
    let s = d.stats();
    assert_eq!((s.data_words, s.sectors_written, s.stray_data), (256, 1, 0));
}

// ata.rs:474 removed `return` for device 1 or SRST in write_data: such a word is dropped and is not a stray word either.
#[test]
fn a_data_word_with_device_1_selected_or_in_reset_is_dropped_without_counting() {
    // Device 1 selected while a write waits for its data: the word is not taken.
    let mut d = disk();
    start_write(&mut d, 0);
    d.write_reg(REG_DRIVE, 0xF0);
    d.write_data(0x1234);
    let s = d.stats();
    assert_eq!((s.data_words, s.stray_data), (0, 0), "device 1");
    // Device 1 selected and the disk idle: dropped, not stray.
    let mut d = disk();
    d.write_reg(REG_DRIVE, 0xF0);
    d.write_data(0x1234);
    assert_eq!(d.stats().stray_data, 0, "device 1, idle");
    // Held in soft reset: the same.
    let mut d = disk();
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_data(0x1234);
    assert_eq!(d.stats().stray_data, 0, "SRST");
    // The control: device 0, idle, no reset: a stray word is counted.
    let mut d = disk();
    d.write_data(0x1234);
    assert_eq!(d.stats().stray_data, 1);
}
