//! Tests that kill the surviving mutants of `docs/mutation-audit-round3-2026-12-20.md` for the ATA disk of
//! `hypervkit-virtio`. Public API only. Line numbers are those of audit base `420ce88`.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use hypervkit_virtio::MemBackend;
use hypervkit_virtio::ata::{
    AtaDisk, CMD_READ, CMD_READ_EXT, ER_IDNF, MAX_SECTORS_PER_COMMAND, REG_ALT_STATUS, REG_COUNT,
    REG_DATA, REG_DRIVE, REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_DRQ,
    ST_ERR,
};

const SECTOR: usize = 512;

// ata.rs:63 to :79 REG_DATA 0x1F0 ... REG_ALT_STATUS 0x3F6 each plus one: the figures of the legacy primary channel.
#[test]
fn the_registers_are_the_legacy_primary_channel_ports() {
    assert_eq!(
        [
            REG_DATA,
            REG_ERROR,
            REG_COUNT,
            REG_LBA_LOW,
            REG_LBA_MID,
            REG_LBA_HIGH,
            REG_DRIVE,
            REG_STATUS,
            REG_ALT_STATUS,
        ],
        [
            0x1F0, 0x1F1, 0x1F2, 0x1F3, 0x1F4, 0x1F5, 0x1F6, 0x1F7, 0x3F6
        ]
    );
}

// ata.rs:63, :79 as above, at the wire: a sector read driven through the literal port numbers, with the alternate
// status read at 0x3F6, returns the sector's bytes.
#[test]
fn a_sector_read_through_the_literal_legacy_ports_returns_the_data() {
    let bytes: Vec<u8> = (0..4 * SECTOR)
        .map(|i| (i * 7 + i / SECTOR) as u8)
        .collect();
    let mut d = AtaDisk::new(MemBackend::from_bytes(bytes.clone()));
    d.port_write(0x1F6, 1, 0xE0);
    d.port_write(0x1F2, 1, 1);
    d.port_write(0x1F3, 1, 2);
    d.port_write(0x1F4, 1, 0);
    d.port_write(0x1F5, 1, 0);
    d.port_write(0x1F7, 1, u32::from(CMD_READ));
    // BSY clear, DRDY, DSC and DRQ set.
    assert_eq!(d.port_read(0x3F6, 1), 0x58);
    let mut got = Vec::new();
    for _ in 0..SECTOR / 2 {
        got.extend_from_slice(&(d.port_read(0x1F0, 2) as u16).to_le_bytes());
    }
    assert_eq!(got, bytes[2 * SECTOR..3 * SECTOR]);
    assert_eq!(
        d.port_read(0x3F6, 1),
        0x50,
        "the transfer is over: DRQ clear"
    );
}

fn lba48_read_with_count_zero(sectors: u64) -> AtaDisk<MemBackend> {
    let mut d = AtaDisk::new(MemBackend::new(sectors));
    // Two writes to each register: the previous value is the high-order byte.
    for port in [REG_COUNT, REG_LBA_LOW, REG_LBA_MID, REG_LBA_HIGH] {
        d.write_reg(port, 0);
        d.write_reg(port, 0);
    }
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, CMD_READ_EXT);
    d
}

// ata.rs:182 `MAX_SECTORS_PER_COMMAND` 65 536 -> 65 537: the figure, and a 48-bit count of 0 means exactly 65 536
// sectors: a disk of that many takes the command, a disk one sector smaller refuses it.
#[test]
fn an_lba48_count_of_zero_means_65536_sectors() {
    assert_eq!(MAX_SECTORS_PER_COMMAND, 65_536);
    let mut d = lba48_read_with_count_zero(65_536);
    let s = d.read_reg(REG_STATUS);
    assert_eq!(s & ST_ERR, 0, "status {s:#x}");
    assert_ne!(s & ST_DRQ, 0, "status {s:#x}");
    let mut small = lba48_read_with_count_zero(65_535);
    let s = small.read_reg(REG_STATUS);
    assert_ne!(s & ST_ERR, 0, "status {s:#x}");
    assert_eq!(small.read_reg(REG_ERROR), ER_IDNF);
}
