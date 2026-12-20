//! The ATA model against its own reading of the commands (every register fact is unconfirmed, see the module
//! documentation), including a hostile driver and a seeded random access sequence. In-memory backends only.

#![allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]

use super::*;
use crate::blk::{BlkError, MemBackend, ReadOnlyMemBackend};

fn pattern(sectors: usize) -> Vec<u8> {
    (0..sectors * SECTOR)
        .map(|i| ((i / SECTOR) as u8).wrapping_mul(31) ^ (i as u8))
        .collect()
}

fn disk(sectors: usize) -> AtaDisk<MemBackend> {
    AtaDisk::new(MemBackend::from_bytes(pattern(sectors)))
}

fn ro_disk(sectors: usize) -> AtaDisk<ReadOnlyMemBackend> {
    AtaDisk::new(ReadOnlyMemBackend::from_bytes(pattern(sectors)))
}

fn st<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.read_reg(REG_STATUS)
}

/// Program a 28-bit command.
fn cmd28<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, lba: u32, count: u8) {
    d.write_reg(REG_COUNT, count);
    d.write_reg(REG_LBA_LOW, lba as u8);
    d.write_reg(REG_LBA_MID, (lba >> 8) as u8);
    d.write_reg(REG_LBA_HIGH, (lba >> 16) as u8);
    d.write_reg(REG_DRIVE, 0xE0 | ((lba >> 24) as u8 & 0x0F));
    d.write_reg(REG_STATUS, cmd);
}

/// Program a 48-bit command (high-order bytes first).
fn cmd48<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, lba: u64, count: u16) {
    d.write_reg(REG_COUNT, (count >> 8) as u8);
    d.write_reg(REG_LBA_LOW, (lba >> 24) as u8);
    d.write_reg(REG_LBA_MID, (lba >> 32) as u8);
    d.write_reg(REG_LBA_HIGH, (lba >> 40) as u8);
    d.write_reg(REG_COUNT, count as u8);
    d.write_reg(REG_LBA_LOW, lba as u8);
    d.write_reg(REG_LBA_MID, (lba >> 8) as u8);
    d.write_reg(REG_LBA_HIGH, (lba >> 16) as u8);
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, cmd);
}

fn read_sector<B: BlockBackend>(d: &mut AtaDisk<B>) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..WORDS {
        v.extend_from_slice(&d.read_data().to_le_bytes());
    }
    v
}

fn write_sector<B: BlockBackend>(d: &mut AtaDisk<B>, data: &[u8]) {
    for c in data.chunks(2) {
        d.write_data(u16::from_le_bytes([c[0], c[1]]));
    }
}

#[test]
fn power_on_state_is_the_ata_signature() {
    let mut d = disk(4);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
    assert_eq!(d.read_reg(REG_ERROR), 1);
    assert_eq!(d.read_reg(REG_COUNT), 1);
    assert_eq!(d.read_reg(REG_LBA_LOW), 1);
    assert_eq!(d.read_reg(REG_LBA_MID), 0);
    assert_eq!(d.read_reg(REG_LBA_HIGH), 0);
    assert!(!d.irq_pending());
}

#[test]
fn identify_reports_capacity_strings_and_lba() {
    let mut d = disk(300);
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert!(d.irq_pending());
    assert_eq!(d.read_reg(REG_ALT_STATUS), ST_DRDY | ST_DSC | ST_DRQ);
    assert!(d.irq_pending(), "the alternate status does not clear it");
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_DRQ);
    assert!(!d.irq_pending(), "the status register does");
    let s = read_sector(&mut d);
    let w = |i: usize| u16::from_le_bytes([s[i * 2], s[i * 2 + 1]]);
    assert_eq!(w(60), 300);
    assert_eq!(w(61), 0);
    assert_eq!(w(100), 300);
    assert_eq!(w(101) | w(102) | w(103), 0);
    assert_ne!(w(49) & 0x0200, 0, "LBA supported");
    assert_eq!(w(49) & 0x0100, 0, "no DMA");
    assert_ne!(w(83) & 0x0400, 0, "48-bit supported");
    assert_eq!(
        &s[54..58],
        b"vhow",
        "model \"hvworker ...\", two characters a word, high byte first"
    );
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC, "DRQ drops after one sector");
}

#[test]
fn identify_model_string_is_byte_swapped_and_padded() {
    let mut d = AtaDisk::with_identity(MemBackend::new(1), "S1", "AB");
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    let s = read_sector(&mut d);
    // word 27 holds "AB" with the first character in the high byte, so the bytes are 'B' then 'A'
    assert_eq!(&s[54..58], b"BA  ");
}

#[test]
fn read_one_sector_matches_the_backend() {
    let mut d = disk(8);
    cmd28(&mut d, CMD_READ, 3, 1);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_DRQ);
    let s = read_sector(&mut d);
    assert_eq!(s, &pattern(8)[3 * SECTOR..4 * SECTOR]);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
    assert!(!d.transfer_active());
}

#[test]
fn multi_sector_read_raises_an_interrupt_per_sector() {
    let mut d = disk(8);
    cmd28(&mut d, CMD_READ, 2, 3);
    let mut got = Vec::new();
    for i in 0..3 {
        assert!(d.irq_pending(), "sector {i}");
        assert_eq!(st(&mut d) & ST_DRQ, ST_DRQ);
        assert!(!d.irq_pending());
        got.extend(read_sector(&mut d));
    }
    assert_eq!(got, &pattern(8)[2 * SECTOR..5 * SECTOR]);
    assert_eq!(st(&mut d) & ST_DRQ, 0);
    assert_eq!(d.stats().sectors_read, 3);
}

#[test]
fn sector_count_zero_means_256() {
    let mut d = disk(256);
    cmd28(&mut d, CMD_READ, 0, 0);
    let mut n = 0u32;
    while d.transfer_active() {
        d.read_data();
        n += 1;
        assert!(n <= 256 * 256);
    }
    assert_eq!(n, 256 * 256);
    assert_eq!(d.stats().sectors_read, 256);
    assert_eq!(st(&mut d) & ST_ERR, 0);
}

#[test]
fn sector_count_zero_does_not_fit_a_smaller_disk() {
    let mut d = disk(255);
    cmd28(&mut d, CMD_READ, 0, 0);
    assert_eq!(st(&mut d) & ST_ERR, ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    assert_eq!(d.stats().sectors_read, 0);
}

#[test]
fn lba28_uses_the_drive_register_for_bits_24_to_27() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_READ, 0x0100_0000, 1);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
}

#[test]
fn write_sector_is_stored_and_interrupts_once_at_the_end() {
    let mut d = disk(8);
    cmd28(&mut d, CMD_WRITE, 5, 2);
    assert!(
        !d.irq_pending(),
        "no interrupt for the first sector of a write"
    );
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_DRQ);
    let a = vec![0xAA; SECTOR];
    let b = vec![0xBB; SECTOR];
    write_sector(&mut d, &a);
    assert!(d.irq_pending());
    assert_eq!(st(&mut d) & ST_DRQ, ST_DRQ);
    write_sector(&mut d, &b);
    assert!(d.irq_pending());
    assert_eq!(st(&mut d) & ST_DRQ, 0);
    assert_eq!(&d.backend().as_bytes()[5 * SECTOR..6 * SECTOR], a);
    assert_eq!(&d.backend().as_bytes()[6 * SECTOR..7 * SECTOR], b);
    assert_eq!(
        &d.backend().as_bytes()[4 * SECTOR..5 * SECTOR],
        &pattern(8)[4 * SECTOR..5 * SECTOR]
    );
    assert_eq!(d.stats().sectors_written, 2);
}

#[test]
fn read_only_backend_refuses_write_commands() {
    let mut d = ro_disk(4);
    cmd28(&mut d, CMD_WRITE, 0, 1);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
    write_sector(&mut d, &[0xFF; SECTOR]);
    assert_eq!(d.backend().as_bytes(), &pattern(4)[..]);
    cmd48(&mut d, CMD_WRITE_EXT, 0, 1);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
    assert_eq!(d.stats().sectors_written, 0);
    cmd28(&mut d, CMD_READ, 1, 1);
    assert_eq!(read_sector(&mut d), &pattern(4)[SECTOR..2 * SECTOR]);
}

#[test]
fn a_backend_that_fails_a_write_ends_the_command_with_abrt() {
    struct Failing(MemBackend);
    impl BlockBackend for Failing {
        fn len_sectors(&self) -> u64 {
            self.0.len_sectors()
        }
        fn read(&mut self, s: u64, b: &mut [u8]) -> Result<(), BlkError> {
            self.0.read(s, b)
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlkError> {
            Err(BlkError::Io)
        }
        fn flush(&mut self) -> Result<(), BlkError> {
            Ok(())
        }
    }
    let mut d = AtaDisk::new(Failing(MemBackend::new(4)));
    cmd28(&mut d, CMD_WRITE, 0, 2);
    write_sector(&mut d, &[1; SECTOR]);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
    assert!(!d.transfer_active());
}

#[test]
fn a_backend_that_fails_a_read_reports_unc() {
    struct Failing;
    impl BlockBackend for Failing {
        fn len_sectors(&self) -> u64 {
            4
        }
        fn read(&mut self, _: u64, _: &mut [u8]) -> Result<(), BlkError> {
            Err(BlkError::Io)
        }
        fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlkError> {
            Ok(())
        }
        fn flush(&mut self) -> Result<(), BlkError> {
            Ok(())
        }
    }
    let mut d = AtaDisk::new(Failing);
    cmd28(&mut d, CMD_READ, 0, 1);
    assert_eq!(d.read_reg(REG_ERROR), ER_UNC);
    assert_eq!(st(&mut d) & (ST_ERR | ST_DRQ), ST_ERR);
}

#[test]
fn lba48_read_assembles_the_previous_registers() {
    let mut d = disk(16);
    cmd48(&mut d, CMD_READ_EXT, 9, 2);
    let mut got = read_sector(&mut d);
    got.extend(read_sector(&mut d));
    assert_eq!(got, &pattern(16)[9 * SECTOR..11 * SECTOR]);
}

#[test]
fn lba48_high_bits_beyond_the_disk_fail_with_idnf() {
    let mut d = disk(16);
    cmd48(&mut d, CMD_READ_EXT, 1 << 32, 1);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    cmd48(&mut d, CMD_READ_EXT, (1 << 48) - 1, 1);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
}

#[test]
fn lba48_write_and_count_zero_is_65536() {
    let mut d = disk(16);
    cmd48(&mut d, CMD_WRITE_EXT, 2, 1);
    write_sector(&mut d, &[7; SECTOR]);
    assert_eq!(
        &d.backend().as_bytes()[2 * SECTOR..3 * SECTOR],
        &[7; SECTOR]
    );
    cmd48(&mut d, CMD_READ_EXT, 0, 0);
    assert_eq!(
        d.read_reg(REG_ERROR),
        ER_IDNF,
        "65 536 sectors do not fit in 16"
    );
}

#[test]
fn hob_selects_the_previous_register_values_on_read() {
    let mut d = disk(1);
    d.write_reg(REG_COUNT, 0x12);
    d.write_reg(REG_COUNT, 0x34);
    assert_eq!(d.read_reg(REG_COUNT), 0x34);
    d.write_reg(REG_ALT_STATUS, CTL_HOB);
    assert_eq!(d.read_reg(REG_COUNT), 0x12);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(d.read_reg(REG_COUNT), 0x34);
}

#[test]
fn range_straddling_the_end_fails_before_any_sector_moves() {
    let mut d = disk(8);
    cmd28(&mut d, CMD_READ, 6, 3);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    assert_eq!(d.stats().sectors_read, 0);
    assert!(d.irq_pending());
    cmd28(&mut d, CMD_READ, 6, 2);
    assert_eq!(read_sector(&mut d), &pattern(8)[6 * SECTOR..7 * SECTOR]);
}

#[test]
fn set_features_is_accepted_and_ignored() {
    let mut d = disk(1);
    d.write_reg(REG_ERROR, 0x03);
    d.write_reg(REG_COUNT, 0x02);
    d.write_reg(REG_STATUS, CMD_SET_FEATURES);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
    assert_eq!(d.read_reg(REG_ERROR), 0);
}

#[test]
fn unknown_commands_abort() {
    for cmd in [0x00u8, 0x08, 0x25, 0xE7, 0xFF] {
        let mut d = disk(1);
        d.write_reg(REG_STATUS, cmd);
        assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_ERR, "{cmd:#x}");
        assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
        assert!(!d.transfer_active());
    }
}

#[test]
fn chs_addressing_reads_the_sector_the_translation_names() {
    // The power-on task file is cylinder 0, head 0, sector 1: CHS sector 1 is LBA 0 (this used to abort).
    let mut d = disk(4);
    d.write_reg(REG_COUNT, 1);
    d.write_reg(REG_DRIVE, 0xA0);
    d.write_reg(REG_STATUS, CMD_READ);
    assert_eq!(d.read_reg(REG_ERROR), 0);
    assert_eq!(read_sector(&mut d), &pattern(4)[..SECTOR]);
    assert_eq!(d.stats().chs_commands, 1);
}

#[test]
fn a_new_command_clears_the_previous_error() {
    let mut d = disk(4);
    d.write_reg(REG_STATUS, 0xFF);
    assert_eq!(st(&mut d) & ST_ERR, ST_ERR);
    cmd28(&mut d, CMD_READ, 0, 1);
    assert_eq!(st(&mut d) & ST_ERR, 0);
    assert_eq!(d.read_reg(REG_ERROR), 0);
}

#[test]
fn nien_masks_the_interrupt_line_but_not_the_event() {
    let mut d = disk(2);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    cmd28(&mut d, CMD_READ, 0, 1);
    assert!(!d.irq_pending());
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(d.irq_pending(), "pending event shows once unmasked");
}

#[test]
fn srst_aborts_a_transfer_and_restores_the_signature() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_READ, 1, 2);
    d.read_data();
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    assert_eq!(d.read_reg(REG_ALT_STATUS), ST_BSY);
    assert_eq!(st(&mut d), ST_BSY);
    assert!(!d.transfer_active());
    d.write_reg(REG_STATUS, CMD_READ);
    assert_eq!(d.stats().ignored_commands, 1, "ignored while SRST is held");
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
    assert_eq!(d.read_reg(REG_ERROR), 1);
    assert_eq!(d.read_reg(REG_COUNT), 1);
    assert_eq!(d.read_reg(REG_LBA_LOW), 1);
    assert_eq!(d.read_reg(REG_DRIVE), 0xA0);
    assert_eq!(d.stats().resets, 1);
    assert_eq!(d.read_data(), 0, "no DRQ after the reset");
    cmd28(&mut d, CMD_READ, 0, 1);
    assert_eq!(read_sector(&mut d), &pattern(4)[..SECTOR]);
}

#[test]
fn srst_held_twice_is_one_reset() {
    let mut d = disk(1);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, CTL_SRST | CTL_NIEN);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    assert_eq!(d.stats().resets, 1);
    assert!(!d.irq_pending());
}

#[test]
fn port_access_sizes() {
    let mut d = disk(2);
    cmd28(&mut d, CMD_READ, 0, 1);
    let want = pattern(2);
    let dw = d.port_read(REG_DATA, 4);
    assert_eq!(dw, u32::from_le_bytes([want[0], want[1], want[2], want[3]]));
    assert_eq!(
        d.port_read(REG_DATA, 2),
        u32::from(u16::from_le_bytes([want[4], want[5]]))
    );
    assert_eq!(d.port_read(REG_DATA, 1), u32::from(want[6]));
    assert_eq!(
        d.port_read(REG_STATUS, 1),
        u32::from(ST_DRDY | ST_DSC | ST_DRQ)
    );
    assert_eq!(d.port_read(0x1F8, 1), 0xFF);
    d.port_write(0x1F8, 1, 0x55);
    d.port_write(REG_COUNT, 1, 0x1234_5601);
    assert_eq!(d.read_reg(REG_COUNT), 1, "ignored: a transfer is active");
}

#[test]
fn port_write_dword_to_the_data_port_moves_two_words() {
    let mut d = disk(2);
    cmd28(&mut d, CMD_WRITE, 0, 1);
    d.port_write(REG_DATA, 4, 0xBBBB_AAAA);
    d.port_write(REG_DATA, 2, 0xCCCC);
    assert_eq!(d.stats().data_words, 3);
}

// ---- hostile driver ----

#[test]
fn data_port_with_no_drq_reads_zero_and_is_counted() {
    let mut d = disk(2);
    for _ in 0..1000 {
        assert_eq!(d.read_data(), 0);
    }
    assert_eq!(d.stats().stray_data, 1000);
    assert_eq!(d.stats().data_words, 0);
    // a read transfer is not a write transfer
    cmd28(&mut d, CMD_READ, 0, 1);
    d.write_data(0xFFFF);
    assert_eq!(d.stats().stray_data, 1001);
    assert_eq!(d.backend().as_bytes(), &pattern(2)[..]);
    // and the read transfer is still intact
    assert_eq!(read_sector(&mut d), &pattern(2)[..SECTOR]);
}

#[test]
fn writing_data_with_no_drq_changes_nothing() {
    let mut d = disk(2);
    for i in 0..4096u16 {
        d.write_data(i);
    }
    assert_eq!(d.backend().as_bytes(), &pattern(2)[..]);
    assert_eq!(d.stats().sectors_written, 0);
}

#[test]
fn a_command_during_drq_is_ignored_and_the_transfer_survives() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_READ, 1, 1);
    let first = d.read_data();
    // a hostile write command and a flood of task-file writes in the middle of the sector
    d.write_reg(REG_COUNT, 4);
    d.write_reg(REG_LBA_LOW, 0);
    d.write_reg(REG_STATUS, CMD_WRITE);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    d.write_reg(REG_STATUS, 0xFF);
    assert_eq!(d.stats().ignored_commands, 3);
    assert_eq!(d.stats().ignored_writes, 2);
    let mut got = first.to_le_bytes().to_vec();
    for _ in 1..WORDS {
        got.extend_from_slice(&d.read_data().to_le_bytes());
    }
    assert_eq!(got, &pattern(4)[SECTOR..2 * SECTOR]);
    assert!(!d.transfer_active());
    assert_eq!(d.backend().as_bytes(), &pattern(4)[..]);
}

#[test]
fn a_command_during_a_write_transfer_does_not_lose_or_commit_the_sector() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_WRITE, 0, 1);
    write_sector_words(&mut d, 100, 0xEEEE);
    d.write_reg(REG_STATUS, CMD_READ);
    assert_eq!(d.stats().ignored_commands, 1);
    assert_eq!(
        d.backend().as_bytes(),
        &pattern(4)[..],
        "nothing committed yet"
    );
    write_sector_words(&mut d, WORDS - 100, 0xEEEE);
    assert_eq!(&d.backend().as_bytes()[..SECTOR], &[0xEE; SECTOR]);
}

fn write_sector_words<B: BlockBackend>(d: &mut AtaDisk<B>, n: usize, w: u16) {
    for _ in 0..n {
        d.write_data(w);
    }
}

#[test]
fn lba_beyond_capacity_fails_without_touching_the_backend() {
    let mut d = disk(8);
    for lba in [8u32, 9, 0x00FF_FFFF, 0x0FFF_FFFF] {
        cmd28(&mut d, CMD_READ, lba, 1);
        assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_ERR, "{lba:#x}");
        assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
        cmd28(&mut d, CMD_WRITE, lba, 1);
        assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
        assert!(!d.transfer_active());
    }
    assert_eq!(d.stats().sectors_read + d.stats().sectors_written, 0);
}

#[test]
fn absurd_counts_are_refused_up_front() {
    let mut d = disk(8);
    cmd48(&mut d, CMD_READ_EXT, 0, 0xFFFF);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    cmd48(&mut d, CMD_WRITE_EXT, 0, 0);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    cmd48(&mut d, CMD_READ_EXT, u64::MAX, 0xFFFF);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    assert_eq!(d.stats().sectors_read, 0);
}

#[test]
fn a_huge_read_does_its_work_one_sector_per_access() {
    // 65 536 sectors would be 32 MiB; only what the driver pulls is fetched
    let mut d = AtaDisk::new(MemBackend::new(70_000));
    cmd48(&mut d, CMD_READ_EXT, 0, 0);
    assert_eq!(d.stats().sectors_read, 1);
    for _ in 0..WORDS {
        d.read_data();
    }
    assert_eq!(d.stats().sectors_read, 2);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(!d.transfer_active(), "SRST abandons it");
    assert_eq!(d.stats().sectors_read, 2);
}

#[test]
fn drive_1_is_absent() {
    let mut d = disk(4);
    d.write_reg(REG_DRIVE, 0xF0);
    assert_eq!(st(&mut d), 0);
    assert_eq!(d.read_reg(REG_ALT_STATUS), 0);
    assert_eq!(d.read_reg(REG_ERROR), 0);
    assert_eq!(d.read_reg(REG_COUNT), 0);
    assert_eq!(d.read_data(), 0);
    d.write_reg(REG_COUNT, 1);
    d.write_reg(REG_STATUS, CMD_READ);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert_eq!(d.stats().commands, 0);
    assert!(!d.transfer_active());
    assert!(!d.irq_pending());
    // device 0 is as it was
    d.write_reg(REG_DRIVE, 0xE0);
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
}

#[test]
fn flipping_to_drive_1_mid_transfer_pauses_it_for_drive_0() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_READ, 0, 1);
    let mut got = Vec::new();
    for _ in 0..10 {
        got.extend_from_slice(&d.read_data().to_le_bytes());
    }
    d.write_reg(REG_DRIVE, 0xF0);
    for _ in 0..WORDS {
        assert_eq!(d.read_data(), 0);
    }
    d.write_reg(REG_STATUS, CMD_WRITE);
    d.write_data(0xFFFF);
    assert_eq!(d.stats().sectors_read, 1);
    d.write_reg(REG_DRIVE, 0xE0);
    assert!(d.transfer_active());
    for _ in 10..WORDS {
        got.extend_from_slice(&d.read_data().to_le_bytes());
    }
    assert_eq!(got, &pattern(4)[..SECTOR]);
    assert_eq!(d.backend().as_bytes(), &pattern(4)[..]);
}

#[test]
fn a_status_polling_flood_is_constant_work() {
    let mut d = disk(4);
    cmd28(&mut d, CMD_READ, 0, 1);
    for _ in 0..2_000_000 {
        assert_eq!(st(&mut d), ST_DRDY | ST_DSC | ST_DRQ);
        assert_eq!(d.read_reg(REG_ALT_STATUS), ST_DRDY | ST_DSC | ST_DRQ);
    }
    assert_eq!(d.stats().sectors_read, 1);
    assert_eq!(d.stats().data_words, 0);
}

#[test]
fn a_command_flood_does_bounded_work() {
    let mut d = disk(4);
    for i in 0..100_000u32 {
        d.write_reg(REG_COUNT, i as u8);
        d.write_reg(REG_STATUS, CMD_IDENTIFY);
        d.write_reg(REG_STATUS, i as u8);
    }
    assert_eq!(d.stats().sectors_read, 0);
    assert!(d.stats().ignored_commands >= 99_999);
}

#[test]
fn a_reset_flood_leaves_a_clean_device() {
    let mut d = disk(4);
    for _ in 0..10_000 {
        cmd28(&mut d, CMD_READ, 0, 2);
        d.write_reg(REG_ALT_STATUS, CTL_SRST);
        d.write_reg(REG_ALT_STATUS, 0);
    }
    assert_eq!(st(&mut d), ST_DRDY | ST_DSC);
    assert_eq!(d.stats().resets, 10_000);
}

// ---- seeded random port access ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const PORTS: [u16; 12] = [
    REG_DATA,
    REG_ERROR,
    REG_COUNT,
    REG_LBA_LOW,
    REG_LBA_MID,
    REG_LBA_HIGH,
    REG_DRIVE,
    REG_STATUS,
    REG_ALT_STATUS,
    0x1F8,
    0x3F7,
    0x170,
];
const COMMANDS: [u8; 9] = [
    CMD_IDENTIFY,
    CMD_READ,
    CMD_READ_EXT,
    CMD_WRITE,
    CMD_WRITE_EXT,
    CMD_SET_FEATURES,
    0x00,
    0xFF,
    0x91,
];

fn drive_randomly<B: BlockBackend>(d: &mut AtaDisk<B>, seed: u64, steps: u32) {
    let mut r = Rng(seed);
    for _ in 0..steps {
        let x = r.next();
        let port = PORTS[(x % PORTS.len() as u64) as usize];
        let size = [1u8, 2, 4][((x >> 8) % 3) as usize];
        let mut v = (x >> 16) as u32;
        if port == REG_STATUS && x >> 60 < 12 {
            v = u32::from(COMMANDS[((x >> 40) % COMMANDS.len() as u64) as usize]);
        }
        if port == REG_DRIVE && x >> 60 < 12 {
            v = 0xE0 | (v & 0x0F);
        }
        if port == REG_ALT_STATUS && x >> 60 < 13 {
            v &= !u32::from(CTL_SRST); // SRST only now and then
        }
        let before = d.stats();
        if (x >> 62) & 1 == 0 {
            let got = d.port_read(port, size);
            if port == REG_STATUS || port == REG_ALT_STATUS {
                let s = got as u8;
                assert!(s & ST_BSY == 0 || s == ST_BSY, "BSY comes alone: {s:#x}");
                assert_eq!(got >> 8, 0);
            }
        } else {
            d.port_write(port, size, v);
        }
        let after = d.stats();
        // bounded work: a port access fetches at most two sectors (a dword access finishing one and starting
        // the next), and a command at most one
        assert!(after.sectors_read - before.sectors_read <= 2);
        assert!(after.sectors_written - before.sectors_written <= 2);
        // DRQ in the status register exactly when a transfer is active (and no reset or device 1 hides it)
        if d.read_reg(REG_ALT_STATUS) & ST_DRQ != 0 {
            assert!(d.transfer_active());
        }
    }
    let s = d.stats();
    // sectors fetched or committed only through accepted commands and 256-word steps
    assert!(s.sectors_read <= s.commands + s.data_words / WORDS as u64 + 1);
    assert!(s.sectors_written <= s.data_words / WORDS as u64 + 1);
}

#[test]
fn random_port_access_never_panics_and_stays_consistent() {
    for seed in 1..=20u64 {
        let mut d = disk(32);
        drive_randomly(&mut d, seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, 50_000);
        assert_eq!(d.backend().as_bytes().len(), 32 * SECTOR);
    }
}

#[test]
fn random_port_access_never_changes_a_read_only_disk() {
    for seed in 1..=10u64 {
        let mut d = ro_disk(32);
        drive_randomly(&mut d, seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) | 1, 50_000);
        assert_eq!(d.backend().as_bytes(), &pattern(32)[..]);
        assert_eq!(d.stats().sectors_written, 0);
    }
}

#[test]
fn random_port_access_on_an_empty_disk() {
    let mut d = AtaDisk::new(MemBackend::new(0));
    drive_randomly(&mut d, 0xDEAD_BEEF, 50_000);
    assert_eq!(d.stats().sectors_read + d.stats().sectors_written, 0);
}
