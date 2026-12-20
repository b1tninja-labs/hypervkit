//! The ATA PIO disk driven the way a Linux libata-style (and a 2.x-era legacy IDE) probe drives a primary channel:
//! device check, soft reset, signature classification, IDENTIFY validation, a polled and an interrupt-driven read
//! and write, and the error paths. Public API only, in-memory backends.
//!
//! **Every expectation here is unconfirmed.** The ATA specification is not in the `primarysource` catalogue and the
//! Linux source under `D:\reference\linuxsrc` holds no `drivers/ata` file (see
//! `docs/ata-libata-crosscheck-2026-12-20.md`), so the sequences below come from the author's memory of how a
//! libata driver behaves. A test whose name starts with `deviation_` pins what the model does today where it is
//! believed to differ from what such a driver (or the specification) would have; it is a record, not an approval.
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::missing_panics_doc
)]

use hvworker_virtio::ata::{
    AtaDisk, CMD_IDENTIFY, CMD_INIT_PARAMS, CMD_READ, CMD_READ_EXT, CMD_SET_FEATURES,
    CMD_SET_MULTIPLE, CMD_WRITE, CTL_HOB, CTL_NIEN, CTL_SRST, ER_ABRT, ER_IDNF, REG_ALT_STATUS,
    REG_COUNT, REG_DATA, REG_DRIVE, REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS,
    ST_BSY, ST_DRDY, ST_DRQ, ST_DSC, ST_ERR,
};
use hvworker_virtio::{BlkError, BlockBackend, MemBackend};

const SECTOR: usize = 512;
const IDLE: u8 = ST_DRDY | ST_DSC;

fn pattern(sectors: usize) -> Vec<u8> {
    (0..sectors * SECTOR)
        .map(|i| ((i / SECTOR) as u8).wrapping_mul(37) ^ (i as u8))
        .collect()
}

fn disk(sectors: usize) -> AtaDisk<MemBackend> {
    AtaDisk::new(MemBackend::from_bytes(pattern(sectors)))
}

/// A disk of `len` sectors with no storage: a read of sector `n` returns bytes all equal to `n as u8`.
struct Virtual(u64);
impl BlockBackend for Virtual {
    fn len_sectors(&self) -> u64 {
        self.0
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        buf.fill(sector as u8);
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlkError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
}

/// Read the status register (which acknowledges the interrupt).
fn status<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.read_reg(REG_STATUS)
}

/// Read the alternate status register (which does not).
fn alt<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.read_reg(REG_ALT_STATUS)
}

/// The libata soft reset: set `SRST` (with `nIEN` as a driver keeps it), release it, return the status read after.
fn soft_reset<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.write_reg(REG_ALT_STATUS, CTL_NIEN | CTL_SRST);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    alt(d)
}

fn select<B: BlockBackend>(d: &mut AtaDisk<B>, dev: u8) {
    d.write_reg(REG_DRIVE, 0xA0 | (dev << 4));
}

/// The task-file signature a driver classifies a device by: (count, lba low, lba mid, lba high).
fn signature<B: BlockBackend>(d: &mut AtaDisk<B>) -> (u8, u8, u8, u8) {
    (
        d.read_reg(REG_COUNT),
        d.read_reg(REG_LBA_LOW),
        d.read_reg(REG_LBA_MID),
        d.read_reg(REG_LBA_HIGH),
    )
}

/// A libata-style classification from the mid and high registers: ATA, ATAPI or unknown.
fn classify(mid: u8, high: u8) -> &'static str {
    match (mid, high) {
        (0x00, 0x00) => "ata",
        (0x14, 0xEB) => "atapi",
        _ => "unknown",
    }
}

fn lba_cmd<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, lba: u32, count: u8) {
    d.write_reg(REG_COUNT, count);
    d.write_reg(REG_LBA_LOW, lba as u8);
    d.write_reg(REG_LBA_MID, (lba >> 8) as u8);
    d.write_reg(REG_LBA_HIGH, (lba >> 16) as u8);
    d.write_reg(REG_DRIVE, 0xE0 | ((lba >> 24) as u8 & 0x0F));
    d.write_reg(REG_STATUS, cmd);
}

/// The 48-bit sequence a driver uses: the high-order bytes first, then the low-order bytes, then the command.
fn lba48_cmd<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, lba: u64, count: u16) {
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

/// One sector through the data port with word accesses, as `insw` does.
fn read_sector_words<B: BlockBackend>(d: &mut AtaDisk<B>) -> Vec<u8> {
    (0..SECTOR / 2)
        .flat_map(|_| (d.port_read(REG_DATA, 2) as u16).to_le_bytes())
        .collect()
}

fn write_sector_words<B: BlockBackend>(d: &mut AtaDisk<B>, fill: u8) {
    for _ in 0..SECTOR / 2 {
        d.port_write(REG_DATA, 2, u32::from(u16::from_le_bytes([fill, fill])));
    }
}

fn identify_words<B: BlockBackend>(d: &mut AtaDisk<B>) -> (Vec<u16>, Vec<u8>) {
    select(d, 0);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert_eq!(alt(d) & (ST_BSY | ST_DRQ), ST_DRQ);
    let bytes = read_sector_words(d);
    let w = bytes
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    (w, bytes)
}

/// An ATA string (two characters per word, first in the high byte) with the trailing blanks trimmed.
fn ata_string(w: &[u16]) -> String {
    let s: String = w
        .iter()
        .flat_map(|x| [(x >> 8) as u8 as char, *x as u8 as char])
        .collect();
    s.trim_end().to_string()
}

// ---- device check and reset ------------------------------------------------------------------------------

#[test]
fn device_check_writes_and_reads_back_the_count_and_lba_low_registers() {
    // The pattern of a libata device check: 0x55 and 0xAA, then the pair swapped, on the selected device.
    let mut d = disk(64);
    select(&mut d, 0);
    d.write_reg(REG_COUNT, 0x55);
    d.write_reg(REG_LBA_LOW, 0xAA);
    d.write_reg(REG_COUNT, 0xAA);
    d.write_reg(REG_LBA_LOW, 0x55);
    d.write_reg(REG_COUNT, 0x55);
    d.write_reg(REG_LBA_LOW, 0xAA);
    assert_eq!(d.read_reg(REG_COUNT), 0x55);
    assert_eq!(d.read_reg(REG_LBA_LOW), 0xAA);
}

#[test]
fn device_check_finds_nothing_on_device_1() {
    let mut d = disk(64);
    select(&mut d, 1);
    d.write_reg(REG_COUNT, 0x55);
    d.write_reg(REG_LBA_LOW, 0xAA);
    assert_eq!(d.read_reg(REG_COUNT), 0);
    assert_eq!(d.read_reg(REG_LBA_LOW), 0);
    assert_eq!(status(&mut d), 0, "an absent device reads status 0");
    assert_eq!(alt(&mut d), 0);
}

#[test]
fn deviation_task_file_writes_aimed_at_device_1_land_in_device_0() {
    // The module documents that device 0's state is kept while device 1 is selected, but only reads are gated:
    // a write with device 1 selected changes the registers device 0 reads back after the select flips.
    let mut d = disk(64);
    soft_reset(&mut d);
    select(&mut d, 1);
    d.write_reg(REG_COUNT, 0x55);
    d.write_reg(REG_LBA_LOW, 0xAA);
    select(&mut d, 0);
    assert_eq!(signature(&mut d), (0x55, 0xAA, 0, 0));
}

#[test]
fn soft_reset_sequence_shows_busy_while_held_then_a_ready_ata_signature() {
    let mut d = disk(64);
    select(&mut d, 0);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN | CTL_SRST);
    assert_eq!(
        status(&mut d),
        ST_BSY,
        "BSY and nothing else while SRST is held"
    );
    assert_eq!(alt(&mut d), ST_BSY);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    assert_eq!(
        alt(&mut d) & ST_BSY,
        0,
        "no waiting is needed after release"
    );
    assert_eq!(alt(&mut d), IDLE);
    let (count, low, mid, high) = signature(&mut d);
    assert_eq!((count, low), (1, 1));
    assert_eq!(classify(mid, high), "ata");
    assert_eq!(d.read_reg(REG_ERROR), 0x01, "diagnostic passed");
    assert_eq!(d.read_reg(REG_DRIVE), 0xA0);
    assert!(!d.irq_pending(), "nIEN is kept across the reset");
    assert_eq!(d.stats().resets, 1);
}

#[test]
fn soft_reset_with_interrupts_enabled_raises_no_interrupt() {
    let mut d = disk(64);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(!d.irq_pending());
}

#[test]
fn soft_reset_abandons_a_transfer_and_forgets_multiple_mode_and_geometry() {
    let mut d = disk(300);
    d.write_reg(REG_COUNT, 8);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
    status(&mut d);
    assert_eq!(d.multiple_sectors(), 8);
    lba_cmd(&mut d, CMD_READ, 0, 2);
    assert_eq!(alt(&mut d) & ST_DRQ, ST_DRQ);
    assert_eq!(soft_reset(&mut d), IDLE);
    assert_eq!(d.multiple_sectors(), 0);
    assert!(!d.transfer_active());
    assert_eq!(signature(&mut d), (1, 1, 0, 0));
}

#[test]
fn classification_of_device_1_after_reset_is_unknown_and_device_0_resumes() {
    let mut d = disk(64);
    soft_reset(&mut d);
    select(&mut d, 1);
    let (_, _, mid, high) = signature(&mut d);
    assert_eq!(
        classify(mid, high),
        "ata",
        "all zero registers read as the ATA mid/high pair"
    );
    assert_eq!(status(&mut d), 0, "...but the status says nothing is there");
    select(&mut d, 0);
    assert_eq!(status(&mut d), IDLE);
}

#[test]
fn the_features_port_and_the_error_port_are_two_registers() {
    let mut d = disk(64);
    soft_reset(&mut d);
    d.write_reg(REG_ERROR, 0x55);
    assert_eq!(
        d.read_reg(REG_ERROR),
        0x01,
        "a read of 0x1F1 is the error register"
    );
}

#[test]
fn the_drive_register_always_reads_the_two_obsolete_bits_set() {
    let mut d = disk(64);
    d.write_reg(REG_DRIVE, 0x40);
    assert_eq!(d.read_reg(REG_DRIVE), 0xE0);
}

// ---- IDENTIFY ---------------------------------------------------------------------------------------------

#[test]
fn identify_word_zero_and_strings_classify_an_ata_disk() {
    let mut d = disk(300);
    soft_reset(&mut d);
    let (w, bytes) = identify_words(&mut d);
    assert_eq!(bytes.len(), SECTOR);
    assert_eq!(w[0] & 0x8000, 0, "bit 15 clear: not ATAPI, an ATA device");
    assert_eq!(ata_string(&w[10..20]), "HVWORKER0001");
    assert_eq!(ata_string(&w[23..27]), "0.1");
    assert_eq!(ata_string(&w[27..47]), "hvworker ATA disk");
    assert_eq!(
        status(&mut d),
        IDLE,
        "the data is consumed and the command is complete"
    );
}

#[test]
fn identify_capability_words_have_the_valid_markers_a_driver_tests() {
    let mut d = disk(300);
    let (w, _) = identify_words(&mut d);
    // Capabilities: LBA yes, DMA no (a driver then uses PIO).
    assert_eq!(w[49] & 0x0200, 0x0200);
    assert_eq!(w[49] & 0x0100, 0);
    // Words 54 to 58 valid and consistent with words 1, 3 and 6 at power on.
    assert_eq!(w[53] & 1, 1);
    assert_eq!((w[54], w[55], w[56]), (w[1], w[3], w[6]));
    let chs = u32::from(w[57]) | u32::from(w[58]) << 16;
    assert_eq!(chs, u32::from(w[54]) * u32::from(w[55]) * u32::from(w[56]));
    // Maximum multiple count: bit 15 and a low byte of 16; no current setting yet.
    assert_eq!(w[47] & 0xFF00, 0x8000);
    assert_eq!(w[47] & 0xFF, 16);
    assert_eq!(w[59] & 0x0100, 0);
    // LBA28 capacity.
    assert_eq!(u32::from(w[60]) | u32::from(w[61]) << 16, 300);
    // Major version: the highest set bit of word 80 is 6.
    assert_eq!(15 - w[80].leading_zeros() as u16, 6);
    // 48-bit: word 83 has bit 15 clear, bit 14 set, bit 10 set; word 86 bit 10 (enabled); words 100 to 103.
    assert_eq!(w[83] >> 14, 1);
    assert_eq!(w[83] & 0x0400, 0x0400);
    assert_eq!(w[86] & 0x0400, 0x0400);
    assert_eq!(u64::from(w[100]) | u64::from(w[101]) << 16, 300);
    assert_eq!((w[102], w[103]), (0, 0));
}

#[test]
fn identify_after_set_multiple_reports_the_current_count_with_its_valid_bit() {
    let mut d = disk(300);
    d.write_reg(REG_COUNT, 4);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
    assert!(d.irq_pending());
    assert_eq!(status(&mut d), IDLE);
    let (w, _) = identify_words(&mut d);
    assert_eq!(w[59], 0x0104);
}

#[test]
fn identify_through_dword_accesses_as_an_insl_driver_does() {
    let mut d = disk(300);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    let mut bytes = Vec::new();
    for _ in 0..SECTOR / 4 {
        bytes.extend_from_slice(&d.port_read(REG_DATA, 4).to_le_bytes());
    }
    assert_eq!(status(&mut d), IDLE);
    let mut e = disk(300);
    let (_, via_words) = identify_words(&mut e);
    assert_eq!(bytes, via_words);
}

#[test]
fn identify_raises_one_interrupt_before_the_data_and_none_after() {
    let mut d = disk(300);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert!(d.irq_pending());
    assert_eq!(status(&mut d), IDLE | ST_DRQ);
    assert!(!d.irq_pending(), "the status read acknowledged it");
    read_sector_words(&mut d);
    assert!(!d.irq_pending());
    assert_eq!(status(&mut d), IDLE);
}

#[test]
fn identify_packet_aborts_on_an_ata_disk_with_the_signature_intact() {
    let mut d = disk(64);
    soft_reset(&mut d);
    d.write_reg(REG_STATUS, 0xA1);
    assert_eq!(status(&mut d), IDLE | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
    let (_, _, mid, high) = signature(&mut d);
    assert_eq!(classify(mid, high), "ata");
}

#[test]
fn deviation_identify_has_no_integrity_word() {
    // A driver verifies the checksum only when the low byte of word 255 is 0xA5; the model sets neither the
    // signature nor a checksum, so a checker that requires one would reject it, and one that skips passes.
    let mut d = disk(300);
    let (w, bytes) = identify_words(&mut d);
    assert_eq!(w[255], 0);
    assert_ne!(w[255] & 0xFF, 0xA5);
    let sum = bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    assert_ne!(
        sum, 0,
        "the byte sum is not zero: the word is not a checksum"
    );
}

#[test]
fn deviation_identify_reports_no_pio_mode_or_dma_words_and_no_optional_feature_sets() {
    let mut d = disk(300);
    let (w, _) = identify_words(&mut d);
    // Words 64 to 70 are declared invalid by word 53 bit 1, word 51 (PIO timing) is zero, word 63 (multiword
    // DMA), 88 (Ultra DMA) and 93 (cable) are zero.
    assert_eq!(w[53] & 0x0002, 0);
    for i in [51, 63, 64, 65, 66, 67, 68, 88, 93] {
        assert_eq!(w[i], 0, "word {i}");
    }
    // No write cache, no FLUSH CACHE, no security, no SMART, no SET MAX: words 82, 84, 85, 87 are zero and word
    // 83 bit 12 (FLUSH CACHE) and bit 13 (FLUSH CACHE EXT) are clear.
    for i in [82, 84, 85, 87] {
        assert_eq!(w[i], 0, "word {i}");
    }
    assert_eq!(w[83] & 0x3000, 0);
    assert_eq!(w[80], 0x0070);
}

// ---- commands the legacy probes issue ---------------------------------------------------------------------

#[test]
fn old_style_probe_sequence_selects_checks_sets_geometry_and_identifies() {
    // Poke at the ports as a 2.x-era IDE driver does before IDENTIFY: select, read status, write and read back the
    // task file, disable the interrupt, INITIALIZE DEVICE PARAMETERS, SET MULTIPLE MODE, then IDENTIFY.
    let mut d = disk(20_000);
    d.port_write(REG_DRIVE, 1, 0xA0);
    assert_eq!(d.port_read(REG_STATUS, 1) as u8, IDLE);
    d.port_write(REG_COUNT, 1, 0x55);
    d.port_write(REG_LBA_LOW, 1, 0xAA);
    assert_eq!(d.port_read(REG_COUNT, 1), 0x55);
    d.port_write(REG_ALT_STATUS, 1, u32::from(CTL_NIEN));
    d.port_write(REG_COUNT, 1, 63);
    d.port_write(REG_DRIVE, 1, 0xA0 | 15);
    d.port_write(REG_STATUS, 1, u32::from(CMD_INIT_PARAMS));
    assert_eq!(d.port_read(REG_STATUS, 1) as u8, IDLE);
    assert!(!d.irq_pending(), "nIEN masks the line");
    d.port_write(REG_COUNT, 1, 16);
    d.port_write(REG_STATUS, 1, u32::from(CMD_SET_MULTIPLE));
    assert_eq!(d.port_read(REG_STATUS, 1) as u8, IDLE);
    let (w, _) = identify_words(&mut d);
    assert_eq!((w[54], w[55], w[56]), (20_000 / (16 * 63), 16, 63));
    assert_eq!(w[59], 0x0110);
    assert_eq!(w[1], 16_383, "the default words 1, 3, 6 are not touched");
}

#[test]
fn set_features_with_any_subcommand_completes_with_an_interrupt() {
    let mut d = disk(64);
    for sub in [0x02u8, 0x03, 0x82, 0x66, 0xAA] {
        d.write_reg(REG_ERROR, sub);
        d.write_reg(REG_COUNT, 0x0C);
        d.write_reg(REG_STATUS, CMD_SET_FEATURES);
        assert!(d.irq_pending(), "subcommand {sub:#x}");
        assert_eq!(status(&mut d), IDLE);
    }
}

#[test]
fn deviation_commands_a_probe_may_send_abort_with_status_51_and_error_04() {
    // RECALIBRATE (0x10), EXECUTE DEVICE DIAGNOSTIC (0x90), FLUSH CACHE (0xE7), FLUSH CACHE EXT (0xEA), READ
    // NATIVE MAX (0xF8), READ VERIFY (0x40), SEEK (0x70), IDLE IMMEDIATE (0xE1), CHECK POWER MODE (0xE5), NOP
    // (0x00), DEVICE RESET (0x08), STANDBY IMMEDIATE (0xE0), READ DMA (0xC8): none is implemented. Whether each
    // aborts on a real ATA disk is unconfirmed; several are mandatory or in common use.
    for cmd in [
        0x10u8, 0x90, 0xE7, 0xEA, 0xF8, 0x40, 0x70, 0xE1, 0xE5, 0x00, 0x08, 0xE0, 0xC8,
    ] {
        let mut d = disk(64);
        d.write_reg(REG_STATUS, cmd);
        assert_eq!(status(&mut d), IDLE | ST_ERR, "command {cmd:#x}");
        assert_eq!(d.read_reg(REG_ERROR), ER_ABRT, "command {cmd:#x}");
        assert_eq!(d.stats().errors, 1);
    }
}

#[test]
fn deviation_execute_device_diagnostic_does_not_report_its_result() {
    // The command normally ends with error 0x01 and the signature; here it aborts with error 0x04.
    let mut d = disk(64);
    soft_reset(&mut d);
    d.write_reg(REG_ALT_STATUS, 0);
    d.write_reg(REG_STATUS, 0x90);
    assert!(d.irq_pending(), "it does interrupt");
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
}

// ---- reads: polling and interrupt semantics ----------------------------------------------------------------

#[test]
fn polled_read_sees_drq_at_once_and_never_busy() {
    let mut d = disk(64);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    lba_cmd(&mut d, CMD_READ, 5, 1);
    let first = alt(&mut d);
    assert_eq!(first, IDLE | ST_DRQ);
    assert_eq!(first & ST_BSY, 0);
    assert!(
        !d.irq_pending(),
        "nIEN masks the line while the event is latched"
    );
    let data = read_sector_words(&mut d);
    assert_eq!(data, pattern(64)[5 * SECTOR..6 * SECTOR]);
    assert_eq!(alt(&mut d), IDLE);
}

#[test]
fn deviation_busy_is_never_visible_after_a_command() {
    // A real device raises BSY within 400 ns of the command; a driver waits that long before it trusts the
    // status. The model has no time: the status after the command is the final one.
    for cmd in [CMD_READ, CMD_WRITE, CMD_IDENTIFY, CMD_SET_FEATURES] {
        let mut x = disk(64);
        lba_cmd(&mut x, cmd, 0, 1);
        assert_eq!(alt(&mut x) & ST_BSY, 0, "command {cmd:#x}");
    }
}

#[test]
fn interrupt_driven_read_of_three_sectors_has_one_interrupt_per_sector_and_none_after_the_last() {
    let mut d = disk(64);
    lba_cmd(&mut d, CMD_READ, 8, 3);
    for n in 0..3usize {
        assert!(d.irq_pending(), "sector {n} ready");
        assert_eq!(alt(&mut d), IDLE | ST_DRQ);
        assert!(d.irq_pending(), "the alternate status does not acknowledge");
        assert_eq!(status(&mut d), IDLE | ST_DRQ);
        assert!(!d.irq_pending(), "the status read acknowledges");
        let data = read_sector_words(&mut d);
        assert_eq!(
            data,
            pattern(64)[(8 + n) * SECTOR..(9 + n) * SECTOR],
            "sector {n}"
        );
    }
    assert!(
        !d.irq_pending(),
        "no interrupt after the last sector is taken"
    );
    assert_eq!(status(&mut d), IDLE);
}

#[test]
fn deviation_the_next_sector_interrupt_is_raised_before_the_driver_reads_status() {
    // The model fetches the next sector when the last word of the previous one is read, so the line asserts at
    // once, whether or not the driver has read the status of the sector it just finished.
    let mut d = disk(64);
    lba_cmd(&mut d, CMD_READ, 0, 2);
    status(&mut d);
    read_sector_words(&mut d);
    assert!(d.irq_pending());
}

#[test]
fn an_interrupt_latched_under_nien_is_asserted_when_nien_clears() {
    // Unconfirmed: whether a real device asserts INTRQ for an event that happened while nIEN was set.
    let mut d = disk(64);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    lba_cmd(&mut d, CMD_READ, 0, 1);
    assert!(!d.irq_pending());
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(d.irq_pending());
    status(&mut d);
    assert!(!d.irq_pending());
}

#[test]
fn the_status_read_acknowledges_even_with_nien_set() {
    let mut d = disk(64);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    lba_cmd(&mut d, CMD_READ, 0, 1);
    status(&mut d);
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(!d.irq_pending());
}

#[test]
fn reading_the_data_port_when_idle_returns_zero_and_leaves_the_status_alone() {
    let mut d = disk(64);
    assert_eq!(d.port_read(REG_DATA, 2), 0);
    assert_eq!(alt(&mut d), IDLE);
    assert_eq!(d.stats().stray_data, 1);
}

// ---- writes ---------------------------------------------------------------------------------------------------

#[test]
fn polled_write_of_two_sectors_interrupts_after_each_sector_not_after_the_command() {
    let mut d = disk(64);
    lba_cmd(&mut d, CMD_WRITE, 10, 2);
    assert_eq!(alt(&mut d), IDLE | ST_DRQ);
    assert!(!d.irq_pending(), "no interrupt for the first data request");
    write_sector_words(&mut d, 0x11);
    assert!(d.irq_pending());
    assert_eq!(
        status(&mut d),
        IDLE | ST_DRQ,
        "DRQ again for the second sector"
    );
    write_sector_words(&mut d, 0x22);
    assert!(d.irq_pending());
    assert_eq!(status(&mut d), IDLE);
    assert!(!d.transfer_active());
    let img = pattern(64);
    let mut got = [0u8; SECTOR];
    d.backend_mut().read(10, &mut got).unwrap();
    assert!(got.iter().all(|b| *b == 0x11));
    d.backend_mut().read(11, &mut got).unwrap();
    assert!(got.iter().all(|b| *b == 0x22));
    d.backend_mut().read(12, &mut got).unwrap();
    assert_eq!(got[..], img[12 * SECTOR..13 * SECTOR]);
}

// ---- errors ---------------------------------------------------------------------------------------------------

#[test]
fn read_past_the_end_ends_with_idnf_and_the_next_command_clears_it() {
    let mut d = disk(16);
    lba_cmd(&mut d, CMD_READ, 16, 1);
    assert!(d.irq_pending());
    assert_eq!(status(&mut d), IDLE | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    assert_eq!(alt(&mut d) & ST_DRQ, 0);
    lba_cmd(&mut d, CMD_READ, 0, 1);
    assert_eq!(status(&mut d), IDLE | ST_DRQ);
    assert_eq!(d.read_reg(REG_ERROR), 0);
    read_sector_words(&mut d);
}

#[test]
fn a_command_written_while_data_is_pending_is_ignored_and_the_transfer_continues() {
    let mut d = disk(64);
    lba_cmd(&mut d, CMD_READ, 3, 1);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert_eq!(d.stats().ignored_commands, 1);
    assert_eq!(
        read_sector_words(&mut d),
        pattern(64)[3 * SECTOR..4 * SECTOR]
    );
}

// ---- 28 and 48-bit register layout ------------------------------------------------------------------------

#[test]
fn lba28_uses_the_low_nibble_of_the_drive_register_for_bits_24_to_27() {
    let mut d = AtaDisk::new(Virtual(1 << 28));
    lba_cmd(&mut d, CMD_READ, 0x0A12_3456, 1);
    assert_eq!(status(&mut d), IDLE | ST_DRQ);
    assert!(read_sector_words(&mut d).iter().all(|b| *b == 0x56));
}

#[test]
fn lba48_written_high_bytes_first_reaches_a_sector_above_four_billion() {
    let lba = 0x1_0000_0002u64;
    let mut d = AtaDisk::new(Virtual(1 << 33));
    lba48_cmd(&mut d, CMD_READ_EXT, lba, 1);
    assert_eq!(status(&mut d), IDLE | ST_DRQ);
    assert!(read_sector_words(&mut d).iter().all(|b| *b == 0x02));
    // The previous bytes are visible with HOB set, as a driver reads them back after a 48-bit command.
    d.write_reg(REG_ALT_STATUS, CTL_HOB);
    assert_eq!(d.read_reg(REG_LBA_LOW), (lba >> 24) as u8);
    assert_eq!(d.read_reg(REG_LBA_MID), (lba >> 32) as u8);
    assert_eq!(d.read_reg(REG_LBA_HIGH), (lba >> 40) as u8);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(d.read_reg(REG_LBA_LOW), lba as u8);
}

#[test]
fn identify_of_a_large_disk_caps_the_28_bit_capacity_and_fills_the_48_bit_words() {
    let sectors = 0x3_0000_0001u64;
    let mut d = AtaDisk::new(Virtual(sectors));
    let (w, _) = identify_words(&mut d);
    assert_eq!(u32::from(w[60]) | u32::from(w[61]) << 16, 0x0FFF_FFFF);
    let big = (0..4).fold(0u64, |a, i| a | u64::from(w[100 + i]) << (16 * i));
    assert_eq!(big, sectors);
}

#[test]
fn a_48_bit_command_with_chs_selected_aborts() {
    let mut d = disk(64);
    d.write_reg(REG_DRIVE, 0xA0);
    d.write_reg(REG_STATUS, CMD_READ_EXT);
    assert_eq!(status(&mut d), IDLE | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
}
