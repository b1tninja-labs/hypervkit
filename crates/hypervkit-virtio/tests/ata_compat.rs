//! The `AtaCompat` knob of the ATA model, the device-1 write gating and the IDENTIFY integrity word. Public API
//! only, in-memory backends. **Every command value and register result is unconfirmed (from memory):** the ATA
//! specification and the libata source were not available (`docs/ata-libata-crosscheck-2026-12-20.md`).
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use hypervkit_virtio::ata::{
    AtaCompat, AtaDisk, CMD_IDENTIFY, CTL_NIEN, CTL_SRST, ER_ABRT, ER_IDNF, REG_ALT_STATUS,
    REG_COUNT, REG_DATA, REG_DRIVE, REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS,
    ST_BSY, ST_DRDY, ST_DRQ, ST_DSC, ST_ERR,
};
use hypervkit_virtio::{BlkError, BlockBackend, MemBackend};

const IDLE: u8 = ST_DRDY | ST_DSC;
const SECTOR: usize = 512;

fn disk(compat: AtaCompat) -> AtaDisk<MemBackend> {
    AtaDisk::with_compat(MemBackend::new(64), compat)
}

fn reset(d: &mut AtaDisk<MemBackend>) {
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
}

/// Commands `Legacy` answers with no data, an interrupt and no `ERR`.
const LEGACY_OK: [u8; 10] = [0x10, 0x90, 0x70, 0x40, 0x41, 0xE7, 0xE3, 0xE1, 0xE2, 0xE0];
/// `CHECK POWER MODE`, also answered by `Legacy`.
const CHECK_POWER: u8 = 0xE5;
/// Commands both modes still abort (not in the task's list, or kept as an abort when unsure).
const ALWAYS_ABORT: [u8; 6] = [0x00, 0xEA, 0xF8, 0x08, 0xC8, 0x42];

#[test]
fn the_default_is_strict() {
    assert_eq!(AtaCompat::default(), AtaCompat::Strict);
    let d = AtaDisk::new(MemBackend::new(8));
    assert_eq!(d.compat(), AtaCompat::Strict);
    let d = AtaDisk::with_identity(MemBackend::new(8), "S", "M");
    assert_eq!(d.compat(), AtaCompat::Strict);
    assert_eq!(disk(AtaCompat::Legacy).compat(), AtaCompat::Legacy);
}

#[test]
fn command_table_for_both_modes() {
    let all = LEGACY_OK
        .iter()
        .copied()
        .chain([CHECK_POWER])
        .chain(ALWAYS_ABORT);
    for cmd in all {
        let legacy_answers = LEGACY_OK.contains(&cmd) || cmd == CHECK_POWER;
        // Strict: always the abort
        let mut d = disk(AtaCompat::Strict);
        d.write_reg(REG_STATUS, cmd);
        assert!(d.irq_pending(), "strict {cmd:#x}");
        assert_eq!(d.read_reg(REG_STATUS), IDLE | ST_ERR, "strict {cmd:#x}");
        assert_eq!(d.read_reg(REG_ERROR), ER_ABRT, "strict {cmd:#x}");
        assert_eq!(d.stats().errors, 1);
        // Legacy
        let mut d = disk(AtaCompat::Legacy);
        d.write_reg(REG_STATUS, cmd);
        assert!(d.irq_pending(), "legacy {cmd:#x}: every outcome interrupts");
        let st = d.read_reg(REG_STATUS);
        assert!(!d.irq_pending(), "the status read acknowledges {cmd:#x}");
        if legacy_answers {
            assert_eq!(st, IDLE, "legacy {cmd:#x}");
            let diag = u8::from(cmd == 0x90); // the diagnostic code, not an error
            assert_eq!(d.read_reg(REG_ERROR), diag, "legacy {cmd:#x}");
            assert_eq!(d.stats().errors, 0, "legacy {cmd:#x}");
            assert!(!d.transfer_active(), "no data for {cmd:#x}");
        } else {
            assert_eq!(st, IDLE | ST_ERR, "legacy {cmd:#x}");
            assert_eq!(d.read_reg(REG_ERROR), ER_ABRT, "legacy {cmd:#x}");
        }
    }
}

#[test]
fn a_legacy_answer_is_silent_under_nien_and_latched() {
    let mut d = disk(AtaCompat::Legacy);
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    d.write_reg(REG_STATUS, 0x10);
    assert!(!d.irq_pending());
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(d.irq_pending(), "latched while masked");
}

#[test]
fn check_power_mode_reports_active_in_the_count_register() {
    let mut d = disk(AtaCompat::Legacy);
    d.write_reg(REG_COUNT, 0x33);
    d.write_reg(REG_STATUS, CHECK_POWER);
    assert_eq!(d.read_reg(REG_COUNT), 0xFF);
}

#[test]
fn execute_device_diagnostic_reports_the_signature_and_error_01() {
    let mut d = disk(AtaCompat::Legacy);
    reset(&mut d);
    // dirty the task file, then diagnose
    d.write_reg(REG_COUNT, 0x77);
    d.write_reg(REG_LBA_LOW, 0x88);
    d.write_reg(REG_LBA_MID, 0x99);
    d.write_reg(REG_LBA_HIGH, 0xAA);
    d.write_reg(REG_STATUS, 0x90);
    assert_eq!(d.read_reg(REG_ERROR), 0x01);
    assert_eq!(d.read_reg(REG_COUNT), 1);
    assert_eq!(d.read_reg(REG_LBA_LOW), 1);
    assert_eq!(d.read_reg(REG_LBA_MID), 0);
    assert_eq!(d.read_reg(REG_LBA_HIGH), 0);
    assert_eq!(d.read_reg(REG_STATUS), IDLE, "ERR clear: 0x01 is a code");
    // the next command clears the error register again
    d.write_reg(REG_STATUS, 0x10);
    assert_eq!(d.read_reg(REG_ERROR), 0);
}

#[test]
fn read_verify_checks_the_range_and_moves_no_data() {
    let mut d = disk(AtaCompat::Legacy);
    for cmd in [0x40u8, 0x41] {
        d.write_reg(REG_COUNT, 4);
        d.write_reg(REG_LBA_LOW, 60);
        d.write_reg(REG_LBA_MID, 0);
        d.write_reg(REG_LBA_HIGH, 0);
        d.write_reg(REG_DRIVE, 0xE0);
        d.write_reg(REG_STATUS, cmd);
        assert_eq!(d.read_reg(REG_STATUS), IDLE, "in range {cmd:#x}");
        // one sector too far
        d.write_reg(REG_COUNT, 5);
        d.write_reg(REG_STATUS, cmd);
        assert_eq!(d.read_reg(REG_STATUS), IDLE | ST_ERR, "{cmd:#x}");
        assert_eq!(d.read_reg(REG_ERROR), ER_IDNF);
    }
    assert_eq!(d.stats().sectors_read, 0, "no sector was fetched");
    assert_eq!(d.stats().data_words, 0);
}

#[test]
fn flush_cache_flushes_the_backend() {
    let mut d = disk(AtaCompat::Legacy);
    d.write_reg(REG_STATUS, 0xE7);
    assert_eq!(d.backend().flushes(), 1);
    let mut s = disk(AtaCompat::Strict);
    s.write_reg(REG_STATUS, 0xE7);
    assert_eq!(s.backend().flushes(), 0);
}

struct FailingFlush;
impl BlockBackend for FailingFlush {
    fn len_sectors(&self) -> u64 {
        8
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> Result<(), BlkError> {
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlkError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Err(BlkError::OutOfRange)
    }
}

#[test]
fn a_backend_that_cannot_flush_aborts_the_flush() {
    let mut d = AtaDisk::with_compat(FailingFlush, AtaCompat::Legacy);
    d.write_reg(REG_STATUS, 0xE7);
    assert_eq!(d.read_reg(REG_STATUS), IDLE | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), ER_ABRT);
}

#[test]
fn the_core_commands_behave_the_same_in_both_modes() {
    for compat in [AtaCompat::Strict, AtaCompat::Legacy] {
        let mut d = disk(compat);
        d.write_reg(REG_STATUS, CMD_IDENTIFY);
        assert_eq!(d.read_reg(REG_ALT_STATUS) & (ST_BSY | ST_DRQ), ST_DRQ);
        d.write_reg(REG_COUNT, 0);
        for _ in 0..SECTOR / 2 {
            d.read_reg(REG_ALT_STATUS);
            let _ = d.port_read(REG_DATA, 2);
        }
        assert_eq!(d.read_reg(REG_STATUS), IDLE);
        // SET FEATURES still completes
        d.write_reg(REG_STATUS, 0xEF);
        assert_eq!(d.read_reg(REG_STATUS), IDLE);
    }
}

// ---- device 1 write gating --------------------------------------------------------------------------------

#[test]
fn device_1_task_file_writes_do_not_reach_device_0_in_either_mode() {
    for compat in [AtaCompat::Strict, AtaCompat::Legacy] {
        let mut d = disk(compat);
        reset(&mut d);
        d.write_reg(REG_DRIVE, 0xB0);
        for (reg, v) in [
            (REG_ERROR, 0x11),
            (REG_COUNT, 0x55),
            (REG_LBA_LOW, 0xAA),
            (REG_LBA_MID, 0x22),
            (REG_LBA_HIGH, 0x33),
        ] {
            d.write_reg(reg, v);
        }
        d.write_reg(REG_DRIVE, 0xA0);
        assert_eq!(d.read_reg(REG_COUNT), 1);
        assert_eq!(d.read_reg(REG_LBA_LOW), 1);
        assert_eq!(d.read_reg(REG_LBA_MID), 0);
        assert_eq!(d.read_reg(REG_LBA_HIGH), 0);
        // the shadow (previous value) was not touched either: HOB reads the reset values
        d.write_reg(REG_ALT_STATUS, 0x80);
        assert_eq!(d.read_reg(REG_COUNT), 0);
        assert_eq!(d.read_reg(REG_LBA_LOW), 0);
    }
}

#[test]
fn a_write_to_device_0_still_lands_and_the_drive_register_is_never_gated() {
    let mut d = disk(AtaCompat::Strict);
    d.write_reg(REG_COUNT, 0x42);
    d.write_reg(REG_DRIVE, 0xB0);
    d.write_reg(REG_COUNT, 0x99); // dropped
    d.write_reg(REG_DRIVE, 0xA0); // reaches the register
    assert_eq!(d.read_reg(REG_DRIVE), 0xA0);
    assert_eq!(d.read_reg(REG_COUNT), 0x42);
}

// ---- IDENTIFY integrity word ------------------------------------------------------------------------------

fn identify_bytes(d: &mut AtaDisk<MemBackend>) -> Vec<u8> {
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    (0..SECTOR / 2)
        .flat_map(|_| (d.port_read(REG_DATA, 2) as u16).to_le_bytes())
        .collect()
}

#[test]
fn identify_word_255_is_a_valid_integrity_word_in_both_modes_and_for_any_state() {
    for compat in [AtaCompat::Strict, AtaCompat::Legacy] {
        let mut d = disk(compat);
        let b = identify_bytes(&mut d);
        assert_eq!(b[510], 0xA5);
        assert_eq!(b.iter().fold(0u8, |a, x| a.wrapping_add(*x)), 0);
        // change what IDENTIFY reports (multiple mode, geometry): the sum is recomputed
        d.write_reg(REG_COUNT, 8);
        d.write_reg(REG_STATUS, 0xC6);
        d.write_reg(REG_COUNT, 5);
        d.write_reg(REG_DRIVE, 0xA3);
        d.write_reg(REG_STATUS, 0x91);
        let b = identify_bytes(&mut d);
        assert_eq!(b[510], 0xA5);
        assert_eq!(b.iter().fold(0u8, |a, x| a.wrapping_add(*x)), 0);
        assert_ne!(b[511], 0, "the checksum byte is not just zero");
    }
}
