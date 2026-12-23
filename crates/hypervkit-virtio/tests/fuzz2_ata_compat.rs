//! Seeded, deterministic, dependency-free differential fuzz of `AtaCompat::Legacy` against `AtaCompat::Strict`
//! (`hypervkit_virtio::ata::AtaDisk`), through the public port interface.
//!
//! Two disks over equal backends receive the same port accesses (task-file writes in random order and with random
//! values, commands, data words, garbage, register and status reads). Every value either disk returns is recorded
//! and compared. The oracle is the module note: `Legacy` differs from `Strict` only in the eleven commands
//! 0x10, 0x90, 0x70, 0x40, 0x41, 0xE7, 0xE3, 0xE1, 0xE2, 0xE0 and 0xE5, which `Strict` aborts.
//!
//! * For every other command (accepted by both, or aborted by both) every register and data word read from the
//!   two disks is equal, the backends are equal after it, and so are the counters, the interrupt line, the
//!   geometry and the multiple-mode size.
//! * For one of the eleven, `Strict` ends with `ERR` and `ABRT` (device 0 selected) and `Legacy` ends without
//!   `ERR` or `DRQ`, with the interrupt raised, a backend that changed in no sector, and the effect the notes give:
//!   `0x90` restores the reset signature and error 0x01, `0xE5` leaves 0xFF in the count register, `0xE7` flushes
//!   the backend once more than `Strict` does and the verify pair fails exactly as a `Strict` read of the same
//!   task file fails (with the same error register). With device 1 selected both ignore the command alike.
//!
//! Over a writable and a read-only backend, in sessions of one to three commands after a reset.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use hypervkit_virtio::ata::{
    AtaCompat, AtaDisk, CMD_CHECK_POWER_MODE, CMD_DIAGNOSTIC, CMD_FLUSH_CACHE, CMD_IDENTIFY,
    CMD_IDLE, CMD_IDLE_IMMEDIATE, CMD_INIT_PARAMS, CMD_READ, CMD_READ_EXT, CMD_READ_MULTIPLE,
    CMD_READ_VERIFY, CMD_READ_VERIFY_NORETRY, CMD_RECALIBRATE, CMD_SEEK, CMD_SET_FEATURES,
    CMD_SET_MULTIPLE, CMD_STANDBY, CMD_STANDBY_IMMEDIATE, CMD_WRITE, CMD_WRITE_EXT,
    CMD_WRITE_MULTIPLE, CTL_NIEN, CTL_SRST, ER_ABRT, REG_ALT_STATUS, REG_COUNT, REG_DATA,
    REG_DRIVE, REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_BSY, ST_DRQ,
    ST_ERR,
};
use hypervkit_virtio::{BlockBackend, MemBackend, ReadOnlyMemBackend};

const SECTORS: u64 = 40;
const SECTOR: usize = 512;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

/// The eleven commands only `Legacy` answers.
const LEGACY_ONLY: [u8; 11] = [
    CMD_RECALIBRATE,
    CMD_DIAGNOSTIC,
    CMD_SEEK,
    CMD_READ_VERIFY,
    CMD_READ_VERIFY_NORETRY,
    CMD_FLUSH_CACHE,
    CMD_IDLE,
    CMD_IDLE_IMMEDIATE,
    CMD_STANDBY,
    CMD_STANDBY_IMMEDIATE,
    CMD_CHECK_POWER_MODE,
];

/// The bytes of either backend, for comparing them.
trait Bytes: BlockBackend + Clone {
    /// Whether `flushes` counts.
    const COUNTS: bool;
    fn bytes(&self) -> &[u8];
    fn flushes(&self) -> u64;
}
impl Bytes for MemBackend {
    const COUNTS: bool = true;
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }
    fn flushes(&self) -> u64 {
        MemBackend::flushes(self)
    }
}
impl Bytes for ReadOnlyMemBackend {
    const COUNTS: bool = false;
    fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }
    fn flushes(&self) -> u64 {
        0
    }
}

fn image() -> Vec<u8> {
    let mut v = vec![0u8; SECTORS as usize * SECTOR];
    for (i, b) in v.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31) ^ ((i >> 9) as u8) ^ 0x6c;
    }
    v
}

/// Three disks: `strict`, `legacy`, and a second `strict` used to learn what a read of a task file does.
struct Rig<B: Bytes> {
    strict: AtaDisk<B>,
    legacy: AtaDisk<B>,
    probe: AtaDisk<B>,
    /// Set after a command only `Legacy` answers: the three disks are no longer in step until the next reset.
    diverged: bool,
    /// Whether the interrupt is masked (`nIEN` written since the reset).
    nien: bool,
    /// The registers a reset leaves, read after it.
    sig: [u32; 6],
}

impl<B: Bytes> Rig<B> {
    fn read(&mut self, port: u16, size: u8) -> u32 {
        let a = self.strict.port_read(port, size);
        let b = self.legacy.port_read(port, size);
        let _ = self.probe.port_read(port, size);
        if !self.diverged {
            assert_eq!(
                a, b,
                "port {port:#x} size {size}: strict {a:#x} legacy {b:#x}"
            );
        }
        a
    }

    fn write(&mut self, port: u16, size: u8, v: u32) {
        self.strict.port_write(port, size, v);
        self.legacy.port_write(port, size, v);
        self.probe.port_write(port, size, v);
    }

    fn reset(&mut self) {
        self.write(REG_ALT_STATUS, 1, u32::from(CTL_SRST));
        self.write(REG_ALT_STATUS, 1, 0);
        self.diverged = false;
        self.nien = false;
        self.same_state("after reset");
    }

    /// Everything that is observable without a port access, and the backends.
    fn same_state(&self, what: &str) {
        assert_eq!(
            self.strict.backend().bytes(),
            self.legacy.backend().bytes(),
            "{what}: backends"
        );
        assert_eq!(
            self.strict.irq_pending(),
            self.legacy.irq_pending(),
            "{what}: irq"
        );
        assert_eq!(
            self.strict.geometry(),
            self.legacy.geometry(),
            "{what}: geometry"
        );
        assert_eq!(
            self.strict.multiple_sectors(),
            self.legacy.multiple_sectors(),
            "{what}"
        );
        assert_eq!(
            self.strict.transfer_active(),
            self.legacy.transfer_active(),
            "{what}: transfer"
        );
        assert_eq!(self.strict.stats(), self.legacy.stats(), "{what}: counters");
        assert_eq!(
            self.strict.backend().flushes(),
            self.legacy.backend().flushes(),
            "{what}: flushes"
        );
    }

    fn regs(&mut self) -> [u32; 6] {
        [
            REG_ERROR,
            REG_COUNT,
            REG_LBA_LOW,
            REG_LBA_MID,
            REG_LBA_HIGH,
            REG_DRIVE,
        ]
        .map(|p| u32::from(self.legacy.read_reg(p)))
    }
}

/// Programs a random task file; returns the drive/head value written (bit 4 selects the absent device 1).
fn program(rig: &mut Rig<impl Bytes>, rng: &mut Rng) -> u32 {
    // The task-file registers in random order, some of them twice (the previous-value halves of LBA48).
    let n = 4 + rng.below(8);
    for _ in 0..n {
        let port = rng.pick(&[REG_COUNT, REG_LBA_LOW, REG_LBA_MID, REG_LBA_HIGH, REG_ERROR]);
        let v = match rng.below(6) {
            0 => 0,
            1 => 1,
            2 => 0xff,
            3 => rng.below(SECTORS + 3) as u32,
            _ => rng.next() as u32 & 0xff,
        };
        rig.write(port, 1, v);
    }
    let drive = match rng.below(10) {
        0 => 0xb0 | (rng.next() as u32 & 0x0f),     // device 1
        1..=2 => 0xa0 | (rng.next() as u32 & 0x0f), // CHS
        _ => 0xe0 | (rng.next() as u32 & 0x0f),
    };
    rig.write(REG_DRIVE, 1, drive);
    if rng.below(12) == 0 {
        rig.write(REG_ALT_STATUS, 1, u32::from(CTL_NIEN));
        rig.nien = true;
    }
    if rng.below(15) == 0 {
        let p = rng.pick(&[0x1f8u16, 0x3f7, 0x170, REG_ERROR, REG_DATA]);
        rig.write(p, rng.pick(&[1u8, 2, 4]), rng.next() as u32);
    }
    drive
}

/// Drives the data port of every disk alike until DRQ drops, with a bound.
fn transfer(rig: &mut Rig<impl Bytes>, rng: &mut Rng, cmd: u8) -> usize {
    let writing = matches!(cmd, CMD_WRITE | CMD_WRITE_EXT | CMD_WRITE_MULTIPLE);
    let max_words = 256 * (1 + rng.below(3) as usize);
    let mut words = 0;
    let mut s = rig.read(REG_STATUS, 1) as u8;
    while s & ST_DRQ != 0 && s != ST_BSY && words < max_words {
        if writing {
            let w = rng.next() as u32 & 0xffff;
            rig.write(REG_DATA, 2, w);
        } else {
            let size = rng.pick(&[2u8, 2, 2, 4, 1]);
            rig.read(REG_DATA, size);
            if size == 4 {
                words += 1;
            }
        }
        words += 1;
        s = if words % 64 == 0 {
            rig.read(REG_STATUS, 1) as u8
        } else {
            rig.read(REG_ALT_STATUS, 1) as u8
        };
    }
    words
}

fn random_command(rng: &mut Rng) -> u8 {
    match rng.below(10) {
        0..=2 => rng.pick(&[CMD_READ, CMD_READ_EXT, CMD_WRITE, CMD_WRITE_EXT]),
        3 => rng.pick(&[CMD_READ_MULTIPLE, CMD_WRITE_MULTIPLE, CMD_SET_MULTIPLE]),
        4 => rng.pick(&[CMD_IDENTIFY, CMD_SET_FEATURES, CMD_INIT_PARAMS]),
        5..=7 => rng.pick(&LEGACY_ONLY),
        8 => rng.pick(&[0x00u8, 0x42, 0xea, 0xf8, 0xc8, 0xa1, 0xff, 0x08]),
        _ => rng.next() as u8,
    }
}

#[derive(Default)]
struct Tally {
    commands: u64,
    common: u64,
    legacy_only_ran: u64,
    legacy_only_dev1: u64,
    verify_ok: u64,
    verify_err: u64,
    both_err: u64,
    both_ok: u64,
}

fn run_command<B: Bytes>(rig: &mut Rig<B>, rng: &mut Rng, t: &mut Tally) -> bool {
    if rig.strict.transfer_active() && rng.below(2) == 0 {
        // A bounded driver walked away from the transfer; half of the time the next command meets it (and is
        // ignored by both disks alike), the rest of the time the driver resets first.
        rig.reset();
    }
    let active = rig.strict.transfer_active();
    let mut drive = program(rig, rng);
    let cmd = random_command(rng);
    if matches!(
        cmd,
        CMD_READ_VERIFY | CMD_READ_VERIFY_NORETRY | CMD_READ | CMD_WRITE
    ) && rng.below(2) == 0
    {
        // A clean, in-range LBA28 task file, so that verifies, reads and writes succeed as well as fail.
        rig.write(REG_COUNT, 1, 1 + rng.below(3) as u32);
        rig.write(REG_LBA_LOW, 1, rng.below(SECTORS - 2) as u32);
        rig.write(REG_LBA_MID, 1, 0);
        rig.write(REG_LBA_HIGH, 1, 0);
        drive = 0xe0;
        rig.write(REG_DRIVE, 1, drive);
    }
    // Nothing is observable across the three disks until the command; compare the registers anyway.
    let dev1 = drive & 0x10 != 0;
    let legacy_only = LEGACY_ONLY.contains(&cmd);
    let before_flushes = (
        rig.strict.backend().flushes(),
        rig.legacy.backend().flushes(),
    );
    let before_bytes = rig.legacy.backend().bytes().to_vec();
    let before_stats = (rig.strict.stats(), rig.legacy.stats());
    // The probe disk reads the same task file with a plain read to learn what a verify must answer.
    if matches!(cmd, CMD_READ_VERIFY | CMD_READ_VERIFY_NORETRY) && !dev1 {
        rig.probe.port_write(REG_STATUS, 1, u32::from(CMD_READ));
    }
    let sig = rig.sig;
    rig.strict.port_write(REG_STATUS, 1, u32::from(cmd));
    rig.legacy.port_write(REG_STATUS, 1, u32::from(cmd));
    t.commands += 1;
    if !legacy_only || dev1 || active {
        // Same behaviour: every access from here on returns equal values.
        t.common += 1;
        t.legacy_only_dev1 += u64::from(legacy_only);
        let s = rig.read(REG_STATUS, 1) as u8;
        if s & ST_ERR != 0 {
            t.both_err += 1;
        } else {
            t.both_ok += 1;
        }
        rig.read(REG_ERROR, 1);
        transfer_after(rig, rng, cmd);
        for p in [
            REG_COUNT,
            REG_LBA_LOW,
            REG_LBA_MID,
            REG_LBA_HIGH,
            REG_DRIVE,
            REG_ERROR,
        ] {
            rig.read(p, 1);
        }
        rig.same_state(&format!("command {cmd:#x}"));
        return true;
    }
    // A command only Legacy answers, device 0 selected.
    t.legacy_only_ran += 1;
    rig.diverged = true;
    let ss = rig.strict.read_reg(REG_STATUS);
    assert_eq!(ss & ST_ERR, ST_ERR, "strict aborts {cmd:#x}");
    assert_eq!(ss & (ST_DRQ | ST_BSY), 0);
    assert_eq!(
        rig.strict.read_reg(REG_ERROR),
        ER_ABRT,
        "strict {cmd:#x}: ABRT"
    );
    assert_eq!(rig.strict.stats().errors, before_stats.0.errors + 1);
    let irq = rig.legacy.irq_pending();
    assert!(
        irq != rig.nien,
        "legacy {cmd:#x} raises the interrupt unless nIEN masks it"
    );
    let ls = rig.legacy.read_reg(REG_STATUS);
    assert_eq!(ls & (ST_DRQ | ST_BSY), 0, "legacy {cmd:#x}: no data phase");
    assert!(!rig.legacy.transfer_active());
    assert_eq!(
        rig.legacy.backend().bytes(),
        &before_bytes[..],
        "{cmd:#x} changes no sector"
    );
    assert_eq!(rig.legacy.stats().commands, before_stats.1.commands + 1);
    assert_eq!(
        rig.legacy.stats().sectors_written,
        before_stats.1.sectors_written
    );
    let legacy_err = ls & ST_ERR != 0;
    let error = rig.legacy.read_reg(REG_ERROR);
    match cmd {
        CMD_READ_VERIFY | CMD_READ_VERIFY_NORETRY => {
            // A verify fails exactly when a read of the same task file would fail to start, with the same error.
            let ps = rig.probe.read_reg(REG_STATUS);
            let perr = rig.probe.read_reg(REG_ERROR);
            let probe_failed = ps & ST_ERR != 0;
            assert_eq!(
                legacy_err, probe_failed,
                "verify {cmd:#x} against a read: {ls:#x} {ps:#x}"
            );
            if legacy_err {
                assert_eq!(error, perr);
                t.verify_err += 1;
            } else {
                assert_eq!(ls & ST_ERR, 0);
                t.verify_ok += 1;
            }
            assert_eq!(rig.legacy.stats().sectors_read, before_stats.1.sectors_read);
        }
        CMD_DIAGNOSTIC => {
            assert!(!legacy_err);
            assert_eq!(error, 0x01, "diagnostic: no error detected");
            let after = rig.regs();
            assert_eq!(
                [after[1], after[2], after[3], after[4]],
                [sig[1], sig[2], sig[3], sig[4]],
                "diagnostic restores the reset signature"
            );
        }
        CMD_CHECK_POWER_MODE => {
            assert!(!legacy_err);
            assert_eq!(rig.legacy.read_reg(REG_COUNT), 0xff);
        }
        CMD_FLUSH_CACHE => {
            assert!(!legacy_err, "the in-memory backends flush");
            assert!(
                !B::COUNTS || rig.legacy.backend().flushes() == before_flushes.1 + 1,
                "legacy flushes the backend"
            );
        }
        _ => assert!(!legacy_err, "{cmd:#x} completes"),
    }
    if cmd != CMD_FLUSH_CACHE {
        assert_eq!(rig.legacy.backend().flushes(), before_flushes.1);
    }
    assert_eq!(
        rig.strict.backend().flushes(),
        before_flushes.0,
        "strict never flushes for {cmd:#x}"
    );
    // The strict disk reads nothing and changes no sector either.
    assert_eq!(rig.strict.backend().bytes(), &before_bytes[..]);
    false
}

fn transfer_after<B: Bytes>(rig: &mut Rig<B>, rng: &mut Rng, cmd: u8) {
    transfer(rig, rng, cmd);
}

/// False when a command only `Legacy` answers ran: the counters of the two disks differ for good (the abort is
/// counted by one of them only), so the caller builds a fresh rig.
fn session<B: Bytes>(rig: &mut Rig<B>, rng: &mut Rng, t: &mut Tally) -> bool {
    rig.reset();
    // The signature after a reset, read on both disks: equal, and the one a diagnostic must restore.
    for p in [REG_COUNT, REG_LBA_LOW, REG_LBA_MID, REG_LBA_HIGH, REG_ERROR] {
        rig.read(p, 1);
    }
    rig.sig = rig.regs();
    for _ in 0..=rng.below(2) {
        if !run_command(rig, rng, t) {
            return false;
        }
    }
    true
}

fn rig_mem() -> Rig<MemBackend> {
    let b = MemBackend::from_bytes(image());
    Rig {
        strict: AtaDisk::with_compat(b.clone(), AtaCompat::Strict),
        legacy: AtaDisk::with_compat(b.clone(), AtaCompat::Legacy),
        probe: AtaDisk::with_compat(b, AtaCompat::Strict),
        diverged: false,
        nien: false,
        sig: [0; 6],
    }
}

fn rig_ro() -> Rig<ReadOnlyMemBackend> {
    let b = ReadOnlyMemBackend::from_bytes(image());
    Rig {
        strict: AtaDisk::with_compat(b.clone(), AtaCompat::Strict),
        legacy: AtaDisk::with_compat(b.clone(), AtaCompat::Legacy),
        probe: AtaDisk::with_compat(b, AtaCompat::Strict),
        diverged: false,
        nien: false,
        sig: [0; 6],
    }
}

#[test]
fn legacy_differs_from_strict_only_in_its_eleven_commands_writable_backend() {
    let mut rng = Rng::new(0xA7A2_0001);
    let mut rig = rig_mem();
    let mut t = Tally::default();
    let mut writes = 0;
    for _ in 0..9_000 {
        if !session(&mut rig, &mut rng, &mut t) {
            writes += rig.strict.stats().sectors_written;
            rig = rig_mem();
        }
    }
    writes += rig.strict.stats().sectors_written;
    assert!(t.commands >= 12_000, "{} commands", t.commands);
    assert!(
        t.common > 4_000 && t.both_ok > 1_500 && t.both_err > 1_500,
        "{} {} {}",
        t.common,
        t.both_ok,
        t.both_err
    );
    assert!(t.legacy_only_ran > 3_000, "{}", t.legacy_only_ran);
    assert!(
        t.verify_ok > 100 && t.verify_err > 100,
        "{} {}",
        t.verify_ok,
        t.verify_err
    );
    assert!(writes > 100, "writes ran");
}

#[test]
fn legacy_differs_from_strict_only_in_its_eleven_commands_read_only_backend() {
    let mut rng = Rng::new(0xA7A2_0002);
    let mut rig = rig_ro();
    let mut t = Tally::default();
    for _ in 0..9_000 {
        if !session(&mut rig, &mut rng, &mut t) {
            rig = rig_ro();
        }
    }
    assert!(t.commands >= 12_000, "{} commands", t.commands);
    assert!(
        t.both_err > 2_000 && t.both_ok > 1_000,
        "{} {}",
        t.both_err,
        t.both_ok
    );
    assert!(t.legacy_only_ran > 3_000);
    assert_eq!(
        rig.strict.stats().sectors_written,
        0,
        "a read-only disk is never written"
    );
}

#[test]
fn the_eleven_commands_are_exactly_the_set_that_strict_aborts_and_legacy_answers_for_every_opcode()
{
    // Every opcode byte, on an idle disk with a fixed in-range task file.
    let mut answered = Vec::new();
    for cmd in 0..=255u8 {
        let mut s = AtaDisk::with_compat(MemBackend::from_bytes(image()), AtaCompat::Strict);
        let mut l = AtaDisk::with_compat(MemBackend::from_bytes(image()), AtaCompat::Legacy);
        for d in [&mut s, &mut l] {
            d.port_write(REG_COUNT, 1, 1);
            d.port_write(REG_LBA_LOW, 1, 2);
            d.port_write(REG_LBA_MID, 1, 0);
            d.port_write(REG_LBA_HIGH, 1, 0);
            d.port_write(REG_DRIVE, 1, 0xe0);
            d.port_write(REG_STATUS, 1, u32::from(cmd));
        }
        let (a, b) = (s.read_reg(REG_STATUS), l.read_reg(REG_STATUS));
        let (ea, eb) = (s.read_reg(REG_ERROR), l.read_reg(REG_ERROR));
        if (a, ea) != (b, eb) {
            answered.push(cmd);
            assert_eq!(
                a & ST_ERR,
                ST_ERR,
                "{cmd:#x}: strict aborts what only legacy answers"
            );
            assert_eq!(ea, ER_ABRT);
            assert_eq!(b & ST_ERR, 0, "{cmd:#x}: legacy answers it");
        }
    }
    let mut want = LEGACY_ONLY.to_vec();
    want.sort_unstable();
    assert_eq!(answered, want, "the commands whose answer differs");
}
