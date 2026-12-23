//! Seeded, deterministic, dependency-free fuzz of the ATA PIO disk (`hypervkit_virtio::ata::AtaDisk`) at the
//! task-file level, in both `AtaCompat::Strict` and `AtaCompat::Legacy`, through the public port interface.
//!
//! Each session resets the channel, programs a random task file (LBA28, LBA48 with the previous-value registers,
//! or CHS; in range, at the edge and far outside), issues a random command and then drives the data port the way a
//! driver would, with a few garbage accesses mixed in. The oracle is the documented reading of the commands (the
//! module notes say the register facts are from memory, not a specification): a read that the disk accepts returns
//! the sectors the backend holds; a write that completes changes exactly the sectors it names; nothing changes
//! the capacity; the work per access is bounded; the status register never shows BSY with another bit.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use hypervkit_virtio::ata::{
    AtaCompat, AtaDisk, CMD_CHECK_POWER_MODE, CMD_DIAGNOSTIC, CMD_FLUSH_CACHE, CMD_IDENTIFY,
    CMD_IDLE, CMD_INIT_PARAMS, CMD_READ, CMD_READ_EXT, CMD_READ_MULTIPLE, CMD_READ_VERIFY,
    CMD_RECALIBRATE, CMD_SEEK, CMD_SET_FEATURES, CMD_SET_MULTIPLE, CMD_STANDBY, CMD_WRITE,
    CMD_WRITE_EXT, CMD_WRITE_MULTIPLE, CTL_SRST, REG_ALT_STATUS, REG_COUNT, REG_DATA, REG_DRIVE,
    REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_BSY, ST_DRQ, ST_ERR,
};
use hypervkit_virtio::{BlockBackend, MemBackend};

const SECTORS: u64 = 48;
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
        v[usize::try_from(self.below(v.len() as u64)).unwrap()]
    }
}

fn pattern(sector: u64, i: usize) -> u8 {
    (sector as u8).wrapping_mul(37) ^ (i as u8) ^ ((i >> 8) as u8) ^ 0x5a
}

fn fresh_backend() -> MemBackend {
    let mut data = vec![0u8; SECTORS as usize * SECTOR];
    for s in 0..SECTORS {
        for i in 0..SECTOR {
            data[s as usize * SECTOR + i] = pattern(s, i);
        }
    }
    MemBackend::from_bytes(data)
}

fn status(d: &mut AtaDisk<MemBackend>) -> u8 {
    let s = d.port_read(REG_STATUS, 1) as u8;
    assert!(s & ST_BSY == 0 || s == ST_BSY, "BSY comes alone: {s:#x}");
    s
}

fn reset(d: &mut AtaDisk<MemBackend>) {
    d.port_write(REG_ALT_STATUS, 1, u32::from(CTL_SRST));
    d.port_write(REG_ALT_STATUS, 1, 0);
    d.port_write(REG_DRIVE, 1, 0xa0);
}

fn program28(d: &mut AtaDisk<MemBackend>, lba: u64, count: u8) {
    d.port_write(REG_COUNT, 1, u32::from(count));
    d.port_write(REG_LBA_LOW, 1, lba as u32 & 0xff);
    d.port_write(REG_LBA_MID, 1, (lba >> 8) as u32 & 0xff);
    d.port_write(REG_LBA_HIGH, 1, (lba >> 16) as u32 & 0xff);
    d.port_write(REG_DRIVE, 1, 0x40 | ((lba >> 24) as u32 & 0x0f));
}

fn program48(d: &mut AtaDisk<MemBackend>, lba: u64, count: u16) {
    d.port_write(REG_COUNT, 1, u32::from(count >> 8));
    d.port_write(REG_LBA_LOW, 1, (lba >> 24) as u32 & 0xff);
    d.port_write(REG_LBA_MID, 1, (lba >> 32) as u32 & 0xff);
    d.port_write(REG_LBA_HIGH, 1, (lba >> 40) as u32 & 0xff);
    d.port_write(REG_COUNT, 1, u32::from(count & 0xff));
    d.port_write(REG_LBA_LOW, 1, lba as u32 & 0xff);
    d.port_write(REG_LBA_MID, 1, (lba >> 8) as u32 & 0xff);
    d.port_write(REG_LBA_HIGH, 1, (lba >> 16) as u32 & 0xff);
    d.port_write(REG_DRIVE, 1, 0x40);
}

fn session(d: &mut AtaDisk<MemBackend>, rng: &mut Rng, model: &mut Vec<u8>, stats: &mut [u32; 4]) {
    reset(d);
    let before_len = d.backend().len_sectors();
    let before_stats = d.stats();
    // What to do.
    let op = rng.below(12);
    let ext = rng.below(2) == 0;
    let lba = match rng.below(8) {
        0 => SECTORS - 1,
        1 => SECTORS,
        2 => rng.next() >> rng.below(60),
        3 => 0,
        _ => rng.below(SECTORS),
    };
    let count_s = 1 + rng.below(3);
    let cmd = match op {
        0..=3 => {
            if ext {
                CMD_READ_EXT
            } else {
                CMD_READ
            }
        }
        4..=6 => {
            if ext {
                CMD_WRITE_EXT
            } else {
                CMD_WRITE
            }
        }
        7 => CMD_IDENTIFY,
        8 => rng.pick(&[CMD_READ_MULTIPLE, CMD_WRITE_MULTIPLE, CMD_SET_MULTIPLE]),
        9 => rng.pick(&[
            CMD_SET_FEATURES,
            CMD_INIT_PARAMS,
            CMD_RECALIBRATE,
            CMD_DIAGNOSTIC,
            CMD_SEEK,
            CMD_READ_VERIFY,
            CMD_FLUSH_CACHE,
        ]),
        10 => rng.pick(&[
            CMD_IDLE,
            CMD_STANDBY,
            CMD_CHECK_POWER_MODE,
            0x00,
            0xff,
            0xa1,
            0xc8,
        ]),
        _ => rng.next() as u8,
    };
    let is_read = matches!(cmd, CMD_READ | CMD_READ_EXT);
    let is_write = matches!(cmd, CMD_WRITE | CMD_WRITE_EXT | CMD_WRITE_MULTIPLE);
    let is_ext = matches!(cmd, CMD_READ_EXT | CMD_WRITE_EXT);
    let mut zero_count = false;
    if is_ext {
        program48(d, lba, count_s as u16);
    } else {
        // A 28-bit command: some of them in CHS mode (drive bit 6 clear) and with a count of zero.
        program28(d, lba & 0x0fff_ffff, count_s as u8);
        if rng.below(10) == 0 {
            d.port_write(REG_DRIVE, 1, 0xa0 | (rng.next() as u32 & 0x0f));
        }
        if rng.below(60) == 0 && !is_write {
            d.port_write(REG_COUNT, 1, 0);
            zero_count = true;
        }
    }
    if rng.below(15) == 0 {
        // Garbage in the middle of programming.
        d.port_write(
            rng.pick(&[REG_ERROR, 0x1f8, 0x3f7, 0x170, REG_DATA]),
            1,
            rng.next() as u32,
        );
    }
    d.port_write(REG_STATUS, 1, u32::from(cmd));
    let st = status(d);
    stats[0] += 1;
    // Drive the data port while the disk says DRQ, as a driver would, within a bound.
    let mut words = 0usize;
    let mut got: Vec<u8> = Vec::new();
    let mut put: Vec<u8> = Vec::new();
    let mut s = st;
    let limit = (count_s as usize + 2) * 256 + 16 + if zero_count { 256 * 256 } else { 0 };
    while s & ST_DRQ != 0 && s != ST_BSY && words < limit {
        if is_write {
            let w = rng.next() as u16;
            put.extend_from_slice(&w.to_le_bytes());
            d.port_write(REG_DATA, 2, u32::from(w));
        } else {
            let w = d.port_read(REG_DATA, 2) as u16;
            got.extend_from_slice(&w.to_le_bytes());
        }
        words += 1;
        if words % 256 == 0 || words < 2 {
            s = status(d);
        } else {
            s = d.read_reg(REG_ALT_STATUS);
            assert!(s & ST_BSY == 0 || s == ST_BSY);
        }
    }
    // A transfer longer than the command asked for would be a runaway.
    assert!(words < limit, "a {cmd:#x} transfer ran past {limit} words");
    let s = status(d);
    assert_eq!(s & ST_DRQ, 0, "the transfer finished: {cmd:#x}");
    assert!(!d.transfer_active() || s == ST_BSY);
    // Bounded work per session.
    let after = d.stats();
    assert!(after.sectors_read - before_stats.sectors_read <= 4);
    assert!(after.sectors_written - before_stats.sectors_written <= 4);
    assert_eq!(
        d.backend().len_sectors(),
        before_len,
        "capacity never changes"
    );
    if is_read
        && got.len() >= SECTOR
        && lba < SECTORS
        && (is_ext || d.stats().chs_commands == before_stats.chs_commands)
    {
        // An accepted LBA read returns the sectors the backend holds, in order, up to the end of the disk.
        stats[1] += 1;
        for (i, chunk) in got.chunks_exact(SECTOR).enumerate() {
            let sec = lba + i as u64;
            if sec < SECTORS {
                assert_eq!(
                    chunk,
                    &model[sec as usize * SECTOR..(sec as usize + 1) * SECTOR],
                    "{cmd:#x} lba {lba} sector {i}"
                );
            }
        }
    }
    if is_write
        && put.len() >= SECTOR
        && lba < SECTORS
        && (is_ext || d.stats().chs_commands == before_stats.chs_commands)
    {
        // A write that took whole sectors stored them where it was told to, and only there.
        stats[2] += 1;
        let done = (after.sectors_written - before_stats.sectors_written) as usize;
        for i in 0..done.min(put.len() / SECTOR) {
            let sec = (lba as usize) + i;
            if sec < SECTORS as usize {
                model[sec * SECTOR..(sec + 1) * SECTOR]
                    .copy_from_slice(&put[i * SECTOR..(i + 1) * SECTOR]);
            }
        }
    }
    if !is_write {
        assert_eq!(
            after.sectors_written, before_stats.sectors_written,
            "{cmd:#x} wrote"
        );
    }
    if st & ST_ERR != 0 {
        stats[3] += 1;
    }
    // The backend is exactly the model; a command that wrote nothing changed nothing.
    if is_write && d.stats().chs_commands != before_stats.chs_commands {
        // A CHS write lands where the translation says; the translation is not this test's oracle.
        *model = d.backend().as_bytes().to_vec();
    }
    assert!(
        d.backend().as_bytes() == model.as_slice(),
        "backend and model differ after {cmd:#x} lba {lba}"
    );
}

fn run(compat: AtaCompat, seed: u64, sessions: u32) {
    let mut rng = Rng::new(seed);
    let mut d = AtaDisk::with_compat(fresh_backend(), compat);
    let mut model = d.backend().as_bytes().to_vec();
    let mut stats = [0u32; 4];
    for _ in 0..sessions {
        session(&mut d, &mut rng, &mut model, &mut stats);
    }
    assert!(stats[1] > sessions / 20, "only {} reads checked", stats[1]);
    assert!(stats[2] > sessions / 40, "only {} writes checked", stats[2]);
    assert!(
        stats[3] > sessions / 20,
        "only {} commands failed",
        stats[3]
    );
}

#[test]
fn random_task_files_and_commands_keep_the_disk_consistent_strict() {
    run(AtaCompat::Strict, 0xA7A0_0001, 20_000);
}

#[test]
fn random_task_files_and_commands_keep_the_disk_consistent_legacy() {
    run(AtaCompat::Legacy, 0xA7A0_0002, 20_000);
}

/// Unstructured register traffic in both compat modes, starting from a random state each time.
#[test]
fn random_register_traffic_never_panics_or_leaves_the_status_inconsistent() {
    for (compat, seed) in [
        (AtaCompat::Strict, 0xA7A0_0003u64),
        (AtaCompat::Legacy, 0xA7A0_0004),
    ] {
        let mut rng = Rng::new(seed);
        let mut d = AtaDisk::with_compat(fresh_backend(), compat);
        let ports = [
            REG_DATA,
            REG_ERROR,
            REG_COUNT,
            REG_LBA_LOW,
            REG_LBA_MID,
            REG_LBA_HIGH,
            REG_DRIVE,
            REG_STATUS,
            REG_ALT_STATUS,
            0x170,
            0x1f8,
        ];
        for step in 0..50_000u32 {
            let port = rng.pick(&ports);
            let size = rng.pick(&[1u8, 2, 4]);
            let v = rng.next() as u32;
            let before = d.stats();
            if rng.below(2) == 0 {
                let r = d.port_read(port, size);
                if port == REG_STATUS || port == REG_ALT_STATUS {
                    let s = r as u8;
                    assert!(s & ST_BSY == 0 || s == ST_BSY, "step {step}: {s:#x}");
                }
            } else {
                let v = if port == REG_STATUS && rng.below(3) != 0 {
                    u32::from(rng.pick(&[
                        CMD_READ,
                        CMD_WRITE,
                        CMD_IDENTIFY,
                        CMD_READ_EXT,
                        0xc6,
                        0xc4,
                    ]))
                } else {
                    v
                };
                d.port_write(port, size, v);
            }
            let after = d.stats();
            assert!(after.sectors_read - before.sectors_read <= 2);
            assert!(after.sectors_written - before.sectors_written <= 2);
            assert_eq!(d.backend().len_sectors(), SECTORS);
        }
    }
}
