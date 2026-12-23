//! READ/WRITE/SET MULTIPLE, CHS addressing and INITIALIZE DEVICE PARAMETERS of the ATA PIO disk. Public API only,
//! in-memory backends. Every register fact tested here is **unconfirmed (from memory/libata)**: the model is
//! compared with its own documented reading of the commands, not with a specification.
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::missing_panics_doc
)]

use hypervkit_virtio::ata::{
    AtaDisk, CMD_IDENTIFY, CMD_INIT_PARAMS, CMD_READ, CMD_READ_EXT, CMD_READ_MULTIPLE,
    CMD_SET_MULTIPLE, CMD_WRITE, CMD_WRITE_MULTIPLE, CTL_SRST, DEFAULT_GEOMETRY, ER_ABRT, ER_IDNF,
    Geometry, MAX_MULTIPLE, REG_ALT_STATUS, REG_COUNT, REG_DATA, REG_DRIVE, REG_ERROR,
    REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_DRQ, ST_ERR,
};
use hypervkit_virtio::{BlkError, BlockBackend, MemBackend, ReadOnlyMemBackend};

const SECTOR: usize = 512;

fn pattern(sectors: usize) -> Vec<u8> {
    (0..sectors * SECTOR)
        .map(|i| ((i / SECTOR) as u8).wrapping_mul(37) ^ (i as u8) ^ (((i / SECTOR) >> 8) as u8))
        .collect()
}

fn disk(sectors: usize) -> AtaDisk<MemBackend> {
    AtaDisk::new(MemBackend::from_bytes(pattern(sectors)))
}

fn sector_of(lba: usize) -> Vec<u8> {
    pattern(lba + 1)[lba * SECTOR..].to_vec()
}

/// A disk of `len` sectors with no storage: reads return a pattern, writes are dropped. For capacity checks only.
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

fn set_multiple<B: BlockBackend>(d: &mut AtaDisk<B>, n: u8) {
    d.write_reg(REG_COUNT, n);
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
}

fn init_params<B: BlockBackend>(d: &mut AtaDisk<B>, heads: u8, spt: u8) {
    d.write_reg(REG_COUNT, spt);
    d.write_reg(REG_DRIVE, 0xA0 | (heads.wrapping_sub(1) & 0x0F));
    d.write_reg(REG_STATUS, CMD_INIT_PARAMS);
}

fn lba_cmd<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, lba: u32, count: u8) {
    d.write_reg(REG_COUNT, count);
    d.write_reg(REG_LBA_LOW, lba as u8);
    d.write_reg(REG_LBA_MID, (lba >> 8) as u8);
    d.write_reg(REG_LBA_HIGH, (lba >> 16) as u8);
    d.write_reg(REG_DRIVE, 0xE0 | ((lba >> 24) as u8 & 0x0F));
    d.write_reg(REG_STATUS, cmd);
}

fn chs_cmd<B: BlockBackend>(d: &mut AtaDisk<B>, cmd: u8, c: u32, h: u32, s: u32, count: u8) {
    d.write_reg(REG_COUNT, count);
    d.write_reg(REG_LBA_LOW, s as u8);
    d.write_reg(REG_LBA_MID, c as u8);
    d.write_reg(REG_LBA_HIGH, (c >> 8) as u8);
    d.write_reg(REG_DRIVE, 0xA0 | (h as u8 & 0x0F));
    d.write_reg(REG_STATUS, cmd);
}

fn error<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.read_reg(REG_ERROR)
}

fn words<B: BlockBackend>(d: &mut AtaDisk<B>, n: usize) -> Vec<u8> {
    (0..n).flat_map(|_| d.read_data().to_le_bytes()).collect()
}

fn identify<B: BlockBackend>(d: &mut AtaDisk<B>) -> Vec<u16> {
    d.write_reg(REG_DRIVE, 0xE0);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    let b = words(d, 256);
    (0..256)
        .map(|i| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]))
        .collect()
}

/// Clear a pending interrupt the way a driver does, reading the status register.
fn ack<B: BlockBackend>(d: &mut AtaDisk<B>) -> u8 {
    d.read_reg(REG_STATUS)
}

fn wr_sector<B: BlockBackend>(d: &mut AtaDisk<B>, data: &[u8]) {
    for c in data.chunks(2) {
        d.write_data(u16::from_le_bytes([c[0], c[1]]));
    }
}

#[test]
fn identify_golden_for_the_new_capability_words() {
    let mut d = disk(300);
    let w = identify(&mut d);
    assert_eq!(w[47], 0x8010, "max multiple 16");
    assert_eq!(w[59], 0, "no multiple setting yet");
    assert_eq!(w[49] & 0x0200, 0x0200, "LBA");
    assert_eq!(w[49] & 0x0100, 0, "no DMA");
    assert_eq!((w[1], w[3], w[6]), (16_383, 16, 63));
    assert_eq!(
        (w[54], w[55], w[56]),
        (16_383, 16, 63),
        "the current translation starts as the default"
    );
    assert_eq!(w[53] & 1, 1, "words 54 to 58 valid");
    let total = 16_383u32 * 16 * 63;
    assert_eq!((u32::from(w[58]) << 16) | u32::from(w[57]), total);
    set_multiple(&mut d, 8);
    assert_eq!(identify(&mut d)[59], 0x0108);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(identify(&mut d)[59], 0, "a reset clears the setting");
}

#[test]
fn identify_follows_initialize_device_parameters() {
    let mut d = disk(360);
    init_params(&mut d, 4, 9);
    assert_eq!(
        d.geometry(),
        Geometry {
            cylinders: 10,
            heads: 4,
            sectors: 9
        }
    );
    let w = identify(&mut d);
    assert_eq!((w[54], w[55], w[56]), (10, 4, 9));
    assert_eq!(u32::from(w[57]) | u32::from(w[58]) << 16, 360);
    assert_eq!(
        (w[1], w[3], w[6]),
        (16_383, 16, 63),
        "the default words do not move"
    );
    assert_eq!((w[60], w[61]), (360, 0));
    assert_eq!(d.stats().init_params, 1);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(
        d.geometry(),
        DEFAULT_GEOMETRY,
        "a reset restores the default translation"
    );
}

#[test]
fn set_multiple_accepts_only_powers_of_two_up_to_sixteen() {
    for n in [1u8, 2, 4, 8, 16] {
        let mut d = disk(4);
        set_multiple(&mut d, n);
        assert_eq!(ack(&mut d) & ST_ERR, 0, "{n}");
        assert_eq!(d.multiple_sectors(), n);
        assert_eq!(d.stats().set_multiple, 1);
    }
    for n in [0u8, 3, 5, 6, 7, 9, 10, 12, 15, 17, 24, 32, 64, 128, 255] {
        let mut d = disk(4);
        set_multiple(&mut d, 4);
        set_multiple(&mut d, n);
        assert_eq!(ack(&mut d) & ST_ERR, ST_ERR, "{n}");
        assert_eq!(error(&mut d), ER_ABRT);
        assert_eq!(d.multiple_sectors(), 4, "{n}: the earlier setting stays");
        assert_eq!(d.stats().set_multiple_refused, 1);
        assert_eq!(d.stats().set_multiple, 1);
    }
    assert_eq!(MAX_MULTIPLE, 16);
}

#[test]
fn multiple_commands_without_a_size_abort() {
    for cmd in [CMD_READ_MULTIPLE, CMD_WRITE_MULTIPLE] {
        let mut d = disk(8);
        lba_cmd(&mut d, cmd, 0, 1);
        assert_eq!(ack(&mut d) & (ST_ERR | ST_DRQ), ST_ERR);
        assert_eq!(error(&mut d), ER_ABRT);
        assert_eq!(d.stats().multiple_unset, 1);
        assert!(!d.transfer_active());
    }
}

#[test]
fn read_multiple_golden_interrupts_once_per_block() {
    let mut d = disk(32);
    set_multiple(&mut d, 4);
    ack(&mut d);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 3, 10);
    assert!(d.irq_pending(), "first block ready");
    assert_eq!(ack(&mut d) & ST_DRQ, ST_DRQ);
    assert!(!d.irq_pending());
    let mut got = Vec::new();
    let mut irqs_after = Vec::new();
    for _ in 0..10 {
        got.extend(words(&mut d, 256));
        irqs_after.push(d.irq_pending());
        ack(&mut d);
    }
    // interrupts appear when sectors 4 and 8 complete (the blocks 2 and 3 become ready), not after any other
    assert_eq!(
        irqs_after,
        [
            false, false, false, true, false, false, false, true, false, false
        ]
    );
    assert_eq!(got, &pattern(32)[3 * SECTOR..13 * SECTOR]);
    assert!(!d.transfer_active());
    let s = d.stats();
    assert_eq!(
        (s.read_multiple, s.sectors_read, s.multiple_blocks, s.errors),
        (1, 10, 3, 0)
    );
}

#[test]
fn drq_stays_set_across_the_sectors_of_a_block() {
    let mut d = disk(8);
    set_multiple(&mut d, 4);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 4);
    for _ in 0..4 {
        assert_eq!(d.read_reg(REG_ALT_STATUS) & ST_DRQ, ST_DRQ);
        words(&mut d, 256);
    }
    assert_eq!(d.read_reg(REG_ALT_STATUS) & ST_DRQ, 0);
}

#[test]
fn write_multiple_golden_interrupts_once_per_block_and_at_the_end() {
    let mut d = disk(16);
    set_multiple(&mut d, 4);
    ack(&mut d);
    lba_cmd(&mut d, CMD_WRITE_MULTIPLE, 2, 6);
    assert!(
        !d.irq_pending(),
        "no interrupt for the first block's request"
    );
    let mut irqs = Vec::new();
    for i in 0..6u8 {
        wr_sector(&mut d, &vec![0xA0 + i; SECTOR]);
        irqs.push(d.irq_pending());
        ack(&mut d);
    }
    assert_eq!(
        irqs,
        [false, false, false, true, false, true],
        "block of 4, then the short last block"
    );
    assert!(!d.transfer_active());
    let bytes = d.backend().as_bytes();
    for i in 0..6usize {
        assert!(
            bytes[(2 + i) * SECTOR..(3 + i) * SECTOR]
                .iter()
                .all(|&b| b == 0xA0 + i as u8)
        );
    }
    assert_eq!(&bytes[..2 * SECTOR], &pattern(16)[..2 * SECTOR]);
    assert_eq!(&bytes[8 * SECTOR..], &pattern(16)[8 * SECTOR..]);
    let s = d.stats();
    assert_eq!(
        (s.write_multiple, s.sectors_written, s.multiple_blocks),
        (1, 6, 2)
    );
}

#[test]
fn multiple_range_failures_move_nothing() {
    let mut d = disk(10);
    set_multiple(&mut d, 2);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 9, 2);
    assert_eq!(error(&mut d), ER_IDNF);
    lba_cmd(&mut d, CMD_WRITE_MULTIPLE, 10, 1);
    assert_eq!(error(&mut d), ER_IDNF);
    assert_eq!(d.stats().sectors_read + d.stats().sectors_written, 0);
    assert_eq!(d.backend().as_bytes(), &pattern(10)[..]);
}

#[test]
fn multiple_on_a_read_only_disk_reads_and_refuses_writes() {
    let mut d = AtaDisk::new(ReadOnlyMemBackend::from_bytes(pattern(8)));
    set_multiple(&mut d, 2);
    lba_cmd(&mut d, CMD_WRITE_MULTIPLE, 0, 2);
    assert_eq!(error(&mut d), ER_ABRT);
    assert!(!d.transfer_active());
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 2);
    assert_eq!(words(&mut d, 512), &pattern(8)[..2 * SECTOR]);
}

#[test]
fn chs_translation_round_trips_over_the_whole_geometry() {
    let g = Geometry {
        cylinders: 7,
        heads: 5,
        sectors: 11,
    };
    assert_eq!(g.total(), 385);
    let mut seen = vec![false; 385];
    for c in 0..7 {
        for h in 0..5 {
            for s in 1..=11 {
                let lba = g.to_lba(c, h, s).expect("in range");
                assert_eq!(
                    lba,
                    (u64::from(c) * 5 + u64::from(h)) * 11 + u64::from(s) - 1
                );
                assert_eq!(g.from_lba(lba), Some((c, h, s)));
                assert!(
                    !std::mem::replace(&mut seen[lba as usize], true),
                    "one to one"
                );
            }
        }
    }
    assert!(seen.iter().all(|&x| x), "onto");
    assert_eq!(g.from_lba(385), None);
    assert_eq!(g.to_lba(7, 0, 1), None);
    assert_eq!(g.to_lba(0, 5, 1), None);
    assert_eq!(g.to_lba(0, 0, 0), None);
    assert_eq!(g.to_lba(0, 0, 12), None);
}

#[test]
fn chs_reads_through_the_disk_match_lba_for_every_coordinate() {
    let (heads, spt) = (4u32, 9u32);
    let mut d = disk(360);
    init_params(&mut d, heads as u8, spt as u8);
    let g = d.geometry();
    assert_eq!((g.cylinders, g.heads, g.sectors), (10, 4, 9));
    for c in 0..g.cylinders {
        for h in 0..heads {
            for s in 1..=spt {
                chs_cmd(&mut d, CMD_READ, c, h, s, 1);
                assert_eq!(ack(&mut d) & ST_ERR, 0, "{c}/{h}/{s}");
                let lba = ((c * heads + h) * spt + s - 1) as usize;
                assert_eq!(words(&mut d, 256), sector_of(lba)[..SECTOR].to_vec());
            }
        }
    }
    assert_eq!(d.stats().chs_commands, 360);
    assert_eq!(d.stats().chs_out_of_range, 0);
}

#[test]
fn chs_writes_land_on_the_translated_sector() {
    let mut d = disk(360);
    init_params(&mut d, 4, 9);
    chs_cmd(&mut d, CMD_WRITE, 3, 2, 5, 1);
    wr_sector(&mut d, &[0x5A; SECTOR]);
    let lba = (3 * 4 + 2) * 9 + 4;
    let bytes = d.backend().as_bytes();
    assert!(
        bytes[lba * SECTOR..(lba + 1) * SECTOR]
            .iter()
            .all(|&b| b == 0x5A)
    );
    assert_eq!(&bytes[..lba * SECTOR], &pattern(360)[..lba * SECTOR]);
    assert_eq!(
        &bytes[(lba + 1) * SECTOR..],
        &pattern(360)[(lba + 1) * SECTOR..]
    );
}

#[test]
fn chs_boundaries_and_out_of_range_coordinates_fail_with_idnf() {
    let mut d = disk(360);
    init_params(&mut d, 4, 9);
    let last = (9u32, 3u32, 9u32);
    chs_cmd(&mut d, CMD_READ, last.0, last.1, last.2, 1);
    assert_eq!(ack(&mut d) & ST_ERR, 0, "the last sector is valid");
    assert_eq!(words(&mut d, 256), sector_of(359)[..SECTOR].to_vec());
    let bad: [(u32, u32, u32, u8, &str); 8] = [
        (0, 0, 0, 1, "sector 0"),
        (0, 0, 10, 1, "sector above the track"),
        (0, 4, 1, 1, "head at the heads"),
        (0, 15, 1, 1, "head far above"),
        (10, 0, 1, 1, "cylinder at the cylinders"),
        (65_535, 0, 1, 1, "cylinder far above"),
        (9, 3, 9, 2, "the last sector and one more"),
        (9, 3, 8, 3, "runs two past the end"),
    ];
    for (i, (c, h, s, n, what)) in bad.into_iter().enumerate() {
        chs_cmd(&mut d, CMD_READ, c, h, s, n);
        assert_eq!(ack(&mut d) & (ST_ERR | ST_DRQ), ST_ERR, "{what}");
        assert_eq!(error(&mut d), ER_IDNF, "{what}");
        assert!(!d.transfer_active());
        assert_eq!(d.stats().chs_out_of_range, i as u64 + 1);
    }
    // a transfer that starts at the last sector of a head continues onto sector 1 of the next head
    chs_cmd(&mut d, CMD_READ, 2, 1, 9, 2);
    let lba = (2 * 4 + 1) * 9 + 8;
    assert_eq!(
        words(&mut d, 512),
        pattern(360)[lba * SECTOR..(lba + 2) * SECTOR]
    );
    // count 0 is 256 sectors in CHS too
    chs_cmd(&mut d, CMD_READ, 0, 0, 1, 0);
    assert_eq!(ack(&mut d) & ST_ERR, 0);
    chs_cmd(&mut d, CMD_READ, 1, 0, 1, 0);
    assert_eq!(
        d.stats().ignored_commands,
        1,
        "ignored while the 256-sector read is in progress"
    );
}

#[test]
fn chs_on_a_disk_larger_than_its_translation_cannot_reach_the_rest() {
    // 365 sectors, 4 heads of 9: 10 whole cylinders (360); the last 5 sectors are LBA only.
    let mut d = disk(365);
    init_params(&mut d, 4, 9);
    assert_eq!(d.geometry().cylinders, 10);
    chs_cmd(&mut d, CMD_READ, 9, 3, 9, 2);
    assert_eq!(error(&mut d), ER_IDNF);
    lba_cmd(&mut d, CMD_READ, 364, 1);
    assert_eq!(words(&mut d, 256), sector_of(364)[..SECTOR].to_vec());
}

#[test]
fn chs_on_the_default_translation_is_bounded_by_the_disk() {
    let mut d = disk(300);
    // default translation 16383/16/63; cylinder 0 head 4 sector 49 is LBA 4 * 63 + 48 = 300, past the disk
    chs_cmd(&mut d, CMD_READ, 0, 4, 49, 1);
    assert_eq!(error(&mut d), ER_IDNF);
    chs_cmd(&mut d, CMD_READ, 0, 4, 48, 1);
    assert_eq!(words(&mut d, 256), sector_of(299)[..SECTOR].to_vec());
    chs_cmd(&mut d, CMD_READ, 16_383, 0, 1, 1);
    assert_eq!(error(&mut d), ER_IDNF, "cylinder at the default cylinders");
}

#[test]
fn chs_with_48_bit_commands_is_refused() {
    let mut d = disk(8);
    d.write_reg(REG_COUNT, 1);
    d.write_reg(REG_DRIVE, 0xA0);
    d.write_reg(REG_STATUS, CMD_READ_EXT);
    assert_eq!(error(&mut d), ER_ABRT);
    assert_eq!(d.stats().chs_ext_refused, 1);
}

#[test]
fn chs_multiple_transfers_use_the_translation() {
    let mut d = disk(360);
    init_params(&mut d, 4, 9);
    set_multiple(&mut d, 4);
    chs_cmd(&mut d, CMD_READ_MULTIPLE, 1, 1, 3, 8);
    let lba = (4 + 1) * 9 + 2;
    assert_eq!(
        words(&mut d, 8 * 256),
        pattern(360)[lba * SECTOR..(lba + 8) * SECTOR]
    );
    assert_eq!(d.stats().chs_commands, 1);
}

#[test]
fn initialize_device_parameters_records_and_refuses() {
    let mut d = disk(1000);
    init_params(&mut d, 16, 63);
    assert_eq!(
        d.geometry(),
        Geometry {
            cylinders: 0,
            heads: 16,
            sectors: 63
        }
    );
    assert_eq!(ack(&mut d) & ST_ERR, 0);
    // zero sectors per track
    let before = d.geometry();
    d.write_reg(REG_COUNT, 0);
    d.write_reg(REG_DRIVE, 0xA3);
    d.write_reg(REG_STATUS, CMD_INIT_PARAMS);
    assert_eq!(error(&mut d), ER_ABRT);
    assert_eq!(d.geometry(), before, "a refusal changes nothing");
    assert_eq!(d.stats().init_params_refused, 1);
    // bit 6 of the drive/head register is not examined
    d.write_reg(REG_COUNT, 10);
    d.write_reg(REG_DRIVE, 0xE1);
    d.write_reg(REG_STATUS, CMD_INIT_PARAMS);
    assert_eq!(
        d.geometry(),
        Geometry {
            cylinders: 50,
            heads: 2,
            sectors: 10
        }
    );
}

#[test]
fn a_geometry_with_no_whole_cylinder_makes_every_chs_command_fail() {
    let mut d = disk(100); // 100 / (16 * 63) = 0 cylinders
    init_params(&mut d, 16, 63);
    assert_eq!(d.geometry().cylinders, 0);
    chs_cmd(&mut d, CMD_READ, 0, 0, 1, 1);
    assert_eq!(error(&mut d), ER_IDNF);
    lba_cmd(&mut d, CMD_READ, 0, 1);
    assert_eq!(words(&mut d, 256), sector_of(0)[..SECTOR].to_vec());
}

#[test]
fn the_cylinder_count_is_capped_at_65535_and_big_disks_cost_nothing() {
    let mut d = AtaDisk::new(Virtual(1 << 27));
    init_params(&mut d, 1, 1);
    assert_eq!(
        d.geometry(),
        Geometry {
            cylinders: 65_535,
            heads: 1,
            sectors: 1
        }
    );
    let w = identify(&mut d);
    assert_eq!((w[54], w[55], w[56]), (65_535, 1, 1));
    init_params(&mut d, 16, 255);
    assert_eq!(d.geometry().cylinders, (1u32 << 27) / (16 * 255));
    let w = identify(&mut d);
    let total = u32::from(w[57]) | u32::from(w[58]) << 16;
    assert_eq!(u64::from(total), d.geometry().total());
}

#[test]
fn a_command_written_during_a_multiple_transfer_is_ignored() {
    let mut d = disk(16);
    set_multiple(&mut d, 4);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 8);
    words(&mut d, 256);
    // mid-block: another SET MULTIPLE and an INITIALIZE are ignored and counted
    d.write_reg(REG_COUNT, 2);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
    d.write_reg(REG_STATUS, CMD_INIT_PARAMS);
    assert_eq!(d.multiple_sectors(), 4);
    assert_eq!(d.geometry(), DEFAULT_GEOMETRY);
    assert_eq!(d.stats().ignored_commands, 2);
    assert_eq!(d.stats().ignored_writes, 1);
    // flipping the drive/head register to CHS mid-transfer does not redirect it
    d.write_reg(REG_DRIVE, 0xA5);
    assert_eq!(words(&mut d, 7 * 256), pattern(16)[SECTOR..8 * SECTOR]);
}

#[test]
fn srst_abandons_a_multiple_transfer_and_the_next_command_starts_clean() {
    let mut d = disk(16);
    set_multiple(&mut d, 4);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 8);
    words(&mut d, 600); // inside the second sector, not on a block edge
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert!(!d.transfer_active());
    assert_eq!(d.multiple_sectors(), 0);
    // a plain read interrupts per sector again, from the first
    lba_cmd(&mut d, CMD_READ, 0, 2);
    assert!(d.irq_pending());
    ack(&mut d);
    words(&mut d, 256);
    assert!(
        d.irq_pending(),
        "the second sector of a plain read interrupts too"
    );
    // an abandoned write multiple leaves nothing behind either
    set_multiple(&mut d, 2);
    lba_cmd(&mut d, CMD_WRITE_MULTIPLE, 4, 4);
    d.write_data(0xFFFF);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(
        d.backend().as_bytes(),
        &pattern(16)[..],
        "nothing was committed"
    );
}

#[test]
fn hostile_register_sequences_around_the_new_commands() {
    // SET MULTIPLE with the sector count written twice, device 1 selected, after errors, with nIEN
    let mut d = disk(8);
    d.write_reg(REG_COUNT, 3);
    d.write_reg(REG_COUNT, 8);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
    assert_eq!(
        d.multiple_sectors(),
        8,
        "the last count written is the one used"
    );
    d.write_reg(REG_DRIVE, 0xF0); // device 1: absent, commands ignored
    d.write_reg(REG_COUNT, 2);
    d.write_reg(REG_STATUS, CMD_SET_MULTIPLE);
    assert_eq!(d.multiple_sectors(), 8);
    d.write_reg(REG_DRIVE, 0xE0);
    // READ MULTIPLE with sector count 0 is 256 sectors: refused on a small disk, nothing moves
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 0);
    assert_eq!(error(&mut d), ER_IDNF);
    assert_eq!(d.stats().sectors_read, 0);
    // data port reads with no transfer are strays, not data
    assert_eq!(d.read_data(), 0);
    assert_eq!(d.stats().stray_data, 1);
    // a failed command must not leave a stale block position behind
    set_multiple(&mut d, 4);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 7, 2);
    assert_eq!(error(&mut d), ER_IDNF);
    lba_cmd(&mut d, CMD_READ_MULTIPLE, 0, 4);
    assert!(d.irq_pending());
    ack(&mut d);
    words(&mut d, 3 * 256);
    assert!(!d.irq_pending());
    words(&mut d, 256);
    assert!(!d.transfer_active());
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const PORTS: [u16; 11] = [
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
    0x170,
];
const COMMANDS: [u8; 11] = [
    CMD_READ,
    CMD_WRITE,
    CMD_READ_MULTIPLE,
    CMD_WRITE_MULTIPLE,
    CMD_SET_MULTIPLE,
    CMD_SET_MULTIPLE,
    CMD_INIT_PARAMS,
    CMD_IDENTIFY,
    CMD_READ_EXT,
    0xC7,
    0xFF,
];

fn fuzz<B: BlockBackend>(d: &mut AtaDisk<B>, seed: u64, steps: u32) {
    let mut r = Rng(seed);
    for _ in 0..steps {
        let x = r.next();
        let port = PORTS[(x % PORTS.len() as u64) as usize];
        let size = [1u8, 2, 4][((x >> 8) % 3) as usize];
        let mut v = (x >> 16) as u32;
        if port == REG_STATUS && x >> 60 < 12 {
            v = u32::from(COMMANDS[((x >> 40) % COMMANDS.len() as u64) as usize]);
        }
        if port == REG_COUNT && x >> 60 < 10 {
            v = [0u32, 1, 2, 3, 4, 8, 16, 17, 255][((x >> 44) % 9) as usize];
        }
        if port == REG_DRIVE && x >> 60 < 12 {
            v = (if (x >> 36) & 1 == 0 { 0xE0 } else { 0xA0 }) | (v & 0x0F);
        }
        if port == REG_ALT_STATUS && x >> 60 < 14 {
            v &= !u32::from(CTL_SRST);
        }
        let before = d.stats();
        if (x >> 62) & 1 == 0 {
            let got = d.port_read(port, size);
            if port == REG_STATUS || port == REG_ALT_STATUS {
                let s = got as u8;
                assert!(s & 0x80 == 0 || s == 0x80, "BSY comes alone: {s:#x}");
            }
        } else {
            d.port_write(port, size, v);
        }
        let after = d.stats();
        // bounded work per access, whatever the guest wrote into the sector count
        assert!(after.sectors_read - before.sectors_read <= 2);
        assert!(after.sectors_written - before.sectors_written <= 2);
        assert!(after.data_words - before.data_words <= 2);
        let m = d.multiple_sectors();
        assert!(
            m == 0 || (m <= MAX_MULTIPLE && m.is_power_of_two()),
            "multiple {m}"
        );
        let g = d.geometry();
        assert!(
            (1..=16).contains(&g.heads) && (1..=255).contains(&g.sectors) && g.cylinders <= 65_535
        );
        if d.read_reg(REG_ALT_STATUS) & ST_DRQ != 0 {
            assert!(d.transfer_active());
        }
    }
    let s = d.stats();
    assert!(s.set_multiple + s.set_multiple_refused <= s.commands);
    assert!(s.init_params + s.init_params_refused <= s.commands);
    assert!(s.read_multiple + s.write_multiple + s.multiple_unset <= s.commands);
    assert!(s.chs_commands + s.chs_out_of_range + s.chs_ext_refused <= s.commands);
    assert!(s.sectors_read <= s.commands + s.data_words / 256 + 1);
}

#[test]
fn seeded_fuzz_over_the_new_commands_never_panics_and_keeps_its_invariants() {
    for seed in 1..=24u64 {
        let mut d = disk(40);
        fuzz(&mut d, seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, 40_000);
        assert_eq!(d.backend().as_bytes().len(), 40 * SECTOR);
    }
}

#[test]
fn seeded_fuzz_never_changes_a_read_only_disk_and_survives_an_empty_one() {
    for seed in 1..=8u64 {
        let mut d = AtaDisk::new(ReadOnlyMemBackend::from_bytes(pattern(40)));
        fuzz(&mut d, seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) | 1, 40_000);
        assert_eq!(d.backend().as_bytes(), &pattern(40)[..]);
        assert_eq!(d.stats().sectors_written, 0);
    }
    let mut d = AtaDisk::new(MemBackend::new(0));
    fuzz(&mut d, 0xFEED_FACE, 40_000);
    assert_eq!(d.stats().sectors_read + d.stats().sectors_written, 0);
}

#[test]
fn seeded_valid_commands_agree_with_a_flat_model_of_the_disk() {
    // Valid LBA, CHS and multiple-mode transfers chosen from a seed, checked against a plain byte vector.
    let mut model = pattern(120);
    let mut d = disk(120);
    init_params(&mut d, 3, 8); // 5 cylinders of 24
    let mut r = Rng(0x1234_5678_9ABC_DEF1);
    for step in 0..400u32 {
        let x = r.next();
        let n = (x >> 8) as usize % 6 + 1;
        let lba = (x >> 16) as usize % (120 - n);
        let m = [0u8, 1, 2, 4, 8, 16][(x >> 32) as usize % 6];
        if m != 0 {
            set_multiple(&mut d, m);
            assert_eq!(d.multiple_sectors(), m);
        }
        let use_chs = (x >> 40) & 1 == 1 && lba + n <= 120;
        let program = |d: &mut AtaDisk<MemBackend>, cmd: u8| {
            if use_chs {
                let g = d.geometry();
                let (c, h, s) = g.from_lba(lba as u64).expect("inside the translation");
                chs_cmd(d, cmd, c, h, s, n as u8);
            } else {
                lba_cmd(d, cmd, lba as u32, n as u8);
            }
        };
        if (x >> 44) & 1 == 0 {
            let cmd = if m != 0 && (x >> 45) & 1 == 1 {
                CMD_READ_MULTIPLE
            } else {
                CMD_READ
            };
            program(&mut d, cmd);
            assert_eq!(ack(&mut d) & ST_ERR, 0, "step {step}");
            assert_eq!(
                words(&mut d, n * 256),
                model[lba * SECTOR..(lba + n) * SECTOR],
                "step {step}"
            );
        } else {
            let cmd = if m != 0 && (x >> 45) & 1 == 1 {
                CMD_WRITE_MULTIPLE
            } else {
                CMD_WRITE
            };
            program(&mut d, cmd);
            assert_eq!(ack(&mut d) & ST_ERR, 0, "step {step}");
            for k in 0..n {
                let fill = (x >> 50) as u8 ^ k as u8;
                model[(lba + k) * SECTOR..(lba + k + 1) * SECTOR].fill(fill);
                wr_sector(&mut d, &[fill; SECTOR]);
            }
        }
        assert!(!d.transfer_active(), "step {step}");
    }
    assert_eq!(d.backend().as_bytes(), &model[..]);
}
