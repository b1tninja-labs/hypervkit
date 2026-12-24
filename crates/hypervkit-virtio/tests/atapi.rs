//! The ATAPI CD-ROM and the two-device IDE channel against the model's own reading of the protocol (unconfirmed, from
//! memory), driven through the ports as a polling PIO driver would, with a hostile driver and a seeded random sequence.

#![allow(clippy::cast_possible_truncation)]

use hypervkit_virtio::ata::{
    CMD_IDENTIFY, CMD_READ, CTL_NIEN, CTL_SRST, REG_ALT_STATUS, REG_COUNT, REG_DATA, REG_DRIVE,
    REG_ERROR, REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_BSY, ST_DRDY, ST_DRQ, ST_DSC,
    ST_ERR,
};
use hypervkit_virtio::atapi::{CMD_DEVICE_RESET, CMD_IDENTIFY_PACKET, CMD_PACKET};
use hypervkit_virtio::{
    AtaDisk, AtapiCdrom, BlkError, BlockBackend, IdeChannel, MemBackend, ReadOnlyMemBackend,
};

const BLOCKS: u32 = 40;
const OK: u8 = ST_DRDY | ST_DSC;

fn image(blocks: u32) -> Vec<u8> {
    (0..blocks as usize * 2048)
        .map(|i| ((i / 2048) as u8).wrapping_mul(29) ^ (i as u8) ^ ((i >> 8) as u8))
        .collect()
}

type Cd = AtapiCdrom<ReadOnlyMemBackend>;
type Channel = IdeChannel<MemBackend, ReadOnlyMemBackend>;

fn cd_of(blocks: u32) -> Cd {
    AtapiCdrom::new(ReadOnlyMemBackend::from_bytes(image(blocks)))
}

fn cd() -> Cd {
    cd_of(BLOCKS)
}

fn byte_count<B: BlockBackend>(d: &mut AtapiCdrom<B>) -> usize {
    usize::from(d.read_reg(REG_LBA_MID)) | usize::from(d.read_reg(REG_LBA_HIGH)) << 8
}

/// Sends `packet` and takes the reply; returns it and the byte counts of the bursts.
fn run<B: BlockBackend>(d: &mut AtapiCdrom<B>, packet: &[u8], limit: u16) -> (Vec<u8>, Vec<usize>) {
    d.write_reg(REG_ERROR, 0);
    d.write_reg(REG_LBA_MID, limit as u8);
    d.write_reg(REG_LBA_HIGH, (limit >> 8) as u8);
    d.write_reg(REG_STATUS, CMD_PACKET);
    assert_eq!(d.read_reg(REG_ALT_STATUS), OK | ST_DRQ);
    assert_eq!(d.read_reg(REG_COUNT), 0x01, "command phase");
    assert!(!d.irq_pending(), "the driver polls for the packet");
    let mut p = [0u8; 12];
    p[..packet.len()].copy_from_slice(packet);
    for c in p.chunks(2) {
        d.write_data(u16::from_le_bytes([c[0], c[1]]));
    }
    let (mut data, mut bursts) = (Vec::new(), Vec::new());
    loop {
        assert!(d.irq_pending(), "every phase change interrupts");
        let status = d.read_reg(REG_STATUS);
        assert!(!d.irq_pending());
        if status & ST_DRQ == 0 {
            assert_eq!(d.read_reg(REG_COUNT), 0x03, "status phase");
            return (data, bursts);
        }
        assert_eq!(d.read_reg(REG_COUNT), 0x02, "data to the host");
        let n = byte_count(d);
        assert!(n > 0 && n <= usize::from(limit));
        bursts.push(n);
        for i in 0..n.div_ceil(2) {
            let w = d.read_data().to_le_bytes();
            data.extend_from_slice(&w[..(n - i * 2).min(2)]);
        }
    }
}

/// The sense key and additional sense code after a failed packet.
fn sense<B: BlockBackend>(d: &mut AtapiCdrom<B>) -> (u8, u8) {
    let (s, _) = run(d, &[0x03, 0, 0, 0, 18], 0xFFFE);
    assert_eq!(s.len(), 18);
    assert_eq!(s[0], 0x70);
    (s[2], s[12])
}

fn fails<B: BlockBackend>(d: &mut AtapiCdrom<B>, packet: &[u8]) -> (u8, u8) {
    let (data, _) = run(d, packet, 0xFFFE);
    assert_eq!(data, Vec::<u8>::new());
    assert_eq!(d.read_reg(REG_ALT_STATUS), OK | ST_ERR);
    let key = d.read_reg(REG_ERROR) >> 4;
    let s = sense(d);
    assert_eq!(s.0, key);
    s
}

fn read10(lba: u32, n: u16) -> [u8; 12] {
    let mut p = [0; 12];
    p[0] = 0x28;
    p[2..6].copy_from_slice(&lba.to_be_bytes());
    p[7..9].copy_from_slice(&n.to_be_bytes());
    p
}

fn read12(lba: u32, n: u32) -> [u8; 12] {
    let mut p = [0; 12];
    p[0] = 0xA8;
    p[2..6].copy_from_slice(&lba.to_be_bytes());
    p[6..10].copy_from_slice(&n.to_be_bytes());
    p
}

#[test]
fn signature_after_power_on_reset_and_identify_device() {
    let signature =
        |d: &mut Cd| [REG_COUNT, REG_LBA_LOW, REG_LBA_MID, REG_LBA_HIGH].map(|r| d.read_reg(r));
    let mut d = cd();
    assert_eq!(signature(&mut d), [1, 1, 0x14, 0xEB]);
    assert_eq!(d.read_reg(REG_STATUS), 0);
    d.write_reg(REG_LBA_MID, 0x55);
    d.write_reg(REG_STATUS, CMD_IDENTIFY);
    assert!(d.irq_pending());
    assert_eq!(d.read_reg(REG_STATUS), OK | ST_ERR);
    assert_eq!(d.read_reg(REG_ERROR), 0x04);
    assert_eq!(signature(&mut d), [1, 1, 0x14, 0xEB]);
    d.write_reg(REG_LBA_HIGH, 0x55);
    d.write_reg(REG_ALT_STATUS, CTL_SRST);
    assert_eq!(d.read_reg(REG_STATUS), ST_BSY);
    d.write_reg(REG_ALT_STATUS, 0);
    assert_eq!(signature(&mut d), [1, 1, 0x14, 0xEB]);
    assert_eq!(d.read_reg(REG_STATUS), 0);
    d.write_reg(REG_LBA_HIGH, 0x55);
    d.write_reg(REG_STATUS, CMD_DEVICE_RESET);
    assert!(!d.irq_pending());
    assert_eq!(signature(&mut d), [1, 1, 0x14, 0xEB]);
}

#[test]
fn identify_packet_device_describes_a_polled_cdrom() {
    let mut d = cd();
    d.write_reg(REG_STATUS, CMD_IDENTIFY_PACKET);
    assert!(d.irq_pending());
    assert_eq!(d.read_reg(REG_STATUS), OK | ST_DRQ);
    let w: Vec<u16> = (0..256).map(|_| d.read_data()).collect();
    assert_eq!(w[0], 0x8580);
    assert_eq!(w[0] >> 8 & 0x1F, 5, "CD-ROM");
    assert_eq!(w[49] & 0x0100, 0, "no DMA");
    assert_eq!(w[27].to_be_bytes(), *b"hv");
    assert_eq!(d.read_reg(REG_STATUS), OK);
    assert!(!d.irq_pending());
}

#[test]
fn unit_ready_inquiry_and_capacity() {
    let mut d = cd();
    assert_eq!(run(&mut d, &[0x00], 0), (vec![], vec![]));
    assert_eq!(d.read_reg(REG_ALT_STATUS), OK);
    let (i, _) = run(&mut d, &[0x12, 0, 0, 0, 36], 0xFFFF);
    assert_eq!(i.len(), 36);
    assert_eq!(&i[..2], &[0x05, 0x80]);
    assert_eq!(&i[8..16], b"HVMKIT  ");
    // an odd allocation length is reported as it is
    let (i, bursts) = run(&mut d, &[0x12, 0, 0, 0, 5], 64);
    assert_eq!((i.len(), bursts), (5, vec![5]));
    let (c, _) = run(&mut d, &[0x25], 8);
    assert_eq!(c, [0, 0, 0, 39, 0, 0, 8, 0]);
    // an allocation length of 0 is a command with no data
    assert_eq!(run(&mut d, &[0x12], 0).0, Vec::<u8>::new());
}

#[test]
fn reads_return_the_image_in_bursts_within_the_byte_count_limit() {
    let img = image(BLOCKS);
    for limit in [2u16, 3, 512, 2048, 2049, 5000, 0x8000, 0xFFFE, 0xFFFF] {
        for (packet, lba, n) in [(read10(3, 5), 3, 5), (read12(39, 1), 39, 1)] {
            let mut d = cd();
            let (data, bursts) = run(&mut d, &packet, limit);
            assert_eq!(data, img[lba * 2048..(lba + n) * 2048], "limit {limit}");
            let even = usize::from(limit.min(0xFFFE)) & !1;
            assert_eq!(bursts.len(), data.len().div_ceil(even));
            assert_eq!(d.stats().blocks_read, n as u64);
        }
    }
    let mut d = cd();
    assert_eq!(run(&mut d, &read10(40, 0), 2048).0, Vec::<u8>::new());
    assert_eq!(d.read_reg(REG_ALT_STATUS), OK);
}

#[test]
fn a_dword_reader_gets_the_same_bytes() {
    let mut d = cd();
    d.write_reg(REG_LBA_MID, 0);
    d.write_reg(REG_LBA_HIGH, 8);
    d.write_reg(REG_STATUS, CMD_PACKET);
    for c in read10(1, 2).chunks(4) {
        d.port_write(REG_DATA, 4, u32::from_le_bytes(c.try_into().unwrap()));
    }
    let data: Vec<u8> = (0..1024)
        .flat_map(|_| d.port_read(REG_DATA, 4).to_le_bytes())
        .collect();
    assert_eq!(data, image(BLOCKS)[2048..3 * 2048]);
    assert_eq!(d.read_reg(REG_STATUS), OK);
}

#[test]
fn out_of_range_and_unusable_requests_fail_with_sense() {
    let mut d = cd();
    for p in [
        read10(40, 1),
        read10(39, 2),
        read10(u32::MAX, 0xFFFF),
        read12(0, u32::MAX),
        read12(u32::MAX, u32::MAX),
    ] {
        assert_eq!(fails(&mut d, &p), (0x05, 0x21), "{p:?}");
    }
    assert_eq!(d.stats().blocks_read, 0);
    assert_eq!(sense(&mut d), (0, 0), "REQUEST SENSE cleared it");
    assert_eq!(fails(&mut d, &[0x2A]), (0x05, 0x20), "no WRITE");
    assert_eq!(fails(&mut d, &[0x55]), (0x05, 0x20), "no MODE SELECT");
    assert_eq!(fails(&mut d, &[0x1A]), (0x05, 0x20), "no MODE SENSE(6)");
    assert_eq!(fails(&mut d, &[0x12, 1, 0x80, 0, 36]), (0x05, 0x24));
    assert_eq!(fails(&mut d, &[0x5A, 0, 0x0E]), (0x05, 0x24));
    assert_eq!(fails(&mut d, &[0x43, 0, 0x02]), (0x05, 0x24));
    assert_eq!(fails(&mut d, &[0x43, 0, 0, 0, 0, 0, 2]), (0x05, 0x24));
    // data to send and a limit that holds no word
    for limit in [0, 1] {
        assert_eq!(run(&mut d, &read10(0, 1), limit).0, Vec::<u8>::new());
        assert_eq!(sense(&mut d), (0x05, 0x24));
    }
}

#[test]
fn toc_in_lba_msf_and_the_old_format_byte() {
    let mut d = cd();
    let (t, _) = run(&mut d, &[0x43, 0, 0, 0, 0, 0, 0, 0x03, 0x24], 0xFFFE);
    assert_eq!(
        t,
        [
            0, 18, 1, 1, 0, 0x14, 1, 0, 0, 0, 0, 0, 0, 0x14, 0xAA, 0, 0, 0, 0, 40
        ]
    );
    let (t, _) = run(&mut d, &[0x43, 2, 0, 0, 0, 0, 0xAA, 0, 12], 0xFFFE);
    assert_eq!(t, [0, 10, 1, 1, 0, 0x14, 0xAA, 0, 0, 0, 2, 40]);
    // the header alone, as a driver asks first
    let (t, _) = run(&mut d, &[0x43, 0, 0, 0, 0, 0, 0, 0, 4], 0xFFFE);
    assert_eq!(t, [0, 18, 1, 1]);
    for p in [
        [0x43, 0, 1, 0, 0, 0, 0, 0, 12, 0],
        [0x43, 0, 0, 0, 0, 0, 0, 0, 12, 0x40],
    ] {
        let (t, _) = run(&mut d, &p, 0xFFFE);
        assert_eq!(t, [0, 10, 1, 1, 0, 0x14, 1, 0, 0, 0, 0, 0]);
    }
}

#[test]
fn mode_sense_pages() {
    let mut d = cd();
    let (m, _) = run(&mut d, &[0x5A, 0, 0x2A, 0, 0, 0, 0, 0, 64], 0xFFFE);
    assert_eq!((m.len(), m[1], m[8], m[9]), (28, 26, 0x2A, 0x12));
    assert_eq!(m[14] & 0x09, 0x09, "locks and ejects");
    let (m, _) = run(&mut d, &[0x5A, 0, 0x3F, 0, 0, 0, 0, 0, 64], 0xFFFE);
    assert_eq!((m.len(), m[8], m[16]), (36, 0x01, 0x2A));
    let (m, _) = run(&mut d, &[0x5A, 0, 0x01, 0, 0, 0, 0, 0, 8], 0xFFFE);
    assert_eq!(m.len(), 8);
}

#[test]
fn lock_eject_and_load() {
    let mut d = cd();
    run(&mut d, &[0x1E, 0, 0, 0, 1], 0);
    assert!(d.removal_prevented());
    assert_eq!(fails(&mut d, &[0x1B, 0, 0, 0, 2]), (0x05, 0x53));
    assert!(!d.tray_open());
    run(&mut d, &[0x1E, 0, 0, 0, 0], 0);
    run(&mut d, &[0x1B, 0, 0, 0, 2], 0);
    assert!(d.tray_open());
    for p in [&[0x00][..], &[0x25], &[0x28], &[0x43], &[0xA8]] {
        assert_eq!(fails(&mut d, p), (0x02, 0x3A), "{p:?}");
    }
    run(&mut d, &[0x1B, 0, 0, 0, 3], 0);
    assert!(!d.tray_open());
    run(&mut d, &[0x00], 0);
    assert_eq!(d.read_reg(REG_ALT_STATUS), OK);
    // start without the load/eject bit moves nothing
    run(&mut d, &[0x1B, 0, 0, 0, 0], 0);
    assert!(!d.tray_open());
}

#[test]
fn an_image_under_one_block_is_no_medium_and_a_tail_is_hidden() {
    let mut d = AtapiCdrom::new(MemBackend::new(3));
    assert_eq!(fails(&mut d, &[0x00]), (0x02, 0x3A));
    let mut d = AtapiCdrom::new(MemBackend::new(7));
    assert_eq!(d.blocks(), 1);
    assert_eq!(fails(&mut d, &read10(1, 1)), (0x05, 0x21));
}

/// A backend that fails at and after one sector.
struct Bad(u64);
impl BlockBackend for Bad {
    fn len_sectors(&self) -> u64 {
        64
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        buf.fill(7);
        if sector >= self.0 {
            return Err(BlkError::Io);
        }
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlkError> {
        panic!("a CD-ROM never writes")
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        panic!("a CD-ROM never flushes")
    }
}

#[test]
fn a_backend_failure_is_a_medium_error() {
    let mut d = AtapiCdrom::new(Bad(0));
    assert_eq!(fails(&mut d, &read10(0, 1)), (0x03, 0x11));
    // the second block fails after the burst was announced: DRQ drops and the rest reads zero
    let mut d = AtapiCdrom::new(Bad(4));
    let (data, _) = run(&mut d, &read10(0, 2), 0xFFFE);
    assert_eq!(&data[..2048], &[7; 2048][..]);
    assert_eq!(&data[2048..], &[0; 2048][..]);
    assert_eq!(d.read_reg(REG_ERROR) >> 4, 0x03);
}

#[test]
fn wrong_state_accesses_are_refused_and_counted() {
    let mut d = cd();
    assert_eq!(d.read_data(), 0);
    d.write_data(0x1234);
    assert_eq!(d.stats().stray_data, 2);
    d.write_reg(REG_LBA_MID, 0);
    d.write_reg(REG_LBA_HIGH, 8);
    d.write_reg(REG_STATUS, CMD_PACKET);
    // reading during the command phase, another command and the task file
    assert_eq!(d.read_data(), 0);
    d.write_reg(REG_STATUS, CMD_PACKET);
    d.write_reg(REG_LBA_MID, 9);
    assert_eq!(d.stats().ignored_commands, 1);
    assert_eq!(d.stats().ignored_writes, 1);
    for c in read10(0, 1).chunks(2) {
        d.write_data(u16::from_le_bytes([c[0], c[1]]));
    }
    // writing during the data phase changes nothing
    d.write_data(0xFFFF);
    d.write_reg(REG_STATUS, CMD_IDENTIFY_PACKET);
    assert_eq!(d.stats().ignored_commands, 2);
    assert_eq!(d.read_data().to_le_bytes(), image(1)[..2]);
    // DEVICE RESET ends a transfer
    d.write_reg(REG_STATUS, CMD_DEVICE_RESET);
    assert!(!d.transfer_active());
    assert_eq!(d.read_data(), 0);
    // DMA and overlap are refused
    for features in [1, 2] {
        d.write_reg(REG_ERROR, features);
        d.write_reg(REG_STATUS, CMD_PACKET);
        assert_eq!(d.read_reg(REG_STATUS), OK | ST_ERR);
    }
    // nIEN masks the line
    d.write_reg(REG_ALT_STATUS, CTL_NIEN);
    d.write_reg(REG_STATUS, CMD_IDENTIFY_PACKET);
    assert!(!d.irq_pending());
}

fn channel() -> Channel {
    IdeChannel::new(
        Some(AtaDisk::new(MemBackend::from_bytes(image(4)))),
        Some(cd()),
    )
}

fn out(c: &mut Channel, port: u16, v: u8) {
    c.port_write(port, 1, u32::from(v));
}

fn inb(c: &mut Channel, port: u16) -> u8 {
    c.port_read(port, 1) as u8
}

#[test]
fn master_and_slave_share_the_channel() {
    let mut c = channel();
    out(&mut c, REG_DRIVE, 0xB0);
    assert_eq!(inb(&mut c, REG_DRIVE), 0xB0, "an old probe reads it back");
    assert_eq!(inb(&mut c, REG_LBA_MID), 0x14);
    assert_eq!(inb(&mut c, REG_LBA_HIGH), 0xEB);
    out(&mut c, REG_STATUS, CMD_IDENTIFY_PACKET);
    assert!(c.irq_pending());
    out(&mut c, REG_DRIVE, 0xA0);
    assert!(!c.irq_pending(), "only the selected device drives the line");
    assert_eq!(inb(&mut c, REG_STATUS), OK, "the disk saw nothing");
    assert_eq!(inb(&mut c, REG_LBA_MID), 0);
    out(&mut c, REG_DRIVE, 0xB0);
    assert!(c.irq_pending());
    assert_eq!(c.port_read(REG_DATA, 2), 0x8580);

    // the disk works while the CD-ROM is mid-transfer
    out(&mut c, REG_DRIVE, 0xE0);
    out(&mut c, REG_COUNT, 1);
    out(&mut c, REG_LBA_LOW, 2);
    out(&mut c, REG_LBA_MID, 0);
    out(&mut c, REG_LBA_HIGH, 0);
    out(&mut c, REG_STATUS, CMD_READ);
    assert!(c.irq_pending());
    assert_eq!(
        (c.port_read(REG_DATA, 2) as u16).to_le_bytes(),
        image(4)[1024..1026]
    );
    assert_eq!(c.disk().unwrap().stats().commands, 1);
    assert_eq!(c.cdrom().unwrap().stats().commands, 1);

    // SRST resets both and selects device 0
    out(&mut c, REG_DRIVE, 0xB0);
    out(&mut c, REG_ALT_STATUS, CTL_SRST);
    assert_eq!(inb(&mut c, REG_ALT_STATUS), ST_BSY);
    out(&mut c, REG_ALT_STATUS, 0);
    assert_eq!(inb(&mut c, REG_DRIVE), 0xA0);
    assert!(!c.disk().unwrap().transfer_active());
    assert!(!c.cdrom().unwrap().transfer_active());
}

#[test]
fn a_channel_with_one_device() {
    let mut c: Channel = IdeChannel::new(None, Some(cd()));
    assert_eq!(inb(&mut c, REG_STATUS), 0);
    assert_eq!(inb(&mut c, REG_DRIVE), 0);
    out(&mut c, REG_STATUS, CMD_IDENTIFY_PACKET);
    assert!(!c.irq_pending());
    out(&mut c, REG_DRIVE, 0xB0);
    assert_eq!(inb(&mut c, REG_LBA_HIGH), 0xEB);

    let mut c: Channel = IdeChannel::new(Some(AtaDisk::new(MemBackend::new(8))), None);
    out(&mut c, REG_DRIVE, 0xB0);
    assert_eq!(inb(&mut c, REG_STATUS), 0, "device 1 is absent, as before");
    out(&mut c, REG_STATUS, CMD_IDENTIFY);
    assert!(!c.irq_pending());
}

#[test]
fn seeded_hostile_accesses_keep_the_invariants() {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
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
        0x1F8,
    ];
    let bytes = [
        0, 1, 2, 3, 4, 8, 0x12, 0x1B, 0x25, 0x28, 0x43, 0x5A, 0xA0, 0xA1, 0xA8, 0xB0, 0xEC, 0xFF,
    ];
    let mut c = channel();
    let mut packets = 0;
    for _ in 0..20_000 {
        // a well-formed packet command now and then, so that the data phases are reached
        if next(10) == 0 {
            out(&mut c, REG_ALT_STATUS, CTL_SRST);
            out(&mut c, REG_ALT_STATUS, 0);
            out(&mut c, REG_DRIVE, 0xB0);
            out(&mut c, REG_LBA_MID, bytes[next(18) as usize]);
            out(&mut c, REG_LBA_HIGH, next(9) as u8);
            out(&mut c, REG_STATUS, CMD_PACKET);
            let op = [0x03, 0x12, 0x25, 0x28, 0x43, 0x5A, 0xA8][next(7) as usize];
            let read = op == 0x28 || op == 0xA8;
            // bytes 4 and 5: the allocation length, or the low byte of a block address that is usually in range
            let w2 = if read {
                (next(48) << 8) as u32
            } else {
                next(64) as u32
            };
            // bytes 8 and 9: the low end of the transfer or allocation length
            let w4 = if op == 0xA8 {
                (next(4) << 8) as u32
            } else {
                next(64) as u32
            };
            for w in [op, 0, w2, 0, w4, 0] {
                c.port_write(REG_DATA, 2, w);
            }
        }
        for _ in 0..next(200) {
            let port = if next(3) == 0 {
                ports[next(10) as usize]
            } else {
                REG_DATA
            };
            let size = [1, 2, 4][next(3) as usize];
            let before = c.cdrom().unwrap().stats().blocks_read;
            if next(4) == 0 && port != REG_DATA {
                c.port_write(port, size, u32::from(bytes[next(18) as usize]));
            } else {
                c.port_read(port, size);
            }
            assert!(c.cdrom().unwrap().stats().blocks_read - before <= 1);
        }
        let s = inb(&mut c, REG_ALT_STATUS);
        assert!(s & ST_BSY == 0 || s == ST_BSY);
        packets = c.cdrom().unwrap().stats().packets;
    }
    assert!(packets > 100, "{packets}");
    assert!(c.cdrom().unwrap().stats().blocks_read > 100);
}
