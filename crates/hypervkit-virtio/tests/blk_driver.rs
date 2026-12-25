//! A test-only "driver" that finds a virtio-blk device the way Linux does (the PCI harness is the one of
//! `net_driver.rs`: configuration mechanism #1, BAR sizing, capability walk, MSI-X; PCI-level steps unconfirmed,
//! the kernel source is not in the catalogue) and issues block requests over `VecMemory` queues
//! (`virtio:virtio-1.4§5.2.6`).
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hypervkit_mem::GuestMemory;
use hypervkit_virtio::VirtioDevice;
use hypervkit_virtio::blk::{self, BlkDevice, BlockBackend, MemBackend, ReadOnlyMemBackend};
use hypervkit_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hypervkit_virtio::pci::common;
use hypervkit_virtio::queue::DESC_F_WRITE;

use hypervkit_testkit::{QSIZE, World};

const Q: usize = blk::REQUESTQ as usize;
const CAP: u64 = 64;
const WANT: u64 = F_VERSION_1 | blk::F_SIZE_MAX | blk::F_SEG_MAX | blk::F_BLK_SIZE | blk::F_FLUSH;
const HDR: u64 = 0x8000;
const STATUS: u64 = 0x8100;
const DATA: u64 = 0xA000;

type W = World<BlkDevice<MemBackend>>;

fn pattern(sectors: usize, seed: u8) -> Vec<u8> {
    (0..sectors * 512)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

fn world() -> W {
    let mut w =
        World::new(BlkDevice::new(QSIZE, MemBackend::new(CAP)).with_serial("hypervkit-disk-0001"));
    w.enumerate(0x1042);
    w
}

fn up(w: &mut W) {
    w.enable_msix();
    w.bring_up(WANT | F_INDIRECT_DESC | F_EVENT_IDX, 1);
}

/// Chain description: (address, length, device-writable).
type Part = (u64, u32, bool);

/// Publish one chain made of `parts` as descriptors starting at `first`, and kick.
fn submit<D: VirtioDevice>(w: &mut World<D>, first: u16, parts: &[Part]) {
    for (i, &(addr, len, wr)) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let flags = (if wr { DESC_F_WRITE } else { 0 }) | u16::from(!last);
        w.put_desc(
            Q,
            u64::from(first) + i as u64,
            addr,
            len,
            flags,
            first + i as u16 + 1,
        );
    }
    w.publish(Q, first);
    w.kick(Q);
}

fn header<D: VirtioDevice>(w: &mut World<D>, ty: u32, sector: u64) {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&ty.to_le_bytes());
    h[8..16].copy_from_slice(&sector.to_le_bytes());
    assert!(w.mem.write(HDR, &h));
}

fn status<D: VirtioDevice>(w: &World<D>) -> u8 {
    w.mem_bytes(STATUS, 1)[0]
}

/// Write `data` at `sector`, one descriptor per sector.
fn write_sectors(w: &mut W, head: u16, sector: u64, data: &[u8]) {
    header(w, blk::T_OUT, sector);
    assert!(w.mem.write(DATA, data));
    let mut parts: Vec<Part> = vec![(HDR, 16, false)];
    for i in 0..data.len() / 512 {
        parts.push((DATA + 512 * i as u64, 512, false));
    }
    parts.push((STATUS, 1, true));
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(w, head, &parts);
}

fn needs_reset<D: VirtioDevice>(w: &mut World<D>) -> bool {
    w.get_status() & status::DEVICE_NEEDS_RESET != 0
}

#[test]
fn the_driver_finds_the_block_device_and_reads_its_configuration() {
    let mut w = world();
    assert_eq!(w.caps.msix_size, 2, "config + one queue");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x01_80_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1
            | blk::F_SIZE_MAX
            | blk::F_SEG_MAX
            | blk::F_BLK_SIZE
            | blk::F_FLUSH
            | F_INDIRECT_DESC
            | F_EVENT_IDX,
        "no RO, GEOMETRY, MQ, DISCARD, WRITE_ZEROES, ZONED"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 1);
    w.bring_up(WANT, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d, 4), CAP);
    assert_eq!(w.bar_read(d + 4, 4), 0);
    assert_eq!(w.bar_read(d + 8, 4), u64::from(blk::DEFAULT_SIZE_MAX));
    assert_eq!(w.bar_read(d + 12, 4), 6, "126 clamped to queue size 8 - 2");
    assert_eq!(w.bar_read(d + 16, 4), 0, "geometry");
    assert_eq!(w.bar_read(d + 20, 4), 512);
}

#[test]
fn limit_fields_read_zero_when_their_feature_was_not_accepted() {
    let mut w = world();
    w.bring_up(F_VERSION_1, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d, 4), CAP, "capacity is always present");
    assert_eq!(w.bar_read(d + 8, 4), 0);
    assert_eq!(w.bar_read(d + 12, 4), 0);
    assert_eq!(w.bar_read(d + 20, 4), 0);
}

#[test]
fn a_write_then_a_read_round_trips_across_several_descriptors() {
    let mut w = world();
    up(&mut w);
    let data = pattern(3, 1);
    write_sectors(&mut w, 0, 4, &data);
    assert_eq!(
        w.take_used(Q),
        Some((0, 1)),
        "only the status byte was written"
    );
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(
        &w.dev.device().backend().as_bytes()[4 * 512..7 * 512],
        &data[..]
    );
    assert_eq!(w.irqs, [w.msg(1)], "request queue on vector 1");

    // Read it back with a different split: 700 + 836 bytes, status after.
    header(&mut w, blk::T_IN, 4);
    submit(
        &mut w,
        2,
        &[
            (HDR, 16, false),
            (0xC000, 512, true),
            (0xD000, 1024, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((2, 1536 + 1)));
    assert_eq!(status(&w), blk::S_OK);
    let mut got = w.mem_bytes(0xC000, 512);
    got.extend(w.mem_bytes(0xD000, 1024));
    assert_eq!(got, data);
    assert_eq!((w.dev.device().writes(), w.dev.device().reads()), (1, 1));
}

#[test]
fn the_header_and_status_may_share_descriptors_with_the_data() {
    let mut w = world();
    w.bring_up(WANT, 1);
    // Header split 6 + 10 bytes, the second part followed by nothing; data and status in one writable buffer.
    let data = pattern(1, 9);
    assert!(w.dev.device_mut().backend_mut().write(1, &data).is_ok());
    header(&mut w, blk::T_IN, 1);
    submit(
        &mut w,
        0,
        &[(HDR, 6, false), (HDR + 6, 10, false), (0xC000, 513, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 513)));
    assert_eq!(w.mem_bytes(0xC000, 512), data);
    assert_eq!(w.mem_bytes(0xC000 + 512, 1), [blk::S_OK]);
}

#[test]
fn flush_is_counted_and_reaches_the_backend() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(&mut w, 0, &[(HDR, 16, false), (STATUS, 1, true)]);
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(w.dev.device().backend().flushes(), 1);
    assert_eq!(w.dev.device().flushes(), 1);
}

#[test]
fn get_id_returns_the_nul_padded_serial() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_GET_ID, 0);
    assert!(w.mem.write(0xC000, &[0xFFu8; 20]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 20, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 21)));
    assert_eq!(status(&w), blk::S_OK);
    let mut expect = b"hypervkit-disk-0001".to_vec();
    expect.resize(20, 0);
    assert_eq!(w.mem_bytes(0xC000, 20), expect);
}

#[test]
fn a_get_id_buffer_that_is_not_20_bytes_needs_a_reset() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_GET_ID, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 19, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(status(&w), blk::S_IOERR);
}

#[test]
fn out_of_range_requests_fail_with_ioerr_and_change_nothing() {
    let mut w = world();
    w.bring_up(WANT, 1);
    let before = w.dev.device().backend().as_bytes().to_vec();
    // Last sector is fine, one past is not; a sector number that overflows when the length is added is not.
    for (i, (sector, sectors, expect)) in [
        (CAP - 1, 1u32, blk::S_OK),
        (CAP - 1, 2, blk::S_IOERR),
        (CAP, 1, blk::S_IOERR),
        (u64::MAX, 1, blk::S_IOERR),
        (u64::MAX - 1, 2, blk::S_IOERR),
    ]
    .into_iter()
    .enumerate()
    {
        header(&mut w, blk::T_IN, sector);
        assert!(w.mem.write(STATUS, &[0xEE]));
        let head = (i as u16 % 2) * 4;
        submit(
            &mut w,
            head,
            &[
                (HDR, 16, false),
                (DATA, 512 * sectors, true),
                (STATUS, 1, true),
            ],
        );
        let used = w.take_used(Q).unwrap();
        assert_eq!(status(&w), expect, "read of {sectors} at {sector}");
        let want_len = if expect == blk::S_OK { 513 } else { 0 };
        assert_eq!(used, (u32::from(head), want_len));
    }
    // A write past the end.
    write_sectors(&mut w, 0, CAP, &pattern(1, 3));
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_IOERR);
    assert_eq!(w.dev.device().backend().as_bytes(), &before[..]);
    assert!(
        !needs_reset(&mut w),
        "a range error is the driver's I/O error, not a protocol error"
    );
}

#[test]
fn a_read_only_disk_offers_ro_and_refuses_writes() {
    let image = pattern(8, 5);
    let mut w = World::new(BlkDevice::new(
        QSIZE,
        ReadOnlyMemBackend::from_bytes(image.clone()),
    ));
    w.enumerate(0x1042);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_ne!(w.offered() & blk::F_RO, 0);
    w.bring_up(WANT | blk::F_RO, 1);

    header(&mut w, blk::T_OUT, 0);
    assert!(w.mem.write(DATA, &[0xAA; 512]));
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 512, false), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(w.mem_bytes(STATUS, 1), [blk::S_IOERR]);
    assert_eq!(w.dev.device().backend().as_bytes(), &image[..]);

    header(&mut w, blk::T_IN, 2);
    submit(
        &mut w,
        4,
        &[(HDR, 16, false), (0xC000, 512, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((4, 513)));
    assert_eq!(w.mem_bytes(0xC000, 512), &image[1024..1536]);
    assert!(!needs_reset(&mut w));
}

#[test]
fn an_unknown_request_type_is_unsupported() {
    let mut w = world();
    w.bring_up(WANT, 1);
    for ty in [11u32, 13, 14, 10, 0x1234_5678] {
        header(&mut w, ty, 0);
        assert!(w.mem.write(STATUS, &[0xEE]));
        submit(&mut w, 0, &[(HDR, 16, false), (STATUS, 1, true)]);
        let (id, len) = w.take_used(Q).unwrap();
        assert_eq!((id, len), (0, 1));
        assert_eq!(status(&w), blk::S_UNSUPP, "type {ty}");
    }
    assert!(!needs_reset(&mut w));
}

/// `virtio:virtio-1.4§2.7.8.2`: at least `len` bytes, counted from the first device-writable byte, were written.
/// The status byte is the last one, so a request that wrote no data cannot claim any of a longer writable part.
#[test]
fn a_failed_request_with_a_data_buffer_claims_no_bytes_it_did_not_write() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, 0x1234_5678, 0);
    assert!(w.mem.write(0xC000, &[0x5A; 512]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 512, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 0)));
    assert_eq!(status(&w), blk::S_UNSUPP);
    assert_eq!(w.mem_bytes(0xC000, 512), [0x5A; 512]);
}

#[test]
fn a_short_header_or_a_missing_status_needs_a_reset() {
    // Header of 8 bytes.
    let mut w = world();
    w.bring_up(WANT, 1);
    submit(&mut w, 0, &[(HDR, 8, false), (STATUS, 1, true)]);
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.take_used(Q),
        Some((0, 1)),
        "returned with the status written"
    );
    assert_eq!(status(&w), blk::S_IOERR);

    // No writable buffer at all: nowhere to put a status.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    submit(&mut w, 0, &[(HDR, 16, false)]);
    assert!(needs_reset(&mut w));
    assert_eq!(w.take_used(Q), Some((0, 0)));
}

#[test]
fn a_data_length_that_is_not_a_multiple_of_512_needs_a_reset() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 513, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(status(&w), blk::S_IOERR);

    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_OUT, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 100, false), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.dev.device().backend().as_bytes(),
        &vec![0u8; 64 * 512][..]
    );
}

#[test]
fn data_in_the_wrong_direction_needs_a_reset() {
    // A read with device-readable data after the header.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (DATA, 512, false),
            (0xC000, 512, true),
            (STATUS, 1, true),
        ],
    );
    assert!(needs_reset(&mut w));

    // A write with a device-writable data buffer.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_OUT, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 512, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.dev.device().backend().as_bytes(),
        &vec![0u8; 64 * 512][..]
    );

    // A readable buffer after a writable one.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (STATUS, 1, true), (DATA, 4, false)],
    );
    assert!(needs_reset(&mut w));
}

#[test]
fn seg_max_and_size_max_are_enforced() {
    let mut w = World::new(BlkDevice::new(QSIZE, MemBackend::new(CAP)).with_limits(1024, 2));
    w.enumerate(0x1042);
    w.bring_up(WANT, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d + 8, 4), 1024);
    assert_eq!(w.bar_read(d + 12, 4), 2);

    // Two segments of 1024: fine.
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (0xC000, 1024, true),
            (0xD000, 1024, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((0, 2049)));
    assert_eq!(status(&w), blk::S_OK);

    // Three segments: too many.
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (0xC000, 512, true),
            (0xD000, 512, true),
            (0xE000, 512, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((0, 0)));
    assert_eq!(status(&w), blk::S_IOERR);

    // One segment above size_max.
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 1536, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 0)));
    assert_eq!(status(&w), blk::S_IOERR);
    assert!(!needs_reset(&mut w));
}

#[test]
fn an_indirect_chain_is_served_like_a_direct_one() {
    let mut w = world();
    up(&mut w);
    let data = pattern(2, 0x42);
    assert!(w.mem.write(0xC000, &data));
    header(&mut w, blk::T_OUT, 10);
    assert!(w.mem.write(STATUS, &[0xEE]));
    // Table at 0x6000: header, two data buffers, status.
    let table = 0x6000u64;
    let parts: [Part; 4] = [
        (HDR, 16, false),
        (0xC000, 512, false),
        (0xC200, 512, false),
        (STATUS, 1, true),
    ];
    for (i, &(addr, len, wr)) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let flags = (if wr { DESC_F_WRITE } else { 0 }) | u16::from(!last);
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&(i as u16 + 1).to_le_bytes());
        assert!(w.mem.write(table + 16 * i as u64, &b));
    }
    w.put_desc(Q, 0, table, 64, 4, 0); // VIRTQ_DESC_F_INDIRECT
    w.publish(Q, 0);
    w.kick(Q);
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(
        &w.dev.device().backend().as_bytes()[10 * 512..12 * 512],
        &data[..]
    );
}

#[test]
fn several_requests_in_one_kick_are_all_completed_in_order() {
    let mut w = world();
    w.bring_up(WANT, 1);
    let a = pattern(1, 1);
    let b = pattern(1, 2);
    header(&mut w, blk::T_OUT, 0);
    assert!(w.mem.write(DATA, &a));
    assert!(w.mem.write(DATA + 0x1000, &b));
    // Second request's header lives elsewhere.
    let mut h2 = [0u8; 16];
    h2[0..4].copy_from_slice(&blk::T_OUT.to_le_bytes());
    h2[8..16].copy_from_slice(&1u64.to_le_bytes());
    assert!(w.mem.write(HDR + 0x200, &h2));
    for (head, hdr, data, st) in [
        (0u16, HDR, DATA, STATUS),
        (4, HDR + 0x200, DATA + 0x1000, STATUS + 1),
    ] {
        w.put_desc(Q, u64::from(head), hdr, 16, 1, head + 1);
        w.put_desc(Q, u64::from(head) + 1, data, 512, 1, head + 2);
        w.put_desc(Q, u64::from(head) + 2, st, 1, DESC_F_WRITE, 0);
        // chain: header -> data -> status (3 descriptors)
        w.publish(Q, head);
    }
    w.kick(Q);
    assert_eq!(w.take_used(Q).map(|u| u.0), Some(0));
    assert_eq!(w.take_used(Q).map(|u| u.0), Some(4));
    assert_eq!(&w.dev.device().backend().as_bytes()[..512], &a[..]);
    assert_eq!(&w.dev.device().backend().as_bytes()[512..1024], &b[..]);
}
