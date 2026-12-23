use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use hypervkit_virtio::blk::{BlkError, ReadOnlyMemBackend};
use hypervkit_vmbus::probe::ProbeResponder;
use hypervkit_vmbus_protocol::packet::Packet;

use super::*;
use crate::storvsc::StorvscResponder;
use hypervkit_storvsc_protocol::check_condition_completion;

const ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
];
const SECTORS: u64 = 2048;
const CAP: u32 = 0x1_0000;
/// Guest page frame the single-page requests use.
const PFN: u64 = 0x100;

// ---- The disk and its spy ----

/// Sector `s` of the test image: sector 0 is a protective-MBR-like sector (`55 AA`, type `EE`), the rest a pattern that
/// tells every sector and every byte apart.
fn sector(s: u64) -> Vec<u8> {
    let mut v: Vec<u8> = (0..512u64)
        .map(|i| u8::try_from((s * 31 + i * 7) & 0xff).unwrap())
        .collect();
    if s == 0 {
        v[0x1c2] = 0xee;
        v[510] = 0x55;
        v[511] = 0xaa;
    }
    v
}

fn image() -> Vec<u8> {
    (0..SECTORS).flat_map(sector).collect()
}

#[derive(Debug, Default)]
struct Counts {
    reads: Vec<(u64, usize)>,
    writes: u64,
    flushes: u64,
}

/// A backend that records every call. `huge` fakes a capacity (reads then return zeros); `fail_reads` makes reads fail.
struct Spy {
    inner: ReadOnlyMemBackend,
    counts: Arc<Mutex<Counts>>,
    huge: Option<u64>,
    fail_reads: bool,
}

impl BlockBackend for Spy {
    fn len_sectors(&self) -> u64 {
        self.huge.unwrap_or_else(|| self.inner.len_sectors())
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.counts.lock().unwrap().reads.push((sector, buf.len()));
        if self.fail_reads {
            return Err(BlkError::Io);
        }
        if self.huge.is_some() {
            buf.fill(0);
            return Ok(());
        }
        self.inner.read(sector, buf)
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        self.counts.lock().unwrap().writes += 1;
        Err(BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.counts.lock().unwrap().flushes += 1;
        Ok(())
    }
}

fn spy(huge: Option<u64>, fail_reads: bool) -> (Spy, Arc<Mutex<Counts>>) {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let spy = Spy {
        inner: ReadOnlyMemBackend::from_bytes(image()),
        counts: Arc::clone(&counts),
        huge,
        fail_reads,
    };
    (spy, counts)
}

fn disk() -> (ReadOnlyDisk, Arc<Mutex<Counts>>) {
    let (s, counts) = spy(None, false);
    (ReadOnlyDisk::new(Box::new(s), ID).unwrap(), counts)
}

// ---- Guest memory ----

#[derive(Default)]
struct Ram {
    bytes: BTreeMap<u64, u8>,
    writes: Vec<(u64, usize)>,
    fail_after: Option<usize>,
}

impl Ram {
    fn total(&self) -> u64 {
        self.writes.iter().map(|w| w.1 as u64).sum()
    }
    fn read(&self, gpa: u64, n: usize) -> Vec<u8> {
        (0..n as u64)
            .map(|i| self.bytes.get(&(gpa + i)).copied().unwrap_or(0xcd))
            .collect()
    }
}

impl GuestWrite for Ram {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        if self.fail_after.is_some_and(|n| self.writes.len() >= n) {
            return false;
        }
        for (i, b) in data.iter().enumerate() {
            self.bytes.insert(gpa + i as u64, *b);
        }
        self.writes.push((gpa, data.len()));
        true
    }
}

struct SharedRam(Arc<Mutex<Ram>>);

impl GuestWrite for SharedRam {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        self.0.lock().unwrap().write(gpa, data)
    }
}

// ---- Packets ----

fn vstor_srb(addr: [u8; 3], cdb: &[u8], cdb_len: u8, dtl: u32, data_in: u8) -> Vec<u8> {
    let mut p = vec![0u8; 64];
    p[0..4].copy_from_slice(&3u32.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    p[17..20].copy_from_slice(&addr);
    p[20] = cdb_len;
    p[21] = 0x14;
    p[22] = data_in;
    p[24..28].copy_from_slice(&dtl.to_le_bytes());
    let n = cdb.len().min(16);
    p[28..28 + n].copy_from_slice(&cdb[..n]);
    p
}

fn type9(txid: u64, len: u32, offset: u32, pfns: &[u64], vstor: &[u8]) -> Vec<u8> {
    let payload = 32 + 8 * pfns.len();
    let mut b = vec![0u8; payload + 64];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[2..4].copy_from_slice(&u16::try_from(payload / 8).unwrap().to_le_bytes());
    b[4..6].copy_from_slice(&u16::try_from((payload + 64) / 8).unwrap().to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..28].copy_from_slice(&len.to_le_bytes());
    b[28..32].copy_from_slice(&offset.to_le_bytes());
    for (i, pfn) in pfns.iter().enumerate() {
        b[32 + 8 * i..40 + 8 * i].copy_from_slice(&pfn.to_le_bytes());
    }
    b[payload..].copy_from_slice(vstor);
    b
}

fn inband(txid: u64, vstor: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 16 + vstor.len()];
    b[0..2].copy_from_slice(&6u16.to_le_bytes());
    b[2..4].copy_from_slice(&2u16.to_le_bytes());
    b[4..6].copy_from_slice(&u16::try_from(2 + vstor.len() / 8).unwrap().to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    b[16..].copy_from_slice(vstor);
    b
}

/// A request for the disk with a data buffer of `dtl` bytes at page `PFN` (one page, or two when it crosses), or no
/// buffer in an in-band packet when `dtl` is 0.
fn request(txid: u64, cdb: &[u8], dtl: u32, offset: u32) -> Vec<u8> {
    let v = vstor_srb([0; 3], cdb, u8::try_from(cdb.len()).unwrap(), dtl, 1);
    if dtl == 0 {
        return inband(txid, &v);
    }
    let pages = (u64::from(dtl) + u64::from(offset)).div_ceil(4096);
    let pfns: Vec<u64> = (0..pages).map(|i| PFN + i).collect();
    type9(txid, dtl, offset, &pfns, &v)
}

struct Answer {
    reply: Reply,
    data: Vec<u8>,
}

impl Answer {
    fn status(&self) -> (u8, u8) {
        (self.reply.payload[14], self.reply.payload[15])
    }
    fn dtl(&self) -> u32 {
        u32::from_le_bytes(self.reply.payload[24..28].try_into().unwrap())
    }
}

/// Asks `disk` and reads back the bytes the completion says were transferred.
fn ask(disk: &mut ReadOnlyDisk, cdb: &[u8], dtl: u32) -> Answer {
    let mut ram = Ram::default();
    let reply = answer(disk, &request(0xc1, cdb, dtl, 0), &mut ram, CAP).expect("a completion");
    assert_eq!(reply.packet_type, 0xb);
    assert_eq!((reply.flags, reply.transaction_id), (0, 0xc1));
    assert_eq!(reply.payload.len(), 64);
    let n = u32::from_le_bytes(reply.payload[24..28].try_into().unwrap());
    let data = ram.read(PFN * 4096, usize::try_from(n).unwrap());
    assert_eq!(ram.total(), u64::from(n));
    Answer { reply, data }
}

fn check_condition(a: &Answer, key: u8, asc: u8, ascq: u8) {
    assert_eq!(a.reply.payload, check_condition_completion(key, asc, ascq));
    assert_eq!(a.status(), (0x84, 2));
    assert_eq!(a.dtl(), 0);
    assert_eq!(
        &a.reply.payload[28..46][..8],
        &[0x70, 0, key, 0, 0, 0, 0, 10]
    );
}

// ---- CDBs ----

fn inquiry_cdb(page: Option<u8>, alloc: u16) -> Vec<u8> {
    let [hi, lo] = alloc.to_be_bytes();
    vec![0x12, u8::from(page.is_some()), page.unwrap_or(0), hi, lo, 0]
}

fn report_luns_cdb(alloc: u32) -> Vec<u8> {
    let mut c = vec![0xa0, 0, 0, 0, 0, 0];
    c.extend_from_slice(&alloc.to_be_bytes());
    c.extend_from_slice(&[0, 0]);
    c
}

fn rc10_cdb() -> Vec<u8> {
    vec![0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

fn rc16_cdb(alloc: u32) -> Vec<u8> {
    let mut c = vec![0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0];
    c.extend_from_slice(&alloc.to_be_bytes());
    c.extend_from_slice(&[0, 0]);
    c
}

fn ms6_cdb(page: u8, alloc: u8) -> Vec<u8> {
    vec![0x1a, 0, page, 0, alloc, 0]
}

fn ms10_cdb(page: u8, alloc: u16) -> Vec<u8> {
    let [hi, lo] = alloc.to_be_bytes();
    vec![0x5a, 0, page, 0, 0, 0, 0, hi, lo, 0]
}

fn read10_cdb(lba: u32, blocks: u16) -> Vec<u8> {
    let mut c = vec![0x28, 0];
    c.extend_from_slice(&lba.to_be_bytes());
    c.push(0);
    c.extend_from_slice(&blocks.to_be_bytes());
    c.push(0);
    c
}

fn read16_cdb(lba: u64, blocks: u32) -> Vec<u8> {
    let mut c = vec![0x88, 0];
    c.extend_from_slice(&lba.to_be_bytes());
    c.extend_from_slice(&blocks.to_be_bytes());
    c.extend_from_slice(&[0, 0]);
    c
}

fn write10_cdb(lba: u32, blocks: u16) -> Vec<u8> {
    let mut c = read10_cdb(lba, blocks);
    c[0] = 0x2a;
    c
}

fn write16_cdb(lba: u64, blocks: u32) -> Vec<u8> {
    let mut c = read16_cdb(lba, blocks);
    c[0] = 0x8a;
    c
}

// ---- Goldens: one per command, byte for byte from docs/ghidra-disk-identity-findings.md section 8 ----

#[test]
fn report_luns_is_the_sixteen_bytes_of_one_lun_zero() {
    let (mut d, _) = disk();
    let a = ask(&mut d, &report_luns_cdb(0x10), 0x10);
    assert_eq!(a.status(), (1, 0));
    assert_eq!(
        a.data,
        [0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        "list length 8, 4 reserved, LUN 0"
    );
    assert_eq!(a.reply.payload, {
        let mut e = vec![0u8; 64];
        e[0] = 1;
        e[12] = 0x34;
        e[14] = 1;
        e[24] = 16;
        e
    });
    // The second request of `list_length + 8` bytes gets the same list; a longer buffer gets 16 bytes too.
    assert_eq!(ask(&mut d, &report_luns_cdb(0x40), 0x40).data.len(), 16);
    // An allocation length under 16 is an invalid field, and select report 1 is not served.
    check_condition(&ask(&mut d, &report_luns_cdb(8), 8), 5, 0x24, 0);
    let mut c = report_luns_cdb(0x10);
    c[2] = 1;
    check_condition(&ask(&mut d, &c, 0x10), 5, 0x24, 0);
}

#[test]
fn standard_inquiry_is_thirty_six_bytes_with_a_constant_identity() {
    let (mut d, _) = disk();
    let a = ask(&mut d, &inquiry_cdb(None, 0x24), 0x24);
    assert_eq!(a.status(), (1, 0));
    let mut e = vec![0x00, 0x00, 0x05, 0x02, 0x1f, 0, 0, 0];
    e.extend_from_slice(b"HVMKIT  ");
    e.extend_from_slice(b"VIRTUAL DISK    ");
    e.extend_from_slice(b"0001");
    assert_eq!(a.data, e);
    assert_eq!(a.data.len(), 36);
    // A short allocation length cuts the answer; the reported length is the cut.
    let a = ask(&mut d, &inquiry_cdb(None, 5), 0x24);
    assert_eq!(a.data, e[..5]);
    assert_eq!(a.dtl(), 5);
    // A buffer smaller than the data cuts it too; the completion never claims more than the buffer.
    let a = ask(&mut d, &inquiry_cdb(None, 0xff), 0x10);
    assert_eq!(a.data, e[..16]);
}

#[test]
fn vpd_pages_are_byte_exact() {
    let (mut d, _) = disk();
    assert_eq!(
        ask(&mut d, &inquiry_cdb(Some(0), 0xff), 0xff).data,
        [0x00, 0x00, 0x00, 0x04, 0x00, 0x80, 0x83, 0xb1]
    );
    let mut serial = vec![0x00, 0x80, 0x00, 0x20];
    serial.extend_from_slice(b"112233445566778899AABBCCDDEEFF00");
    assert_eq!(
        ask(&mut d, &inquiry_cdb(Some(0x80), 0xff), 0xff).data,
        serial
    );
    // Association 0 (byte 5 & 0x30 == 0), type 3 NAA, code set 1, 8 bytes whose first nibble is 3.
    assert_eq!(
        ask(&mut d, &inquiry_cdb(Some(0x83), 0xff), 0xff).data,
        [
            0x00, 0x83, 0x00, 0x0c, 0x01, 0x03, 0x00, 0x08, 0x31, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88
        ]
    );
    let b1 = ask(&mut d, &inquiry_cdb(Some(0xb1), 0x40), 0x40).data;
    assert_eq!(b1.len(), 64);
    assert_eq!(&b1[..4], &[0x00, 0xb1, 0x00, 0x3c]);
    assert!(b1[4..].iter().all(|b| *b == 0));
    // 0x89 is not implemented (page 0x00 does not list it), nor is anything else, nor the obsolete CMDDT bit.
    for page in [0x89, 0xb0, 0xb2, 0xb6, 0x01, 0xff] {
        check_condition(
            &ask(&mut d, &inquiry_cdb(Some(page), 0xff), 0xff),
            5,
            0x24,
            0,
        );
    }
    let mut c = inquiry_cdb(None, 0x24);
    c[1] = 2;
    check_condition(&ask(&mut d, &c, 0x24), 5, 0x24, 0);
    // A page code without EVPD is an invalid field.
    let mut c = inquiry_cdb(None, 0x24);
    c[2] = 0x80;
    check_condition(&ask(&mut d, &c, 0x24), 5, 0x24, 0);
}

#[test]
fn the_designator_and_serial_follow_the_id_and_nothing_else() {
    let (back1, _) = spy(None, false);
    let other_id = {
        let mut i = ID;
        i[3] ^= 1;
        i
    };
    let mut d1 = ReadOnlyDisk::new(Box::new(back1), ID).unwrap();
    let (back2, _) = spy(Some(77), false);
    let mut d2 = ReadOnlyDisk::new(Box::new(back2), ID).unwrap();
    let (back3, _) = spy(None, false);
    let mut d3 = ReadOnlyDisk::new(Box::new(back3), other_id).unwrap();
    let page = |d: &mut ReadOnlyDisk| ask(d, &inquiry_cdb(Some(0x83), 0xff), 0xff).data;
    let serial = |d: &mut ReadOnlyDisk| ask(d, &inquiry_cdb(Some(0x80), 0xff), 0xff).data;
    // Same id, different size and contents: the same identity.
    assert_eq!(page(&mut d1), page(&mut d2));
    assert_eq!(serial(&mut d1), serial(&mut d2));
    assert_ne!(page(&mut d1), page(&mut d3));
    assert_ne!(serial(&mut d1), serial(&mut d3));
    // The designator is never blank (the guest treats all 00/20 data as "no identity"), even for an all-zero id.
    let (zero_backend, _) = spy(None, false);
    let mut dz = ReadOnlyDisk::new(Box::new(zero_backend), [0; 16]).unwrap();
    let p = page(&mut dz);
    assert!(p[8..].iter().any(|b| *b != 0 && *b != 0x20));
    assert!(serial(&mut dz)[4..].iter().all(|b| *b == b'0'));
}

#[test]
fn read_capacity_10_and_16_with_the_large_disk_switch() {
    let (mut d, _) = disk();
    // 2048 sectors: last LBA 2047, block length 512.
    let a = ask(&mut d, &rc10_cdb(), 8);
    assert_eq!(a.data, [0, 0, 0x07, 0xff, 0, 0, 0x02, 0x00]);
    let a = ask(&mut d, &rc16_cdb(12), 12);
    assert_eq!(a.data, [0, 0, 0, 0, 0, 0, 0x07, 0xff, 0, 0, 2, 0]);
    let a = ask(&mut d, &rc16_cdb(32), 32);
    assert_eq!(a.data.len(), 32);
    assert!(a.data[12..].iter().all(|b| *b == 0));
    // A disk of exactly 2^32 sectors still fits RC10 (last LBA 0xFFFFFFFF is the switch value, so the guest moves on);
    // one of 2^32 + 5 sectors needs it.
    for (sectors, last) in [
        (1u64 << 32, 0xffff_ffff_u64),
        ((1 << 32) + 5, (1 << 32) + 4),
        (0x0fff_ffff_ffff, 0x0fff_ffff_fffe),
    ] {
        let (s, _) = spy(Some(sectors), false);
        let mut d = ReadOnlyDisk::new(Box::new(s), ID).unwrap();
        assert_eq!(
            ask(&mut d, &rc10_cdb(), 8).data,
            [0xff, 0xff, 0xff, 0xff, 0, 0, 2, 0]
        );
        let mut e = last.to_be_bytes().to_vec();
        e.extend_from_slice(&[0, 0, 2, 0]);
        assert_eq!(ask(&mut d, &rc16_cdb(12), 12).data, e);
    }
    // Under 2^32 sectors the last LBA is exact; 2^32 - 1 sectors give 0xFFFFFFFE.
    let (s, _) = spy(Some(0xffff_ffff), false);
    let mut d = ReadOnlyDisk::new(Box::new(s), ID).unwrap();
    assert_eq!(
        &ask(&mut d, &rc10_cdb(), 8).data[..4],
        &[0xff, 0xff, 0xff, 0xfe]
    );
    // A service action other than 0x10, a PMI bit and a non-zero LBA are invalid fields.
    let mut c = rc16_cdb(12);
    c[1] = 0x11;
    check_condition(&ask(&mut d, &c, 12), 5, 0x24, 0);
    for (i, v) in [(8, 1), (2, 1), (5, 9)] {
        let mut c = rc10_cdb();
        c[i] = v;
        check_condition(&ask(&mut d, &c, 8), 5, 0x24, 0);
    }
}

#[test]
fn an_empty_backend_is_refused_at_construction() {
    let backend = ReadOnlyMemBackend::from_bytes(Vec::new());
    assert_eq!(
        ReadOnlyDisk::new(Box::new(backend), ID).unwrap_err(),
        DiskError::Empty
    );
}

#[test]
fn mode_sense_sets_the_write_protect_bit_in_both_forms() {
    let (mut d, _) = disk();
    // Byte 2 of the 6-byte header, bit 7.
    let a = ask(&mut d, &ms6_cdb(0x3f, 0xc0), 0xc0);
    assert_eq!(a.data, [3, 0, 0x80, 0]);
    assert_eq!(a.status(), (1, 0));
    // Byte 3 of the 10-byte header.
    let a = ask(&mut d, &ms10_cdb(0x3f, 0xc0), 0xc0);
    assert_eq!(a.data, [0, 6, 0, 0x80, 0, 0, 0, 0]);
    // The allocation length cuts them.
    assert_eq!(ask(&mut d, &ms6_cdb(0x3f, 2), 0xc0).data, [3, 0]);
    assert_eq!(ask(&mut d, &ms10_cdb(0x3f, 4), 0xc0).data, [0, 6, 0, 0x80]);
    // Allocation length 0: GOOD with no data.
    let a = ask(&mut d, &ms6_cdb(0x3f, 0), 0xc0);
    assert_eq!((a.status(), a.dtl()), ((1, 0), 0));
    // The caching page and the failure-prediction page are not served (the guest survives that, section 5).
    for page in [0x08, 0x1c] {
        check_condition(&ask(&mut d, &ms6_cdb(page, 0xc0), 0xc0), 5, 0x24, 0);
        check_condition(&ask(&mut d, &ms10_cdb(page, 0xc0), 0xc0), 5, 0x24, 0);
    }
}

#[test]
fn read_10_and_16_return_the_backend_bytes() {
    let (mut d, counts) = disk();
    let a = ask(&mut d, &read10_cdb(3, 2), 1024);
    assert_eq!(a.status(), (1, 0));
    assert_eq!(a.dtl(), 1024);
    assert_eq!(a.data, [sector(3), sector(4)].concat());
    let a = ask(&mut d, &read16_cdb(SECTORS - 1, 1), 512);
    assert_eq!(a.data, sector(SECTORS - 1));
    let a = ask(&mut d, &read10_cdb(0, 1), 512);
    assert_eq!(&a.data[510..], &[0x55, 0xaa]);
    assert_eq!(a.data[0x1c2], 0xee);
    // A zero-length read is GOOD, touches nothing.
    let before = counts.lock().unwrap().reads.len();
    let a = ask(&mut d, &read10_cdb(5, 0), 0);
    assert_eq!((a.status(), a.dtl()), ((1, 0), 0));
    assert_eq!(counts.lock().unwrap().reads.len(), before);
    let s = d.stats();
    assert_eq!((s.reads, s.read_bytes), (3, 1024 + 512 + 512));
    assert_eq!(counts.lock().unwrap().writes, 0);
}

#[test]
fn a_read_crossing_pages_at_an_offset_is_split_per_page() {
    let (mut d, _) = disk();
    // 4 sectors (2048 bytes) starting 0xf00 into the first page: 256 bytes in page 0x100, the rest in page 0x101.
    let mut ram = Ram::default();
    let r = answer(
        &mut d,
        &request(7, &read10_cdb(10, 4), 2048, 0xf00),
        &mut ram,
        CAP,
    )
    .unwrap();
    assert_eq!(r.payload[14], 1);
    assert_eq!(
        ram.writes,
        [(PFN * 4096 + 0xf00, 256), ((PFN + 1) * 4096, 1792)]
    );
    let want: Vec<u8> = (10..14).flat_map(sector).collect();
    let mut got = ram.read(PFN * 4096 + 0xf00, 256);
    got.extend(ram.read((PFN + 1) * 4096, 1792));
    assert_eq!(got, want);
}

#[test]
fn out_of_range_reads_are_illegal_request_21() {
    let (mut d, counts) = disk();
    for cdb in [
        read10_cdb(2048, 1),
        read10_cdb(2047, 2),
        read16_cdb(SECTORS, 1),
        read16_cdb(u64::MAX, 1),
        read16_cdb(u64::MAX - 1, 4),
        read16_cdb(1, u32::MAX),
        read16_cdb(0, 2049),
    ] {
        check_condition(&ask(&mut d, &cdb, 512), 5, 0x21, 0);
    }
    assert!(counts.lock().unwrap().reads.is_empty());
}

#[test]
fn a_read_that_disagrees_with_its_buffer_or_the_cap_is_an_invalid_field() {
    let (mut d, counts) = disk();
    // The buffer is not the transfer length: smaller, larger, none.
    check_condition(&ask(&mut d, &read10_cdb(0, 2), 512), 5, 0x24, 0);
    check_condition(&ask(&mut d, &read10_cdb(0, 1), 1024), 5, 0x24, 0);
    check_condition(&ask(&mut d, &read10_cdb(0, 1), 0), 5, 0x24, 0);
    // RDPROTECT, a CDB shorter than the opcode, and a transfer above the cap (CAP / 512 + 1 blocks).
    let mut c = read10_cdb(0, 1);
    c[1] = 0x20;
    check_condition(&ask(&mut d, &c, 512), 5, 0x24, 0);
    let short = read16_cdb(0, 1);
    check_condition(&ask(&mut d, &short[..10], 512), 5, 0x24, 0);
    let blocks = CAP / 512 + 1;
    let mut ram = Ram::default();
    let big = request(1, &read16_cdb(0, blocks), blocks * 512, 0);
    let r = answer(&mut d, &big, &mut ram, CAP).unwrap();
    assert_eq!(r.payload, check_condition_completion(5, 0x24, 0));
    assert!(ram.writes.is_empty());
    assert!(counts.lock().unwrap().reads.is_empty());
    // A transfer of exactly the cap is served.
    let ok = request(1, &read16_cdb(0, CAP / 512), CAP, 0);
    let r = answer(&mut d, &ok, &mut ram, CAP).unwrap();
    assert_eq!(r.payload[14], 1);
    assert_eq!(counts.lock().unwrap().reads, [(0, CAP as usize)]);
}

#[test]
fn a_backend_read_error_is_a_medium_error_and_nothing_is_written() {
    let (s, counts) = spy(None, true);
    let mut d = ReadOnlyDisk::new(Box::new(s), ID).unwrap();
    let a = ask(&mut d, &read10_cdb(0, 1), 512);
    check_condition(&a, 3, 0x11, 0);
    assert_eq!(d.stats().backend_errors, 1);
    assert_eq!(counts.lock().unwrap().reads.len(), 1);
}

#[test]
fn a_write_is_data_protect_and_never_reaches_the_backend() {
    let (mut d, counts) = disk();
    let writes = [
        write10_cdb(0, 1),
        write16_cdb(0, 1),
        vec![0x0a, 0, 0, 0, 1, 0],
        {
            let mut c = vec![0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0];
            c[9] = 1;
            c
        },
        write10_cdb(u32::MAX, u16::MAX),
        write16_cdb(u64::MAX, u32::MAX),
        vec![0x2a],
        vec![0x8a, 0xff, 0xff],
    ];
    for cdb in &writes {
        // With a buffer (data out), without one, and with a malformed range: always DATA PROTECT, 27h.
        check_condition(&ask(&mut d, cdb, 512), 7, 0x27, 0);
        check_condition(&ask(&mut d, cdb, 0), 7, 0x27, 0);
    }
    let mut ram = Ram::default();
    let mut bad = request(9, &write10_cdb(0, 1), 512, 0);
    bad[20..24].copy_from_slice(&7u32.to_le_bytes());
    let r = answer(&mut d, &bad, &mut ram, CAP).unwrap();
    assert_eq!(r.payload, check_condition_completion(7, 0x27, 0));
    let c = counts.lock().unwrap();
    assert_eq!((c.writes, c.flushes, c.reads.len()), (0, 0, 0));
    assert_eq!(d.stats().writes_refused, 2 * writes.len() as u64 + 1);
    assert!(ram.writes.is_empty());
}

#[test]
fn an_unknown_opcode_is_illegal_request_20() {
    let (mut d, _) = disk();
    for op in [0x08, 0xa8, 0x5e, 0xff, 0x03, 0x37, 0x42] {
        let a = ask(&mut d, &[op, 0, 0, 0, 0, 0], 0);
        check_condition(&a, 5, 0x20, 0);
    }
    // A command with no CDB at all.
    let mut ram = Ram::default();
    let v = vstor_srb([0; 3], &[], 0, 0, 2);
    let r = answer(&mut d, &inband(3, &v), &mut ram, CAP).unwrap();
    assert_eq!(r.payload, check_condition_completion(5, 0x20, 0));
}

fn cdb6(op: u8) -> Vec<u8> {
    vec![op, 0, 0, 0, 0, 0]
}

fn verify10_cdb(lba: u32, blocks: u16) -> Vec<u8> {
    let mut c = vec![0x2f, 0];
    c.extend_from_slice(&lba.to_be_bytes());
    c.push(0);
    c.extend_from_slice(&blocks.to_be_bytes());
    c.push(0);
    c
}

fn verify16_cdb(lba: u64, blocks: u32) -> Vec<u8> {
    let mut c = vec![0x8f, 0];
    c.extend_from_slice(&lba.to_be_bytes());
    c.extend_from_slice(&blocks.to_be_bytes());
    c.extend_from_slice(&[0, 0]);
    c
}

/// GOOD with no data and no byte written to the guest.
fn good_no_data(a: &Answer) {
    assert_eq!(a.status(), (1, 0));
    assert_eq!(a.dtl(), 0);
    assert!(a.data.is_empty());
    // The whole completion, byte for byte, as `storvsc.rs` builds a success with no data.
    assert_eq!(a.reply.payload, completion(SRB_SUCCESS, 0));
}

#[test]
fn the_no_data_commands_are_good_and_never_reach_the_backend() {
    let (mut d, counts) = disk();
    let ten = |op: u8| vec![op, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let sixteen = |op: u8| {
        let mut c = vec![0u8; 16];
        c[0] = op;
        c
    };
    let cases: [Vec<u8>; 8] = [
        cdb6(0x00),
        ten(0x35),
        sixteen(0x91),
        cdb6(0x1b),
        vec![0x1b, 0, 0, 0, 1, 0],
        cdb6(0x1e),
        vec![0x1e, 0, 0, 0, 3, 0],
        vec![0x1e, 0, 0, 0, 0, 0xff],
    ];
    for cdb in &cases {
        good_no_data(&ask(&mut d, cdb, 0));
        // A buffer the guest offered anyway is left untouched and not counted.
        good_no_data(&ask(&mut d, cdb, 512));
    }
    let c = counts.lock().unwrap();
    assert_eq!((c.writes, c.flushes, c.reads.len()), (0, 0, 0));
    assert_eq!(d.stats().check_conditions, 0);
    // A CDB shorter than the opcode needs is an invalid field.
    for (op, short) in [(0x00, 5), (0x1b, 3), (0x1e, 0), (0x35, 9), (0x91, 15)] {
        let cdb = vec![op; short.max(1)];
        let cdb = &cdb[..short];
        let mut ram = Ram::default();
        let v = vstor_srb([0; 3], cdb, u8::try_from(short).unwrap(), 0, 2);
        let r = answer(&mut d, &inband(9, &v), &mut ram, CAP).unwrap();
        // Length 0 has no opcode at all: `20h`; the others are `24h`.
        let asc = if short == 0 { 0x20 } else { 0x24 };
        assert_eq!(r.payload, check_condition_completion(5, asc, 0));
    }
}

#[test]
fn verify_checks_the_range_and_reads_nothing() {
    let (mut d, counts) = disk();
    good_no_data(&ask(&mut d, &verify10_cdb(0, 1), 0));
    good_no_data(&ask(&mut d, &verify10_cdb(2047, 1), 0));
    good_no_data(&ask(&mut d, &verify10_cdb(0, 2048), 0));
    good_no_data(&ask(&mut d, &verify10_cdb(2048, 0), 0));
    good_no_data(&ask(&mut d, &verify16_cdb(0, 2048), 0));
    good_no_data(&ask(&mut d, &verify16_cdb(2047, 1), 0));
    // Past the end: ILLEGAL REQUEST 21h, as a READ is.
    for cdb in [
        verify10_cdb(2047, 2),
        verify10_cdb(2048, 1),
        verify10_cdb(u32::MAX, 0xffff),
        verify16_cdb(2048, 1),
        verify16_cdb(u64::MAX, 2),
        verify16_cdb(1, u32::MAX),
    ] {
        check_condition(&ask(&mut d, &cdb, 0), 5, 0x21, 0);
    }
    // BYTCHK would need a data-out comparison: 24h (unconfirmed bit position).
    for bits in [0x02, 0x04, 0x06] {
        let mut c = verify10_cdb(0, 1);
        c[1] = bits;
        check_condition(&ask(&mut d, &c, 0), 5, 0x24, 0);
        let mut c = verify16_cdb(0, 1);
        c[1] = bits;
        check_condition(&ask(&mut d, &c, 0), 5, 0x24, 0);
    }
    // DPO (bit 4) is only a hint.
    let mut c = verify10_cdb(0, 1);
    c[1] = 0x10;
    good_no_data(&ask(&mut d, &c, 0));
    // Short CDBs.
    check_condition(&ask(&mut d, &verify10_cdb(0, 1)[..9], 0), 5, 0x24, 0);
    check_condition(&ask(&mut d, &verify16_cdb(0, 1)[..15], 0), 5, 0x24, 0);
    let c = counts.lock().unwrap();
    assert_eq!((c.writes, c.flushes, c.reads.len()), (0, 0, 0));
    assert_eq!(d.stats().reads, 0);
}

#[test]
fn mode_select_and_read_6_are_unsupported_and_nothing_is_changed() {
    let (mut d, counts) = disk();
    // MODE SELECT(6) with a caching-page parameter list, as the write-cache toggle sends it; and the (10) form.
    let mut ms6 = vec![0x15, 0x10, 0, 0, 20, 0];
    ms6.truncate(6);
    check_condition(&ask(&mut d, &ms6, 20), 5, 0x20, 0);
    let ms10 = [0x55, 0x10, 0, 0, 0, 0, 0, 0, 24, 0];
    check_condition(&ask(&mut d, &ms10, 24), 5, 0x20, 0);
    // READ(6) and READ(12) are not in the document's table.
    check_condition(&ask(&mut d, &[0x08, 0, 0, 0, 1, 0], 512), 5, 0x20, 0);
    check_condition(
        &ask(&mut d, &[0xa8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0], 512),
        5,
        0x20,
        0,
    );
    // The mode pages did not change.
    let a = ask(&mut d, &ms6_cdb(0x3f, 0xc0), 0xc0);
    assert_eq!(a.data, [3, 0, 0x80, 0]);
    let c = counts.lock().unwrap();
    assert_eq!((c.writes, c.flushes, c.reads.len()), (0, 0, 0));
}

#[test]
fn no_unit_attention_is_ever_raised() {
    // The first command after attach, and every later one, sees the answer it would see any other time.
    let (mut d, _) = disk();
    let first = ask(&mut d, &cdb6(0x00), 0);
    good_no_data(&first);
    for _ in 0..3 {
        good_no_data(&ask(&mut d, &cdb6(0x00), 0));
        let a = ask(&mut d, &rc10_cdb(), 8);
        assert_eq!(a.status(), (1, 0));
    }
    assert_eq!(d.stats().check_conditions, 0);
}

#[test]
fn another_address_is_the_absent_target() {
    let (mut d, counts) = disk();
    for addr in [[1, 0, 0], [0, 1, 0], [0, 0, 1], [7, 1, 254]] {
        let mut ram = Ram::default();
        let v = vstor_srb(addr, &inquiry_cdb(None, 0x24), 6, 0x24, 1);
        let r = answer(&mut d, &type9(5, 0x24, 0, &[PFN], &v), &mut ram, CAP).unwrap();
        assert_eq!(r.payload[14], 1);
        let data = ram.read(PFN * 4096, 36);
        assert_eq!((data[0], data[4]), (0x7f, 0x1f));
        assert_eq!(data.iter().filter(|b| **b != 0).count(), 2);
        let v = vstor_srb(addr, &read10_cdb(0, 1), 10, 0, 2);
        let r = answer(&mut d, &inband(6, &v), &mut ram, CAP).unwrap();
        assert_eq!((r.payload[14], r.payload[15]), (0x20, 0));
    }
    assert_eq!(d.stats().other_address, 8);
    assert_eq!(d.stats().commands, 0);
    assert!(counts.lock().unwrap().reads.is_empty());
}

#[test]
fn a_refused_guest_write_returns_no_completion() {
    let (mut d, _) = disk();
    let mut ram = Ram {
        fail_after: Some(0),
        ..Ram::default()
    };
    assert!(
        answer(
            &mut d,
            &request(1, &inquiry_cdb(None, 36), 36, 0),
            &mut ram,
            CAP
        )
        .is_none()
    );
    assert!(
        answer(
            &mut d,
            &request(1, &read10_cdb(0, 1), 512, 0),
            &mut ram,
            CAP
        )
        .is_none()
    );
    // A buffer-carrying command in an in-band packet has nowhere to write: not answered either.
    let v = vstor_srb([0; 3], &inquiry_cdb(None, 36), 6, 36, 1);
    assert!(answer(&mut d, &inband(1, &v), &mut Ram::default(), CAP).is_none());
}

// ---- The boot sequence, walked through the responder and a model of the Windows class drivers ----

/// A guest model of the commands in `docs/ghidra-scsi-boot-findings.md` section 1, `ghidra-disk-identity-findings.md`
/// section 8 and the partmgr attach (sections 2.1 to 2.2): it sends the handshake, then every command of the boot
/// sequence through the responder's public entry point and checks what each reply must be for the guest to go on.
/// **A model of the decompiles, not a Windows guest.**
struct Guest {
    responder: StorvscResponder,
    ram: Arc<Mutex<Ram>>,
    next_id: u64,
    pending: BTreeSet<u64>,
}

impl Guest {
    fn new(backend: Spy) -> Self {
        let ram = Arc::new(Mutex::new(Ram::default()));
        let responder = StorvscResponder::new()
            .with_profile(StorProfile::WindowsShaped)
            .with_read_only_disk(ReadOnlyDisk::new(Box::new(backend), ID).unwrap())
            .with_guest_write(Box::new(SharedRam(Arc::clone(&ram))));
        Self {
            responder,
            ram,
            next_id: 0,
            pending: BTreeSet::new(),
        }
    }

    /// Sends `bytes` (a whole packet, id replaced by a fresh one) and returns the completion payload of the reply.
    fn send(&mut self, mut bytes: Vec<u8>) -> Vec<u8> {
        self.next_id += 1;
        bytes[8..16].copy_from_slice(&self.next_id.to_le_bytes());
        self.pending.insert(self.next_id);
        let replies = self
            .responder
            .on_packet(&Packet::from_bytes(0, bytes).unwrap());
        assert_eq!(replies.len(), 1, "one reply per request");
        let r = &replies[0];
        assert_eq!(r.packet_type, 0xb, "only a completion completes a request");
        assert!(self.pending.remove(&r.transaction_id), "pending id");
        assert!(r.payload.len().div_ceil(8) * 8 <= 0x40);
        r.payload.clone()
    }

    fn handshake(&mut self) {
        let step = |g: &mut Self, len: usize, operation: u32, version: u16| {
            let mut p = vec![0u8; len];
            p[0..4].copy_from_slice(&operation.to_le_bytes());
            p[12..14].copy_from_slice(&version.to_le_bytes());
            let r = g.send(inband(0, &p));
            assert_eq!(r.len(), len);
            u32::from_le_bytes(r[8..12].try_into().unwrap())
        };
        assert_eq!(step(self, 48, 7, 0), 0);
        assert_eq!(step(self, 48, 9, 0x0a00), 0xc000_0059);
        assert_eq!(step(self, 48, 9, 0x0602), 0);
        assert_eq!(step(self, 64, 10, 0), 0);
        assert_eq!(step(self, 64, 8, 0), 0);
    }

    /// One SRB with `want` bytes of data-in buffer: the completion payload and the bytes the guest finds in its pages.
    fn srb(&mut self, cdb: &[u8], want: u32) -> (Vec<u8>, Vec<u8>) {
        self.ram.lock().unwrap().bytes.clear();
        let reply = self.send(request(0, cdb, want, 0));
        assert_eq!(reply[0], 1);
        let n = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert!(n <= want, "the guest fast-fails on a longer completion");
        assert_eq!(reply[23] & 1, 0, "byte 23 stays zero");
        let data = self.ram.lock().unwrap().read(PFN * 4096, n as usize);
        (reply, data)
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one linear walk of the boot sequence; splitting it would scatter the shared guest model
fn the_whole_boot_scsi_sequence_is_accepted_by_a_model_of_the_windows_stack() {
    let (backend, counts) = spy(None, false);
    let mut g = Guest::new(backend);
    g.handshake();

    // storport: REPORT LUNS with 0x10 bytes, then again with `list_length + 8` if the list did not fit.
    let (r, d) = g.srb(&report_luns_cdb(0x10), 0x10);
    assert_eq!((r[14], r[15]), (1, 0));
    let list = u32::from_be_bytes(d[0..4].try_into().unwrap());
    assert_eq!((d.len(), list), (16, 8));
    assert!(list + 8 <= 0x10, "no second request is needed");
    assert_eq!(&d[8..16], &[0; 8], "LUN 0");

    // INQUIRY 0x24: PQ 0 (byte 0 below 0x20), type 0, additional length <= 0x36 so no second INQUIRY.
    let (r, inq) = g.srb(&inquiry_cdb(None, 0x24), 0x24);
    assert_eq!(r[14], 1);
    assert!(inq[0] == 0 && inq.len() == 36);
    assert!(inq[4] <= 0x36);

    // VPD 00: the flag bits storport sets (0x83 bit 0, 0x80 bit 1, 0x89 bit 2, 0xB1 bit 3, 0xB6 bit 4).
    let (_, p0) = g.srb(&inquiry_cdb(Some(0), 0xff), 0xff);
    let mut flags = 0u32;
    for page in &p0[4..4 + usize::from(p0[3])] {
        flags |= match page {
            0x83 => 1,
            0x80 => 2,
            0x89 => 4,
            0xb1 => 8,
            0xb6 => 16,
            _ => 0,
        };
    }
    assert_eq!(flags, 1 | 2 | 8, "0x83, 0x80 and 0xB1, not 0x89 or 0xB6");
    assert!(p0[4..].windows(2).all(|w| w[0] < w[1]), "ascending");

    // VPD 83: page_length + 4 fits in 0xFF; one designator with association 0, type <= 8, not blank.
    let (_, p83) = g.srb(&inquiry_cdb(Some(0x83), 0xff), 0xff);
    assert_eq!(p83[1], 0x83);
    let total = usize::from(u16::from_be_bytes([p83[2], p83[3]])) + 4;
    assert!(total <= 0xff && total == p83.len());
    let mut at = 4;
    let mut identities = 0;
    while at < total {
        let len = usize::from(p83[at + 3]);
        let data = &p83[at + 4..at + 4 + len];
        if p83[at + 1] & 0x30 == 0 && p83[at + 1] & 0x0f <= 8 && data.iter().any(|b| b & 0xdf != 0)
        {
            identities += 1;
        }
        at += 4 + len;
    }
    assert_eq!((at, identities), (total, 1));

    // VPD 80: a serial that is not blank.
    let (_, p80) = g.srb(&inquiry_cdb(Some(0x80), 0xff), 0xff);
    assert_eq!(p80[1], 0x80);
    assert!(
        p80[4..4 + usize::from(p80[3])]
            .iter()
            .any(|b| b & 0xdf != 0)
    );

    // classpnp media-state and cache probes: TEST UNIT READY first (nothing in the decompiles requires it, a fixed disk
    // may answer GOOD), then the commands the class drivers send after attach. Every one is GOOD with no data.
    for cdb in [
        cdb6(0x00),
        vec![0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x1b, 0, 0, 0, 1, 0],
        vec![0x1e, 0, 0, 0, 0, 0],
        verify10_cdb(0, 8),
    ] {
        let (r, none) = g.srb(&cdb, 0);
        assert_eq!((r[14], r[15], r[21], r[24]), (1, 0, 0, 0));
        assert!(none.is_empty());
    }
    let mut v16 = vec![0u8; 16];
    v16[0] = 0x8f;
    v16[13] = 1;
    let (r, _) = g.srb(&v16, 0);
    assert_eq!((r[14], r[15]), (1, 0));
    // VERIFY past the end is ILLEGAL REQUEST 21h, not retried as anything else.
    let (r, _) = g.srb(&verify10_cdb(2048, 1), 0);
    assert_eq!((r[14], r[15], r[30], r[40]), (0x84, 2, 5, 0x21));

    // classpnp: READ CAPACITY(10): 8 bytes, a power-of-two block length of at least 512, no 16-byte switch.
    let (r, cap) = g.srb(&rc10_cdb(), 8);
    assert_eq!((r[14], cap.len()), (1, 8));
    let last_lba = u32::from_be_bytes(cap[0..4].try_into().unwrap());
    let block = u32::from_be_bytes(cap[4..8].try_into().unwrap());
    assert!(last_lba != 0xffff_ffff && block.is_power_of_two() && block >= 512);
    assert_eq!(u64::from(last_lba) + 1, SECTORS);

    // disk.sys: MODE SENSE(6) page 3F, 0xC0 bytes asked: at least 4 bytes, write-protect bit 7 of byte 2.
    let (r, ms) = g.srb(&ms6_cdb(0x3f, 0xc0), 0xc0);
    assert_eq!(r[14], 1);
    assert!(ms.len() >= 4 && ms[2] & 0x80 != 0);
    assert_eq!(usize::from(ms[0]) + 1, ms.len(), "self-consistent length");

    // partmgr: sector 0 with 55 AA and a protective type EE; no GPT header needed here, so LBA 1 and the last LBA are
    // read as plain sectors too.
    let (_, s0) = g.srb(&read10_cdb(0, 1), 512);
    assert_eq!(s0, sector(0));
    assert_eq!(&s0[510..], &[0x55, 0xaa]);
    assert_eq!(s0[0x1c2], 0xee);
    let (_, s1) = g.srb(&read16_cdb(1, 1), 512);
    assert_eq!(s1, sector(1));
    let (_, sl) = g.srb(&read10_cdb(last_lba, 1), 512);
    assert_eq!(sl, sector(u64::from(last_lba)));
    // A larger read through the SG path (8 sectors across a page boundary).
    let (_, big) = g.srb(&read10_cdb(100, 16), 8192);
    assert_eq!(big, (100..116).flat_map(sector).collect::<Vec<u8>>());

    // A write attempt: DATA PROTECT, which the class driver maps to a write-protected media status without a retry.
    let (r, none) = g.srb(&write10_cdb(0, 1), 512);
    assert_eq!((r[14], r[15], r[21]), (0x84, 2, 18));
    assert_eq!((r[30], r[40], r[41]), (7, 0x27, 0));
    assert!(none.is_empty());

    assert!(g.pending.is_empty());
    let c = counts.lock().unwrap();
    assert_eq!((c.writes, c.flushes), (0, 0));
    let stats = g.responder.disk_stats().unwrap();
    assert_eq!((stats.writes_refused, stats.reads), (1, 4));
    assert_eq!(
        stats.check_conditions, 2,
        "the failed VERIFY and the refused write"
    );
    assert_eq!(g.responder.stats().dropped_srb, 0);
}

// ---- Hostile CDBs ----

fn xorshift(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn pick<T: Copy>(seed: &mut u64, from: &[T]) -> T {
    from[usize::try_from(xorshift(seed) % from.len() as u64).unwrap()]
}

#[test]
#[allow(clippy::too_many_lines)] // one generator and every invariant of one iteration; splitting it would scatter the shared state
fn hostile_cdbs_never_panic_overrun_or_reach_the_backend_writer() {
    const OPS: [u8; 21] = [
        0x12, 0xa0, 0x25, 0x9e, 0x1a, 0x5a, 0x28, 0x88, 0x0a, 0x2a, 0x8a, 0xaa, 0x00, 0x35, 0x91,
        0x1b, 0x1e, 0x2f, 0x8f, 0x15, 0x55,
    ];
    let mut seed = 0x5eed_c0de_1357_9bdf_u64;
    let (s, counts) = spy(None, false);
    let mut d = ReadOnlyDisk::new(Box::new(s), ID).unwrap();
    let mut answered = 0u32;
    let mut successes = 0u32;
    let mut ccs = 0u32;
    let mut no_data_ok = 0u32;
    for _ in 0..6000 {
        let mut cdb = [0u8; 16];
        for b in &mut cdb {
            *b = u8::try_from(xorshift(&mut seed) & 0xff).unwrap();
        }
        if xorshift(&mut seed) % 10 < 7 {
            cdb[0] = pick(&mut seed, &OPS);
        }
        // Make the interesting fields likely: small LBAs, boundary LBAs, small counts, sane service actions.
        let lba = pick(
            &mut seed,
            &[
                0,
                1,
                5,
                SECTORS - 1,
                SECTORS,
                u64::MAX,
                u64::MAX - 3,
                1 << 32,
            ],
        );
        let blocks = pick(&mut seed, &[0u32, 1, 2, 8, 128, 129, 0xffff, u32::MAX]);
        match cdb[0] {
            0x28 if xorshift(&mut seed) % 4 != 0 => {
                cdb[1] &= 0x1f;
                cdb[2..6].copy_from_slice(&u32::try_from(lba & 0xffff_ffff).unwrap().to_be_bytes());
                cdb[7..9].copy_from_slice(&u16::try_from(blocks & 0xffff).unwrap().to_be_bytes());
            }
            0x88 if xorshift(&mut seed) % 4 != 0 => {
                cdb[1] &= 0x1f;
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            }
            0x2f if xorshift(&mut seed) % 4 != 0 => {
                cdb[1] &= 0x10;
                cdb[2..6].copy_from_slice(&u32::try_from(lba & 0xffff_ffff).unwrap().to_be_bytes());
                cdb[7..9].copy_from_slice(&u16::try_from(blocks & 0xffff).unwrap().to_be_bytes());
            }
            0x8f if xorshift(&mut seed) % 4 != 0 => {
                cdb[1] &= 0x10;
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            }
            0x9e if xorshift(&mut seed) % 4 != 0 => cdb[1] = 0x10,
            0x12 if xorshift(&mut seed) % 3 != 0 => cdb[1] &= 1,
            _ => {}
        }
        let mut cdb_len = pick(&mut seed, &[0u8, 1, 6, 10, 12, 16, 16, 16, 17, 40, 255]);
        let mut addr = if xorshift(&mut seed) % 8 == 0 {
            [
                u8::try_from(xorshift(&mut seed) & 7).unwrap(),
                u8::try_from(xorshift(&mut seed) & 3).unwrap(),
                u8::try_from(xorshift(&mut seed) & 3).unwrap(),
            ]
        } else {
            [0; 3]
        };
        let mut dtl = pick(
            &mut seed,
            &[
                0u32,
                1,
                8,
                16,
                36,
                255,
                512,
                1024,
                4096,
                0x1_0000,
                0x2_0000,
                u32::MAX,
            ],
        );
        let n_pfns = usize::try_from(xorshift(&mut seed) % 20).unwrap();
        let mut pfns: Vec<u64> = (0..n_pfns)
            .map(|i| match xorshift(&mut seed) % 20 {
                0 => u64::MAX,
                1 => 1 << 52,
                _ => PFN + i as u64,
            })
            .collect();
        let mut range_len = pick(
            &mut seed,
            &[dtl, dtl, dtl, 0, 1, 0x1_0000, 0x2_0000, u32::MAX],
        );
        let mut range_off = pick(&mut seed, &[0u32, 0, 0, 0xe00, 0xfff, 0x1000, u32::MAX]);
        // A third of the requests are well-formed for the disk, so the data paths run as often as the refusals.
        let sane = xorshift(&mut seed) % 3 == 0;
        if sane && matches!(cdb[0], 0x28 | 0x88) {
            let blocks = 1 + u32::try_from(xorshift(&mut seed) % 20).unwrap();
            let lba = xorshift(&mut seed) % (SECTORS - u64::from(blocks));
            cdb = [0; 16];
            if xorshift(&mut seed) % 2 == 0 {
                cdb[0] = 0x28;
                cdb[2..6].copy_from_slice(&u32::try_from(lba).unwrap().to_be_bytes());
                cdb[7..9].copy_from_slice(&u16::try_from(blocks).unwrap().to_be_bytes());
                cdb_len = 10;
            } else {
                cdb[0] = 0x88;
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
                cdb_len = 16;
            }
            addr = [0; 3];
            dtl = blocks * 512;
            range_len = dtl;
            range_off = 0;
            pfns = (0..u64::from(dtl).div_ceil(4096))
                .map(|i| PFN + i)
                .collect();
        } else if sane {
            dtl = 255;
            range_len = dtl;
            range_off = 0;
            pfns = vec![PFN];
            addr = [0; 3];
        }
        let v = vstor_srb(
            addr,
            &cdb,
            cdb_len,
            dtl,
            u8::try_from(xorshift(&mut seed) % 3).unwrap(),
        );
        let mut bytes = match xorshift(&mut seed) % 10 {
            0 => inband(0x77, &v),
            1 => {
                // A non-SRB kind: the answer is `None`.
                let mut b = inband(0x77, &v);
                b[0] = 7;
                b
            }
            _ => type9(0x77, range_len, range_off, &pfns, &v),
        };
        let corrupt = xorshift(&mut seed) % 15 == 0;
        if corrupt {
            // A corrupt data offset or a truncated packet.
            let cut = usize::try_from(xorshift(&mut seed) % bytes.len() as u64).unwrap();
            if xorshift(&mut seed) % 2 == 0 {
                bytes.truncate(cut);
            } else {
                bytes[2..4].copy_from_slice(&u16::try_from(cut).unwrap().to_le_bytes());
            }
        }
        let cap = pick(&mut seed, &[CAP, CAP, 0x1000, 0x80_0000, 1]);
        let mut ram = Ram {
            fail_after: (xorshift(&mut seed) % 20 == 0)
                .then(|| usize::try_from(xorshift(&mut seed) % 3).unwrap()),
            ..Ram::default()
        };
        let before = counts.lock().unwrap().reads.len();
        let reply = answer(&mut d, &bytes, &mut ram, cap);

        // Whatever was written lies inside the frames of the packet's own array, within a page, and is no more than
        // the buffer the request announced and the cap.
        let frames: BTreeSet<u64> = pfns.iter().copied().collect();
        if !corrupt {
            for (gpa, n) in &ram.writes {
                assert!(frames.contains(&(gpa >> 12)), "write outside the frames");
                assert!((gpa & 0xfff) + *n as u64 <= 4096, "write crossing a page");
            }
            assert!(ram.total() <= u64::from(dtl));
        }
        assert!(ram.total() <= u64::from(cap).max(0x1_0000));
        if let Some(r) = reply {
            answered += 1;
            assert_eq!((r.packet_type, r.flags), (0xb, 0));
            assert_eq!(
                r.transaction_id,
                if corrupt { r.transaction_id } else { 0x77 }
            );
            assert_eq!(r.payload.len(), 64);
            assert_eq!(r.payload[0], 1);
            let (status, scsi) = (r.payload[14], r.payload[15]);
            let reported = u32::from_le_bytes(r.payload[24..28].try_into().unwrap());
            assert!(
                corrupt || reported <= dtl,
                "completion longer than the request"
            );
            match status {
                1 => {
                    successes += 1;
                    if matches!(cdb[0], 0x00 | 0x35 | 0x91 | 0x1b | 0x1e | 0x2f | 0x8f)
                        && addr == [0; 3]
                        && !corrupt
                    {
                        no_data_ok += 1;
                        assert_eq!(reported, 0);
                    }
                    assert_eq!(u64::from(reported), ram.total());
                    assert_eq!(scsi, 0);
                }
                0x84 => {
                    ccs += 1;
                    assert_eq!((scsi, r.payload[21], r.payload[28]), (2, 18, 0x70));
                    assert!(matches!(r.payload[30], 3 | 5 | 7));
                    assert_eq!(reported, 0);
                    assert_eq!(ram.total(), 0);
                }
                0x20 => assert!(corrupt || addr != [0; 3]),
                other => panic!("unexpected srb_status {other:#x}"),
            }
        }
        let c = counts.lock().unwrap();
        assert_eq!((c.writes, c.flushes), (0, 0), "the backend is read only");
        if !corrupt && !matches!(cdb[0], 0x28 | 0x88) {
            assert_eq!(c.reads.len(), before, "only READ reads the backend");
        }
        for (s, n) in &c.reads[before..] {
            assert!(*n as u64 <= u64::from(cap) && s + (*n as u64 / 512) <= SECTORS);
        }
    }
    // The generator reaches every kind of outcome.
    assert!(answered > 1500, "answered {answered}");
    assert!(successes > 100 && ccs > 500, "ok {successes} cc {ccs}");
    assert!(d.stats().writes_refused > 0 && d.stats().reads > 30);
    assert!(
        no_data_ok > 100,
        "no-data commands answered GOOD: {no_data_ok}"
    );
}

#[test]
fn every_opcode_with_every_cdb_length_and_a_buffer_answers_or_refuses_without_panic() {
    let (mut d, counts) = disk();
    for op in 0..=255u8 {
        for len in 0..=17u8 {
            for dtl in [0u32, 36, 512] {
                let mut cdb = [0xffu8; 16];
                cdb[0] = op;
                // Bytes after the opcode: small, valid-looking fields.
                cdb[1] = if op == 0x9e { 0x10 } else { 0 };
                cdb[2..].fill(0);
                let v = vstor_srb([0; 3], &cdb, len, dtl, 1);
                let bytes = if dtl == 0 {
                    inband(1, &v)
                } else {
                    type9(1, dtl, 0, &[PFN], &v)
                };
                let mut ram = Ram::default();
                if let Some(r) = answer(&mut d, &bytes, &mut ram, CAP) {
                    assert_eq!(r.payload.len(), 64);
                    assert!(u32::from_le_bytes(r.payload[24..28].try_into().unwrap()) <= dtl);
                }
            }
        }
    }
    assert_eq!(counts.lock().unwrap().writes, 0);
}

// ---- Completion invariants of the Windows guest (docs/netvsc-validator-ghidra-2026-12-20.md section 7, from decompile;
// no Windows guest run) ----

/// What `VscSrbCompletion` and `VscPostProcessInquiryCommand` need of every completion: packet byte 23 bit 0 clear (so
/// the INQUIRY post-processing never reads `path_id`/`target_id`/`lun`, bytes 17 to 19, which stay zero), `srb_status`
/// one of `{0x01, 0x20, 0x84}` and never `0x08` (a bus rescan), and `sense_info_length` 0 unless `scsi_status` is 2
/// (CHECK CONDITION), where it is 18.
fn assert_completion_invariants(payload: &[u8], what: &str) {
    assert_eq!(payload.len(), 64, "{what}");
    assert_eq!(payload[0..4], 1u32.to_le_bytes(), "{what}: COMPLETE_IO");
    assert_eq!(payload[23] & 1, 0, "{what}: byte 23 bit 0");
    assert_eq!(payload[17..20], [0, 0, 0], "{what}: path/target/lun");
    let (srb_status, scsi_status, sense) = (payload[14], payload[15], payload[21]);
    assert!(
        [0x01, 0x20, 0x84].contains(&srb_status),
        "{what}: srb_status {srb_status:#x}"
    );
    assert_ne!(
        srb_status, 0x08,
        "{what}: SrbStatus 8 triggers a bus rescan"
    );
    if scsi_status == 2 {
        assert_eq!((srb_status, sense), (0x84, 18), "{what}: CHECK CONDITION");
    } else {
        assert_eq!(
            sense, 0,
            "{what}: sense_info_length without CHECK CONDITION"
        );
        assert_eq!(scsi_status, 0, "{what}: scsi_status");
    }
}

#[test]
fn every_completion_keeps_the_windows_guest_invariants() {
    let (mut d, _counts) = disk();
    let mut seen = BTreeSet::new();
    let mut checked = 0u32;
    for addr in [[0u8, 0, 0], [0, 1, 0], [3, 0, 0], [8, 2, 0xff]] {
        for op in 0..=255u8 {
            for len in [0u8, 6, 10, 16] {
                for dtl in [0u32, 36, 512] {
                    let mut cdb = [0u8; 16];
                    cdb[0] = op;
                    cdb[1] = if op == 0x9e { 0x10 } else { 0 };
                    let v = vstor_srb(addr, &cdb, len, dtl, 1);
                    let bytes = if dtl == 0 {
                        inband(1, &v)
                    } else {
                        type9(1, dtl, 0, &[PFN], &v)
                    };
                    let what = format!("addr {addr:?} op {op:#x} len {len} dtl {dtl}");
                    let mut ram = Ram::default();
                    if let Some(r) = answer(&mut d, &bytes, &mut ram, CAP) {
                        assert_completion_invariants(&r.payload, &what);
                        seen.insert(r.payload[14]);
                        checked += 1;
                    }
                    for profile in [StorProfile::LinuxObserved, StorProfile::WindowsShaped] {
                        let mut ram = Ram::default();
                        if let Some(r) = answer_srb_for(&bytes, &mut ram, profile) {
                            // The Linux profile's absent-target INQUIRY completes with the same bytes.
                            assert_completion_invariants(&r.payload, &what);
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 1000, "{checked}");
    // The corpus reached every status the responder can emit.
    assert_eq!(seen, BTreeSet::from([0x01, 0x20, 0x84]));
    // The CHECK CONDITION builder is covered directly too.
    for key in 0..=0x0fu8 {
        assert_completion_invariants(&check_condition_completion(key, 0x20, 0), "builder");
    }
}
