//! Seeded, deterministic, dependency-free differential fuzz of the read-only disk behind
//! `StorvscResponder::with_read_only_disk` (Windows profile) and of the absent-target answer (Linux profile),
//! through the public API only: `ProbeResponder::on_packet` with a guest-write closure.
//!
//! A naive model written from the module notes of `storvsc/disk.rs` (not from its code) predicts, for every
//! well-formed packet, the exact reply (none, GOOD with its byte count, CHECK CONDITION with key, ASC and ASCQ, or
//! "no such LUN"), the exact list of writes handed to guest memory (address and bytes, in order, stopping at the
//! first write the memory refuses) and the exact backend read (sector and length). The generator covers 10-, 12-
//! and 16-byte CDBs, every opcode of the table plus random ones, CDB lengths from 0 to 255, LBA plus length overflow
//! at 2^64, LBAs on the edge and beyond the capacity (three capacities: 2048 sectors, 1 sector and 2^64 - 1
//! sectors), buffers of all sizes, offsets, short or missing frame arrays and frame numbers that overflow.
//! A second, smaller stream of corrupt packets (truncated, data offset or bytes damaged) checks the invariants only.
//!
//! The backend counts every call: it is never written or flushed, and every read stays inside the capacity.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown,
    clippy::type_complexity,
    clippy::struct_excessive_bools
)]

use std::sync::{Arc, Mutex};

use hypervkit_monitor::storvsc::disk::{DiskStats, ReadOnlyDisk};
use hypervkit_monitor::storvsc::{StorProfile, StorvscResponder};
use hypervkit_virtio::blk::{BlkError, BlockBackend};
use hypervkit_vmbus::probe::ProbeResponder;
use hypervkit_vmbus_protocol::packet::Packet;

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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

const ID: [u8; 16] = [
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
];
/// Guest frames the memory backs: 0x1000 up to (not including) 0x1040.
const ARENA: std::ops::Range<u64> = 0x1000..0x1040;

fn pat(sector: u64, i: usize) -> u8 {
    (sector
        .wrapping_mul(31)
        .wrapping_add((i as u64).wrapping_mul(7))
        ^ (sector >> 9)) as u8
}

#[derive(Default)]
struct Log {
    reads: Vec<(u64, usize)>,
    writes: u64,
    flushes: u64,
    out_of_range: u64,
}

struct Backend {
    sectors: u64,
    log: Arc<Mutex<Log>>,
}

impl BlockBackend for Backend {
    fn len_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        let mut l = self.log.lock().unwrap();
        l.reads.push((sector, buf.len()));
        let blocks = (buf.len() / 512) as u128;
        if buf.len() % 512 != 0 || u128::from(sector) + blocks > u128::from(self.sectors) {
            l.out_of_range += 1;
            return Err(BlkError::OutOfRange);
        }
        for (i, b) in buf.iter_mut().enumerate() {
            *b = pat(sector.wrapping_add((i / 512) as u64), i % 512);
        }
        Ok(())
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        self.log.lock().unwrap().writes += 1;
        Err(BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.log.lock().unwrap().flushes += 1;
        Ok(())
    }
    fn read_only(&self) -> bool {
        true
    }
}

type Writes = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

struct Rig {
    r: StorvscResponder,
    sectors: u64,
    cap: u32,
    log: Arc<Mutex<Log>>,
    writes: Writes,
}

fn rig(sectors: u64, cap: u32, profile: StorProfile) -> Rig {
    let log = Arc::new(Mutex::new(Log::default()));
    let writes: Writes = Arc::new(Mutex::new(Vec::new()));
    let w = Arc::clone(&writes);
    let disk = ReadOnlyDisk::new(
        Box::new(Backend {
            sectors,
            log: Arc::clone(&log),
        }),
        ID,
    )
    .unwrap();
    let mut r = StorvscResponder::new()
        .with_profile(profile)
        .with_max_transfer_bytes(cap)
        .unwrap()
        .with_read_only_disk(disk)
        .with_guest_write(Box::new(move |gpa: u64, d: &[u8]| {
            let pfn = gpa >> 12;
            let ok = ARENA.contains(&pfn) && (gpa & 0xfff) + d.len() as u64 <= 4096;
            if ok {
                w.lock().unwrap().push((gpa, d.to_vec()));
            }
            ok
        }));
    if profile == StorProfile::WindowsShaped {
        // Handshake: BEGIN_INITIALIZATION (48 bytes), QUERY_PROTOCOL_VERSION 0x0602, which moves the layout to 64.
        for (txid, op, ver) in [(1u64, 7u32, 0u16), (2, 9, 0x0602)] {
            let mut v = vec![0u8; 48];
            v[0..4].copy_from_slice(&op.to_le_bytes());
            v[12..14].copy_from_slice(&ver.to_le_bytes());
            let reps = r.on_packet(&Packet::from_bytes(0, inband(txid, 1, &v)).unwrap());
            assert_eq!(reps.len(), 1);
        }
        assert_eq!(r.packet_len(), 64);
    }
    Rig {
        r,
        sectors,
        cap,
        log,
        writes,
    }
}

// ---- packets ----

fn inband(txid: u64, flags: u16, vstor: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 16 + vstor.len()];
    b[0..2].copy_from_slice(&6u16.to_le_bytes());
    b[2..4].copy_from_slice(&2u16.to_le_bytes());
    b[4..6].copy_from_slice(&((2 + vstor.len() / 8) as u16).to_le_bytes());
    b[6..8].copy_from_slice(&flags.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    b[16..].copy_from_slice(vstor);
    b
}

#[derive(Clone, Debug)]
struct Case {
    cdb: [u8; 16],
    cdb_len: u8,
    addr: [u8; 3],
    dtl: u32,
    kind9: bool,
    range_len: u32,
    offset: u32,
    pfns: Vec<u64>,
    txid: u64,
    flags: u16,
}

fn build(c: &Case) -> Vec<u8> {
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(&3u32.to_le_bytes());
    v[4..8].copy_from_slice(&1u32.to_le_bytes());
    v[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    v[17..20].copy_from_slice(&c.addr);
    v[20] = c.cdb_len;
    v[21] = 0x14;
    v[22] = 1;
    v[24..28].copy_from_slice(&c.dtl.to_le_bytes());
    v[28..44].copy_from_slice(&c.cdb);
    if !c.kind9 {
        return inband(c.txid, c.flags, &v);
    }
    let payload = 32 + 8 * c.pfns.len();
    let mut b = vec![0u8; payload + 64];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[2..4].copy_from_slice(&((payload / 8) as u16).to_le_bytes());
    b[4..6].copy_from_slice(&(((payload + 64) / 8) as u16).to_le_bytes());
    b[6..8].copy_from_slice(&c.flags.to_le_bytes());
    b[8..16].copy_from_slice(&c.txid.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..28].copy_from_slice(&c.range_len.to_le_bytes());
    b[28..32].copy_from_slice(&c.offset.to_le_bytes());
    for (i, p) in c.pfns.iter().enumerate() {
        b[32 + 8 * i..40 + 8 * i].copy_from_slice(&p.to_le_bytes());
    }
    b[payload..].copy_from_slice(&v);
    b
}

// ---- generator ----

const OPS: [u8; 24] = [
    0x12, 0xa0, 0x25, 0x9e, 0x1a, 0x5a, 0x28, 0x88, 0x0a, 0x2a, 0x8a, 0xaa, 0x00, 0x35, 0x91, 0x1b,
    0x1e, 0x2f, 0x8f, 0x15, 0x55, 0x08, 0xa8, 0x28,
];

fn gen_case(rng: &mut Rng, sectors: u64) -> Case {
    let mut cdb = [0u8; 16];
    for b in &mut cdb {
        *b = rng.byte();
    }
    cdb[0] = if rng.below(10) < 8 {
        rng.pick(&OPS)
    } else {
        rng.byte()
    };
    let blocks = rng.pick(&[0u32, 1, 1, 2, 3, 8, 16, 64, 127, 128, 129, 0xffff, u32::MAX]);
    let lba = match rng.below(11) {
        0 => 0,
        1 => 1,
        2 => sectors.saturating_sub(1),
        3 => sectors,
        4 => u64::MAX,
        5 => u64::MAX - rng.below(4),
        6 => 1 << 32,
        7 => sectors.saturating_sub(u64::from(blocks)),
        8 => sectors.saturating_sub(u64::from(blocks)).saturating_sub(1),
        _ => rng.below(sectors.min(1 << 20)),
    };
    if rng.below(4) != 0 {
        match cdb[0] {
            0x28 | 0x2f => {
                if rng.below(10) != 0 {
                    cdb[1] &= 0x1f;
                }
                cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
                cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
            }
            0x88 | 0x8f => {
                if rng.below(10) != 0 {
                    cdb[1] &= 0x1f;
                }
                cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            }
            0x9e => {
                cdb[1] = if rng.below(8) == 0 { rng.byte() } else { 0x10 };
                cdb[10..14].copy_from_slice(
                    &rng.pick(&[0u32, 12, 31, 32, 33, 255, u32::MAX])
                        .to_be_bytes(),
                );
            }
            0x12 => {
                cdb[1] = rng.pick(&[0, 1, 1, 2, 3, 0xe1]);
                cdb[2] = rng.pick(&[0, 0, 0x80, 0x83, 0xb1, 0x89, 0xb0, 1]);
                let alloc = rng.pick(&[0u16, 1, 4, 8, 36, 37, 255, 512, 0xffff]);
                cdb[3..5].copy_from_slice(&alloc.to_be_bytes());
            }
            0xa0 => {
                cdb[2] = rng.pick(&[0, 0, 2, 1, 0x11]);
                cdb[6..10]
                    .copy_from_slice(&rng.pick(&[0u32, 15, 16, 17, 255, u32::MAX]).to_be_bytes());
            }
            0x25 => {
                if rng.below(5) != 0 {
                    cdb[2..6].fill(0);
                    cdb[8] = 0;
                }
            }
            0x1a => {
                cdb[2] = rng.pick(&[0x3f, 0x3f, 0x08, 0x1c, 0x7f]);
                cdb[3] = rng.pick(&[0, 0xff, 1]);
                cdb[4] = rng.pick(&[0, 3, 4, 255]);
            }
            0x5a => {
                cdb[2] = rng.pick(&[0x3f, 0x3f, 0x08, 0x1c, 0x7f]);
                cdb[3] = rng.pick(&[0, 0xff, 1]);
                cdb[7..9].copy_from_slice(&rng.pick(&[0u16, 7, 8, 9, 255, 0xffff]).to_be_bytes());
            }
            _ => {}
        }
    }
    let natural = match cdb[0] {
        0x00 | 0x08 | 0x0a | 0x15 | 0x1a | 0x12 | 0x1b | 0x1e | 0xaf => 6,
        0xa0 | 0xa8 | 0xaa => 12,
        0x88 | 0x8a | 0x8f | 0x9e | 0x91 => 16,
        _ => 10,
    };
    let cdb_len = match rng.below(10) {
        0 => rng.pick(&[0u8, 1, 5, 6, 9, 10, 11, 12, 15, 16, 17, 40, 255]),
        _ => natural,
    };
    let addr = if rng.below(8) == 0 {
        [(rng.below(8)) as u8, rng.below(3) as u8, rng.below(3) as u8]
    } else {
        [0; 3]
    };
    let big_read = matches!(cdb[0], 0x28 | 0x88) && blocks > 0 && blocks <= 256;
    let dtl = if big_read && rng.below(10) < 7 {
        blocks * 512
    } else {
        rng.pick(&[
            0u32,
            1,
            4,
            8,
            12,
            16,
            32,
            36,
            64,
            255,
            512,
            1024,
            4096,
            0x1_0000,
            0x2_0000,
            u32::MAX,
        ])
    };
    let kind9 = rng.below(8) != 0;
    let range_len = if rng.below(100) < 65 {
        dtl
    } else {
        rng.pick(&[
            0,
            1,
            dtl.wrapping_add(1),
            dtl.wrapping_sub(1),
            0x1_0000,
            0x1_0001,
            0x2_0000,
            u32::MAX,
        ])
    };
    let offset = match rng.below(10) {
        0..=5 => 0,
        6..=7 => rng.below(4096) as u32,
        _ => rng.pick(&[0xe00, 0xfff, 0x1000, u32::MAX]),
    };
    let need = ((u64::from(range_len) + u64::from(offset)).div_ceil(4096)).min(40) as usize;
    let count = match rng.below(10) {
        0..=5 => need,
        6 => need + 1,
        7 => need.saturating_sub(1),
        8 => 0,
        _ => rng.below(20) as usize,
    };
    let start = ARENA.start + rng.below(24);
    let pfns = (0..count)
        .map(|i| {
            if rng.below(40) == 0 {
                rng.pick(&[u64::MAX, 1 << 52, (1 << 52) - 1, 0x5000, 0])
            } else {
                start + i as u64
            }
        })
        .collect();
    let txid = match rng.below(20) {
        0 => 0,
        1 => rng.next(),
        _ => 0x77,
    };
    let flags = match rng.below(20) {
        0 => 0,
        1 => (rng.next() & 0xffff) as u16,
        _ => 1,
    };
    let mut c = Case {
        cdb,
        cdb_len,
        addr,
        dtl,
        kind9,
        range_len,
        offset,
        pfns,
        txid,
        flags,
    };
    // A quarter of the requests are well-formed reads or capacity queries, so the data paths run as often as the
    // refusals do.
    if rng.below(4) == 0 && sectors > 24 {
        let blocks = 1 + rng.below(20) as u32;
        let lba = rng.below(sectors.min(1 << 20) - 24);
        let wide = rng.below(2) == 0;
        c.cdb = [0; 16];
        if wide {
            c.cdb[0] = 0x88;
            c.cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            c.cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            c.cdb_len = 16;
        } else {
            c.cdb[0] = 0x28;
            c.cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            c.cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
            c.cdb_len = 10;
        }
        c.addr = [0; 3];
        c.kind9 = true;
        c.dtl = blocks * 512;
        c.range_len = c.dtl;
        c.offset = if rng.below(3) == 0 {
            rng.below(4096) as u32
        } else {
            0
        };
        let need = (u64::from(c.range_len) + u64::from(c.offset)).div_ceil(4096) as usize;
        let start = ARENA.start + rng.below(20);
        c.pfns = (0..need).map(|i| start + i as u64).collect();
        c.txid = 0x77;
        c.flags = 1;
    }
    c
}

// ---- the naive model ----

#[derive(Debug, PartialEq, Eq)]
enum Want {
    Drop,
    Good(u32),
    Cc(u8, u8, u8),
    NoLun,
}

#[derive(Debug)]
struct Exp {
    want: Want,
    writes: Vec<(u64, Vec<u8>)>,
    read: Option<(u64, usize)>,
    /// A command the disk counted (a request for address 0).
    command: bool,
    other_address: bool,
    write_refused: bool,
    good_read: bool,
}

impl Exp {
    fn of(want: Want) -> Self {
        Self {
            want,
            writes: Vec::new(),
            read: None,
            command: false,
            other_address: false,
            write_refused: false,
            good_read: false,
        }
    }
}

/// The one validated range of a type-9 packet, from the packet's own fields. `cap` is the largest length allowed.
fn range(c: &Case, cap: u64) -> Option<(u64, u64)> {
    if !c.kind9 {
        return None;
    }
    let (len, off) = (u64::from(c.range_len), u64::from(c.offset));
    if len > cap || off >= 4096 {
        return None;
    }
    let pages = (len + off).div_ceil(4096);
    if pages > c.pfns.len() as u64 {
        return None;
    }
    Some((off, len))
}

/// The writes for `n` bytes of `data` from `off` in the first page; `None` when an address overflows.
fn pieces(c: &Case, off: u64, n: u64, data: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut done = 0u64;
    while done < n {
        let at = off + done;
        let idx = (at / 4096) as usize;
        let in_page = at % 4096;
        let len = (4096 - in_page).min(n - done);
        let pfn = *c.pfns.get(idx)?;
        let gpa = u128::from(pfn) * 4096 + u128::from(in_page);
        if gpa + u128::from(len) > u128::from(u64::MAX) {
            return None;
        }
        out.push((
            gpa as u64,
            data[done as usize..(done + len) as usize].to_vec(),
        ));
        done += len;
    }
    Some(out)
}

/// The outcome of writing `n` bytes: GOOD(n) with every write, or a drop after the writes the memory accepted.
fn finish(c: &Case, off: u64, n: u64, data: &[u8], mut exp: Exp) -> Exp {
    let Some(ws) = pieces(c, off, n, data) else {
        exp.want = Want::Drop;
        return exp;
    };
    let mut good = true;
    for (gpa, d) in ws {
        if ARENA.contains(&(gpa >> 12)) && (gpa & 0xfff) + d.len() as u64 <= 4096 {
            exp.writes.push((gpa, d));
        } else {
            good = false;
            break;
        }
    }
    exp.want = if good {
        Want::Good(n as u32)
    } else {
        Want::Drop
    };
    exp
}

fn data_in(c: &Case, cap: u32, data: &[u8], alloc: u64, mut exp: Exp) -> Exp {
    let want = (data.len() as u64).min(alloc);
    if want == 0 {
        exp.want = Want::Good(0);
        return exp;
    }
    let n = want.min(u64::from(c.dtl));
    if n == 0 {
        exp.want = Want::Drop;
        return exp;
    }
    let Some((off, rlen)) = range(c, u64::from(cap)) else {
        exp.want = Want::Drop;
        return exp;
    };
    let n = n.min(rlen);
    if n == 0 {
        exp.want = Want::Drop;
        return exp;
    }
    finish(c, off, n, data, exp)
}

fn be16(b: &[u8]) -> u64 {
    u64::from(u16::from_be_bytes(b.try_into().unwrap()))
}
fn be32(b: &[u8]) -> u64 {
    u64::from(u32::from_be_bytes(b.try_into().unwrap()))
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().unwrap())
}

fn standard_inquiry() -> Vec<u8> {
    let mut d = vec![0u8; 36];
    d[2] = 5;
    d[3] = 2;
    d[4] = 0x1f;
    d[8..16].copy_from_slice(b"HVMKIT  ");
    d[16..32].copy_from_slice(b"VIRTUAL DISK    ");
    d[32..36].copy_from_slice(b"0001");
    d
}

fn vpd(page: u8) -> Option<Vec<u8>> {
    Some(match page {
        0x00 => vec![0, 0, 0, 4, 0x00, 0x80, 0x83, 0xb1],
        0x80 => {
            let mut p = vec![0, 0x80, 0, 32];
            for b in ID {
                p.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            p
        }
        0x83 => {
            let mut p = vec![0, 0x83, 0, 12, 1, 3, 0, 8];
            let mut naa = ID[..8].to_vec();
            naa[0] = 0x30 | (naa[0] & 0x0f);
            p.extend_from_slice(&naa);
            p
        }
        0xb1 => {
            let mut p = vec![0u8; 64];
            p[1] = 0xb1;
            p[3] = 0x3c;
            p
        }
        _ => return None,
    })
}

/// The answer of `answer_srb_for`: INQUIRY, REPORT LUNS or "no such LUN".
fn absent(c: &Case, windows: bool) -> Exp {
    let exp = Exp::of(Want::Drop);
    let data: Vec<u8> = match (c.cdb_len != 0).then_some(c.cdb[0]) {
        Some(0x12) => {
            let mut d = vec![0u8; 36];
            d[0] = 0x7f;
            d[4] = 0x1f;
            d
        }
        Some(0xa0) => vec![0u8; 8],
        _ => return Exp::of(Want::NoLun),
    };
    let (off, rlen) = if c.kind9 {
        match range(c, 0x1_0000) {
            Some(r) => r,
            None => return exp,
        }
    } else {
        (0, 0)
    };
    let mut n = (data.len() as u64).min(rlen);
    if windows {
        n = n.min(u64::from(c.dtl));
    }
    if n == 0 {
        return exp;
    }
    finish(c, off, n, &data, exp)
}

fn cc(k: u8, a: u8, q: u8) -> Exp {
    Exp::of(Want::Cc(k, a, q))
}

fn disk_model(c: &Case, sectors: u64, cap: u32) -> Exp {
    let n = usize::from(c.cdb_len).min(16);
    let cdb = &c.cdb[..n];
    let inv = || cc(5, 0x24, 0);
    let Some(&op) = cdb.first() else {
        return cc(5, 0x20, 0);
    };
    let base = Exp::of(Want::Drop);
    match op {
        0x0a | 0x2a | 0x8a | 0xaa => {
            let mut e = cc(7, 0x27, 0);
            e.write_refused = true;
            e
        }
        0xa0 => {
            if n < 12 || !matches!(cdb[2], 0 | 2) {
                return inv();
            }
            let alloc = be32(&cdb[6..10]);
            if alloc < 16 {
                return inv();
            }
            let mut d = vec![0u8; 16];
            d[3] = 8;
            data_in(c, cap, &d, alloc, base)
        }
        0x12 => {
            if n < 6 || cdb[1] & 2 != 0 {
                return inv();
            }
            let alloc = be16(&cdb[3..5]);
            let page = match (cdb[1] & 1 != 0, cdb[2]) {
                (false, 0) => standard_inquiry(),
                (true, p) => match vpd(p) {
                    Some(d) => d,
                    None => return inv(),
                },
                _ => return inv(),
            };
            data_in(c, cap, &page, alloc, base)
        }
        0x25 => {
            if n < 10 || cdb[2..6] != [0; 4] || cdb[8] & 1 != 0 {
                return inv();
            }
            let last = (sectors - 1).min(u64::from(u32::MAX)) as u32;
            let mut d = last.to_be_bytes().to_vec();
            d.extend_from_slice(&512u32.to_be_bytes());
            data_in(c, cap, &d, u64::MAX, base)
        }
        0x9e => {
            if n < 16 || cdb[1] & 0x1f != 0x10 {
                return inv();
            }
            let alloc = be32(&cdb[10..14]);
            let mut d = vec![0u8; 32];
            d[0..8].copy_from_slice(&(sectors - 1).to_be_bytes());
            d[8..12].copy_from_slice(&512u32.to_be_bytes());
            data_in(c, cap, &d, alloc, base)
        }
        0x1a | 0x5a => {
            let ten = op == 0x5a;
            if n < if ten { 10 } else { 6 } || cdb[2] & 0x3f != 0x3f || !matches!(cdb[3], 0 | 0xff)
            {
                return inv();
            }
            if ten {
                data_in(c, cap, &[0, 6, 0, 0x80, 0, 0, 0, 0], be16(&cdb[7..9]), base)
            } else {
                data_in(c, cap, &[3, 0, 0x80, 0], u64::from(cdb[4]), base)
            }
        }
        0x00 | 0x1b | 0x1e => {
            if n < 6 {
                inv()
            } else {
                Exp::of(Want::Good(0))
            }
        }
        0x35 | 0x91 => {
            if n < if op == 0x35 { 10 } else { 16 } {
                inv()
            } else {
                Exp::of(Want::Good(0))
            }
        }
        0x2f | 0x8f => {
            let (need, lba, blocks) = if op == 0x2f {
                (
                    10,
                    if n >= 10 { be32(&cdb[2..6]) } else { 0 },
                    if n >= 10 { be16(&cdb[7..9]) } else { 0 },
                )
            } else {
                (
                    16,
                    if n >= 16 { be64(&cdb[2..10]) } else { 0 },
                    if n >= 16 { be32(&cdb[10..14]) } else { 0 },
                )
            };
            if n < need || cdb[1] & 6 != 0 {
                return inv();
            }
            if u128::from(lba) + u128::from(blocks) <= u128::from(sectors) {
                Exp::of(Want::Good(0))
            } else {
                cc(5, 0x21, 0)
            }
        }
        0x28 | 0x88 => {
            let (need, lba, blocks) = if op == 0x28 {
                (
                    10,
                    if n >= 10 { be32(&cdb[2..6]) } else { 0 },
                    if n >= 10 { be16(&cdb[7..9]) } else { 0 },
                )
            } else {
                (
                    16,
                    if n >= 16 { be64(&cdb[2..10]) } else { 0 },
                    if n >= 16 { be32(&cdb[10..14]) } else { 0 },
                )
            };
            if n < need || cdb[1] >> 5 != 0 {
                return inv();
            }
            if blocks == 0 {
                return Exp::of(Want::Good(0));
            }
            if u128::from(lba) + u128::from(blocks) > u128::from(sectors) {
                return cc(5, 0x21, 0);
            }
            let bytes = blocks * 512;
            if bytes > u64::from(cap) || bytes != u64::from(c.dtl) {
                return inv();
            }
            let Some((off, rlen)) = range(c, u64::from(cap)) else {
                return base;
            };
            if rlen < bytes {
                return base;
            }
            let data: Vec<u8> = (0..bytes as usize)
                .map(|i| pat(lba.wrapping_add((i / 512) as u64), i % 512))
                .collect();
            let Some(_) = pieces(c, off, bytes, &data) else {
                return base;
            };
            let mut e = Exp::of(Want::Drop);
            e.read = Some((lba, bytes as usize));
            let mut e = finish(c, off, bytes, &data, e);
            e.good_read = e.want == Want::Good(bytes as u32);
            e
        }
        _ => cc(5, 0x20, 0),
    }
}

fn model(c: &Case, windows: bool, sectors: u64, cap: u32) -> Exp {
    if !windows {
        // The disk is ignored under the Linux profile: every address is the absent target.
        return absent(c, false);
    }
    if c.flags & 1 == 0 || c.txid == 0 {
        return Exp::of(Want::Drop);
    }
    if c.addr != [0; 3] {
        let mut e = absent(c, true);
        e.other_address = true;
        return e;
    }
    let mut e = disk_model(c, sectors, cap);
    e.command = true;
    e
}

// ---- the run ----

struct Tally {
    good: u64,
    cc: u64,
    drop: u64,
    nolun: u64,
    reads: u64,
    opcodes: Vec<u64>,
}

fn check_reply(i: u64, c: &Case, exp: &Exp, reps: &[hypervkit_vmbus::probe::Reply]) {
    match &exp.want {
        Want::Drop => assert!(reps.is_empty(), "case {i}: expected no reply for {c:?}"),
        want => {
            assert_eq!(reps.len(), 1, "case {i}: expected a reply for {c:?}");
            let r = &reps[0];
            assert_eq!(
                (r.packet_type, r.flags, r.transaction_id),
                (0xb, 0, c.txid),
                "case {i}"
            );
            let p = &r.payload;
            assert_eq!(p.len(), 64, "case {i}");
            assert_eq!(p[0], 1, "case {i}");
            let reported = u32::from_le_bytes(p[24..28].try_into().unwrap());
            match want {
                Want::Good(n) => {
                    assert_eq!((p[14], p[15], reported), (1, 0, *n), "case {i}: {c:?}");
                }
                Want::Cc(k, a, q) => {
                    assert_eq!(
                        (p[14], p[15], p[21], p[28]),
                        (0x84, 2, 18, 0x70),
                        "case {i}"
                    );
                    assert_eq!(
                        (p[30], p[35], p[40], p[41]),
                        (*k, 10, *a, *q),
                        "case {i}: {c:?}"
                    );
                    assert_eq!(reported, 0, "case {i}");
                }
                Want::NoLun => assert_eq!((p[14], reported), (0x20, 0), "case {i}"),
                Want::Drop => unreachable!(),
            }
        }
    }
}

fn run(windows: bool, seed: u64, per_rig: u64, rigs: &mut [Rig]) -> Tally {
    let mut rng = Rng::new(seed);
    let mut t = Tally {
        good: 0,
        cc: 0,
        drop: 0,
        nolun: 0,
        reads: 0,
        opcodes: vec![0; 256],
    };
    let mut exp_stats = DiskStats::default();
    let total = per_rig * rigs.len() as u64;
    for i in 0..total {
        let rig = &mut rigs[(i % rigs.len() as u64) as usize];
        let c = gen_case(&mut rng, rig.sectors);
        let exp = model(&c, windows, rig.sectors, rig.cap);
        let bytes = build(&c);
        let p = Packet::from_bytes(0, bytes).unwrap();
        rig.writes.lock().unwrap().clear();
        let before = rig.log.lock().unwrap().reads.len();
        let reps = rig.r.on_packet(&p);
        check_reply(i, &c, &exp, &reps);
        assert_eq!(
            *rig.writes.lock().unwrap(),
            exp.writes,
            "case {i}: writes to guest memory for {c:?}"
        );
        {
            let l = rig.log.lock().unwrap();
            assert_eq!(
                (l.writes, l.flushes, l.out_of_range),
                (0, 0, 0),
                "case {i}: the backend is read only"
            );
            let got: Vec<(u64, usize)> = l.reads[before..].to_vec();
            let want: Vec<(u64, usize)> = exp.read.into_iter().collect();
            assert_eq!(got, want, "case {i}: backend reads for {c:?}");
        }
        t.opcodes[usize::from(c.cdb[0])] += 1;
        match &exp.want {
            Want::Good(_) => t.good += 1,
            Want::Cc(..) => t.cc += 1,
            Want::Drop => t.drop += 1,
            Want::NoLun => t.nolun += 1,
        }
        if exp.good_read {
            t.reads += 1;
        }
        if exp.command {
            exp_stats.commands += 1;
        }
        if exp.other_address {
            exp_stats.other_address += 1;
        }
        if exp.write_refused {
            exp_stats.writes_refused += 1;
        }
        if matches!(exp.want, Want::Cc(..)) && exp.command {
            exp_stats.check_conditions += 1;
        }
        if exp.good_read {
            exp_stats.reads += 1;
            exp_stats.read_bytes += u64::from(c.dtl);
        }
    }
    if windows {
        let mut sum = DiskStats::default();
        for rig in rigs.iter() {
            let s = rig.r.disk_stats().unwrap();
            sum.commands += s.commands;
            sum.reads += s.reads;
            sum.read_bytes += s.read_bytes;
            sum.writes_refused += s.writes_refused;
            sum.check_conditions += s.check_conditions;
            sum.backend_errors += s.backend_errors;
            sum.other_address += s.other_address;
        }
        assert_eq!(sum, exp_stats, "the disk's counters equal the model's");
    }
    for rig in rigs.iter() {
        let s = rig.r.stats();
        assert_eq!(s.replies() + s.dropped(), s.packets + s.refused_oversize);
    }
    t
}

#[test]
fn random_cdbs_against_the_naive_model_windows_profile() {
    let mut rigs = [
        rig(2048, 0x1_0000, StorProfile::WindowsShaped),
        rig(1, 0x1000, StorProfile::WindowsShaped),
        rig(u64::MAX, 0x80_0000, StorProfile::WindowsShaped),
        rig(2048, 0x1_0000, StorProfile::WindowsShaped),
    ];
    let t = run(true, 0xD15C_0001, 5_000, &mut rigs);
    assert!(
        t.good > 3_000 && t.cc > 3_000 && t.drop > 1_000 && t.nolun > 100,
        "{} {} {} {}",
        t.good,
        t.cc,
        t.drop,
        t.nolun
    );
    assert!(t.reads > 500, "good reads: {}", t.reads);
    for op in [
        0x12usize, 0xa0, 0x25, 0x9e, 0x1a, 0x5a, 0x28, 0x88, 0x0a, 0x2a, 0x8a, 0xaa, 0x00, 0x35,
        0x91, 0x1b, 0x1e, 0x2f, 0x8f, 0x15, 0x55,
    ] {
        assert!(t.opcodes[op] > 100, "opcode {op:#x}: {}", t.opcodes[op]);
    }
}

#[test]
fn random_cdbs_against_the_naive_model_linux_profile_ignores_the_disk() {
    let mut rigs = [
        rig(2048, 0x1_0000, StorProfile::LinuxObserved),
        rig(u64::MAX, 0x1_0000, StorProfile::LinuxObserved),
    ];
    let t = run(false, 0xD15C_0002, 10_000, &mut rigs);
    assert!(
        t.good > 300 && t.nolun > 10_000 && t.drop > 500,
        "{} {} {}",
        t.good,
        t.nolun,
        t.drop
    );
}

fn corrupt_run(windows: bool, seed: u64, n: u64) {
    let profile = if windows {
        StorProfile::WindowsShaped
    } else {
        StorProfile::LinuxObserved
    };
    let mut rig = rig(2048, 0x1_0000, profile);
    let mut rng = Rng::new(seed);
    let mut answered = 0u64;
    for i in 0..n {
        let c = gen_case(&mut rng, 2048);
        let mut b = build(&c);
        match rng.below(4) {
            0 => {
                let cut = rng.below(b.len() as u64) as usize;
                b.truncate(cut);
            }
            1 => {
                let v = rng.below(0x400) as u16;
                if b.len() >= 4 {
                    b[2..4].copy_from_slice(&v.to_le_bytes());
                }
            }
            2 => {
                for _ in 0..3 {
                    let at = rng.below(b.len() as u64) as usize;
                    b[at] = rng.byte();
                }
            }
            _ => {
                let v = rng.below(16) as u16;
                b[0..2].copy_from_slice(&v.to_le_bytes());
            }
        }
        let Some(p) = Packet::from_bytes(0, b) else {
            continue;
        };
        rig.writes.lock().unwrap().clear();
        let reps = rig.r.on_packet(&p);
        assert!(reps.len() <= 1, "case {i}");
        for r in &reps {
            answered += 1;
            // A damaged operation word can turn the packet into a handshake request, answered at 48 or 64 bytes.
            assert!(matches!(r.payload.len(), 48 | 64), "case {i}");
        }
        let l = rig.log.lock().unwrap();
        assert_eq!((l.writes, l.flushes, l.out_of_range), (0, 0, 0), "case {i}");
        assert!(
            rig.writes
                .lock()
                .unwrap()
                .iter()
                .all(|(_, d)| d.len() <= 0x1_0000),
            "case {i}"
        );
    }
    assert!(answered > n / 10, "answered {answered}");
}

#[test]
fn corrupt_packets_keep_the_invariants_windows_profile() {
    corrupt_run(true, 0xD15C_0003, 20_000);
}

#[test]
fn corrupt_packets_keep_the_invariants_linux_profile() {
    corrupt_run(false, 0xD15C_0004, 20_000);
}
