//! Differential fuzz tests for the virtio device models, written after `hardening.rs` (hostile drivers: loops, wild
//! addresses, bounded work) and the `*_driver.rs` scenario tests. Those show that malformed input is survived; this file
//! shows that *well-formed* input is served exactly: random valid request streams, split over descriptors at random
//! points, are checked against a plain reference model for the block device (a `Vec<u8>` disk), the entropy device
//! (a known byte stream, with the 64 KiB cap), the network device (frames in and out, intact and in order, with the
//! eviction counter of the echo peer) and the balloon (a set of page frame numbers).
//!
//! The shared PCI driver `tests/common/mod.rs` is used as it is (included through `#[path]`, as the other driver tests
//! do); nothing in it was changed.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::missing_panics_doc,
    clippy::unreadable_literal
)]

use std::collections::BTreeSet;

use hvworker_virtio::balloon::{self, BalloonDevice};
use hvworker_virtio::blk::{self, BlkDevice, MemBackend};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::net::{self, EchoBackend, LoopbackBackend, NetDevice};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::rng::MAX_BYTES_PER_REQUEST;
use hvworker_virtio::{EntropyDevice, GuestMemory, VirtioDevice};

#[path = "common/mod.rs"]
mod virtio_driver;
use virtio_driver::{QSIZE, World};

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
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
    /// Splits `total` into `parts` pieces (some possibly empty only if `allow_empty`), each a multiple of `unit`.
    fn split(&mut self, total: usize, parts: usize, unit: usize) -> Vec<usize> {
        assert!(total % unit == 0 && parts >= 1);
        let units = total / unit;
        let mut cuts: Vec<usize> = (0..parts - 1)
            .map(|_| self.below(units as u64 + 1) as usize)
            .collect();
        cuts.sort_unstable();
        let mut out = Vec::new();
        let mut prev = 0;
        for c in cuts.into_iter().chain([units]) {
            out.push((c - prev) * unit);
            prev = c;
        }
        out
    }
}

fn needs_reset<D: VirtioDevice>(w: &mut World<D>) -> bool {
    w.get_status() & status::DEVICE_NEEDS_RESET != 0
}

// ---- block ------------------------------------------------------------------------------------------------------

const CAP_SECTORS: usize = 64;
const HDR: u64 = 0x8000;
const STATUS_AT: u64 = 0x8100;
const DATA: u64 = 0xA000;

/// Publishes `hdr`, `data parts` (device-writable when `write`), and a status byte as one chain from descriptor 0 and
/// kicks. Returns the addresses of the data parts.
fn blk_submit(
    w: &mut World<BlkDevice<MemBackend>>,
    ty: u32,
    sector: u64,
    parts: &[usize],
    write_dir: bool,
) -> Vec<u64> {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&ty.to_le_bytes());
    h[8..16].copy_from_slice(&sector.to_le_bytes());
    assert!(w.mem.write(HDR, &h));
    assert!(w.mem.write(STATUS_AT, &[0xEE]));
    let mut at = DATA;
    let mut addrs = Vec::new();
    let n = parts.len() + 2;
    w.put_desc(0, 0, HDR, 16, 1, 1);
    for (i, &len) in parts.iter().enumerate() {
        // A gap between parts, so a device that assumed contiguity would be caught.
        at += 0x40;
        addrs.push(at);
        let flags = (if write_dir { DESC_F_WRITE } else { 0 }) | 1;
        w.put_desc(0, 1 + i as u64, at, len as u32, flags, 2 + i as u16);
        at += len as u64;
    }
    w.put_desc(0, n as u64 - 1, STATUS_AT, 1, DESC_F_WRITE, 0);
    w.publish(0, 0);
    w.kick(0);
    addrs
}

/// Random valid reads, writes, flushes and id requests against a 64-sector disk, the data split over one to four
/// descriptors at arbitrary byte offsets (so a split inside a sector, and a read buffer that is a different shape from the
/// write that filled it), against a plain `Vec<u8>` model: every read returns what the model holds, every write lands
/// exactly where and only where it should, out-of-range requests fail without touching the disk, `used.len` is
/// the bytes the device wrote, and no valid request ever sets `DEVICE_NEEDS_RESET`.
#[test]
fn the_block_device_matches_a_reference_disk_through_random_valid_requests() {
    let mut rng = Rng::new(0xB10C_D15C);
    let mut w = World::new(
        BlkDevice::new(QSIZE, MemBackend::new(CAP_SECTORS as u64)).with_serial("fuzz-disk"),
    );
    w.enumerate(0x1042);
    w.enable_msix();
    w.bring_up(
        F_VERSION_1
            | blk::F_SIZE_MAX
            | blk::F_SEG_MAX
            | blk::F_BLK_SIZE
            | blk::F_FLUSH
            | F_INDIRECT_DESC
            | F_EVENT_IDX,
        1,
    );
    let mut disk = vec![0u8; CAP_SECTORS * 512];
    let (mut writes, mut reads, mut errs, mut flushes) = (0u32, 0u32, 0u32, 0u32);
    for step in 0..500u32 {
        let ctx = format!("step {step}");
        match rng.below(10) {
            0..=3 => {
                let sectors = 1 + rng.below(4) as usize;
                let sector = if rng.below(8) == 0 {
                    CAP_SECTORS as u64 - 1 + rng.below(3)
                } else {
                    rng.below(CAP_SECTORS as u64)
                };
                let in_range = sector as usize + sectors <= CAP_SECTORS;
                let data = rng.bytes(sectors * 512);
                // Split at arbitrary byte offsets, not sector boundaries.
                let nparts = 1 + rng.below(4) as usize;
                let parts = rng.split(sectors * 512, nparts, 1);
                assert!(w.mem.write(DATA, &vec![0u8; 0x1000]));
                // Lay the data out part by part at the addresses blk_submit will use.
                let mut at = DATA;
                let mut off = 0;
                for &len in &parts {
                    at += 0x40;
                    assert!(w.mem.write(at, &data[off..off + len]));
                    at += len as u64;
                    off += len;
                }
                blk_submit(&mut w, blk::T_OUT, sector, &parts, false);
                let used = w
                    .take_used(0)
                    .unwrap_or_else(|| panic!("{ctx}: write not completed"));
                assert_eq!(
                    used,
                    (0, 1),
                    "{ctx}: only the status byte is device-written"
                );
                if in_range {
                    assert_eq!(w.mem_bytes(STATUS_AT, 1)[0], blk::S_OK, "{ctx}");
                    disk[sector as usize * 512..(sector as usize + sectors) * 512]
                        .copy_from_slice(&data);
                    writes += 1;
                } else {
                    assert_eq!(w.mem_bytes(STATUS_AT, 1)[0], blk::S_IOERR, "{ctx}");
                    errs += 1;
                }
            }
            4..=7 => {
                let sectors = 1 + rng.below(4) as usize;
                let sector = if rng.below(8) == 0 {
                    CAP_SECTORS as u64 - 1 + rng.below(3)
                } else {
                    rng.below(CAP_SECTORS as u64)
                };
                let in_range = sector as usize + sectors <= CAP_SECTORS;
                let nparts = 1 + rng.below(4) as usize;
                let parts = rng.split(sectors * 512, nparts, 1);
                // Poison the destination so a short read shows.
                assert!(w.mem.write(DATA, &vec![0xCC; 0x1000]));
                let addrs = blk_submit(&mut w, blk::T_IN, sector, &parts, true);
                let (head, len) = w
                    .take_used(0)
                    .unwrap_or_else(|| panic!("{ctx}: read not completed"));
                assert_eq!(head, 0);
                if in_range {
                    assert_eq!(w.mem_bytes(STATUS_AT, 1)[0], blk::S_OK, "{ctx}");
                    assert_eq!(
                        len as usize,
                        sectors * 512 + 1,
                        "{ctx}: used length counts data and status"
                    );
                    let mut got = Vec::new();
                    for (a, &l) in addrs.iter().zip(&parts) {
                        got.extend(w.mem_bytes(*a, l));
                    }
                    assert_eq!(
                        got,
                        disk[sector as usize * 512..(sector as usize + sectors) * 512],
                        "{ctx}"
                    );
                    reads += 1;
                } else {
                    assert_eq!(w.mem_bytes(STATUS_AT, 1)[0], blk::S_IOERR, "{ctx}");
                    assert!(len as usize <= sectors * 512 + 1);
                    errs += 1;
                }
            }
            8 => {
                // Flush: header and status only.
                blk_submit(&mut w, blk::T_FLUSH, 0, &[], false);
                assert_eq!(w.take_used(0), Some((0, 1)), "{ctx}");
                assert_eq!(w.mem_bytes(STATUS_AT, 1)[0], blk::S_OK);
                flushes += 1;
            }
            _ => {
                // GET_ID into a 20-byte buffer split in two.
                let cut = 1 + rng.below(19) as usize;
                assert!(w.mem.write(DATA, &[0xCC; 64]));
                let addrs = blk_submit(&mut w, blk::T_GET_ID, 0, &[cut, 20 - cut], true);
                assert_eq!(w.take_used(0), Some((0, 21)), "{ctx}");
                let mut id = w.mem_bytes(addrs[0], cut);
                id.extend(w.mem_bytes(addrs[1], 20 - cut));
                assert_eq!(&id[..9], b"fuzz-disk", "{ctx}");
                assert!(
                    id[9..].iter().all(|&b| b == 0),
                    "{ctx}: the id is NUL padded"
                );
            }
        }
        assert!(
            !needs_reset(&mut w),
            "{ctx}: a valid request set NEEDS_RESET"
        );
        if step % 25 == 0 {
            assert_eq!(
                w.dev.device().backend().as_bytes(),
                &disk[..],
                "{ctx}: disk diverged from the model"
            );
        }
    }
    assert_eq!(w.dev.device().backend().as_bytes(), &disk[..]);
    assert_eq!(
        u64::from(w.dev.device().backend().flushes() as u32),
        u64::from(flushes)
    );
    assert!(
        writes > 80 && reads > 80 && errs > 5 && flushes > 20,
        "w {writes} r {reads} e {errs} f {flushes}"
    );
}

// ---- entropy ----------------------------------------------------------------------------------------------------

/// Random chains of one to four device-writable buffers of 1 byte to 100 000 bytes: each is filled with the next bytes of
/// the source stream, in order across the buffers, and no more than 64 KiB; the used length says exactly how many; the
/// bytes past that stay as the driver left them; and the source is asked for exactly the bytes handed out, so the
/// stream never skips.
#[test]
fn the_entropy_device_hands_out_the_stream_in_order_within_its_cap() {
    let mut rng = Rng::new(0xE7_0F_1C);
    let mut produced = 0usize;
    let mut w = World::with_geometry(
        EntropyDevice::new(
            {
                let mut n = 0u32;
                move |buf: &mut [u8]| {
                    for b in buf {
                        *b = (n.wrapping_mul(2_654_435_761) >> 13) as u8;
                        n += 1;
                    }
                }
            },
            QSIZE,
        ),
        QSIZE,
        0x40000,
    );
    w.enumerate(0x1044);
    w.bring_up(F_VERSION_1, 1);
    let stream = |k: usize| ((k as u32).wrapping_mul(2_654_435_761) >> 13) as u8;
    let mut capped = 0u32;
    for step in 0..200u32 {
        let nparts = 1 + rng.below(4) as usize;
        let lens: Vec<usize> = (0..nparts)
            .map(|_| match rng.below(6) {
                0 => 1 + rng.below(70_000) as usize,
                1 => 1,
                _ => 1 + rng.below(3000) as usize,
            })
            .collect();
        let total: usize = lens.iter().sum();
        // Buffers are spaced out and poisoned with a sentinel.
        let mut at = 0x8000u64;
        let mut addrs = Vec::new();
        for &l in &lens {
            addrs.push(at);
            assert!(w.mem.write(at, &vec![0x5C; l + 8]));
            at += l as u64 + 16;
            assert!(at < 0x3F000, "test layout");
        }
        for (i, (&a, &l)) in addrs.iter().zip(&lens).enumerate() {
            let last = i + 1 == lens.len();
            w.put_desc(
                0,
                i as u64,
                a,
                l as u32,
                DESC_F_WRITE | u16::from(!last),
                i as u16 + 1,
            );
        }
        w.publish(0, 0);
        w.kick(0);
        let want = total.min(MAX_BYTES_PER_REQUEST);
        capped += u32::from(total > MAX_BYTES_PER_REQUEST);
        assert_eq!(w.take_used(0), Some((0, want as u32)), "step {step}");
        let mut k = 0usize;
        for (&a, &l) in addrs.iter().zip(&lens) {
            let got = w.mem_bytes(a, l + 8);
            for (j, &b) in got.iter().enumerate() {
                if j < l && k < want {
                    assert_eq!(b, stream(produced + k), "step {step}: byte {k}");
                    k += 1;
                } else {
                    assert_eq!(
                        b, 0x5C,
                        "step {step}: byte past what was handed out was touched"
                    );
                }
            }
        }
        produced += want;
        assert!(!needs_reset(&mut w));
    }
    assert!(capped > 5, "the 64 KiB cap was reached only {capped} times");
}

// ---- network ----------------------------------------------------------------------------------------------------

fn random_frame(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(6) {
        0 => net::MIN_FRAME,
        1 => 1514,
        _ => net::MIN_FRAME + rng.below(1500) as usize,
    };
    rng.bytes(len)
}

/// Frames of any valid size, with their 12-byte header and body split over one to four descriptors at arbitrary
/// offsets (including inside the header), go out through the loopback peer and come back through receive buffers of random
/// shapes: every frame returns byte for byte and in order, the used lengths are exact (`12 + frame` on receive, 0 on
/// transmit), the counters agree, nothing is dropped, and no valid frame sets `DEVICE_NEEDS_RESET`.
#[test]
fn network_frames_survive_random_descriptor_splits_in_both_directions() {
    let mut rng = Rng::new(0x4E7_F00D);
    let mut w = World::new(NetDevice::new(
        QSIZE,
        [2, 0, 0x5e, 1, 2, 3],
        LoopbackBackend::new(),
    ));
    w.enumerate(0x1041);
    w.bring_up(F_VERSION_1 | net::F_MAC | net::F_STATUS, 2);
    for step in 0..300u32 {
        let ctx = format!("step {step}");
        let head = (4 * (step % 2)) as u16;
        let frame = random_frame(&mut rng);
        // Transmit: header (zeros) then frame, cut anywhere.
        let mut stream = vec![0u8; net::HDR_LEN];
        stream.extend_from_slice(&frame);
        let nparts = 1 + rng.below(4) as usize;
        let parts = rng.split(stream.len(), nparts, 1);
        let (mut at, mut off) = (0x8000u64, 0usize);
        for (i, &l) in parts.iter().enumerate() {
            at += 0x20;
            assert!(w.mem.write(at, &stream[off..off + l]));
            let last = i + 1 == parts.len();
            w.put_desc(
                net::TRANSMITQ.into(),
                u64::from(head) + i as u64,
                at,
                l as u32,
                u16::from(!last),
                head + i as u16 + 1,
            );
            at += l as u64;
            off += l;
        }
        w.publish(net::TRANSMITQ.into(), head);
        w.kick(net::TRANSMITQ.into());
        assert_eq!(
            w.take_used(net::TRANSMITQ.into()),
            Some((u32::from(head), 0)),
            "{ctx}: transmit"
        );

        // Receive: buffers totalling the need plus some slack, cut anywhere.
        let need = net::HDR_LEN + frame.len();
        let total = need + rng.below(200) as usize;
        let nparts = 1 + rng.below(3) as usize;
        let rparts = rng.split(total, nparts, 1);
        let (mut rat, mut addrs) = (0x10000u64, Vec::new());
        for (i, &l) in rparts.iter().enumerate() {
            rat += 0x20;
            addrs.push(rat);
            assert!(w.mem.write(rat, &vec![0x77; l]));
            let last = i + 1 == rparts.len();
            w.put_desc(
                net::RECEIVEQ.into(),
                u64::from(head) + i as u64,
                rat,
                l as u32,
                DESC_F_WRITE | u16::from(!last),
                head + i as u16 + 1,
            );
            rat += l as u64;
        }
        w.publish(net::RECEIVEQ.into(), head);
        w.kick(net::RECEIVEQ.into());
        assert_eq!(
            w.take_used(net::RECEIVEQ.into()),
            Some((u32::from(head), need as u32)),
            "{ctx}: receive"
        );
        let mut got = Vec::new();
        for (&a, &l) in addrs.iter().zip(&rparts) {
            got.extend(w.mem_bytes(a, l));
        }
        assert_eq!(&got[net::HDR_LEN..need], &frame[..], "{ctx}: frame bytes");
        assert!(
            got[need..].iter().all(|&b| b == 0x77),
            "{ctx}: bytes past the frame were touched"
        );
        assert!(!needs_reset(&mut w), "{ctx}");
    }
    let d = w.dev.device();
    assert_eq!((d.transmitted(), d.received()), (300, 300));
    assert_eq!(
        (d.dropped_rx(), d.rejected_tx(), d.dropped_tx_backend()),
        (0, 0, 0)
    );
    assert_eq!(d.backend().pending(), 0);
}

/// Against the echo peer, the frames the peer saw are exactly the transmitted ones, in order, and the record of them is
/// bounded: after hundreds of frames it holds at most `MAX_SEEN_FRAMES`, the last ones, and `seen_evicted` accounts for
/// the rest, so the two always add up to the number transmitted.
#[test]
fn the_echo_peer_records_the_tail_of_what_was_sent_and_counts_the_rest() {
    let mut rng = Rng::new(0xEC40);
    let mut w = World::new(NetDevice::new(
        QSIZE,
        [2, 0, 0x5e, 9, 9, 9],
        EchoBackend::new(),
    ));
    w.enumerate(0x1041);
    w.bring_up(F_VERSION_1 | net::F_MAC | net::F_STATUS, 2);
    let mut all: Vec<Vec<u8>> = Vec::new();
    for step in 0..(net::MAX_SEEN_FRAMES * 3 + 7) as u32 {
        let frame = random_frame(&mut rng);
        let head = (4 * (step % 2)) as u16;
        assert!(w.mem.write(0x8000, &[0u8; net::HDR_LEN]));
        assert!(w.mem.write(0x8100, &frame));
        w.put_desc(1, u64::from(head), 0x8000, net::HDR_LEN as u32, 1, head + 1);
        w.put_desc(1, u64::from(head) + 1, 0x8100, frame.len() as u32, 0, 0);
        w.publish(1, head);
        w.kick(1);
        assert_eq!(w.take_used(1), Some((u32::from(head), 0)));
        all.push(frame);
        // Drain what the echo peer sent back so it does not accumulate beyond its own cap.
        let seen = w.dev.device().backend().seen();
        assert!(seen.len() <= net::MAX_SEEN_FRAMES);
        assert_eq!(
            seen.len() as u64 + w.dev.device().backend().seen_evicted(),
            all.len() as u64,
            "step {step}"
        );
        let tail = &all[all.len() - seen.len()..];
        assert_eq!(
            seen, tail,
            "step {step}: the record is the tail of what was sent"
        );
    }
    assert!(!needs_reset(&mut w));
}

// ---- balloon ----------------------------------------------------------------------------------------------------

/// Random inflate and deflate buffers of 1 to 60 page frame numbers over a small range (so duplicates and deflates of
/// pages that were never inflated are common), split over one to three descriptors at PFN boundaries: the inflated set,
/// the actual count and the count of unknown deflates equal a `BTreeSet` model after every buffer, and every buffer is
/// returned to the driver as used with length 0.
#[test]
fn the_balloon_follows_a_set_model_through_random_inflate_and_deflate() {
    let mut rng = Rng::new(0xBA11_0011);
    let mut w = World::new(BalloonDevice::new(QSIZE));
    w.enumerate(0x1045);
    w.bring_up(F_VERSION_1, 3);
    let mut model: BTreeSet<u32> = BTreeSet::new();
    let mut unknown = 0u64;
    for step in 0..400u32 {
        let inflate = rng.below(5) < 3;
        let q = usize::from(if inflate {
            balloon::INFLATEQ
        } else {
            balloon::DEFLATEQ
        });
        let n = 1 + rng.below(60) as usize;
        let list: Vec<u32> = (0..n).map(|_| rng.below(80) as u32).collect();
        let bytes: Vec<u8> = list.iter().flat_map(|p| p.to_le_bytes()).collect();
        let nparts = 1 + rng.below(3) as usize;
        let parts = rng.split(bytes.len(), nparts, balloon::PFN_LEN);
        let head = (4 * (step % 2)) as u16;
        let (mut at, mut off) = (0x8000u64, 0usize);
        for (i, &l) in parts.iter().enumerate() {
            at += 0x20;
            assert!(w.mem.write(at, &bytes[off..off + l]));
            let last = i + 1 == parts.len();
            w.put_desc(
                q,
                u64::from(head) + i as u64,
                at,
                l as u32,
                u16::from(!last),
                head + i as u16 + 1,
            );
            at += l as u64;
            off += l;
        }
        w.publish(q, head);
        w.kick(q);
        assert_eq!(w.take_used(q), Some((u32::from(head), 0)), "step {step}");
        for p in list {
            if inflate {
                model.insert(p);
            } else if !model.remove(&p) {
                unknown += 1;
            }
        }
        let d = w.dev.device();
        assert_eq!(d.inflated_pages(), &model, "step {step}: inflated set");
        assert_eq!(
            d.actual_pages(),
            0,
            "step {step}: `actual` is the driver's to write, never the device's"
        );
        assert_eq!(
            d.unknown_deflates(),
            unknown,
            "step {step}: unknown deflates"
        );
        assert!(!needs_reset(&mut w), "step {step}");
    }
}
