//! The host reading a guest-written packet header: the data offset must be at least 16 bytes (the descriptor) and no
//! more than the packet length, and a refused header stops the read without moving the read index (the same sticky stop
//! every other refusal of `Ring::read_limited` makes), so nothing after it is read and no byte of memory changes.
//!
//! Source of the rule: `docs/ghidra-vmbkmcl-findings.md` section 2 (a Windows guest rejects a host packet whose offset is
//! below 0x10 or above its length) and finding V4. Unconfirmed: whether a guest ever writes `offset8 == len8` (kept
//! accepted) and whether an unaligned read index must be refused (kept as it was).
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus_protocol::{Ring, SparseMemory};

const HEAD: u64 = 0x100;
const SIZE: usize = 8192;

fn ring() -> (Ring, SparseMemory) {
    let mut mem = SparseMemory::new();
    let pfns = vec![HEAD, HEAD + 3, HEAD + 7];
    for pfn in &pfns {
        mem.map_page(*pfn);
    }
    (Ring::new(pfns).unwrap(), mem)
}

fn set_indices(mem: &mut SparseMemory, write: usize, read: usize) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&(write as u32).to_le_bytes());
    h[4..].copy_from_slice(&(read as u32).to_le_bytes());
    assert!(mem.write(HEAD << 12, &h));
}

fn indices(mem: &SparseMemory) -> (usize, usize) {
    let h = mem.read(HEAD << 12, 8).unwrap();
    (
        u32::from_le_bytes(h[..4].try_into().unwrap()) as usize,
        u32::from_le_bytes(h[4..].try_into().unwrap()) as usize,
    )
}

/// Writes `bytes` at data offset `at` (no wrap needed for these tests).
fn put(ring: &Ring, mem: &mut SparseMemory, at: usize, bytes: &[u8]) {
    assert!(mem.write(ring.byte_gpa(at), bytes));
}

fn header(ty: u16, off8: u16, len8: u16) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0..2].copy_from_slice(&ty.to_le_bytes());
    h[2..4].copy_from_slice(&off8.to_le_bytes());
    h[4..6].copy_from_slice(&len8.to_le_bytes());
    h[8..16].copy_from_slice(&1u64.to_le_bytes());
    h
}

/// A packet of `len8` units with data offset `off8` at data offset `at`: the header, zeros, an 8-byte trailer.
fn lay(ring: &Ring, mem: &mut SparseMemory, at: usize, off8: u16, len8: u16) -> usize {
    let len = usize::from(len8) * 8;
    let mut p = vec![0u8; len.max(16) + 8];
    p[..16].copy_from_slice(&header(6, off8, len8));
    put(ring, mem, at, &p);
    len + 8
}

#[test]
fn boundary_table_of_offset_and_length() {
    // (len8, off8, accepted). A packet is accepted when len8 >= 2 and 2 <= off8 <= len8.
    let mut rows = Vec::new();
    for len8 in [0u16, 1, 2] {
        for off8 in 0..=3u16 {
            rows.push((len8, off8, len8 >= 2 && (2..=len8).contains(&off8)));
        }
    }
    for len8 in [3u16, 4, 5, 64] {
        for off8 in [0, 1, 2, 3, len8 - 1, len8, len8 + 1] {
            rows.push((len8, off8, (2..=len8).contains(&off8)));
        }
    }
    for (len8, off8, ok) in rows {
        let (ring, mut mem) = ring();
        let total = lay(&ring, &mut mem, 0, off8, len8);
        set_indices(&mut mem, total, 0);
        let got = ring.read(&mut mem);
        assert_eq!(got.len(), usize::from(ok), "len8 {len8} off8 {off8}");
        if ok {
            assert_eq!(got[0].len(), usize::from(len8) * 8);
            assert_eq!(indices(&mem), (total, total));
        } else {
            assert_eq!(indices(&mem), (total, 0), "refusal must not move read");
        }
    }
}

#[test]
fn a_refused_header_is_a_sticky_stop_that_leaves_memory_untouched() {
    let (ring, mut mem) = ring();
    let a = lay(&ring, &mut mem, 0, 2, 4);
    let b = lay(&ring, &mut mem, a, 1, 4); // offset below the descriptor
    let c = lay(&ring, &mut mem, a + b, 2, 4);
    set_indices(&mut mem, a + b + c, 0);
    let got = ring.read(&mut mem);
    assert_eq!(got.len(), 1);
    assert_eq!(indices(&mem), (a + b + c, a));
    let before = mem.clone().read(HEAD << 12, 4096).unwrap();
    // Repeating the read neither panics nor advances, nor reads the packet behind the bad one.
    for _ in 0..3 {
        assert!(ring.read(&mut mem).is_empty());
        assert_eq!(indices(&mem), (a + b + c, a));
    }
    assert_eq!(mem.read(HEAD << 12, 4096).unwrap(), before);
}

#[test]
fn every_truncation_of_a_header_and_packet_is_left_pending() {
    let (ring, mut mem) = ring();
    let total = lay(&ring, &mut mem, 0, 2, 4); // 32 bytes + 8 trailer
    for k in 0..total {
        set_indices(&mut mem, k, 0);
        assert!(ring.read(&mut mem).is_empty(), "prefix {k}");
        assert_eq!(indices(&mem), (k, 0), "prefix {k}");
    }
    set_indices(&mut mem, total, 0);
    assert_eq!(ring.read(&mut mem).len(), 1);
    assert_eq!(indices(&mem), (total, total));
}

#[test]
fn the_same_header_wrapped_over_the_end_of_the_ring_is_judged_the_same() {
    for (off8, ok) in [(1u16, false), (2, true)] {
        let (ring, mut mem) = ring();
        let at = SIZE - 20;
        let len = 32;
        let mut p = vec![0u8; len + 8];
        p[..16].copy_from_slice(&header(6, off8, 4));
        // Split across the wrap point by hand.
        put(&ring, &mut mem, at, &p[..20]);
        put(&ring, &mut mem, 0, &p[20..]);
        set_indices(&mut mem, (at + len + 8) % SIZE, at);
        assert_eq!(ring.read(&mut mem).len(), usize::from(ok));
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn seeded_fuzz_of_twenty_thousand_headers_never_panics_and_stays_consistent() {
    let mut rng = Rng(0x7EAD_0001);
    for i in 0..20_000u32 {
        let (ring, mut mem) = ring();
        // Mostly small fields so that valid headers occur; sometimes the whole 16 bits.
        let wide = rng.next() % 8 == 0;
        let pick = |r: u64| {
            if wide {
                (r & 0xffff) as u16
            } else {
                (r % 12) as u16
            }
        };
        let (off8, len8) = (pick(rng.next()), pick(rng.next()));
        let ty = (rng.next() & 0xf) as u16;
        let start = (rng.next() as usize % (SIZE / 8)) * 8;
        let total = usize::from(len8) * 8 + 8;
        let pending = if rng.next() % 4 == 0 {
            (rng.next() as usize) % 64
        } else {
            total
        };
        let mut raw = [0u8; 16];
        raw[..16].copy_from_slice(&header(ty, off8, len8));
        // Occasionally corrupt a header byte directly.
        if rng.next() % 5 == 0 {
            let b = (rng.next() % 16) as usize;
            raw[b] = rng.next() as u8;
        }
        let (off8, len8) = (
            u16::from_le_bytes([raw[2], raw[3]]),
            u16::from_le_bytes([raw[4], raw[5]]),
        );
        let (off, len) = (usize::from(off8) * 8, usize::from(len8) * 8);
        for (j, b) in raw.iter().enumerate() {
            put(&ring, &mut mem, (start + j) % SIZE, &[*b]);
        }
        set_indices(&mut mem, (start + pending) % SIZE, start);
        let got = ring.read(&mut mem);
        let (w, r) = indices(&mem);
        assert_eq!(w, (start + pending) % SIZE, "iteration {i}");
        let fits = (16..=SIZE).contains(&len) && (16..=len).contains(&off) && len + 8 <= pending;
        // Only one packet is laid, so a second pass can read at most what the indices still claim.
        if let Some(first) = got.first() {
            assert_eq!(first.len(), len, "iteration {i}");
            assert!(
                fits,
                "iteration {i}: accepted off {off} len {len} pending {pending}"
            );
            assert_eq!(first[2..4], raw[2..4]);
        } else {
            assert_eq!(r, start, "iteration {i}: a refusal moved the read index");
            assert!(
                !fits || pending == 0,
                "iteration {i}: refused a valid packet"
            );
        }
        // Whatever happened, a second read is stable and never panics.
        let again = ring.read(&mut mem);
        if got.is_empty() {
            assert!(again.is_empty(), "iteration {i}");
            assert_eq!(indices(&mem).1, start);
        }
    }
}
