//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for `hypervkit-boot`.
//! Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use hypervkit_boot::elf::{self, ElfError};

/// (type, offset, paddr, filesz, memsz, align)
type Ph = (u32, u32, u32, u32, u32, u32);

fn build(entry: u32, phs: &[Ph], total: usize) -> Vec<u8> {
    let mut v = vec![0u8; total.max(52 + 32 * phs.len())];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&entry.to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&(phs.len() as u16).to_le_bytes());
    for (i, p) in phs.iter().enumerate() {
        let b = 52 + 32 * i;
        let f = [p.0, p.1, p.2, p.2, p.3, p.4, 5, p.5];
        for (j, w) in f.iter().enumerate() {
            v[b + 4 * j..b + 4 * j + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    v
}

// elf.rs:261 `file_end > image.len()` -> `>=`: a segment whose file range ends exactly at the last byte of the image is
// valid; one byte more is outside the image.
#[test]
fn a_segment_ending_exactly_at_the_end_of_the_image_is_accepted() {
    let end_at = |filesz: u32| {
        // The image is 0x110 bytes; the segment starts at 0x100.
        let img = build(
            0x10_0000,
            &[(1, 0x100, 0x10_0000, filesz, 0x30, 0x100)],
            0x110,
        );
        assert_eq!(img.len(), 0x110);
        let mut mem = vec![0u8; 0x20_0000];
        elf::load(&img, mem.as_mut_slice())
    };
    assert!(end_at(0x10).is_ok(), "0x100 + 0x10 == image length");
    assert_eq!(
        end_at(0x11).unwrap_err(),
        ElfError::SegmentOutsideImage { index: 0 }
    );
}

// elf.rs:17 `MAX_PHNUM 64` -> `65`: the figure, and 64 program headers read while 65 are refused (literal counts).
#[test]
fn max_phnum_is_64() {
    assert_eq!(elf::MAX_PHNUM, 64);
    let none = |n: usize| {
        let phs = vec![(0u32, 0, 0, 0, 0, 0); n];
        let img = build(0x10_0000, &phs, 0);
        let mut mem = vec![0u8; 0x1000];
        elf::load(&img, mem.as_mut_slice())
    };
    assert_eq!(
        none(64).unwrap_err(),
        ElfError::NoLoadSegments,
        "64 headers are read"
    );
    assert_eq!(none(65).unwrap_err(), ElfError::BadPhnum(65));
}
