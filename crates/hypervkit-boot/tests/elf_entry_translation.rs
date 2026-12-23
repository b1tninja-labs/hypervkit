//! The ELF entry point is a virtual address in a kernel linked above its load address (gnumach: `e_entry` 0xC1000000 with
//! `p_paddr` 0x01000000, observed 2026-12-20 by `docs/hurd-r6-gnumach-boot-2026-12-20.md`). The loader reports it as the
//! physical address a boot loader enters. Images are built by hand; no binary is in the repository.
#![allow(clippy::missing_panics_doc)]

use hypervkit_boot::elf;

/// One `PT_LOAD`: (offset, vaddr, paddr, filesz, memsz).
fn image(entry: u32, segs: &[(u32, u32, u32, u32, u32)]) -> Vec<u8> {
    let mut v = vec![0u8; 0x400];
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
    v[44..46].copy_from_slice(&u16::try_from(segs.len()).unwrap().to_le_bytes());
    for (i, s) in segs.iter().enumerate() {
        let b = 52 + 32 * i;
        let f = [1, s.0, s.1, s.2, s.3, s.4, 5, 0x10];
        for (j, w) in f.iter().enumerate() {
            v[b + 4 * j..b + 4 * j + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    v
}

fn entry_of(img: &[u8]) -> u32 {
    let mut mem = vec![0u8; 0x400_0000];
    elf::load(img, mem.as_mut_slice()).unwrap().entry
}

#[test]
fn an_entry_above_the_load_address_is_translated_by_the_segment_offset() {
    // gnumach's shape: va 0xC1000000, pa 0x01000000.
    let img = image(
        0xC100_0000,
        &[(0x100, 0xC100_0000, 0x0100_0000, 0x10, 0x20)],
    );
    assert_eq!(entry_of(&img), 0x0100_0000);
    let img = image(
        0xC100_0010,
        &[(0x100, 0xC100_0000, 0x0100_0000, 0x10, 0x20)],
    );
    assert_eq!(entry_of(&img), 0x0100_0010);
}

#[test]
fn the_segment_that_holds_the_entry_is_the_one_used() {
    let img = image(
        0xC200_0004,
        &[
            (0x100, 0xC100_0000, 0x0100_0000, 0x10, 0x20),
            (0x200, 0xC200_0000, 0x0200_0000, 0x10, 0x20),
        ],
    );
    assert_eq!(entry_of(&img), 0x0200_0004);
}

#[test]
fn an_identity_mapped_entry_is_unchanged() {
    let img = image(0x10_0000, &[(0x100, 0x10_0000, 0x10_0000, 0x10, 0x20)]);
    assert_eq!(entry_of(&img), 0x10_0000);
}

#[test]
fn an_entry_outside_every_segment_is_unchanged() {
    let img = image(
        0x9000_0000,
        &[(0x100, 0xC100_0000, 0x0100_0000, 0x10, 0x20)],
    );
    assert_eq!(entry_of(&img), 0x9000_0000);
    // One past the end of the segment's memory image.
    let img = image(
        0xC100_0020,
        &[(0x100, 0xC100_0000, 0x0100_0000, 0x10, 0x20)],
    );
    assert_eq!(entry_of(&img), 0xC100_0020);
}
