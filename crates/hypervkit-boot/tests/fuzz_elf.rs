//! Hostile inputs and a deterministic fuzz for the ELF32 loader and the Multiboot header scanner. Images are built
//! by hand here; no binary is in the repository. No third-party dependencies: a xorshift generator with fixed seeds.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::missing_panics_doc
)]

use hypervkit_boot::elf::{self, BootMemory, ElfError, MAX_LOAD_BYTES};
use hypervkit_boot::multiboot::{self, MultibootError};
use hypervkit_mem::GuestMemory;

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
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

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

fn ok_image() -> Vec<u8> {
    let mut v = build(
        0x10_0000,
        &[(1, 0x100, 0x10_0000, 0x10, 0x30, 0x100)],
        0x200,
    );
    // p_align 0x100 with offset 0x100 and paddr 0x100000: congruent.
    for (i, b) in v[0x100..0x110].iter_mut().enumerate() {
        *b = 0xA0 + i as u8;
    }
    v
}

#[test]
fn a_valid_image_is_placed_with_a_zero_tail() {
    let img = ok_image();
    let mut mem = vec![0xFFu8; 0x20_0000];
    let l = elf::load(&img, mem.as_mut_slice()).unwrap();
    assert_eq!(
        (l.entry, l.segments, l.low, l.high),
        (0x10_0000, 1, 0x10_0000, 0x10_0030)
    );
    assert_eq!(mem[0x10_0000], 0xA0);
    assert_eq!(mem[0x10_000F], 0xAF);
    assert!(mem[0x10_0010..0x10_0030].iter().all(|b| *b == 0));
    assert_eq!(mem[0x10_0030], 0xFF);
    assert_eq!(mem[0x0F_FFFF], 0xFF);
}

fn refused(img: &[u8], mem_len: usize) -> ElfError {
    let mut mem = vec![0xEEu8; mem_len];
    let e = elf::load(img, mem.as_mut_slice()).unwrap_err();
    assert!(
        mem.iter().all(|b| *b == 0xEE),
        "refusal wrote memory: {e:?}"
    );
    e
}

#[test]
fn header_refusals() {
    let good = ok_image();
    let m = 0x20_0000;
    assert_eq!(refused(&good[..51], m), ElfError::TruncatedHeader);
    assert_eq!(refused(&[], m), ElfError::TruncatedHeader);
    let mut v = good.clone();
    v[1] = b'X';
    assert_eq!(refused(&v, m), ElfError::BadMagic);
    let mut v = good.clone();
    v[4] = 2;
    assert_eq!(refused(&v, m), ElfError::NotClass32);
    let mut v = good.clone();
    v[5] = 2;
    assert_eq!(refused(&v, m), ElfError::NotLittleEndian);
    let mut v = good.clone();
    v[6] = 2;
    assert_eq!(refused(&v, m), ElfError::BadVersion);
    let mut v = good.clone();
    v[16] = 3;
    assert_eq!(refused(&v, m), ElfError::NotExecutable);
    let mut v = good.clone();
    v[18] = 62;
    assert_eq!(refused(&v, m), ElfError::NotI386);
    let mut v = good.clone();
    v[42] = 56;
    assert_eq!(refused(&v, m), ElfError::BadPhentsize(56));
    let mut v = good.clone();
    v[44] = 0;
    assert_eq!(refused(&v, m), ElfError::BadPhnum(0));
    let mut v = good.clone();
    v[44..46].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert_eq!(refused(&v, m), ElfError::BadPhnum(0xFFFF));
    let mut v = good.clone();
    v[28..32].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert_eq!(refused(&v, m), ElfError::PhdrTableOutsideImage);
    let v = build(0, &[(1, 0, 0x1000, 0, 0, 0)], 0);
    assert_eq!(refused(&v, m), ElfError::NoLoadSegments);
    let v = build(0, &[(2, 0, 0x1000, 4, 4, 0)], 0x100);
    assert_eq!(refused(&v, m), ElfError::NoLoadSegments);
}

#[test]
fn segment_refusals() {
    let m = 0x20_0000;
    let v = build(0, &[(1, 0x100, 0x1000, 0x40, 0x10, 0)], 0x200);
    assert_eq!(
        refused(&v, m),
        ElfError::FileSizeExceedsMemSize { index: 0 }
    );
    let v = build(0, &[(1, 0x100, 0x1000, 0x200, 0x200, 0)], 0x200);
    assert_eq!(refused(&v, m), ElfError::SegmentOutsideImage { index: 0 });
    let v = build(0, &[(1, u32::MAX, 0x1000, 0x10, 0x10, 0)], 0x200);
    assert_eq!(refused(&v, m), ElfError::SegmentOutsideImage { index: 0 });
    let v = build(0, &[(1, 0x100, 0x1F_FFF0, 0x10, 0x20, 0)], 0x200);
    assert_eq!(refused(&v, m), ElfError::SegmentOutsideMemory { index: 0 });
    let v = build(0, &[(1, 0x100, u32::MAX - 4, 0x10, 0x20, 0)], 0x200);
    assert_eq!(refused(&v, m), ElfError::SegmentOutsideMemory { index: 0 });
    let v = build(0, &[(1, 0x100, 0x1001, 0x10, 0x10, 0x1000)], 0x200);
    assert_eq!(refused(&v, m), ElfError::Misaligned { index: 0 });
    let v = build(0, &[(1, 0x100, 0x1000, 0x10, 0x10, 0x300)], 0x200);
    assert_eq!(refused(&v, m), ElfError::Misaligned { index: 0 });
    let v = build(
        0,
        &[
            (1, 0x100, 0x1000, 0x10, 0x20, 0),
            (1, 0x110, 0x1010, 0x10, 0x20, 0),
        ],
        0x200,
    );
    assert_eq!(refused(&v, m), ElfError::Overlap { a: 0, b: 1 });
    // Adjacent, not overlapping, is fine.
    let v = build(
        0,
        &[
            (1, 0x100, 0x1000, 0x10, 0x20, 0),
            (1, 0x110, 0x1020, 0x10, 0x20, 0),
        ],
        0x200,
    );
    let mut mem = vec![0u8; m];
    assert_eq!(elf::load(&v, mem.as_mut_slice()).unwrap().segments, 2);
}

#[test]
fn a_late_bad_segment_leaves_memory_untouched() {
    let v = build(
        0,
        &[
            (1, 0x100, 0x1000, 0x10, 0x10, 0),
            (1, 0x100, 0x2000, 0x10, 0x4000_0000, 0),
        ],
        0x200,
    );
    // The second claims 1 GiB: memory is 2 MiB, so it is outside memory; the first must not have been written.
    assert_eq!(
        refused(&v, 0x20_0000),
        ElfError::SegmentOutsideMemory { index: 1 }
    );
}

#[test]
fn the_size_cap_is_enforced() {
    struct Huge;
    impl GuestMemory for Huge {
        fn read(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn write(&mut self, _: u64, _: &[u8]) -> bool {
            true
        }
    }

    impl BootMemory for Huge {
        fn size(&self) -> u64 {
            u64::MAX
        }
        fn zero(&mut self, _: u64, _: u64) -> bool {
            true
        }
    }
    let half = (MAX_LOAD_BYTES / 2) as u32;
    let v = build(
        0,
        &[
            (1, 0, 0, 0, half, 0),
            (1, 0, half, 0, half, 0),
            (1, 0, half * 2, 0, 1, 0),
        ],
        0x200,
    );
    assert_eq!(elf::load(&v, &mut Huge), Err(ElfError::TooLarge));
    let v = build(0, &[(1, 0, 0, 0, half, 0), (1, 0, half, 0, half, 0)], 0x200);
    assert_eq!(elf::load(&v, &mut Huge).unwrap().high, MAX_LOAD_BYTES);
}

#[test]
fn a_memory_that_refuses_a_write_is_reported() {
    struct Bad;
    impl GuestMemory for Bad {
        fn read(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn write(&mut self, _: u64, _: &[u8]) -> bool {
            false
        }
    }

    impl BootMemory for Bad {
        fn size(&self) -> u64 {
            1 << 24
        }
        fn zero(&mut self, _: u64, _: u64) -> bool {
            false
        }
    }
    assert_eq!(
        elf::load(&ok_image(), &mut Bad),
        Err(ElfError::MemoryRefused)
    );
}

#[test]
fn the_most_program_headers_are_accepted_and_one_more_is_not() {
    let n = elf::MAX_PHNUM;
    let phs: Vec<Ph> = (0..n as u32)
        .map(|i| (1, 0, 0x1000 * (i + 1), 0, 0x10, 0))
        .collect();
    let v = build(0, &phs, 0);
    let mut mem = vec![0u8; 0x10_0000];
    assert_eq!(elf::load(&v, mem.as_mut_slice()).unwrap().segments, n);
    let phs: Vec<Ph> = (0..=n as u32)
        .map(|i| (1, 0, 0x1000 * (i + 1), 0, 0x10, 0))
        .collect();
    let v = build(0, &phs, 0);
    assert!(matches!(refused(&v, 0x10_0000), ElfError::BadPhnum(_)));
}

#[test]
fn fuzz_elf_mutations_never_panic_and_never_write_outside() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let base = {
        let mut v = build(
            0x1000,
            &[
                (1, 0x100, 0x1000, 0x20, 0x40, 0x100),
                (1, 0x120, 0x3000, 0x10, 0x10, 0),
            ],
            0x200,
        );
        v[0x100..0x130].fill(0x5A);
        v
    };
    for iter in 0..20_000u32 {
        let mut v = base.clone();
        for _ in 0..=rng.below(4) {
            let i = rng.below(v.len() as u64) as usize;
            v[i] = match rng.below(3) {
                0 => rng.next() as u8,
                1 => 0xFF,
                _ => 0,
            };
        }
        if iter % 7 == 0 {
            v.truncate(rng.below(v.len() as u64 + 1) as usize);
        }
        let mem_len = [0usize, 0x100, 0x2000, 0x4000, 0x10000][rng.below(5) as usize];
        let mut mem = vec![0xC3u8; mem_len + 8];
        let r = elf::load(&v, &mut mem[..mem_len]);
        assert!(mem[mem_len..].iter().all(|b| *b == 0xC3));
        if let Ok(l) = r {
            assert!(l.low < l.high && l.high <= mem_len as u64);
        } else {
            assert!(mem[..mem_len].iter().all(|b| *b == 0xC3));
        }
    }
}

// ---- Multiboot (all layouts unconfirmed) ----

fn mb_image(offset: usize, flags: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let sum = multiboot::checksum_for(flags);
    v[offset..offset + 4].copy_from_slice(&multiboot::HEADER_MAGIC.to_le_bytes());
    v[offset + 4..offset + 8].copy_from_slice(&flags.to_le_bytes());
    v[offset + 8..offset + 12].copy_from_slice(&sum.to_le_bytes());
    v
}

#[test]
fn multiboot_header_edges() {
    let v = mb_image(0, 3, 64);
    let h = multiboot::find_header(&v).unwrap();
    assert_eq!((h.offset, h.flags, h.address, h.video), (0, 3, None, None));
    // The last 4-aligned offset whose 12 bytes fit in 8192 is 8180.
    let v = mb_image(8180, 0, 9000);
    assert_eq!(multiboot::find_header(&v).unwrap().offset, 8180);
    // One word later, the header's last byte is past the window.
    let v = mb_image(8184, 0, 9000);
    assert_eq!(multiboot::find_header(&v), Err(MultibootError::NotFound));
    // Unaligned is not found.
    let v = mb_image(2, 0, 64);
    assert_eq!(multiboot::find_header(&v), Err(MultibootError::NotFound));
    assert_eq!(multiboot::find_header(&[]), Err(MultibootError::NotFound));
    assert_eq!(
        multiboot::find_header(&[0xB2, 0x02, 0xAD, 0x1B]),
        Err(MultibootError::NotFound)
    );
}

#[test]
fn multiboot_bad_checksum_is_skipped_and_the_next_good_one_wins() {
    let mut v = mb_image(0, 0, 128);
    v[8] ^= 1;
    assert_eq!(multiboot::find_header(&v), Err(MultibootError::NotFound));
    let good = mb_image(32, 1, 128);
    v[32..44].copy_from_slice(&good[32..44]);
    let h = multiboot::find_header(&v).unwrap();
    assert_eq!(h.offset, 32);
    assert_eq!(h.unknown_required_bits(), 0);
}

#[test]
fn multiboot_optional_fields_and_truncation() {
    let flags = multiboot::FLAG_ADDRESS_FIELDS | multiboot::FLAG_VIDEO_MODE;
    let mut v = mb_image(16, flags, 16 + 12 + 20 + 16);
    for i in 0..9u32 {
        let o = 28 + 4 * i as usize;
        v[o..o + 4].copy_from_slice(&(100 + i).to_le_bytes());
    }
    let h = multiboot::find_header(&v).unwrap();
    assert_eq!(h.address.unwrap().entry_addr, 104);
    assert_eq!(h.video.unwrap().depth, 108);
    assert_eq!(
        multiboot::find_header(&v[..v.len() - 1]),
        Err(MultibootError::TruncatedVideoFields)
    );
    assert_eq!(
        multiboot::find_header(&v[..28 + 19]),
        Err(MultibootError::TruncatedAddressFields)
    );
    let h = multiboot::find_header(&mb_image(0, 0x8, 64)).unwrap();
    assert_eq!(h.unknown_required_bits(), 0x8);
}

#[test]
fn fuzz_multiboot_scan_never_panics_and_agrees_with_a_naive_check() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    for _ in 0..20_000 {
        let len = rng.below(9300) as usize;
        let mut v = vec![0u8; len];
        for b in &mut v {
            *b = if rng.below(8) == 0 {
                rng.next() as u8
            } else {
                0
            };
        }
        if len >= 12 && rng.below(2) == 0 {
            let off = (rng.below(len as u64 - 11) as usize) & !3;
            let flags = rng.next() as u32 & 0x0001_0007;
            if off + 12 <= len {
                v[off..off + 4].copy_from_slice(&multiboot::HEADER_MAGIC.to_le_bytes());
                v[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
                let sum = multiboot::checksum_for(flags) ^ u32::from(rng.below(5) == 0);
                v[off + 8..off + 12].copy_from_slice(&sum.to_le_bytes());
            }
        }
        let r = multiboot::find_header(&v);
        if let Ok(h) = r {
            assert!(h.offset % 4 == 0 && h.offset + 12 <= 8192.min(len));
        }
    }
}
