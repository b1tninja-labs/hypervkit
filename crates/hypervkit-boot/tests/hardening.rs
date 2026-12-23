//! Seeded hostile-input tests for the boot crate: kernel images, RAM sizes, command lines, CPU counts and PCI windows
//! are all caller- or file-supplied and may be extreme; none of them may panic or allocate without bound.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::similar_names)]

use hypervkit_boot::acpi::{self, PciBridge, PciWindows};
use hypervkit_boot::boot::{self, BootError};
use hypervkit_boot::setup::{SetupError, SetupHeader};

/// xorshift64*: small, fixed-seed, good enough to wander the input space.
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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn edge64(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - self.below(0x2000),
            4 => u64::from(u32::MAX) + self.below(3),
            5 => 1 << self.below(64),
            6 => self.below(0x1_0000_0000),
            _ => self.next(),
        }
    }
}

fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
}

/// A kernel image whose header fields are random but whose magic and size usually let the parser through.
fn kernel(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(4) {
        0 => rng.below(0x400) as usize,
        1 => 0x268 + rng.below(0x80) as usize,
        _ => 0x300 + rng.below(0x6000) as usize,
    };
    let mut k = rng.bytes(len);
    if k.len() >= 0x268 && rng.below(5) != 0 {
        k[0x202..0x206].copy_from_slice(b"HdrS");
        if rng.below(4) != 0 {
            k[0x236] |= 1; // 64-bit entry
        }
        let init = match rng.below(3) {
            0 => u32::MAX,
            1 => 0,
            _ => rng.next() as u32,
        };
        k[0x260..0x264].copy_from_slice(&init.to_le_bytes());
        let pref = rng.edge64();
        k[0x258..0x260].copy_from_slice(&pref.to_le_bytes());
        if rng.below(2) == 0 {
            k[0x201] = 0x7f; // a plausible header length
        }
    }
    k
}

#[test]
fn setup_header_on_random_images() {
    let mut rng = Rng::new(0x5e7);
    for _ in 0..2_500 {
        let img = kernel(&mut rng);
        match SetupHeader::parse(&img) {
            Ok(h) => {
                assert!(img.len() >= 0x268 && &img[0x202..0x206] == b"HdrS");
                assert!(h.protected_mode_offset() <= 256 * 512 + 512);
            }
            Err(SetupError::TooShort) => assert!(img.len() < 0x268),
            Err(SetupError::BadMagic) => assert!(&img[0x202..0x206] != b"HdrS"),
        }
    }
    for n in 0..0x270 {
        let _ = SetupHeader::parse(&vec![0u8; n]);
    }
}

#[test]
fn plan_on_hostile_images_rams_command_lines_and_cpu_counts() {
    let mut rng = Rng::new(0xb007);
    let mut oks = 0;
    for _ in 0..1200 {
        let k = kernel(&mut rng);
        let n = rng.below(5000) as usize;
        let initrd = rng.bytes(n);
        let cmdline = "a".repeat(match rng.below(4) {
            0 => 0x7ff + rng.below(3) as usize,
            _ => rng.below(100) as usize,
        });
        let ram = match rng.below(5) {
            0 => rng.edge64(),
            1 => 0x10_0000 + rng.below(0x1000),
            2 => 4 << 30,
            _ => 0x10_0000 + rng.below(1 << 31),
        };
        let cpus = rng.byte();
        let r = boot::plan(&k, &initrd, &cmdline, ram, cpus);
        if let Ok(plan) = &r {
            oks += 1;
            assert!((0x10_0000..=4 << 30).contains(&ram));
            for s in &plan.segments {
                let end = s.gpa.checked_add(s.bytes.len() as u64).expect("no wrap");
                assert!(
                    end <= ram,
                    "segment {:#x}+{:#x} beyond {ram:#x}",
                    s.gpa,
                    s.bytes.len()
                );
            }
        } else {
            let e = r.unwrap_err();
            assert!(matches!(
                e,
                BootError::Setup(_)
                    | BootError::NoSixtyFourBitEntry
                    | BootError::CommandLineTooLong
                    | BootError::OutOfMemory
                    | BootError::Pci(_)
            ));
        }
    }
    assert!(oks > 0, "the generator never produced a bootable image");
}

#[test]
fn a_header_that_claims_to_be_longer_than_the_image_is_refused() {
    // 0x201 = 0xff makes the copied header run to 0x301; the image stops at 0x268.
    let mut k = vec![0u8; 0x268];
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] = 1;
    k[0x201] = 0xff;
    k[0x258..0x260].copy_from_slice(&0x100_0000u64.to_le_bytes());
    assert_eq!(
        boot::plan(&k, &[], "", 1 << 30, 1).unwrap_err(),
        BootError::Setup(SetupError::TooShort)
    );
}

#[test]
fn extreme_load_addresses_and_ram_sizes_are_errors_not_overflows() {
    let mut k = vec![0u8; 0x400];
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] = 1;
    k[0x201] = 0x7f;
    for pref in [
        0u64,
        0x100_0000,
        u64::MAX,
        u64::MAX - 0x1f_ffff,
        u64::MAX - 5,
        1 << 63,
    ] {
        for init in [0u32, 0x1000, u32::MAX] {
            k[0x258..0x260].copy_from_slice(&pref.to_le_bytes());
            k[0x260..0x264].copy_from_slice(&init.to_le_bytes());
            for ram in [
                0u64,
                1,
                0xf_ffff,
                0x10_0000,
                1 << 30,
                4 << 30,
                (4 << 30) + 1,
                u64::MAX,
            ] {
                let _ = boot::plan(&k, &[1; 64], "console=hvc0", ram, 255);
            }
        }
    }
    // The RAM-below-1-MiB case that used to underflow the memory map.
    k[0x258..0x260].copy_from_slice(&0u64.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        boot::plan(&k, &[], "", 0, 1).unwrap_err(),
        BootError::OutOfMemory
    );
    assert_eq!(
        boot::plan(&k, &[], "", 0xf_ffff, 1).unwrap_err(),
        BootError::OutOfMemory
    );
}

fn tables_are_sound(t: &acpi::Tables, cpus: u8, with_mcfg: bool) {
    assert!(t.bytes.len() < 0x10_000, "{} bytes", t.bytes.len());
    // RSDP: both checksums cover what they say.
    assert!(t.bytes.len() >= 36);
    assert_eq!(&t.bytes[..8], b"RSD PTR ");
    assert!(checksum_ok(&t.bytes[..20]) && checksum_ok(&t.bytes[..36]));
    let _ = (cpus, with_mcfg);
}

#[test]
fn acpi_tables_for_every_cpu_count_and_extreme_windows() {
    let mut rng = Rng::new(0xac91);
    for cpus in 0..=255u8 {
        let t = acpi::build(0xE0000, cpus);
        tables_are_sound(&t, cpus, false);
    }
    for base in [
        0u64,
        0xE0000,
        u64::MAX,
        u64::MAX - 7,
        u64::MAX - 0x1000,
        1 << 63,
    ] {
        let t = acpi::build(base, 255);
        assert_eq!(t.rsdp, base);
        tables_are_sound(&t, 255, false);
    }
    let mut accepted = 0;
    let mut refused = 0;
    for _ in 0..2000 {
        let windows = PciWindows {
            mem32: (rng.edge64(), rng.edge64()),
            mem64: (rng.below(2) == 0).then(|| (rng.edge64(), rng.edge64())),
        };
        let mut bridge = PciBridge::new(windows);
        if rng.below(2) == 0 {
            bridge = bridge.with_mcfg(rng.edge64());
        }
        if rng.below(3) == 0 {
            bridge.bus_range = (rng.byte(), rng.byte());
        }
        let cpus = rng.byte();
        match acpi::build_with_pci(rng.edge64(), cpus, Some(bridge)) {
            Ok(t) => {
                accepted += 1;
                tables_are_sound(&t, cpus, bridge.with_mcfg);
            }
            Err(_) => refused += 1,
        }
        let _ = acpi::build_with_pci(0xE0000, cpus, None).unwrap();
    }
    assert!(
        accepted > 0 && refused > 0,
        "{accepted} accepted, {refused} refused"
    );
    // The window that fills 32-bit space exactly: its byte count does not fit the descriptor's u32 length.
    let full = PciBridge::new(PciWindows {
        mem32: (0, 1 << 32),
        mem64: None,
    });
    assert!(acpi::build_with_pci(0xE0000, 1, Some(full)).is_err());
}

#[test]
fn pkg_length_is_total_below_its_limit() {
    for n in [
        0usize,
        1,
        61,
        62,
        63,
        4000,
        4093,
        4094,
        1 << 19,
        (1 << 20) - 4,
        (1 << 28) - 5,
    ] {
        let p = acpi::pkg_length(n);
        assert!((1..=4).contains(&p.len()));
    }
}
