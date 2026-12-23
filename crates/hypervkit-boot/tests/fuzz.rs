//! Mutation fuzz for the boot planner, written after `hardening.rs`, `hardening2.rs` and `gaps.rs`. Those throw
//! random images and parameters at `plan` and validate the ACPI tables in depth; this file flips every single bit of the
//! setup-header region of a valid kernel (the bytes the planner actually reads and copies) across several RAM sizes,
//! framebuffer sizes, device descriptions and CPU counts, and checks one set of whole-plan invariants on every plan that
//! is produced: every segment inside RAM and pairwise disjoint, an e820 map that is ascending, disjoint and ends at
//! RAM's end, kernel and initramfs wholly inside RAM entries and the ACPI tables inside the ACPI entry, the zero-page
//! fields agreeing with the segments, the identity-map page tables intact, and the framebuffer description agreeing
//! with the reserved block. Every other outcome must be an error, never a panic.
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

use hypervkit_boot::acpi::{
    Chipset, IoApicEntry, PciBridge, PciWindows, PowerManagement, SourceOverride,
};
use hypervkit_boot::boot::{self, BootError, BootPlan, FB_MAX_HEIGHT, FB_MAX_WIDTH, FbConfig};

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
    fn chance(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

const MIB: u64 = 1 << 20;

/// A valid 64-bit-capable image: preferred address 16 MiB, init_size 4 MiB, a 0x1000-byte file.
fn kernel() -> Vec<u8> {
    let mut k = vec![0x5Au8; 0x1000];
    k[0x1f1] = 0x1e;
    k[0x201] = 0x6a;
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] |= 1;
    k[0x258..0x260].copy_from_slice(&0x100_0000u64.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&0x40_0000u32.to_le_bytes());
    k
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The invariants of any plan that is produced. `initrd` and `cmdline` are what was asked for.
fn check_plan(
    plan: &BootPlan,
    ram: u64,
    initrd: &[u8],
    cmdline: &str,
    fb: Option<FbConfig>,
    what: &str,
) {
    // Segments: no wrap, inside RAM, pairwise disjoint.
    let spans: Vec<(u64, u64)> = plan
        .segments
        .iter()
        .map(|s| {
            (
                s.gpa,
                s.gpa
                    .checked_add(s.bytes.len() as u64)
                    .unwrap_or_else(|| panic!("{what}: a segment wraps")),
            )
        })
        .collect();
    for (i, &(a, b)) in spans.iter().enumerate() {
        assert!(
            b <= ram,
            "{what}: segment {i} ends at {b:#x} above RAM {ram:#x}"
        );
        for &(c, d) in &spans[..i] {
            assert!(
                b <= c || d <= a,
                "{what}: segments {c:#x}..{d:#x} and {a:#x}..{b:#x} overlap"
            );
        }
    }
    let seg = |gpa: u64| {
        plan.segments
            .iter()
            .rev() // an empty kernel image shares its address with the initramfs: the later segment is the initramfs
            .find(|s| s.gpa == gpa)
            .unwrap_or_else(|| panic!("{what}: no segment at {gpa:#x}"))
    };
    let zero = &seg(0x7000).bytes;
    assert_eq!(zero.len(), 0x1000, "{what}");

    // The memory map.
    let n = usize::from(zero[0x1e8]);
    assert!(
        (5..=6).contains(&n) && n == 5 + usize::from(fb.is_some()),
        "{what}: {n} e820 entries"
    );
    let map: Vec<(u64, u64, u32)> = (0..n)
        .map(|i| {
            (
                le64(zero, 0x2d0 + 20 * i),
                le64(zero, 0x2d8 + 20 * i),
                le32(zero, 0x2e0 + 20 * i),
            )
        })
        .collect();
    let mut prev_end = 0;
    for (i, &(a, l, k)) in map.iter().enumerate() {
        assert!(
            l > 0 && a >= prev_end && (1..=3).contains(&k),
            "{what}: e820 entry {i} {a:#x}+{l:#x} kind {k}"
        );
        prev_end = a
            .checked_add(l)
            .unwrap_or_else(|| panic!("{what}: e820 entry {i} wraps"));
    }
    assert_eq!(prev_end, ram, "{what}: the map must end at the end of RAM");
    // Bytes of the e820 table past the entries are zero (no stale entry for the guest to read).
    assert!(
        zero[0x2d0 + 20 * n..0x2d0 + 20 * 128]
            .iter()
            .all(|&b| b == 0),
        "{what}"
    );
    let inside = |gpa: u64, len: u64, kind: u32| {
        map.iter()
            .any(|&(a, l, k)| k == kind && a <= gpa && gpa + len <= a + l)
    };

    // Kernel and initramfs sit wholly in RAM entries; the tables in the ACPI entry; the low structures in low RAM.
    let kernel_seg = plan
        .segments
        .iter()
        .find(|s| s.gpa + 0x200 == plan.entry.rip)
        .unwrap_or_else(|| panic!("{what}: no kernel segment"));
    assert!(
        inside(kernel_seg.gpa, kernel_seg.bytes.len() as u64, 1),
        "{what}: kernel not in one RAM entry"
    );
    let initrd_at = u64::from(le32(zero, 0x218));
    assert_eq!(
        usize::try_from(le32(zero, 0x21c)).unwrap(),
        initrd.len(),
        "{what}"
    );
    assert_eq!(&seg(initrd_at).bytes[..], initrd, "{what}: initramfs bytes");
    assert!(
        inside(initrd_at, initrd.len() as u64, 1),
        "{what}: initramfs not in one RAM entry"
    );
    assert!(
        initrd_at >= kernel_seg.gpa + kernel_seg.bytes.len() as u64,
        "{what}: initramfs overlaps the kernel"
    );
    for gpa in [0x7000u64, 0x8000, 0x9000, 0xA000] {
        let s = seg(gpa);
        assert!(
            inside(gpa, s.bytes.len() as u64, 1),
            "{what}: low segment {gpa:#x}"
        );
    }
    let tables = seg(plan.rsdp);
    assert!(
        inside(tables.gpa, tables.bytes.len() as u64, 3),
        "{what}: ACPI tables outside the ACPI entry"
    );
    assert_eq!(le64(zero, 0x70), plan.rsdp, "{what}: acpi_rsdp_addr");

    // The command line: NUL terminated, once, and what was asked for.
    let line = &seg(le32(zero, 0x228).into()).bytes;
    assert_eq!(&line[..line.len() - 1], cmdline.as_bytes(), "{what}");
    assert_eq!(line[line.len() - 1], 0);

    // The CPU state.
    let e = &plan.entry;
    assert_eq!(
        (e.rsi, e.cr3, e.gdt_limit),
        (0x7000, 0xA000, 0x1f),
        "{what}"
    );
    assert_eq!(e.gdt_base, 0x9000, "{what}");

    // The identity map: PML4[0] -> PDPT, PDPT[0..4] -> the four PDs, every 2 MiB entry maps itself, present + writable + large.
    let pt = &seg(0xA000).bytes;
    assert_eq!(le64(pt, 0) & !0xfff, 0xB000);
    for gib in 0..4usize {
        let pd = le64(pt, 0x1000 + 8 * gib) & !0xfff;
        assert_eq!(pd, 0xC000 + 0x1000 * gib as u64, "{what}");
        for slot in 0..512usize {
            let ent = le64(pt, (pd - 0xA000) as usize + 8 * slot);
            assert_eq!(
                ent,
                ((gib as u64) << 30 | (slot as u64) << 21) | 0x83,
                "{what}: PDE {gib}.{slot}"
            );
        }
    }

    // The framebuffer: reserved at the very top, described exactly.
    if let Some(fb) = fb {
        let (a, l, k) = map[5];
        assert_eq!((k, a + l), (2, ram), "{what}");
        assert_eq!(l, fb.reserved(), "{what}");
        assert_eq!(
            map[4].0 + map[4].1,
            a,
            "{what}: RAM must end where the framebuffer starts"
        );
        assert_eq!(u64::from(le32(zero, 0x18)), a, "{what}: lfb_base");
        assert!(u64::from(le32(zero, 0x1c)) <= l, "{what}: lfb_size");
        assert_eq!(
            u16::from_le_bytes([zero[0x12], zero[0x13]]),
            fb.width() as u16
        );
        assert_eq!(u16::from_le_bytes([zero[0x16], zero[0x17]]), 32);
        assert!(
            initrd_at + initrd.len() as u64 <= a,
            "{what}: the initramfs reaches into the framebuffer"
        );
    } else {
        assert!(
            zero[..64].iter().all(|&b| b == 0),
            "{what}: screen_info must be zero without a framebuffer"
        );
    }
}

/// Devices the planner can be asked to describe, chosen at random; some are refused by design.
fn devices(rng: &mut Rng) -> (Option<PciBridge>, Option<PowerManagement>, Option<Chipset>) {
    let pci = rng.chance(2).then(|| {
        let b = PciBridge::new(PciWindows {
            mem32: (0xC000_0000, 0x2000_0000),
            mem64: rng.chance(2).then_some((0x80_0000_0000, 0x10_0000_0000)),
        });
        if rng.chance(2) {
            b.with_mcfg(0xB000_0000)
        } else {
            b
        }
    });
    let pm = rng.chance(2).then(|| PowerManagement {
        pm1a_evt_blk: 0x600,
        pm1a_cnt_blk: 0x604,
        sci_int: 9,
        slp_typ_s5: rng.below(10) as u8,
        hw_reduced: rng.chance(3),
        sleep_control: 0x608,
        sleep_status: 0x609,
    });
    let chipset = rng.chance(2).then(|| Chipset {
        ioapic: IoApicEntry {
            id: 1,
            address: 0xFEC0_0000,
            gsi_base: 0,
        },
        overrides: (0..rng.below(4) as u8)
            .map(|i| SourceOverride {
                source: i,
                gsi: u32::from(i),
                flags: [0, 5, 0xF, 2, 0x10][rng.below(5) as usize],
            })
            .collect(),
        rtc_irq: rng.chance(2).then(|| rng.below(18) as u8),
        com1: false,
    });
    (pci, pm, chipset)
}

/// Every single bit of the setup-header region of a valid kernel (0x1f1 to 0x268), flipped one at a time, planned into
/// several RAM sizes with a random framebuffer and device set: no panic, and every plan that is produced obeys the
/// whole-plan invariants. Most flips are harmless to the planner and a few are refused (bad magic, no 64-bit entry, a
/// header longer than the image, an address that would not fit); the test also requires that both kinds occur.
#[test]
fn every_single_bit_flip_of_the_setup_header_gives_a_sound_plan_or_an_error() {
    let mut rng = Rng::new(0xB007_F11B);
    let base = kernel();
    let (mut ok, mut err) = (0u32, 0u32);
    for byte in 0x1f1..0x268usize {
        for bit in 0..8 {
            let mut k = base.clone();
            k[byte] ^= 1 << bit;
            for ram in [64 * MIB, 1 << 30, 4 << 30] {
                let initrd: Vec<u8> = (0..rng.below(3000)).map(|_| rng.next() as u8).collect();
                let cmd = "console=ttyS0 quiet";
                let fb = rng.chance(2).then(|| {
                    FbConfig::new(
                        64 + rng.below(u64::from(FB_MAX_WIDTH) - 63) as u32,
                        64 + rng.below(u64::from(FB_MAX_HEIGHT) - 63) as u32,
                    )
                    .unwrap()
                });
                let (pci, pm, chipset) = devices(&mut rng);
                let cpus = [0u8, 1, 2, 64, 255][rng.below(5) as usize];
                let what = format!("flip {byte:#x}.{bit} ram {ram:#x} cpus {cpus}");
                match boot::plan_with_framebuffer(
                    &k,
                    &initrd,
                    cmd,
                    ram,
                    cpus,
                    pci,
                    pm,
                    chipset.as_ref(),
                    fb,
                ) {
                    Ok(plan) => {
                        ok += 1;
                        check_plan(&plan, ram, &initrd, cmd, fb, &what);
                    }
                    Err(_) => err += 1,
                }
            }
        }
    }
    assert!(
        ok > 800 && err > 200,
        "ok {ok}, err {err}: the sweep must reach both outcomes"
    );
}

/// Random RAM sizes (zero, below the floor, odd, around 4 GiB, huge), initramfs sizes (up to and beyond RAM),
/// framebuffers, CPU counts and command lines (empty, maximal, one over): errors are the documented ones, and a plan
/// that comes back satisfies the invariants. The framebuffer-versus-initramfs boundary is crossed in both directions.
#[test]
fn random_memory_framebuffer_and_initramfs_sizes_give_a_sound_plan_or_a_documented_error() {
    let mut rng = Rng::new(0x5EED_0B07);
    let k = kernel();
    let (mut ok, mut oom, mut refused_other) = (0u32, 0u32, 0u32);
    for i in 0..600u32 {
        let ram = match rng.below(8) {
            0 => rng.below(4 * MIB),
            1 => 4 << 30,
            2 => (4 << 30) + rng.below(3) - 1,
            3 => u64::MAX - rng.below(3),
            4 => 16 * MIB + rng.below(32 * MIB),
            _ => (1 + rng.below(4096)) * MIB,
        };
        let initrd_len = match rng.below(5) {
            0 => 0,
            1 => rng.below(64 * 1024) as usize,
            2 => rng.below(6 * MIB) as usize,
            _ => rng.below(300) as usize,
        };
        let initrd = vec![0xA5u8; initrd_len];
        let fb = rng.chance(2).then(|| {
            FbConfig::new(64 + rng.below(1857) as u32, 64 + rng.below(1137) as u32).unwrap()
        });
        let cmd_len = [0usize, 1, 100, 0x7ff, 0x800, 0x801][rng.below(6) as usize];
        let cmd = "x".repeat(cmd_len);
        let (pci, pm, chipset) = devices(&mut rng);
        let cpus = rng.next() as u8;
        let what = format!("case {i}: ram {ram:#x} initrd {initrd_len} cpus {cpus}");
        match boot::plan_with_framebuffer(
            &k,
            &initrd,
            &cmd,
            ram,
            cpus,
            pci,
            pm,
            chipset.as_ref(),
            fb,
        ) {
            Ok(plan) => {
                ok += 1;
                assert!(
                    cmd_len < 0x800,
                    "{what}: a command line of {cmd_len} bytes was accepted"
                );
                check_plan(&plan, ram, &initrd, &cmd, fb, &what);
            }
            Err(BootError::CommandLineTooLong) => assert!(cmd_len >= 0x800, "{what}"),
            Err(BootError::OutOfMemory) => oom += 1,
            Err(BootError::Pci(_) | BootError::Chipset(_)) => refused_other += 1,
            Err(e) => panic!("{what}: unexpected error {e:?}"),
        }
    }
    assert!(
        ok > 100 && oom > 60 && refused_other > 20,
        "ok {ok}, oom {oom}, refused {refused_other}"
    );
}

/// The initramfs-versus-framebuffer boundary, probed at every initramfs length within 4 KiB of the limit for a random
/// framebuffer and RAM: exactly the lengths that end at or below the framebuffer's base succeed.
#[test]
fn the_initramfs_framebuffer_boundary_is_exact_for_random_geometry() {
    let mut rng = Rng::new(0xFB_B0DE);
    let k = kernel();
    for _ in 0..4 {
        let fb = FbConfig::new(64 + rng.below(1857) as u32, 64 + rng.below(1137) as u32).unwrap();
        let ram = (40 + rng.below(8)) * MIB + rng.below(0x1000) * 0x1000;
        let base = fb.base_in(ram).expect("room");
        // The initramfs starts at the next 2 MiB boundary after the 4 MiB init area at 16 MiB.
        let start = (0x100_0000u64 + 0x40_0000)
            .next_multiple_of(0x20_0000)
            .max(0x100_0000 + 0x1000);
        let limit = base - start;
        for delta in (-4096i64..=4096).step_by(1024) {
            let len = (limit as i64 + delta) as usize;
            let initrd = vec![1u8; len];
            let r =
                boot::plan_with_framebuffer(&k, &initrd, "", ram, 1, None, None, None, Some(fb));
            assert_eq!(
                r.is_ok(),
                delta <= 0,
                "limit {limit:#x} delta {delta} ram {ram:#x}"
            );
            if let Ok(plan) = r {
                check_plan(&plan, ram, &initrd, "", Some(fb), "boundary");
            }
        }
    }
}
