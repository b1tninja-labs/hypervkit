//! Test-gap pass over `hvworker-boot`: framebuffer geometry for every dimension on a grid, the RAM-top and
//! initramfs-versus-framebuffer boundaries to the byte, RAM at exactly 4 GiB with a framebuffer, and the
//! `plan_with_*` wrappers against each other. Fixed inputs, no randomness.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use hvworker_boot::acpi::PowerManagement;
use hvworker_boot::boot::{
    self, BootError, BootPlan, FB_BYTES_PER_PIXEL, FB_MAX_BYTES, FB_MAX_HEIGHT, FB_MAX_WIDTH,
    FB_MIN_DIMENSION, FbConfig, VIDEO_TYPE_EFI,
};

const PAGE: u64 = 0x1000;
const ZERO_PAGE: u64 = 0x7000;

// A minimal 64-bit-capable kernel image header: pref address 16 MiB, init_size 4 MiB.
fn kernel() -> Vec<u8> {
    let mut k = vec![0x5Au8; 0x1000];
    k[0x201] = 0x6a;
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] |= 1;
    k[0x258..0x260].copy_from_slice(&0x100_0000u64.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&0x40_0000u32.to_le_bytes());
    k
}

fn fb_plan(initrd: &[u8], ram: u64, fb: Option<FbConfig>) -> Result<BootPlan, BootError> {
    boot::plan_with_framebuffer(&kernel(), initrd, "", ram, 1, None, None, None, fb)
}

fn u16at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn framebuffer_geometry_holds_for_every_dimension_on_and_around_the_caps() {
    let dims = |max: u32| {
        let mut v: Vec<u32> = (FB_MIN_DIMENSION..FB_MIN_DIMENSION + 5).collect();
        v.extend(max - 4..=max);
        v.extend((FB_MIN_DIMENSION..=max).step_by(97));
        v
    };
    let mut accepted = 0;
    for w in dims(FB_MAX_WIDTH) {
        for h in dims(FB_MAX_HEIGHT) {
            let fb = FbConfig::new(w, h).unwrap();
            accepted += 1;
            assert_eq!((fb.width(), fb.height()), (w, h));
            assert_eq!(fb.stride(), w * FB_BYTES_PER_PIXEL);
            assert_eq!(fb.size(), u64::from(fb.stride()) * u64::from(h));
            // Rounded up to a page: never short, never a whole page too long.
            assert_eq!(fb.reserved() % PAGE, 0, "{w}x{h}");
            assert!(fb.reserved() >= fb.size(), "{w}x{h}");
            assert!(fb.reserved() < fb.size() + PAGE, "{w}x{h}");
            assert!(fb.reserved() <= FB_MAX_BYTES, "{w}x{h}");
            // The 32-bit and 16-bit screen_info fields cannot truncate.
            assert!(u32::try_from(fb.size()).is_ok());
            assert!(u16::try_from(fb.stride()).is_ok());
        }
    }
    assert!(accepted > 500, "{accepted}");
    // The dimension just outside the caps is refused on every side, for every other valid value.
    for other in [FB_MIN_DIMENSION, 1024, FB_MAX_HEIGHT] {
        assert!(FbConfig::new(FB_MAX_WIDTH + 1, other).is_err());
        assert!(FbConfig::new(FB_MIN_DIMENSION - 1, other).is_err());
    }
    assert!(FbConfig::new(u32::MAX, FB_MIN_DIMENSION).is_err());
}

#[test]
fn framebuffer_base_in_is_exact_at_the_one_mib_floor_and_never_wraps() {
    for (w, h) in [(64, 64), (65, 67), (1024, 768), (1920, 1200)] {
        let fb = FbConfig::new(w, h).unwrap();
        let r = fb.reserved();
        // Exactly 1 MiB left below: accepted. One byte less: refused.
        assert_eq!(fb.base_in(r + 0x10_0000), Some(0x10_0000), "{w}x{h}");
        assert_eq!(fb.base_in(r + 0x10_0000 - 1), None, "{w}x{h}");
        assert_eq!(fb.base_in(r + 0x10_0000 + 1), Some(0x10_0001), "{w}x{h}");
        // Less RAM than the reservation, and extreme RAM, never wrap.
        assert_eq!(fb.base_in(r - 1), None);
        assert_eq!(fb.base_in(0), None);
        assert_eq!(fb.base_in(u64::MAX), Some(u64::MAX - r));
        // Whenever there is a base it leaves exactly the reservation above it.
        let ram = 4u64 << 30;
        assert_eq!(fb.base_in(ram).map(|b| b + r), Some(ram));
    }
}

#[test]
fn a_framebuffer_at_exactly_four_gib_of_ram_fits_the_thirty_two_bit_screen_info_fields() {
    let ram = 4u64 << 30;
    for (w, h) in [(64, 64), (1024, 768), (FB_MAX_WIDTH, FB_MAX_HEIGHT)] {
        let fb = FbConfig::new(w, h).unwrap();
        let plan = fb_plan(&[1; 8], ram, Some(fb)).unwrap();
        let zero = &plan.segments[0];
        assert_eq!(zero.gpa, ZERO_PAGE);
        let z = &zero.bytes;
        let base = ram - fb.reserved();
        assert_eq!(u64::from(u32at(z, 0x18)), base, "{w}x{h}");
        assert!(base < ram && base >= 0x10_0000);
        assert_eq!(z[0x0f], VIDEO_TYPE_EFI);
        assert_eq!(u16at(z, 0x12), w as u16);
        assert_eq!(u16at(z, 0x14), h as u16);
        assert_eq!(u32at(z, 0x1c), fb.size() as u32);
        assert_eq!(u16at(z, 0x24), fb.stride() as u16);
        // The e820 entries: RAM up to the base, then the reserved block to the end of RAM.
        let n = usize::from(z[0x1e8]);
        assert_eq!(n, 6);
        let entry = |i: usize| (u64at(z, 0x2d0 + 20 * i), u64at(z, 0x2d0 + 20 * i + 8));
        let (ram_at, ram_len) = entry(4);
        let (res_at, res_len) = entry(5);
        assert_eq!(ram_at + ram_len, res_at);
        assert_eq!(res_at + res_len, ram);
        assert_eq!(res_at, base);
    }
}

#[test]
fn the_initramfs_may_end_exactly_where_the_framebuffer_starts_and_not_one_byte_later() {
    let fb = FbConfig::new(1024, 768).unwrap();
    // Where the initramfs lands does not depend on its length when it is small.
    let probe = fb_plan(&[1], 1 << 30, None).unwrap();
    let initrd_at = probe.segments[6].gpa;
    for len in [1u64, 4096, 5000, 1 << 20] {
        let end = initrd_at + len;
        // Base lands on `end` when RAM is end + reserved.
        let ram = end + fb.reserved();
        let blob = vec![7u8; len as usize];
        let plan = fb_plan(&blob, ram, Some(fb)).unwrap();
        let base = ram - fb.reserved();
        assert_eq!(base, end);
        let init = &plan.segments[6];
        assert_eq!(init.gpa + init.bytes.len() as u64, base);
        // One byte less RAM moves the base one byte below the end of the initramfs.
        assert_eq!(
            fb_plan(&blob, ram - 1, Some(fb)),
            Err(BootError::OutOfMemory),
            "len {len}"
        );
    }
}

#[test]
fn a_framebuffer_leaves_the_plan_unchanged_apart_from_screen_info_and_the_map() {
    let fb = FbConfig::new(800, 600).unwrap();
    let ram = 256u64 << 20;
    let with = fb_plan(&[1, 2, 3], ram, Some(fb)).unwrap();
    let without = fb_plan(&[1, 2, 3], ram, None).unwrap();
    assert_eq!(with.entry, without.entry);
    assert_eq!(with.rsdp, without.rsdp);
    assert_eq!(with.segments.len(), without.segments.len());
    for (i, (a, b)) in with.segments.iter().zip(&without.segments).enumerate() {
        assert_eq!(a.gpa, b.gpa, "segment {i}");
        if i != 0 {
            assert_eq!(a.bytes, b.bytes, "segment {i}");
        }
    }
    // Zero page: only bytes 0..64 (screen_info), the e820 count and the e820 table differ.
    let (a, b) = (&with.segments[0].bytes, &without.segments[0].bytes);
    for i in 0..a.len() {
        let in_screen_info = i < 64;
        let in_map = i == 0x1e8 || (0x2d0 + 20 * 4..0x2d0 + 20 * 6).contains(&i);
        if !in_screen_info && !in_map {
            assert_eq!(a[i], b[i], "zero page byte {i:#x}");
        }
    }
}

#[test]
fn the_plan_wrappers_agree_with_each_other_when_the_optional_parts_are_none() {
    let k = kernel();
    let init = [9u8; 33];
    let base = boot::plan(&k, &init, "console=ttyS0", 64 << 20, 3).unwrap();
    assert_eq!(
        base,
        boot::plan_with_pci(&k, &init, "console=ttyS0", 64 << 20, 3, None).unwrap()
    );
    assert_eq!(
        base,
        boot::plan_with_pm(&k, &init, "console=ttyS0", 64 << 20, 3, None, None).unwrap()
    );
    assert_eq!(
        base,
        boot::plan_with_chipset(&k, &init, "console=ttyS0", 64 << 20, 3, None, None, None).unwrap()
    );
    // A power-management description changes the ACPI segment (and the RSDP is where the plan says it is) and
    // nothing else.
    let pm = PowerManagement {
        pm1a_evt_blk: 0x600,
        pm1a_cnt_blk: 0x604,
        sci_int: 9,
        slp_typ_s5: 5,
        hw_reduced: false,
        sleep_control: 0,
        sleep_status: 0,
    };
    let with = boot::plan_with_pm(&k, &init, "console=ttyS0", 64 << 20, 3, None, Some(pm)).unwrap();
    assert_ne!(with, base);
    assert_eq!(with.entry, base.entry);
    let acpi = with.segments.iter().position(|s| s.gpa == 0xE0000).unwrap();
    for (i, (a, b)) in with.segments.iter().zip(&base.segments).enumerate() {
        if i != acpi && i != 0 {
            assert_eq!(a, b, "segment {i}");
        }
    }
    assert_ne!(with.segments[acpi].bytes, base.segments[acpi].bytes);
}

#[test]
#[ignore = "known bug: PowerManagement::slp_typ_s5 is documented as 3 bits but 8 to 255 are accepted verbatim (acpi.rs name_s5); a value of 8 or more shifted into PM1a_CNT bits 12:10 sets SLP_EN (bit 13) and more. Existing test power_management_registers_round_trip_for_every_sleep_type_and_port expects Ok for 0..=255, so a fix must change both"]
fn a_sleep_type_wider_than_three_bits_is_refused() {
    let pm = |slp_typ_s5| PowerManagement {
        pm1a_evt_blk: 0x600,
        pm1a_cnt_blk: 0x604,
        sci_int: 9,
        slp_typ_s5,
        hw_reduced: false,
        sleep_control: 0,
        sleep_status: 0,
    };
    assert!(boot::plan_with_pm(&kernel(), &[1], "", 64 << 20, 1, None, Some(pm(7))).is_ok());
    assert!(boot::plan_with_pm(&kernel(), &[1], "", 64 << 20, 1, None, Some(pm(8))).is_err());
}
