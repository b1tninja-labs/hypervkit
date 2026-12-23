use super::*;

const RAM: u64 = 256 << 20;

/// A fake image carrying the header values observed in the host kernel, with a recognisable protected-mode image.
fn kernel() -> Vec<u8> {
    let mut image = vec![0u8; 0x4000 + 0x400];
    image[0x1f1] = 31;
    image[0x201] = 0x6a; // jump byte: header end = 0x202 + 0x6a
    image[0x202..0x206].copy_from_slice(b"HdrS");
    image[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    image[0x211] = 0x01;
    image[0x236..0x238].copy_from_slice(&0x003bu16.to_le_bytes());
    image[0x248..0x24c].copy_from_slice(&0x2ccu32.to_le_bytes());
    image[0x24c..0x250].copy_from_slice(&0x0000_0100u32.to_le_bytes());
    image[0x258..0x260].copy_from_slice(&0x0100_0000u64.to_le_bytes());
    image[0x260..0x264].copy_from_slice(&0x03bd_b000u32.to_le_bytes());
    image[0x264..0x268].copy_from_slice(&0x00f1_378bu32.to_le_bytes());
    image[0x4000] = 0xAB;
    image
}

fn word32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn word64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn segment(plan: &BootPlan, gpa: u64) -> &Segment {
    plan.segments.iter().find(|s| s.gpa == gpa).unwrap()
}

#[test]
fn the_entry_state_is_the_documented_sixty_four_bit_one() {
    let plan = plan(&kernel(), &[1, 2, 3], "console=ttyS0", RAM, 2).unwrap();
    assert_eq!(plan.entry.rip, 0x0100_0200);
    assert_eq!(plan.entry.rsi, ZERO_PAGE);
    assert_eq!(plan.entry.cr3, PML4);
    assert_eq!(
        plan.entry.cr0 & 0x8000_0001,
        0x8000_0001,
        "paging and protection"
    );
    assert_eq!(
        plan.entry.efer & 0x500,
        0x500,
        "long mode enabled and active"
    );
}

#[test]
fn an_initramfs_address_that_does_not_fit_32_bits_is_refused_not_truncated() {
    // A kernel whose init area ends at 4 GiB puts an empty initramfs at 4 GiB, which `initrd_end <= ram` accepts and
    // which `as u32` would write to the zero page as 0.
    let mut image = kernel();
    image[0x258..0x260].copy_from_slice(&0xFFE0_0000u64.to_le_bytes());
    image[0x260..0x264].copy_from_slice(&0x1000u32.to_le_bytes());
    let error = plan(&image, &[], "", 4 << 30, 1).unwrap_err();
    assert_eq!(error, BootError::OutOfMemory);
}

#[test]
fn the_gdt_has_flat_boot_segments_at_0x10_and_0x18() {
    let plan = plan(&kernel(), &[], "", RAM, 1).unwrap();
    let gdt = &segment(&plan, GDT).bytes;
    assert_eq!(usize::from(BOOT_CS), 0x10);
    assert_eq!(usize::from(BOOT_DS), 0x18);
    assert_eq!(word64(gdt, 0x10), 0x00AF_9A00_0000_FFFF);
    assert_eq!(word64(gdt, 0x18), 0x00CF_9200_0000_FFFF);
    assert_eq!(plan.entry.gdt_limit, 0x1f);
}

#[test]
fn the_page_tables_identity_map_four_gib() {
    let plan = plan(&kernel(), &[], "", RAM, 1).unwrap();
    let tables = &segment(&plan, PML4).bytes;
    let entry = |page: u64, index: usize| word64(tables, (page - PML4) as usize + 8 * index);
    assert_eq!(entry(PML4, 0), PDPT | 3);
    for gib in 0..4u64 {
        assert_eq!(entry(PDPT, gib as usize), (PD + gib * PAGE) | 3);
    }
    // An address near the kernel, and one in the last gibibyte.
    assert_eq!(entry(PD, 8), (8 << 21) | 0x83);
    assert_eq!(entry(PD + 3 * PAGE, 511), (3 << 30 | 511 << 21) | 0x83);
    assert_eq!(entry(PML4, 1), 0);
}

#[test]
fn the_zero_page_carries_the_loader_fields_and_the_memory_map() {
    let initrd = vec![9u8; 5000];
    let plan = plan(&kernel(), &initrd, "console=ttyS0 earlyprintk", RAM, 1).unwrap();
    let zero = &segment(&plan, ZERO_PAGE).bytes;
    assert_eq!(zero.len(), 4096);
    assert_eq!(
        &zero[0x202..0x206],
        b"HdrS",
        "the setup header was copied in"
    );
    assert_eq!(zero[0x210], 0xFF);
    assert_eq!(word32(zero, 0x228), COMMAND_LINE as u32);
    assert_eq!(word32(zero, 0x21c), 5000);
    let initrd_at = u64::from(word32(zero, 0x218));
    assert_eq!(initrd_at % 0x20_0000, 0);
    assert!(initrd_at >= 0x0100_0000 + 0x03bd_b000);
    assert_eq!(segment(&plan, initrd_at).bytes.len(), 5000);
    assert_eq!(word64(zero, 0x70), plan.rsdp);
    assert_eq!(zero[0x1e8], 5);
    // The last entry is the RAM above 1 MiB; the third is the ACPI region.
    let e820 = |i: usize| {
        (
            word64(zero, 0x2d0 + 20 * i),
            word64(zero, 0x2d0 + 20 * i + 8),
            word32(zero, 0x2d0 + 20 * i + 16),
        )
    };
    assert_eq!(e820(4), (0x10_0000, RAM - 0x10_0000, 1));
    assert_eq!(e820(2).0, ACPI_BASE);
    assert_eq!(e820(2).2, 3);
    assert_eq!(e820(0).2, 1);
}

#[test]
fn the_kernel_and_command_line_land_where_the_header_points() {
    let plan = plan(&kernel(), &[], "quiet", RAM, 1).unwrap();
    let load = segment(&plan, 0x0100_0000);
    assert_eq!(
        load.bytes[0], 0xAB,
        "the protected-mode image starts after the setup sectors"
    );
    assert_eq!(segment(&plan, COMMAND_LINE).bytes, b"quiet\0");
}

#[test]
fn no_two_segments_overlap_and_all_fit_in_memory() {
    let plan = plan(&kernel(), &vec![7u8; 70_000], "x", RAM, 4).unwrap();
    let mut spans: Vec<(u64, u64)> = plan
        .segments
        .iter()
        .map(|s| (s.gpa, s.gpa + s.bytes.len() as u64))
        .collect();
    spans.sort_unstable();
    for pair in spans.windows(2) {
        assert!(pair[0].1 <= pair[1].0, "{pair:?} overlap");
    }
    assert!(spans.last().unwrap().1 <= RAM);
}

#[test]
fn refuses_what_it_cannot_boot() {
    assert_eq!(
        plan(&[0; 8], &[], "", RAM, 1),
        Err(BootError::Setup(crate::setup::SetupError::TooShort))
    );
    let mut no64 = kernel();
    no64[0x236] = 0;
    assert_eq!(
        plan(&no64, &[], "", RAM, 1),
        Err(BootError::NoSixtyFourBitEntry)
    );
    assert_eq!(
        plan(&kernel(), &[], &"a".repeat(0x800), RAM, 1),
        Err(BootError::CommandLineTooLong)
    );
    assert_eq!(
        plan(&kernel(), &[], "", 32 << 20, 1),
        Err(BootError::OutOfMemory)
    );
}

fn bridge() -> acpi::PciBridge {
    acpi::PciBridge::new(acpi::PciWindows {
        mem32: (0xC000_0000, 0x1000_0000),
        mem64: Some((0x40_0000_0000, 0x10_0000_0000)),
    })
    .with_mcfg(0xB000_0000)
}

#[test]
fn plan_with_no_bridge_equals_plan() {
    assert_eq!(
        plan_with_pci(&kernel(), &[1, 2, 3], "x", RAM, 2, None),
        plan(&kernel(), &[1, 2, 3], "x", RAM, 2)
    );
}

#[test]
fn a_bridge_grows_the_acpi_region_but_it_still_fits_below_one_mib() {
    let base = plan(&kernel(), &[], "", RAM, 2).unwrap();
    let with = plan_with_pci(&kernel(), &[], "", RAM, 2, Some(bridge())).unwrap();
    let tables = segment(&with, ACPI_BASE);
    assert!(tables.bytes.len() > segment(&base, ACPI_BASE).bytes.len());
    // The e820 ACPI entry covers the whole table segment and the next entry still starts at or below 1 MiB.
    let zero = &segment(&with, ZERO_PAGE).bytes;
    let entry = |i: usize| {
        (
            word64(zero, 0x2d0 + 20 * i),
            word64(zero, 0x2d0 + 20 * i + 8),
            word32(zero, 0x2d0 + 20 * i + 16),
        )
    };
    let acpi = entry(2);
    assert_eq!((acpi.0, acpi.2), (ACPI_BASE, 3));
    assert!(acpi.1 >= tables.bytes.len() as u64);
    assert_eq!(
        acpi.0 + acpi.1,
        entry(3).0,
        "the reserved gap follows without a hole"
    );
    assert_eq!(entry(3).0 + entry(3).1, 0x10_0000);
    assert_eq!(entry(4).0, 0x10_0000);
    // The RSDP and the segment are where the zero page says.
    assert_eq!(word64(zero, 0x70), with.rsdp);
    assert_eq!(&tables.bytes[..8], b"RSD PTR ");
    // No other segment overlaps.
    let mut spans: Vec<(u64, u64)> = with
        .segments
        .iter()
        .map(|s| (s.gpa, s.gpa + s.bytes.len() as u64))
        .collect();
    spans.sort_unstable();
    for pair in spans.windows(2) {
        assert!(pair[0].1 <= pair[1].0, "{pair:?} overlap");
    }
}

#[test]
fn a_refused_bridge_is_a_boot_error() {
    let mut b = bridge();
    b.bus_range = (5, 1);
    assert_eq!(
        plan_with_pci(&kernel(), &[], "", RAM, 1, Some(b)),
        Err(BootError::Pci(acpi::PciError::BusRange))
    );
}
fn e820_entry(zero: &[u8], i: usize) -> (u64, u64, u32) {
    (
        word64(zero, 0x2d0 + 20 * i),
        word64(zero, 0x2d0 + 20 * i + 8),
        word32(zero, 0x2d0 + 20 * i + 16),
    )
}

fn framebuffer_plan(fb: FbConfig, ram: u64) -> Result<BootPlan, BootError> {
    plan_with_framebuffer(
        &kernel(),
        &[1, 2, 3],
        "x",
        ram,
        1,
        None,
        None,
        None,
        Some(fb),
    )
}

#[test]
fn framebuffer_caps_are_accepted_at_the_cap_and_refused_one_past_it() {
    assert!(FbConfig::new(FB_MAX_WIDTH, FB_MAX_HEIGHT).is_ok());
    assert!(FbConfig::new(FB_MIN_DIMENSION, FB_MIN_DIMENSION).is_ok());
    for (w, h) in [
        (FB_MAX_WIDTH + 1, 768),
        (1024, FB_MAX_HEIGHT + 1),
        (FB_MIN_DIMENSION - 1, 768),
        (1024, FB_MIN_DIMENSION - 1),
        (0, 0),
        (u32::MAX, u32::MAX),
    ] {
        assert_eq!(
            FbConfig::new(w, h),
            Err(FbError::Dimensions {
                width: w,
                height: h
            })
        );
    }
    let biggest = FbConfig::new(FB_MAX_WIDTH, FB_MAX_HEIGHT).unwrap();
    assert_eq!(biggest.size(), 9_216_000);
    assert!(biggest.reserved() <= FB_MAX_BYTES);
    assert_eq!(biggest.reserved() % PAGE, 0);
}

#[test]
fn the_screen_info_bytes_are_exactly_the_efi_framebuffer_description() {
    let fb = FbConfig::new(1024, 768).unwrap();
    assert_eq!(
        (fb.stride(), fb.size(), fb.reserved()),
        (4096, 3 << 20, 3 << 20)
    );
    let plan = framebuffer_plan(fb, RAM).unwrap();
    let zero = &segment(&plan, ZERO_PAGE).bytes;
    let base = RAM - (3 << 20);
    let mut want = [0u8; 64];
    want[0x0f] = 0x70;
    want[0x12..0x14].copy_from_slice(&1024u16.to_le_bytes());
    want[0x14..0x16].copy_from_slice(&768u16.to_le_bytes());
    want[0x16..0x18].copy_from_slice(&32u16.to_le_bytes());
    want[0x18..0x1c].copy_from_slice(&(base as u32).to_le_bytes());
    want[0x1c..0x20].copy_from_slice(&(3u32 << 20).to_le_bytes());
    want[0x24..0x26].copy_from_slice(&4096u16.to_le_bytes());
    want[0x26..0x2e].copy_from_slice(&[8, 16, 8, 8, 8, 0, 8, 24]);
    want[0x32..0x34].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(&zero[..64], &want[..]);
    // The 64-bit-base capability and the high base word stay zero.
    assert_eq!(&zero[0x36..0x3e], &[0u8; 8]);
    // The setup header and the loader fields are still where they were.
    assert_eq!(&zero[0x202..0x206], b"HdrS");
    assert_eq!(word32(zero, 0x21c), 3);
}

#[test]
fn the_framebuffer_is_reserved_in_e820_and_the_ram_entry_ends_where_it_starts() {
    let fb = FbConfig::new(1024, 768).unwrap();
    let plan = framebuffer_plan(fb, RAM).unwrap();
    let zero = &segment(&plan, ZERO_PAGE).bytes;
    let without =
        plan_with_framebuffer(&kernel(), &[1, 2, 3], "x", RAM, 1, None, None, None, None).unwrap();
    let without_zero = &segment(&without, ZERO_PAGE).bytes;
    assert_eq!(zero[0x1e8], 6);
    assert_eq!(without_zero[0x1e8], 5);
    let base = RAM - fb.reserved();
    assert_eq!(e820_entry(zero, 4), (0x10_0000, base - 0x10_0000, 1));
    assert_eq!(e820_entry(zero, 5), (base, fb.reserved(), 2));
    // Entries 0 to 3 are the same as without a framebuffer, and so is every other segment.
    for i in 0..4 {
        assert_eq!(e820_entry(zero, i), e820_entry(without_zero, i));
    }
    assert_eq!(plan.segments.len(), without.segments.len());
    // Nothing the plan loads reaches the reserved region.
    for seg in &plan.segments {
        assert!(seg.gpa + seg.bytes.len() as u64 <= base, "{:#x}", seg.gpa);
    }
    // Without a framebuffer the screen_info block is all zero, the "no video" state.
    assert_eq!(&without_zero[..64], &[0u8; 64][..]);
    assert_eq!(
        without,
        plan_with_chipset(&kernel(), &[1, 2, 3], "x", RAM, 1, None, None, None).unwrap()
    );
}

#[test]
fn a_framebuffer_that_leaves_no_room_for_the_guest_is_refused() {
    let fb = FbConfig::new(1024, 768).unwrap();
    // 3 MiB of framebuffer needs more than 4 MiB of RAM to leave the 1 MiB below it.
    assert_eq!(fb.base_in(4 << 20), Some(0x10_0000));
    assert_eq!(fb.base_in((4 << 20) - 1), None);
    assert_eq!(fb.base_in(2 << 20), None);
    assert_eq!(fb.base_in(0), None);
    // The kernel and the initramfs end below the reservation or the plan is refused: with 36 MiB the framebuffer starts
    // at 33 MiB and the initramfs, at 0x0200_0000 plus its length, would cross it.
    let big = FbConfig::new(1920, 1200).unwrap();
    assert_eq!(
        plan_with_framebuffer(
            &kernel(),
            &vec![0u8; 3 << 20],
            "",
            36 << 20,
            1,
            None,
            None,
            None,
            Some(fb)
        ),
        Err(BootError::OutOfMemory)
    );
    assert_eq!(framebuffer_plan(big, 40 << 20), Err(BootError::OutOfMemory));
    assert!(framebuffer_plan(big, RAM).is_ok());
}
