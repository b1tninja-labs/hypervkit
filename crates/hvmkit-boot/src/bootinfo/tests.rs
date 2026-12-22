// Test sizes and seeds are small constants.
#![allow(clippy::cast_possible_truncation)]

use super::*;

fn w32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn w64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn cstr(b: &[u8], base: u32, ptr: u32) -> &str {
    let o = (ptr - base) as usize;
    let n = b[o..].iter().position(|c| *c == 0).unwrap();
    core::str::from_utf8(&b[o..o + n]).unwrap()
}

fn ram(base: u64, len: u64) -> RamRegion {
    RamRegion {
        base,
        len,
        kind: RamKind::Available,
    }
}

fn simple_layout() -> Vec<RamRegion> {
    vec![
        ram(0, 0x9_F000),
        RamRegion {
            base: 0x9_F000,
            len: 0x6_1000,
            kind: RamKind::Reserved,
        },
        ram(0x10_0000, 0x3FF0_0000),
    ]
}

#[test]
fn constants_are_the_remembered_values() {
    assert_eq!(BOOTLOADER_MAGIC, 0x2BAD_B002);
    assert_eq!(INFO_SIZE, 88);
    assert_eq!(MMAP_ENTRY_SIZE, MMAP_ENTRY_PAYLOAD as usize + 4);
    assert_eq!(
        (
            INFO_MEMORY,
            INFO_CMDLINE,
            INFO_MODS,
            INFO_MEM_MAP,
            INFO_LOADER_NAME
        ),
        (1, 4, 8, 64, 512)
    );
}

#[test]
fn a_block_has_every_field_where_the_offsets_say() {
    let layout = simple_layout();
    let mods = [
        ModuleEntry {
            start: 0x40_0000,
            end: 0x40_1000,
            string: "/hurd/ext2fs.static",
        },
        ModuleEntry {
            start: 0x40_1000,
            end: 0x40_2000,
            string: "",
        },
    ];
    let base = 0x50_0000;
    let b = BootInfo {
        cmdline: "root=device:hd0",
        loader_name: "hvworker",
        modules: &mods,
        layout: &layout,
    }
    .build(base)
    .unwrap();
    assert_eq!(
        w32(&b, OFF_FLAGS),
        INFO_MEMORY | INFO_CMDLINE | INFO_MODS | INFO_MEM_MAP | INFO_LOADER_NAME
    );
    assert_eq!(w32(&b, OFF_FLAGS) & INFO_BOOT_DEVICE, 0);
    assert_eq!(w32(&b, OFF_MEM_LOWER), 636);
    assert_eq!(w32(&b, OFF_MEM_UPPER), 0x3FF0_0000 / 1024);
    assert_eq!(cstr(&b, base, w32(&b, OFF_CMDLINE)), "root=device:hd0");
    assert_eq!(cstr(&b, base, w32(&b, OFF_LOADER_NAME)), "hvworker");
    assert_eq!(w32(&b, OFF_MODS_COUNT), 2);
    let ma = (w32(&b, OFF_MODS_ADDR) - base) as usize;
    assert_eq!(ma, INFO_SIZE);
    assert_eq!(w32(&b, ma), 0x40_0000);
    assert_eq!(w32(&b, ma + 4), 0x40_1000);
    assert_eq!(cstr(&b, base, w32(&b, ma + 8)), "/hurd/ext2fs.static");
    assert_eq!(w32(&b, ma + 12), 0);
    assert_eq!(cstr(&b, base, w32(&b, ma + 16 + 8)), "");
    assert_eq!(w32(&b, OFF_MMAP_LENGTH), 3 * 24);
    let mm = (w32(&b, OFF_MMAP_ADDR) - base) as usize;
    for (i, r) in layout.iter().enumerate() {
        let e = mm + i * 24;
        assert_eq!(w32(&b, e), 20);
        assert_eq!(w64(&b, e + 4), r.base);
        assert_eq!(w64(&b, e + 12), r.len);
        assert_eq!(w32(&b, e + 20), r.kind.type_word());
    }
    assert_eq!(w32(&b, mm + 24 + 20), 2);
    // Unused fields stay zero.
    for off in [
        OFF_BOOT_DEVICE,
        OFF_SYMS,
        OFF_DRIVES_LENGTH,
        OFF_DRIVES_ADDR,
        OFF_CONFIG_TABLE,
        OFF_APM_TABLE,
    ] {
        assert_eq!(w32(&b, off), 0);
    }
}

#[test]
fn zero_modules_clears_the_mods_flag_and_pointer() {
    let layout = simple_layout();
    let b = BootInfo {
        cmdline: "",
        loader_name: "x",
        modules: &[],
        layout: &layout,
    }
    .build(0x1000)
    .unwrap();
    assert_eq!(w32(&b, OFF_FLAGS) & INFO_MODS, 0);
    assert_eq!(w32(&b, OFF_MODS_COUNT), 0);
    assert_eq!(w32(&b, OFF_MODS_ADDR), 0);
}

#[test]
fn memory_figures_stop_at_holes_and_cap_the_lower_value() {
    // Lower RAM is a full megabyte: capped at 640 KiB. Upper RAM begins in a hole: 0.
    let layout = [ram(0, 0x10_0000), ram(0x20_0000, 0x10_0000)];
    let b = BootInfo {
        cmdline: "",
        loader_name: "x",
        modules: &[],
        layout: &layout,
    }
    .build(0x1000)
    .unwrap();
    assert_eq!(w32(&b, OFF_MEM_LOWER), 640);
    assert_eq!(w32(&b, OFF_MEM_UPPER), 0);
    // Adjacent available regions count as one run.
    let layout = [
        ram(0, 0xA_0000),
        ram(0x10_0000, 0x10_0000),
        ram(0x20_0000, 0x10_0000),
    ];
    let b = BootInfo {
        cmdline: "",
        loader_name: "x",
        modules: &[],
        layout: &layout,
    }
    .build(0x1000)
    .unwrap();
    assert_eq!(w32(&b, OFF_MEM_UPPER), 2048);
}

#[test]
fn layouts_with_holes_keep_their_holes_in_the_map() {
    let layout = [ram(0, 0x1000), ram(0x3000, 0x1000)];
    let b = BootInfo {
        cmdline: "",
        loader_name: "x",
        modules: &[],
        layout: &layout,
    }
    .build(0x1000)
    .unwrap();
    let mm = (w32(&b, OFF_MMAP_ADDR) - 0x1000) as usize;
    assert_eq!(w64(&b, mm + 4 + 24), 0x3000);
    assert_eq!(w32(&b, OFF_MMAP_LENGTH), 48);
}

#[test]
fn bad_layouts_are_refused() {
    assert_eq!(validate_layout(&[]), Err(LayoutError::Empty));
    assert_eq!(
        validate_layout(&[ram(0, 0)]),
        Err(LayoutError::ZeroLength { index: 0 })
    );
    assert_eq!(
        validate_layout(&[ram(u64::MAX, 2)]),
        Err(LayoutError::Overflow { index: 0 })
    );
    assert_eq!(
        validate_layout(&[ram(0, 0x2000), ram(0x1000, 0x1000)]),
        Err(LayoutError::OutOfOrderOrOverlapping { index: 1 })
    );
    assert_eq!(
        validate_layout(&[ram(0x2000, 0x1000), ram(0, 0x1000)]),
        Err(LayoutError::OutOfOrderOrOverlapping { index: 1 })
    );
    assert_eq!(
        validate_layout(&[ram(0, 0x1000), ram(0x1000, 0x1000)]),
        Ok(())
    );
    assert_eq!(
        validate_layout(&[ram(0, 0x1001), ram(0x1000, 0x1000)]),
        Err(LayoutError::OutOfOrderOrOverlapping { index: 1 })
    );
    let many: Vec<RamRegion> = (0..=MAX_MMAP_ENTRIES as u64)
        .map(|i| ram(i * 0x2000, 0x1000))
        .collect();
    assert_eq!(validate_layout(&many), Err(LayoutError::TooManyRegions));
    assert_eq!(validate_layout(&many[..MAX_MMAP_ENTRIES]), Ok(()));
}

fn build_with(cmd: &str, name: &str, mods: &[ModuleEntry<'_>]) -> Result<Vec<u8>, BootInfoError> {
    BootInfo {
        cmdline: cmd,
        loader_name: name,
        modules: mods,
        layout: &[ram(0, 0x10_0000)],
    }
    .build(0x1000)
}

#[test]
fn caps_are_enforced_at_the_boundary() {
    let ok = "a".repeat(MAX_CMDLINE);
    assert!(build_with(&ok, "x", &[]).is_ok());
    let long = "a".repeat(MAX_CMDLINE + 1);
    assert_eq!(
        build_with(&long, "x", &[]),
        Err(BootInfoError::CmdlineTooLong)
    );
    let name = "n".repeat(MAX_LOADER_NAME + 1);
    assert_eq!(
        build_with("", &name, &[]),
        Err(BootInfoError::LoaderNameTooLong)
    );
    let m = |s: &'static str| ModuleEntry {
        start: 0,
        end: 1,
        string: s,
    };
    let long_str = "s".repeat(MAX_MODULE_STRING + 1);
    assert_eq!(
        build_with(
            "",
            "x",
            &[
                m("ok"),
                ModuleEntry {
                    string: &long_str,
                    ..m("")
                }
            ]
        ),
        Err(BootInfoError::ModuleStringTooLong { index: 1 })
    );
    let sixty_four = vec![m("m"); MAX_MODULES];
    assert_eq!(
        w32(&build_with("", "x", &sixty_four).unwrap(), OFF_MODS_COUNT),
        64
    );
    let sixty_five = vec![m("m"); MAX_MODULES + 1];
    assert_eq!(
        build_with("", "x", &sixty_five),
        Err(BootInfoError::TooManyModules)
    );
}

#[test]
fn nul_bytes_and_empty_modules_are_refused() {
    assert_eq!(
        build_with("a\0b", "x", &[]),
        Err(BootInfoError::InteriorNul)
    );
    assert_eq!(build_with("", "x\0", &[]), Err(BootInfoError::InteriorNul));
    let bad = ModuleEntry {
        start: 5,
        end: 5,
        string: "",
    };
    assert_eq!(
        build_with("", "x", &[bad]),
        Err(BootInfoError::EmptyModule { index: 0 })
    );
}

#[test]
fn a_block_that_would_pass_4_gib_is_refused() {
    let info = BootInfo {
        cmdline: "",
        loader_name: "x",
        modules: &[],
        layout: &[ram(0, 0x10_0000)],
    };
    assert_eq!(info.build(0xFFFF_FFF0), Err(BootInfoError::AddressOverflow));
    let len = info.byte_len().unwrap() as u32;
    assert!(info.build(u32::MAX - len).is_ok());
    assert_eq!(
        info.build(u32::MAX - len + 1),
        Err(BootInfoError::AddressOverflow)
    );
}

#[test]
fn available_end_from_merges_adjacent_runs_only() {
    let l = [
        ram(0, 0x1000),
        ram(0x1000, 0x1000),
        RamRegion {
            base: 0x2000,
            len: 0x1000,
            kind: RamKind::Reserved,
        },
        ram(0x3000, 0x1000),
    ];
    assert_eq!(available_end_from(&l, 0), Some(0x2000));
    assert_eq!(available_end_from(&l, 0x1FFF), Some(0x2000));
    assert_eq!(available_end_from(&l, 0x2000), None);
    assert_eq!(available_end_from(&l, 0x3000), Some(0x4000));
    assert_eq!(available_end_from(&l, 0x4000), None);
}
