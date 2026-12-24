//! Security review 3 (`docs/security-review-3-2026-12-20.md`), findings F26 to F28 and the placement of the processor-discovery
//! tables. No partition. A test that shows a finding is `#[ignore = "finding Fnn: ..."]` and fails with `--ignored`.

use std::io::Write as _;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

use hypervkit_monitor::assemble::VmConfig;
use hypervkit_monitor::assemble::multiboot_boot::{
    ReadCapError, SMP_TABLES_BASE, SMP_TABLES_LIMIT, read_file_capped, smp_plan,
};

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hvw-review3-{}-{name}", std::process::id()))
}

// F26: the legacy PC devices (8042, port 0x92, DMA, VGA, CMOS bytes) are attached by `VmConfig::legacy_irq` alone
// (`vm/handle.rs`, `.with_legacy_pc(ram)`). Only the command line ties `--legacy-irq` to `--multiboot-kernel`; a library
// caller can give a Linux guest `legacy_irq` and then a Linux reboot through the 8042 or port 0x92 ends the run as
// `Ending::GuestReset`, and the guest finds a keyboard controller it did not have. Show: the config check accepts it.
// Fixed 2026-12-20: `legacy_irq` alone no longer attaches them; `VmConfig::legacy_pc` does, and it needs Multiboot.
#[test]
fn legacy_pc_without_multiboot_is_refused_by_the_config_check() {
    let config = VmConfig {
        chipset: true,
        legacy_irq: true,
        legacy_pc: true,
        ..VmConfig::default()
    };
    assert!(config.multiboot.is_none());
    assert!(
        config.check_legacy().unwrap_err().contains("multiboot"),
        "legacy_pc on a non-Multiboot guest would attach the 8042, port 0x92, DMA and VGA stubs"
    );
    // legacy_irq alone is accepted and attaches no legacy PC device (`legacy_pc` is the switch).
    let config = VmConfig {
        chipset: true,
        legacy_irq: true,
        ..VmConfig::default()
    };
    assert!(!config.legacy_pc);
    assert_eq!(config.check_legacy(), Ok(()));
}

#[test]
fn legacy_pc_needs_legacy_irq_and_a_multiboot_boot() {
    let mb = hypervkit_monitor::assemble::MultibootBoot {
        kernel: vec![0u8; 16].into(),
        modules: Vec::new(),
        cmdline: String::new(),
        ram_mib: 4,
    };
    let base = VmConfig {
        chipset: true,
        legacy_pc: true,
        multiboot: Some(mb.clone()),
        ..VmConfig::default()
    };
    assert!(base.check_legacy().unwrap_err().contains("legacy_irq"));
    let ok = VmConfig {
        legacy_irq: true,
        ..base
    };
    assert_eq!(ok.check_legacy(), Ok(()));
}

// F27: `read_file_capped` (the kernel, the initrd, the Multiboot kernel) reads into a `Vec::new()` that grows as it goes,
// so the capacity ends above the length and the peak is a multiple of the file (cap up to 4 GiB for `--kernel`), and
// `kernel.into()` then copies it again. `read_files_within` (the modules) reads each file into one exact allocation.
// Fixed 2026-12-20: sized from the file's metadata, read exactly.
#[test]
fn read_file_capped_makes_one_exact_allocation() {
    let path = scratch("exact");
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&vec![0xA5u8; 3 * 1024 * 1024 + 17]).unwrap();
    drop(file);
    let got = read_file_capped(&path, u64::MAX / 2).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(got.len(), 3 * 1024 * 1024 + 17);
    assert_eq!(
        got.capacity(),
        got.len(),
        "capacity {} for {} bytes: the buffer grew by doubling",
        got.capacity(),
        got.len()
    );
}

// F28 (a behaviour change on the Linux path, not a defect): the policy of F14 of review 2 now applies to `--kernel` and
// `--initrd` too, so a kernel reached through `\\wsl.localhost\...` or a mapped network drive is refused. Pins it.
#[cfg(windows)]
#[test]
fn a_kernel_on_the_wsl_share_is_refused_as_a_network_path() {
    let e = read_file_capped(
        Path::new(r"\\wsl.localhost\Ubuntu\boot\vmlinuz"),
        u64::MAX / 2,
    )
    .unwrap_err();
    assert_eq!(e, ReadCapError::NetworkPath);
    let e = read_file_capped(Path::new(r"\\?\UNC\host\share\k"), 1 << 20).unwrap_err();
    assert_eq!(e, ReadCapError::NetworkPath);
    let e = read_file_capped(Path::new(r"\\.\PhysicalDrive0"), 1 << 20).unwrap_err();
    assert_eq!(e, ReadCapError::DevicePath);
}

// Not a finding: for every processor count the host accepts (and the largest the plan accepts) the placed tables are
// pairwise disjoint, inside 0xE0000 to 0xFFFFF, and the MP floating pointer is 16-byte aligned inside the MP scan range.
#[test]
fn the_smp_tables_never_overlap_each_other_or_leave_the_bios_area() {
    for cpus in (2u8..=8).chain([16, 64, 255]) {
        let (params, layout) = smp_plan(cpus).unwrap();
        let blocks = hypervkit_boot::smp_tables::build(&params, &layout).unwrap();
        let mut spans: Vec<(u64, u64)> = blocks
            .iter()
            .map(|(a, b)| (*a, *a + b.len() as u64))
            .collect();
        spans.sort_unstable();
        for w in spans.windows(2) {
            assert!(w[0].1 <= w[1].0, "{cpus} cpus: {spans:x?}");
        }
        assert!(spans[0].0 >= u64::from(SMP_TABLES_BASE), "{cpus}");
        assert!(
            spans.last().unwrap().1 <= u64::from(SMP_TABLES_LIMIT),
            "{cpus}"
        );
        let fps = layout.mp.expect("mp tables").fps;
        assert_eq!(fps % 16, 0);
        assert!((0xF_0000..0x10_0000).contains(&fps));
    }
    assert!(smp_plan(1).is_err());
    assert!(smp_plan(0).is_err());
}

// F27, fixed: a file over the cap is refused before any read, an empty file is an empty exact buffer, and a missing file is an
// I/O error.
#[test]
fn read_file_capped_refuses_over_the_cap_and_reads_small_files_exactly() {
    let path = scratch("small");
    std::fs::write(&path, [7u8; 100]).unwrap();
    assert_eq!(
        read_file_capped(&path, 99).unwrap_err(),
        ReadCapError::TooLarge
    );
    let got = read_file_capped(&path, 100).unwrap();
    assert_eq!((got.len(), got.capacity()), (100, 100));
    std::fs::write(&path, []).unwrap();
    assert_eq!(read_file_capped(&path, 100).unwrap(), Vec::<u8>::new());
    let _ = std::fs::remove_file(&path);
    assert!(matches!(
        read_file_capped(&path, 100).unwrap_err(),
        ReadCapError::Io(_)
    ));
}
