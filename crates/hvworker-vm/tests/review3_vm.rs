//! Security review 3 (`docs/security-review-3-2026-12-20.md`), findings F26 to F28 and the placement of the processor-discovery
//! tables. No partition. A test that shows a finding is `#[ignore = "finding Fnn: ..."]` and fails with `--ignored`.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use hvworker_vm::vm::VmConfig;
use hvworker_vm::vm::multiboot_boot::{
    ReadCapError, SMP_TABLES_BASE, SMP_TABLES_LIMIT, read_file_capped, smp_plan,
};

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hvw-review3-{}-{name}", std::process::id()))
}

// F26: the legacy PC devices (8042, port 0x92, DMA, VGA, CMOS bytes) are attached by `VmConfig::legacy_irq` alone
// (`vm/handle.rs`, `.with_legacy_pc(ram)`). Only the command line ties `--legacy-irq` to `--multiboot-kernel`; a library
// caller can give a Linux guest `legacy_irq` and then a Linux reboot through the 8042 or port 0x92 ends the run as
// `Ending::GuestReset`, and the guest finds a keyboard controller it did not have. Show: the config check accepts it.
#[test]
#[ignore = "finding F26: legacy_irq without multiboot is accepted by VmConfig::check_legacy, so a Linux guest gets the legacy PC devices"]
fn legacy_irq_without_multiboot_is_refused_by_the_config_check() {
    let config = VmConfig {
        chipset: true,
        legacy_irq: true,
        ..VmConfig::default()
    };
    assert!(config.multiboot.is_none());
    assert!(
        config.check_legacy().is_err(),
        "legacy_irq on a non-Multiboot guest attaches the 8042, port 0x92, DMA and VGA stubs"
    );
}

// F27: `read_file_capped` (the kernel, the initrd, the Multiboot kernel) reads into a `Vec::new()` that grows as it goes,
// so the capacity ends above the length and the peak is a multiple of the file (cap up to 4 GiB for `--kernel`), and
// `kernel.into()` then copies it again. `read_files_within` (the modules) reads each file into one exact allocation.
#[test]
#[ignore = "finding F27: read_file_capped over-allocates by growth; the peak is a multiple of the file size"]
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
        let blocks = hvworker_boot::smp_tables::build(&params, &layout).unwrap();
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
