//! Boots hand-assembled Multiboot-1 kernels through `hypervkit_monitor::Vm` on a real partition.
//!
//! `#[ignore]`: each test creates a hypervisor partition. The owner approved running the ignored partition tests on
//! 2026-12-20. Run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot`, or one at a time with
//! `cargo test -p hypervkit --test multiboot_real -- --ignored --nocapture <name>`. The kernels are built in
//! `common/mod.rs`; no kernel, module or disk image of anyone else's is read. 256 MiB, one processor, 30 s.

mod common;

use common::{field, minimal_kernel, reporting_kernel};
use hypervkit_monitor::{Ending, MultibootBoot, RunReport, Vm, VmConfig};
use std::time::Duration;

const RAM_MIB: u64 = 256;

fn run(kernel: Vec<u8>, modules: Vec<(String, Vec<u8>)>, cmdline: &str) -> (RunReport, Vm) {
    let config = VmConfig {
        multiboot: Some(MultibootBoot {
            kernel: kernel.into(),
            modules: modules.into_iter().map(|(s, d)| (s, d.into())).collect(),
            cmdline: cmdline.to_owned(),
            ram_mib: RAM_MIB,
        }),
        ..VmConfig::default()
    };
    let mut vm = Vm::boot_multiboot_with_config(1, &config).expect("boot");
    let report = vm.run(Duration::from_secs(30));
    eprintln!("ending: {}", report.ending);
    eprintln!("serial: {:?}", report.serial_text());
    (report, vm)
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn a_minimal_multiboot_kernel_prints_mb_ok_and_powers_off() {
    let (report, vm) = run(minimal_kernel(), Vec::new(), "");
    assert_eq!(report.serial_text(), "MB OK\n");
    assert_eq!(report.ending, Ending::GuestPoweredOff);
    assert!(vm.multiboot_report().is_some());
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn the_multiboot_reporting_kernel_sees_the_magic_and_the_memory_fields() {
    let (report, _vm) = run(reporting_kernel(), Vec::new(), "");
    let text = report.serial_text();
    assert!(text.starts_with("MB OK\n"), "{text:?}");
    assert!(!text.contains("MB BAD"), "{text:?}");
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    // Flags: memory (bit 0) is set; the command line (bit 2) and the modules (bit 3) are not.
    let flags = field(&text, "flags=").expect("flags");
    assert_eq!(flags & 0b1001, 0b0001, "{text:?}");
    // mem_lower is the conventional memory below 640 KiB in KiB (at most 639), mem_upper the KiB above 1 MiB.
    let lower = field(&text, "lower=").expect("lower");
    let upper = field(&text, "upper=").expect("upper");
    // The loader ends conventional memory at 0x9F000 (636 KiB); that is its choice, not a figure the standard fixes.
    assert_eq!(lower, 0x9F000 / 1024, "lower {lower:#x}");
    assert_eq!(u64::from(upper), (RAM_MIB - 1) * 1024, "upper {upper:#x}");
    assert!(text.ends_with("END\n"), "{text:?}");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn the_multiboot_entry_register_image_is_protected_mode_with_interrupts_off() {
    let (report, _vm) = run(reporting_kernel(), Vec::new(), "");
    let text = report.serial_text();
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    let cr0 = field(&text, "cr0=").expect("cr0");
    assert_eq!(cr0 & 1, 1, "PE set: {cr0:#x}");
    assert_eq!(cr0 >> 31, 0, "PG clear: {cr0:#x}");
    let efl = field(&text, "efl=").expect("eflags");
    assert_eq!(efl & (1 << 9), 0, "IF clear: {efl:#x}");
    assert_eq!(efl & (1 << 17), 0, "VM clear: {efl:#x}");
    // Selectors are the host's GDT slots; they only have to be non-null.
    for key in ["cs=", "ds=", "ss="] {
        assert_ne!(field(&text, key).expect(key) & 0xfff8, 0, "{key}");
    }
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn a_multiboot_module_and_command_line_reach_the_kernel() {
    let (report, vm) = run(
        reporting_kernel(),
        vec![("mod one".to_owned(), b"hello module".to_vec())],
        "root=/dev/hd0 --verbose",
    );
    let text = report.serial_text();
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert!(text.contains("cmd=root=/dev/hd0 --verbose\n"), "{text:?}");
    assert_eq!(field(&text, "mods="), Some(1), "{text:?}");
    assert!(text.contains("mstr=mod one\n"), "{text:?}");
    assert!(text.contains("mdat=hello module\n"), "{text:?}");
    assert_eq!(field(&text, "flags=").unwrap() & 0b1100, 0b1100);
    assert_eq!(vm.multiboot_report().expect("report").modules.len(), 1);
}
