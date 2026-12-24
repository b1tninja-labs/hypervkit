//! Migration step M1 against the M0 oracle: every command line of the matrix is desugared into edits of a built-in machine
//! profile, and the profile converted with the run's inputs must be the `VmConfig` the front end builds. No golden is read or
//! written here. This is a child of `resolved_config_snapshot.rs`, for its matrix and its `main_fills`.
//!
//! The desugaring lives here, not in the library: the command line starts to build profiles at M3.

use super::{ATOMS, Scratch, all_cases, command_line, main_fills, parse_run};
use hypervkit::cli::{self, RunOptions};
use hypervkit_monitor::assemble::VmConfig;
use hypervkit_monitor::machine::{
    HyperV, MachineProfile, ProfileConversion, RunInputs, ToSpec, text as profile_text,
};

/// The built-in a command line starts from, with each of its flags applied as an edit.
fn desugar(options: &RunOptions) -> MachineProfile {
    let multiboot = options.multiboot.is_some();
    let mut profile = if multiboot {
        MachineProfile::multiboot_pc()
    } else {
        MachineProfile::linux()
    };
    let platform = &mut profile.platform;
    platform.chipset = options.legacy_irq;
    platform.legacy_irq = options.legacy_irq;
    platform.legacy_pc = options.legacy_irq && multiboot;
    platform.multiboot_smp_tables = options.multiboot_smp_tables;

    let mut hv = profile.interface.clone().unwrap_or_else(HyperV::linux);
    hv.dialect = options.guest_dialect.spec();
    hv.ic_engine = options.ic_engine;
    if options.ic_host_shaped {
        hv.ic_engine_config = VmConfig::default()
            .with_ic_host_shaped(true)
            .ic_engine_config
            .spec();
    }
    hv.shutdown = options.shutdown;
    hv.kvp = options.kvp;
    hv.windows_frequency_msrs = options.windows_frequency_msrs;
    hv.windows_reference_tsc = options.windows_reference_tsc;
    hv.tsc_hz = options.tsc_hz;
    if profile.interface.is_some() || hv != HyperV::linux() {
        profile.interface = Some(hv);
    }

    let devices = &mut profile.devices;
    devices.console = options.console;
    devices.net = (options.net || options.net_switch) && options.legacy_nic.is_none();
    devices.balloon = options.balloon;
    devices.balloon_target_pages = options.balloon_target_pages;
    devices.framebuffer = options.framebuffer.map(ToSpec::spec);
    devices.extras.gpu = options.gpu.map(ToSpec::spec);
    devices.ide_compat = options.ide_compat.spec();
    devices.windows_netvsc = options.netvsc_trailing_pad.is_some();
    devices.netvsc_trailing_pad = options.netvsc_trailing_pad.unwrap_or(0);

    profile.limits.unknown_msr = options.unknown_msr.spec();
    profile
}

/// The run inputs of a command line: the things `main_fills` opens or builds, taken from its result.
fn inputs(config: &VmConfig) -> RunInputs {
    RunInputs {
        probe: config.probe.clone(),
        follow: config.follow.clone(),
        shutdown_after: config.shutdown_after,
        windows_disk: config.windows_disk.clone(),
        ide: config.ide.clone(),
        multiboot: config.multiboot.clone(),
        legacy_nic: config.legacy_nic.clone(),
        ..RunInputs::default()
    }
}

fn text(config: &VmConfig) -> String {
    format!("{config:#?}")
}

#[test]
fn every_accepted_case_equals_the_conversion_of_its_desugared_profile() {
    let scratch = Scratch::new();
    let (mut linux, mut multiboot) = (0, 0);
    for (name, case) in all_cases() {
        let Ok(options) = parse_run(&command_line(case)) else {
            continue;
        };
        if options.multiboot.is_some() {
            multiboot += 1;
        } else {
            linux += 1;
        }
        let expected = main_fills(&options, &scratch);
        let profile = desugar(&options);
        let converted = profile
            .to_config(inputs(&expected))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(text(&converted), text(&expected), "{name}");
        // And back: the configuration splits into the same profile.
        assert_eq!(
            MachineProfile::from_config(&expected).0,
            profile,
            "{name}: from_config"
        );
    }
    assert!(linux > 30 && multiboot > 10, "{linux} and {multiboot}");
}

#[test]
fn every_accepted_device_subset_equals_the_conversion_of_its_desugared_profile() {
    let mut accepted = 0;
    for n in 0..1u32 << ATOMS.len() {
        let mut case: Vec<&str> = vec!["--kernel", "kernel"];
        for (i, (_, args)) in ATOMS.iter().enumerate() {
            if n >> i & 1 == 1 {
                case.extend_from_slice(args);
            }
        }
        let Ok(options) = parse_run(&command_line(&case)) else {
            continue;
        };
        accepted += 1;
        let converted = desugar(&options)
            .to_config(RunInputs::default())
            .expect("converts");
        assert_eq!(
            text(&converted),
            text(&cli::device_config(&options)),
            "subset {n}"
        );
    }
    assert_eq!(accepted, 168);
}

/// Step P4: the profile of every accepted command line and device subset reads back from its own text.
#[test]
fn every_command_line_round_trips_from_profile_to_text_to_profile() {
    let subsets = (0..1u32 << ATOMS.len()).map(|n| {
        let mut case: Vec<&str> = vec!["--kernel", "kernel"];
        for (i, (_, args)) in ATOMS.iter().enumerate() {
            if n >> i & 1 == 1 {
                case.extend_from_slice(args);
            }
        }
        command_line(&case)
    });
    let cases = all_cases().into_iter().map(|(_, case)| command_line(case));
    let mut accepted = 0;
    for args in cases.chain(subsets) {
        let Ok(options) = parse_run(&args) else {
            continue;
        };
        accepted += 1;
        let profile = desugar(&options);
        let written = profile_text::print(&profile);
        assert_eq!(
            profile_text::parse(written.as_bytes()),
            Ok(profile),
            "{args:?}"
        );
    }
    assert!(accepted > 168 + 40, "{accepted}");
}
