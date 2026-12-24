use super::*;
use crate::assemble::{
    GuestClock, MultibootBoot, NetBackendFactory, ProbeSpec, VmConfig, WindowsDisk,
};
use crate::chipset_host::{IdeBackend, IdeFactory};
use crate::follow::{FollowHandle, TerminalFollow};
use crate::legacy_pci::{LegacyNic, LegacyNicKind};
use crate::vm::NetPump;
use crate::{GpuConfig, SystemClock};
use hypervkit_ic::proto::timesync::FixedClock;
use hypervkit_virtio::blk::MemBackend;
use hypervkit_virtio::net::EchoBackend;
use std::sync::Arc;
use std::time::Duration;

/// `VmConfig` has no `PartialEq` (it holds factories); its `Debug` shows every field, and of a factory only that it is there.
fn text(config: &VmConfig) -> String {
    format!("{config:#?}")
}

fn request() -> MultibootBoot {
    MultibootBoot {
        kernel: Arc::from(vec![1u8; 3]),
        modules: vec![("m".to_owned(), Arc::from(vec![2u8; 2]))],
        cmdline: "c".to_owned(),
        ram_mib: 64,
    }
}

/// Every field away from its default. No `..`: a new field must be set here too.
fn everything() -> VmConfig {
    VmConfig {
        console: true,
        console_input: vec![1],
        console_reply: vec![2],
        net: true,
        balloon: true,
        balloon_target_pages: Some(3),
        offer_profile: OfferProfile::WindowsShaped,
        offer_rdv: true,
        disabled_services: vec![IcKind::Kvp],
        dialect: GuestDialect::Windows,
        shutdown: true,
        shutdown_after: Some(Duration::from_secs(4)),
        kvp: true,
        kvp_probe: true,
        chipset: true,
        legacy_irq: true,
        legacy_pc: true,
        com1_input: vec![5],
        ide: Some(IdeFactory::new(|| IdeBackend::new(MemBackend::new(1)))),
        ide_compat: AtaCompat::Legacy,
        ide_cdrom: Some(IdeFactory::new(|| IdeBackend::new(MemBackend::new(4)))),
        probe: vec![ProbeSpec::new([6; 16], [7; 16], "p")],
        follow: Some(FollowHandle::new(TerminalFollow::new(
            std::io::sink(),
            Arc::new(SystemClock::new()),
            false,
        ))),
        framebuffer: Some(FbConfig::new(640, 480).expect("within the caps")),
        extras: PciExtras {
            gpu: Some(GpuConfig {
                width: 640,
                height: 480,
            }),
            net_mac: Some([8; 6]),
        },
        net_backend: Some(NetBackendFactory::new(|| Box::new(EchoBackend::default()))),
        net_pump: Some(NetPump::new(|_| {})),
        unknown_msr: UnknownMsrPolicy::ReadZeroWriteIgnore,
        ic_engine: true,
        ic_engine_config: EngineConfig::windows_host(),
        guest_clock: Some(GuestClock::new(FixedClock::default())),
        windows_disk: Some(WindowsDisk::from_image(vec![0; 512]).expect("one sector")),
        windows_netvsc: true,
        netvsc_trailing_pad: 9,
        netvsc_initial_link: Some(false),
        windows_display: true,
        windows_frequency_msrs: true,
        windows_reference_tsc: true,
        tsc_hz: Some(1_000_000_000),
        multiboot: Some(request()),
        multiboot_smp_tables: true,
        legacy_nic: Some(LegacyNic {
            kind: LegacyNicKind::E1000,
            mac: [9; 6],
            link: None,
        }),
        hypercall_profile: HypercallProfile::WindowsShaped,
    }
}

#[test]
fn the_default_vm_config_is_the_linux_profile_converted() {
    let converted = MachineProfile::linux()
        .to_config(RunInputs::default())
        .expect("the linux profile converts");
    assert_eq!(text(&converted), text(&VmConfig::default()));
    let (profile, _) = MachineProfile::from_config(&VmConfig::default());
    assert_eq!(profile, MachineProfile::linux());
}

#[test]
fn multiboot_pc_converts_with_a_kernel_and_comes_back() {
    let inputs = RunInputs {
        multiboot: Some(request()),
        ..RunInputs::default()
    };
    let config = MachineProfile::multiboot_pc()
        .to_config(inputs)
        .expect("converts");
    let expected = VmConfig {
        chipset: true,
        legacy_irq: true,
        legacy_pc: true,
        multiboot: Some(request()),
        ..VmConfig::default()
    };
    assert_eq!(text(&config), text(&expected));
    assert_eq!(config.check_legacy(), Ok(()));
    assert_eq!(
        MachineProfile::from_config(&config).0,
        MachineProfile::multiboot_pc()
    );
}

#[test]
fn a_config_with_every_field_set_survives_the_round_trip() {
    let config = everything();
    let (profile, inputs) = MachineProfile::from_config(&config);
    assert!(profile.interface.is_some());
    let back = profile.to_config(inputs).expect("converts");
    assert_eq!(text(&back), text(&config));
}

#[test]
fn the_windows_built_ins_name_their_blocker() {
    for name in [ProfileName::WindowsHyperV, ProfileName::WindowsPc] {
        let error = MachineProfile::built_in(name)
            .to_config(RunInputs::default())
            .expect_err("no firmware loader");
        assert_eq!(error, ConversionError::NoFirmwareLoader);
        assert!(error.to_string().contains("W11"));
    }
}

#[test]
fn the_boot_method_and_the_kernel_input_must_fit() {
    assert_eq!(
        MachineProfile::multiboot_pc()
            .to_config(RunInputs::default())
            .err(),
        Some(ConversionError::MissingMultibootRequest)
    );
    let inputs = RunInputs {
        multiboot: Some(request()),
        ..RunInputs::default()
    };
    assert_eq!(
        MachineProfile::linux().to_config(inputs).err(),
        Some(ConversionError::UnexpectedMultibootRequest)
    );
}

#[test]
fn the_built_ins_carry_their_own_names_and_differ() {
    let all = ProfileName::ALL.map(MachineProfile::built_in);
    for (name, profile) in ProfileName::ALL.into_iter().zip(&all) {
        assert_eq!(profile.name, name);
    }
    assert_eq!(
        ProfileName::ALL.map(ProfileName::as_str),
        ["linux", "multiboot-pc", "windows-hyperv", "windows-pc"]
    );
    for (i, a) in all.iter().enumerate() {
        assert!(all.iter().skip(i + 1).all(|b| a != b));
    }
    assert_eq!(
        all[2].interface.as_ref().map(|h| h.dialect),
        Some(Dialect::Windows)
    );
    assert!(all[1].interface.is_none() && all[3].interface.is_none());
}

/// Each built-in's interface and device settings are, in the wire types, the values the built-ins held before the profile
/// had spec types of its own. The two Windows built-ins cannot reach `VmConfig`, so the round trip does not cover them.
#[test]
fn every_built_in_maps_to_the_wire_values() {
    for name in ProfileName::ALL {
        let profile = MachineProfile::built_in(name);
        let windows = name == ProfileName::WindowsHyperV;
        assert_eq!(
            profile.interface.is_some(),
            windows || name == ProfileName::Linux,
            "{name:?}"
        );
        if let Some(hv) = profile.interface {
            assert_eq!(
                (
                    hv.dialect.wire(),
                    hv.offer_profile.wire(),
                    hv.hypercall_profile.wire()
                ),
                if windows {
                    (
                        GuestDialect::Windows,
                        OfferProfile::WindowsShaped,
                        HypercallProfile::WindowsShaped,
                    )
                } else {
                    (
                        GuestDialect::Linux,
                        OfferProfile::LinuxObserved,
                        HypercallProfile::LinuxObserved,
                    )
                },
                "{name:?}"
            );
            let engine = if windows {
                EngineConfig::windows_host()
            } else {
                EngineConfig::default()
            };
            assert_eq!(hv.ic_engine_config.wire(), engine, "{name:?}");
            assert!(hv.disabled_services.is_empty(), "{name:?}");
        }
        let devices = profile.devices;
        assert_eq!(devices.framebuffer, None, "{name:?}");
        assert_eq!(devices.extras.wire(), PciExtras::default(), "{name:?}");
        assert_eq!(devices.ide_compat.wire(), AtaCompat::Strict, "{name:?}");
        assert_eq!(
            profile.limits.unknown_msr.wire(),
            UnknownMsrPolicy::Fault,
            "{name:?}"
        );
    }
}

/// The spec types repeat constants of the wire crates; they must stay equal, and every variant must map to itself.
#[test]
fn the_spec_types_agree_with_the_wire_types() {
    assert_eq!(Engine::default().wire(), EngineConfig::default());
    assert_eq!(Engine::windows_host().wire(), EngineConfig::windows_host());
    assert_eq!(HostSwitches::OFF.wire(), HostPolicy::OFF);
    assert_eq!(HostSwitches::HOST.wire(), HostPolicy::HOST);
    assert_eq!(
        (
            FRAMEBUFFER_MIN,
            FRAMEBUFFER_MAX_WIDTH,
            FRAMEBUFFER_MAX_HEIGHT
        ),
        (
            crate::fb::FB_MIN_DIMENSION,
            crate::fb::FB_MAX_WIDTH,
            crate::fb::FB_MAX_HEIGHT
        )
    );
    assert_eq!(
        (GPU_MAX_WIDTH, GPU_MAX_HEIGHT),
        (
            crate::pci_host::GPU_MAX_WIDTH,
            crate::pci_host::GPU_MAX_HEIGHT
        )
    );
    for (width, height) in [
        (63, 64),
        (64, 63),
        (1921, 64),
        (64, 1201),
        (64, 64),
        (1920, 1200),
    ] {
        assert_eq!(
            Framebuffer::new(width, height).is_some(),
            FbConfig::new(width, height).is_ok(),
            "{width}x{height}"
        );
    }
    for kind in [
        IcKind::Heartbeat,
        IcKind::TimeSync,
        IcKind::Shutdown,
        IcKind::Kvp,
    ] {
        assert_eq!(kind.spec().wire(), kind);
    }
    for shape in [IcProfile::LinuxObserved, IcProfile::WindowsShaped] {
        assert_eq!(shape.spec().wire(), shape);
    }
    for compat in [AtaCompat::Strict, AtaCompat::Legacy] {
        assert_eq!(compat.spec().wire(), compat);
    }
    for msr in [
        UnknownMsrPolicy::Fault,
        UnknownMsrPolicy::ReadZeroWriteIgnore,
    ] {
        assert_eq!(msr.spec().wire(), msr);
    }
}

/// The profile data is to become a crate with no dependencies (D11): it names no path of this crate or of another one of
/// the workspace. The file is found where it is before and after that move.
#[test]
fn the_profile_data_names_no_crate_path() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(here.join("src/machine/data.rs"))
        .or_else(|_| std::fs::read_to_string(here.join("../hypervkit-machine/src/lib.rs")))
        .expect("the profile data");
    assert!(text.contains("pub struct MachineProfile"));
    for word in ["crate::", "hypervkit_"] {
        assert!(!text.contains(word), "the profile data names {word}");
    }
}
