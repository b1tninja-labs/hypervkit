use super::*;
use crate::chipset_host::{IdeBackend, IdeFactory};
use crate::follow::{FollowHandle, TerminalFollow};
use crate::legacy_pci::{LegacyNic, LegacyNicKind};
use crate::vm::{
    GuestClock, MultibootBoot, NetBackendFactory, NetPump, ProbeSpec, VmConfig, WindowsDisk,
};
use crate::{GpuConfig, SystemClock};
use hypervkit_hv::ic::timesync::FixedClock;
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
        Some(GuestDialect::Windows)
    );
    assert!(all[1].interface.is_none() && all[3].interface.is_none());
}
