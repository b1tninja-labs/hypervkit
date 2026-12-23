//! The machine profile as pure data: what a run turns on, apart from what a person hands to one run.
//!
//! Migration step M1 of `docs/architecture-layering-2026-12-20.md` (decisions D1 to D5, sections 3 to 7). **Nothing in the
//! monitor or the command line calls this module yet**: it holds the data, the four built-ins of D5 and the conversions to and
//! from [`VmConfig`](crate::vm::VmConfig). There is no validator (M2), no `--machine` flag (M3) and no text form (D3).
//!
//! A [`MachineProfile`] has one slot each for boot, platform, devices and limits, and a separate one for the Hyper-V-facing
//! side (D1): `Some(`[`HyperV`]`)` or `None`. What the profile does **not** hold is [`RunInputs`]: the files and images of one
//! run, bytes queued for the guest, host-side hooks and the run's own timing. RAM, processor count and wall time are not held
//! either: they are not fields of `VmConfig` (D7, amended: the VM definition is the profile plus the run inputs).
//!
//! The module is layer L3: no I/O, no WHP, no clock read and no `unsafe` (`tests/layer_check.rs` checks it).

mod convert;
#[cfg(test)]
mod tests;

pub use convert::{ConversionError, RunInputs};

use crate::fb::FbConfig;
use crate::hypercall::HypercallProfile;
use crate::msr::UnknownMsrPolicy;
use crate::pci_host::PciExtras;
use crate::services::IcKind;
use crate::vm::{AtaCompat, GuestDialect, OfferProfile};
use hypervkit_hv::ic::engine::EngineConfig;

/// The name of a built-in profile (D5). A profile edited by a flag keeps the name of the built-in it started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileName {
    /// Today's default run.
    Linux,
    /// A Multiboot kernel on a plain PC with the legacy devices. `hurd-i386` is a preset of it, an override set and not a
    /// fifth name: an IDE disk as a run input, and `ide_compat` legacy only if a run shows the old driver needs it
    /// (`docs/targets/legacy.md` 12.9).
    MultibootPc,
    /// A Windows guest on a Hyper-V generation-2 shaped machine (path E). Cannot be turned into a `VmConfig`: there is no
    /// firmware loader.
    WindowsHyperV,
    /// A Windows guest on a plain PC with no Hyper-V surface (path P). Cannot be turned into a `VmConfig` either.
    WindowsPc,
}

impl ProfileName {
    /// Every built-in.
    pub const ALL: [Self; 4] = [
        Self::Linux,
        Self::MultibootPc,
        Self::WindowsHyperV,
        Self::WindowsPc,
    ];

    /// The name as D5 spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MultibootPc => "multiboot-pc",
            Self::WindowsHyperV => "windows-hyperv",
            Self::WindowsPc => "windows-pc",
        }
    }
}

/// How the guest is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    /// A Linux bzImage entered directly.
    LinuxDirect,
    /// A Multiboot kernel and modules.
    MultibootDirect,
    /// Firmware. A legal value that nothing can run yet (blocker W11).
    Firmware,
}

/// What machine the guest believes it is on: the legacy and table switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches, as in VmConfig
pub struct Platform {
    /// `VmConfig::chipset`: I/O APIC, HPET and RTC.
    pub chipset: bool,
    /// `VmConfig::legacy_irq`: the 8254, the 8259 pair and a receive-capable COM1.
    pub legacy_irq: bool,
    /// `VmConfig::legacy_pc`: the 8042, port 0x92, the DMA and VGA stubs, the CMOS bytes.
    pub legacy_pc: bool,
    /// `VmConfig::multiboot_smp_tables`.
    pub multiboot_smp_tables: bool,
}

/// The Hyper-V-facing side of a run (D1). The wire-format enums stay in the crates that write the bytes; this selects a
/// variant of each.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches, as in VmConfig
pub struct HyperV {
    /// `VmConfig::dialect`.
    pub dialect: GuestDialect,
    /// `VmConfig::offer_profile` (the Windows dialect overrides it).
    pub offer_profile: OfferProfile,
    /// `VmConfig::offer_rdv`.
    pub offer_rdv: bool,
    /// `VmConfig::disabled_services`.
    pub disabled_services: Vec<IcKind>,
    /// `VmConfig::hypercall_profile` (the Windows dialect overrides it).
    pub hypercall_profile: HypercallProfile,
    /// `VmConfig::shutdown`.
    pub shutdown: bool,
    /// `VmConfig::kvp`.
    pub kvp: bool,
    /// `VmConfig::kvp_probe`.
    pub kvp_probe: bool,
    /// `VmConfig::ic_engine` (the Windows dialect implies it).
    pub ic_engine: bool,
    /// `VmConfig::ic_engine_config`, the host policy included. Its `profile` field is ignored by the monitor.
    pub ic_engine_config: EngineConfig,
    /// `VmConfig::windows_frequency_msrs`.
    pub windows_frequency_msrs: bool,
    /// `VmConfig::windows_reference_tsc`.
    pub windows_reference_tsc: bool,
    /// `VmConfig::tsc_hz`.
    pub tsc_hz: Option<u64>,
}

/// The devices. Whether there is a Windows disk or an IDE disk is decided by the run inputs, which carry the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches, as in VmConfig
pub struct Devices {
    /// `VmConfig::console`.
    pub console: bool,
    /// `VmConfig::net`.
    pub net: bool,
    /// `VmConfig::balloon`.
    pub balloon: bool,
    /// `VmConfig::balloon_target_pages`.
    pub balloon_target_pages: Option<u32>,
    /// `VmConfig::framebuffer`.
    pub framebuffer: Option<FbConfig>,
    /// `VmConfig::extras`: the GPU and the network device's MAC address.
    pub extras: PciExtras,
    /// `VmConfig::ide_compat`.
    pub ide_compat: AtaCompat,
    /// `VmConfig::windows_netvsc`.
    pub windows_netvsc: bool,
    /// `VmConfig::netvsc_trailing_pad`.
    pub netvsc_trailing_pad: usize,
    /// `VmConfig::netvsc_initial_link`.
    pub netvsc_initial_link: Option<bool>,
    /// `VmConfig::windows_display`.
    pub windows_display: bool,
}

/// The limits and policies a `VmConfig` carries. RAM, processors and wall time are run values (see the module text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `VmConfig::unknown_msr`.
    pub unknown_msr: UnknownMsrPolicy,
}

/// What a run turns on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineProfile {
    /// The built-in this profile is, or started from.
    pub name: ProfileName,
    /// How the guest is started.
    pub boot: Boot,
    /// The machine.
    pub platform: Platform,
    /// The Hyper-V-facing side; `None` for a guest that is given none. **The monitor does not act on `None` yet** (it shows
    /// the Hyper-V leaves to every guest): it converts to the same `VmConfig` fields as [`HyperV::linux`].
    pub interface: Option<HyperV>,
    /// The devices.
    pub devices: Devices,
    /// The limits.
    pub limits: Limits,
}

impl HyperV {
    /// The interface of today's default run: the bytes the Linux runs recorded, every switch off.
    #[must_use]
    pub fn linux() -> Self {
        Self {
            dialect: GuestDialect::Linux,
            offer_profile: OfferProfile::LinuxObserved,
            offer_rdv: false,
            disabled_services: Vec::new(),
            hypercall_profile: HypercallProfile::LinuxObserved,
            shutdown: false,
            kvp: false,
            kvp_probe: false,
            ic_engine: false,
            ic_engine_config: EngineConfig::default(),
            windows_frequency_msrs: false,
            windows_reference_tsc: false,
            tsc_hz: None,
        }
    }
}

impl Platform {
    const BARE: Self = Self {
        chipset: false,
        legacy_irq: false,
        legacy_pc: false,
        multiboot_smp_tables: false,
    };
    const LEGACY_PC: Self = Self {
        chipset: true,
        legacy_irq: true,
        legacy_pc: true,
        multiboot_smp_tables: false,
    };
}

impl Devices {
    /// No optional device.
    #[must_use]
    pub fn none() -> Self {
        Self {
            console: false,
            net: false,
            balloon: false,
            balloon_target_pages: None,
            framebuffer: None,
            extras: PciExtras {
                gpu: None,
                net_mac: None,
            },
            ide_compat: AtaCompat::Strict,
            windows_netvsc: false,
            netvsc_trailing_pad: 0,
            netvsc_initial_link: None,
            windows_display: false,
        }
    }
}

const DEFAULT_LIMITS: Limits = Limits {
    unknown_msr: UnknownMsrPolicy::Fault,
};

impl MachineProfile {
    /// The built-in of that name.
    #[must_use]
    pub fn built_in(name: ProfileName) -> Self {
        match name {
            ProfileName::Linux => Self::linux(),
            ProfileName::MultibootPc => Self::multiboot_pc(),
            ProfileName::WindowsHyperV => Self::windows_hyperv(),
            ProfileName::WindowsPc => Self::windows_pc(),
        }
    }

    /// `linux`: today's default, bit for bit.
    #[must_use]
    pub fn linux() -> Self {
        Self {
            name: ProfileName::Linux,
            boot: Boot::LinuxDirect,
            platform: Platform::BARE,
            interface: Some(HyperV::linux()),
            devices: Devices::none(),
            limits: DEFAULT_LIMITS,
        }
    }

    /// `multiboot-pc`: what `--multiboot-kernel` with `--legacy-irq` turns on. The kernel is a run input.
    #[must_use]
    pub fn multiboot_pc() -> Self {
        Self {
            name: ProfileName::MultibootPc,
            boot: Boot::MultibootDirect,
            platform: Platform::LEGACY_PC,
            interface: None,
            devices: Devices::none(),
            limits: DEFAULT_LIMITS,
        }
    }

    /// `windows-hyperv`: the settings of `docs/targets/windows.md` 7.5 that a `VmConfig` field exists for. The Windows disk
    /// is a run input; the clock bits and the RDV channel are opt-ins and stay off. **From decompile or unconfirmed**: no
    /// Windows guest has run, and the boot has no implementation.
    #[must_use]
    pub fn windows_hyperv() -> Self {
        Self {
            name: ProfileName::WindowsHyperV,
            boot: Boot::Firmware,
            platform: Platform::BARE,
            interface: Some(HyperV {
                dialect: GuestDialect::Windows,
                offer_profile: OfferProfile::WindowsShaped,
                hypercall_profile: HypercallProfile::WindowsShaped,
                ic_engine: true,
                ic_engine_config: EngineConfig::windows_host(),
                ..HyperV::linux()
            }),
            devices: Devices {
                windows_netvsc: true,
                windows_display: true,
                ..Devices::none()
            },
            limits: DEFAULT_LIMITS,
        }
    }

    /// `windows-pc`: firmware, no Hyper-V surface and the legacy PC devices. Its AHCI disk has no model, so it names none.
    #[must_use]
    pub fn windows_pc() -> Self {
        Self {
            name: ProfileName::WindowsPc,
            boot: Boot::Firmware,
            platform: Platform::LEGACY_PC,
            interface: None,
            devices: Devices::none(),
            limits: DEFAULT_LIMITS,
        }
    }
}
