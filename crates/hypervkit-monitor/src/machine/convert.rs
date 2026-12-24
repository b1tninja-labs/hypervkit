//! A [`MachineProfile`] plus [`RunInputs`] to a [`VmConfig`], and back. Both directions name every field (no `..`), so a new
//! `VmConfig` field does not compile until it has a place in the profile or in the run inputs.

use super::{Boot, Devices, HyperV, Limits, MachineProfile, Platform, ProfileName, ToSpec, ToWire};
use crate::assemble::{
    GuestClock, MultibootBoot, NetBackendFactory, NetPump, ProbeSpec, VmConfig, WindowsDisk,
};
use crate::chipset_host::IdeFactory;
use crate::follow::FollowHandle;
use crate::legacy_pci::LegacyNic;
use std::fmt;
use std::time::Duration;

/// What one run is handed beside its profile: files and images (as the factories made from them), bytes queued for the guest,
/// host-side hooks and the run's own timing.
#[derive(Clone, Debug, Default)]
pub struct RunInputs {
    /// `VmConfig::console_input`.
    pub console_input: Vec<u8>,
    /// `VmConfig::console_reply`.
    pub console_reply: Vec<u8>,
    /// `VmConfig::com1_input`.
    pub com1_input: Vec<u8>,
    /// `VmConfig::probe`.
    pub probe: Vec<ProbeSpec>,
    /// `VmConfig::follow`.
    pub follow: Option<FollowHandle>,
    /// `VmConfig::shutdown_after`.
    pub shutdown_after: Option<Duration>,
    /// `VmConfig::net_backend`.
    pub net_backend: Option<NetBackendFactory>,
    /// `VmConfig::net_pump`.
    pub net_pump: Option<NetPump>,
    /// `VmConfig::guest_clock`.
    pub guest_clock: Option<GuestClock>,
    /// `VmConfig::windows_disk`.
    pub windows_disk: Option<WindowsDisk>,
    /// `VmConfig::ide`.
    pub ide: Option<IdeFactory>,
    /// `VmConfig::ide_cdrom`.
    pub ide_cdrom: Option<IdeFactory>,
    /// `VmConfig::multiboot`: the kernel, modules and command line. Goes with [`Boot::MultibootDirect`] and no other.
    pub multiboot: Option<MultibootBoot>,
    /// `VmConfig::legacy_nic`: the card, with the factory of its link.
    pub legacy_nic: Option<LegacyNic>,
}

/// Why a profile and its inputs make no `VmConfig`. This is not validation: the rules between fields stay in the `check_*`
/// methods of `VmConfig` until M2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversionError {
    /// The profile boots firmware, and there is no loader (blocker W11).
    NoFirmwareLoader,
    /// The profile boots Multiboot and the inputs have no kernel.
    MissingMultibootRequest,
    /// The inputs have a Multiboot kernel and the profile does not boot one.
    UnexpectedMultibootRequest,
}

impl fmt::Display for ConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoFirmwareLoader => "no firmware loader (blocker W11)",
            Self::MissingMultibootRequest => "a Multiboot boot needs a kernel",
            Self::UnexpectedMultibootRequest => {
                "a Multiboot kernel was given to a profile that does not boot one"
            }
        })
    }
}

impl std::error::Error for ConversionError {}

/// The two directions between a profile with its run inputs and a `VmConfig`.
pub trait ProfileConversion: Sized {
    /// The `VmConfig` of a run of this profile with these inputs.
    ///
    /// # Errors
    ///
    /// [`ConversionError`]: firmware boot, or inputs that do not fit the boot method.
    fn to_config(&self, inputs: RunInputs) -> Result<VmConfig, ConversionError>;

    /// Splits a `VmConfig` into its profile and its run inputs; [`ProfileConversion::to_config`] of the two gives it back.
    ///
    /// A `VmConfig` does not record a profile name, so it is inferred: `multiboot-pc` when there is a Multiboot request,
    /// else `linux` (today's flags edit one of those two, D3). Its interface is `None` only for a Multiboot request whose
    /// interface fields are all those of [`HyperV::linux`]: the two are the same `VmConfig`.
    fn from_config(config: &VmConfig) -> (Self, RunInputs);
}

impl ProfileConversion for MachineProfile {
    #[allow(clippy::too_many_lines)] // every field is named, so that a new one cannot be forgotten
    fn to_config(&self, inputs: RunInputs) -> Result<VmConfig, ConversionError> {
        match self.boot {
            Boot::Firmware => return Err(ConversionError::NoFirmwareLoader),
            Boot::MultibootDirect if inputs.multiboot.is_none() => {
                return Err(ConversionError::MissingMultibootRequest);
            }
            Boot::LinuxDirect if inputs.multiboot.is_some() => {
                return Err(ConversionError::UnexpectedMultibootRequest);
            }
            Boot::MultibootDirect | Boot::LinuxDirect => {}
        }
        let MachineProfile {
            name: _,
            boot: _,
            platform,
            interface,
            devices,
            limits,
        } = self.clone();
        let Platform {
            chipset,
            legacy_irq,
            legacy_pc,
            multiboot_smp_tables,
        } = platform;
        let HyperV {
            dialect,
            offer_profile,
            offer_rdv,
            disabled_services,
            hypercall_profile,
            shutdown,
            kvp,
            kvp_probe,
            ic_engine,
            ic_engine_config,
            windows_frequency_msrs,
            windows_reference_tsc,
            tsc_hz,
        } = interface.unwrap_or_else(HyperV::linux);
        let Devices {
            console,
            net,
            balloon,
            balloon_target_pages,
            framebuffer,
            extras,
            ide_compat,
            windows_netvsc,
            netvsc_trailing_pad,
            netvsc_initial_link,
            windows_display,
        } = devices;
        let Limits { unknown_msr } = limits;
        let RunInputs {
            console_input,
            console_reply,
            com1_input,
            probe,
            follow,
            shutdown_after,
            net_backend,
            net_pump,
            guest_clock,
            windows_disk,
            ide,
            ide_cdrom,
            multiboot,
            legacy_nic,
        } = inputs;
        Ok(VmConfig {
            console,
            console_input,
            console_reply,
            net,
            balloon,
            balloon_target_pages,
            offer_profile: offer_profile.wire(),
            offer_rdv,
            disabled_services: disabled_services.into_iter().map(ToWire::wire).collect(),
            dialect: dialect.wire(),
            shutdown,
            shutdown_after,
            kvp,
            kvp_probe,
            chipset,
            legacy_irq,
            legacy_pc,
            com1_input,
            ide,
            ide_cdrom,
            ide_compat: ide_compat.wire(),
            probe,
            follow,
            framebuffer: framebuffer.map(ToWire::wire),
            extras: extras.wire(),
            net_backend,
            net_pump,
            unknown_msr: unknown_msr.wire(),
            ic_engine,
            ic_engine_config: ic_engine_config.wire(),
            guest_clock,
            windows_disk,
            windows_netvsc,
            netvsc_trailing_pad,
            netvsc_initial_link,
            windows_display,
            windows_frequency_msrs,
            windows_reference_tsc,
            tsc_hz,
            multiboot,
            multiboot_smp_tables,
            legacy_nic,
            hypercall_profile: hypercall_profile.wire(),
        })
    }

    #[allow(clippy::too_many_lines)] // every field is named, so that a new one cannot be forgotten
    fn from_config(config: &VmConfig) -> (Self, RunInputs) {
        let VmConfig {
            console,
            console_input,
            console_reply,
            net,
            balloon,
            balloon_target_pages,
            offer_profile,
            offer_rdv,
            disabled_services,
            dialect,
            shutdown,
            shutdown_after,
            kvp,
            kvp_probe,
            chipset,
            legacy_irq,
            legacy_pc,
            com1_input,
            ide,
            ide_cdrom,
            ide_compat,
            probe,
            follow,
            framebuffer,
            extras,
            net_backend,
            net_pump,
            unknown_msr,
            ic_engine,
            ic_engine_config,
            guest_clock,
            windows_disk,
            windows_netvsc,
            netvsc_trailing_pad,
            netvsc_initial_link,
            windows_display,
            windows_frequency_msrs,
            windows_reference_tsc,
            tsc_hz,
            multiboot,
            multiboot_smp_tables,
            legacy_nic,
            hypercall_profile,
        } = config.clone();
        let multiboot_boot = multiboot.is_some();
        let interface = HyperV {
            dialect: dialect.spec(),
            offer_profile: offer_profile.spec(),
            offer_rdv,
            disabled_services: disabled_services.into_iter().map(ToSpec::spec).collect(),
            hypercall_profile: hypercall_profile.spec(),
            shutdown,
            kvp,
            kvp_probe,
            ic_engine,
            ic_engine_config: ic_engine_config.spec(),
            windows_frequency_msrs,
            windows_reference_tsc,
            tsc_hz,
        };
        let profile = Self {
            name: if multiboot_boot {
                ProfileName::MultibootPc
            } else {
                ProfileName::Linux
            },
            boot: if multiboot_boot {
                Boot::MultibootDirect
            } else {
                Boot::LinuxDirect
            },
            platform: Platform {
                chipset,
                legacy_irq,
                legacy_pc,
                multiboot_smp_tables,
            },
            interface: (!multiboot_boot || interface != HyperV::linux()).then_some(interface),
            devices: Devices {
                console,
                net,
                balloon,
                balloon_target_pages,
                framebuffer: framebuffer.map(ToSpec::spec),
                extras: extras.spec(),
                ide_compat: ide_compat.spec(),
                windows_netvsc,
                netvsc_trailing_pad,
                netvsc_initial_link,
                windows_display,
            },
            limits: Limits {
                unknown_msr: unknown_msr.spec(),
            },
        };
        let inputs = RunInputs {
            console_input,
            console_reply,
            com1_input,
            probe,
            follow,
            shutdown_after,
            net_backend,
            net_pump,
            guest_clock,
            windows_disk,
            ide,
            ide_cdrom,
            multiboot,
            legacy_nic,
        };
        (profile, inputs)
    }
}
