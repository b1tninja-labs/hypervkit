//! The profile data: the four built-ins of D5 and the spec types they are written in. This file names nothing outside
//! `std`: the types of the crates that write the bytes are mapped to these one layer up, in the monitor's `machine` module
//! (D11). [`json`] is the workspace's bounded JSON reader and writer, and [`text`] the profile's text form (version 1, a
//! proposal).

pub mod json;
pub mod text;

/// Which guest the responders are shaped for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Dialect {
    /// The bytes the Linux runs recorded.
    #[default]
    Linux,
    /// The Windows-shaped profiles. **Unconfirmed**: no Windows guest has run.
    Windows,
}

/// Which integration components are offered before the switches and disables apply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OfferSet {
    /// The set offered before profiles existed.
    #[default]
    LinuxObserved,
    /// The set a Windows guest is expected to look for.
    WindowsShaped,
}

/// How hypercalls that are not implemented are treated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HypercallSet {
    /// What the Linux runs recorded.
    #[default]
    LinuxObserved,
    /// The calls the Windows decompile expects are named. **Unconfirmed**.
    WindowsShaped,
}

/// An integration component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// Heartbeat.
    Heartbeat,
    /// Time synchronisation.
    TimeSync,
    /// Shutdown.
    Shutdown,
    /// Data exchange (KVP).
    Kvp,
}

/// Which guest the integration-component packets are shaped for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PacketShape {
    /// What a Linux guest was seen to accept and send.
    #[default]
    LinuxObserved,
    /// What the Windows guest's code requires.
    WindowsShaped,
}

/// The opt-in host-shaped behaviours of the integration engine, one switch each, all off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches, one per documented behaviour
pub struct HostSwitches {
    /// Heartbeat timeout with back-off.
    pub heartbeat_backoff: bool,
    /// The first time sample after a negotiation steps the guest's clock.
    pub timesync_first_sample_syncs: bool,
    /// The short sample below message version 4.0.
    pub timesync_below4_samples: bool,
    /// Push KVP pools after the negotiation.
    pub kvp_push: bool,
    /// Per-operation KVP timeouts.
    pub kvp_op_timeouts: bool,
    /// The host's shutdown version gate and constants.
    pub shutdown_host_shape: bool,
    /// The host's strict receive path.
    pub strict_receive: bool,
    /// The first transaction id is 1.
    pub txn_from_one: bool,
    /// The host's negotiation timing.
    pub immediate_negotiation: bool,
}

impl HostSwitches {
    /// Everything off.
    pub const OFF: Self = Self {
        heartbeat_backoff: false,
        timesync_first_sample_syncs: false,
        timesync_below4_samples: false,
        kvp_push: false,
        kvp_op_timeouts: false,
        shutdown_host_shape: false,
        strict_receive: false,
        txn_from_one: false,
        immediate_negotiation: false,
    };
    /// Everything on.
    pub const HOST: Self = Self {
        heartbeat_backoff: true,
        timesync_first_sample_syncs: true,
        timesync_below4_samples: true,
        kvp_push: true,
        kvp_op_timeouts: true,
        shutdown_host_shape: true,
        strict_receive: true,
        txn_from_one: true,
        immediate_negotiation: true,
    };
}

/// The knobs of the integration engine; times are in milliseconds. The defaults are the host's choice, not observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Engine {
    /// Which guest the packets are shaped for.
    pub profile: PacketShape,
    /// Heartbeat period; 0 disables the heartbeat.
    pub heartbeat_interval_ms: u64,
    /// Misses in a row that make the guest unresponsive.
    pub heartbeat_miss_limit: u32,
    /// Time-sync period; 0 sends the first sample only.
    pub timesync_interval_ms: u64,
    /// Whether a sample may step the guest's clock.
    pub allow_clock_step: bool,
    /// KVP harvest period; 0 harvests once.
    pub kvp_harvest_interval_ms: u64,
    /// How long a KVP request waits for its reply.
    pub kvp_reply_timeout_ms: u64,
    /// How long the shutdown request waits for its reply.
    pub shutdown_timeout_ms: u64,
    /// Most events the queue holds.
    pub max_events: usize,
    /// Most host-side KVP set or delete requests in flight.
    pub max_pending_kvp: usize,
    /// The opt-in host-shaped behaviours.
    pub host_policy: HostSwitches,
}

impl Engine {
    /// The Windows-shaped engine with every host switch on and the host's cadences. From decompile; no Windows guest has run.
    #[must_use]
    pub fn windows_host() -> Self {
        Self {
            profile: PacketShape::WindowsShaped,
            heartbeat_interval_ms: 2_000,
            heartbeat_miss_limit: 5,
            timesync_interval_ms: 5_000,
            host_policy: HostSwitches::HOST,
            ..Self::default()
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            profile: PacketShape::WindowsShaped,
            heartbeat_interval_ms: 2_000,
            heartbeat_miss_limit: 5,
            timesync_interval_ms: 30_000,
            allow_clock_step: false,
            kvp_harvest_interval_ms: 60_000,
            kvp_reply_timeout_ms: 5_000,
            shutdown_timeout_ms: 60_000,
            max_events: 256,
            max_pending_kvp: 16,
            host_policy: HostSwitches::OFF,
        }
    }
}

/// The smallest framebuffer width and height.
pub const FRAMEBUFFER_MIN: u32 = 64;
/// The largest framebuffer width.
pub const FRAMEBUFFER_MAX_WIDTH: u32 = 1920;
/// The largest framebuffer height.
pub const FRAMEBUFFER_MAX_HEIGHT: u32 = 1200;
/// The largest display width of the GPU.
pub const GPU_MAX_WIDTH: u32 = 1920;
/// The largest display height of the GPU.
pub const GPU_MAX_HEIGHT: u32 = 1200;

/// A linear framebuffer of a size within the bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    width: u32,
    height: u32,
}

impl Framebuffer {
    /// `width` x `height` pixels, or `None` outside the bounds.
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Option<Self> {
        if width < FRAMEBUFFER_MIN
            || height < FRAMEBUFFER_MIN
            || width > FRAMEBUFFER_MAX_WIDTH
            || height > FRAMEBUFFER_MAX_HEIGHT
        {
            None
        } else {
            Some(Self { width, height })
        }
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.height
    }
}

/// The preferred display mode of the GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gpu {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// The GPU and the network device's MAC address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extras {
    /// A GPU, if any.
    pub gpu: Option<Gpu>,
    /// The MAC address of the network device; `None` for the monitor's own.
    pub net_mac: Option<[u8; 6]>,
}

/// How many ATA commands beyond the core set the IDE disk answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdeCompat {
    /// Only the core set.
    #[default]
    Strict,
    /// An older driver's probe commands as well.
    Legacy,
}

/// What an access to an unknown MSR does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnknownMsr {
    /// Inject `#GP(0)`.
    #[default]
    Fault,
    /// Reads give 0 and writes are ignored.
    ReadZeroWriteIgnore,
}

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
    pub dialect: Dialect,
    /// `VmConfig::offer_profile` (the Windows dialect overrides it).
    pub offer_profile: OfferSet,
    /// `VmConfig::offer_rdv`.
    pub offer_rdv: bool,
    /// `VmConfig::disabled_services`.
    pub disabled_services: Vec<Service>,
    /// `VmConfig::hypercall_profile` (the Windows dialect overrides it).
    pub hypercall_profile: HypercallSet,
    /// `VmConfig::shutdown`.
    pub shutdown: bool,
    /// `VmConfig::kvp`.
    pub kvp: bool,
    /// `VmConfig::kvp_probe`.
    pub kvp_probe: bool,
    /// `VmConfig::ic_engine` (the Windows dialect implies it).
    pub ic_engine: bool,
    /// `VmConfig::ic_engine_config`, the host policy included. Its `profile` field is ignored by the monitor.
    pub ic_engine_config: Engine,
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
    pub framebuffer: Option<Framebuffer>,
    /// `VmConfig::extras`: the GPU and the network device's MAC address.
    pub extras: Extras,
    /// `VmConfig::ide_compat`.
    pub ide_compat: IdeCompat,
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
    pub unknown_msr: UnknownMsr,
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
            dialect: Dialect::Linux,
            offer_profile: OfferSet::LinuxObserved,
            offer_rdv: false,
            disabled_services: Vec::new(),
            hypercall_profile: HypercallSet::LinuxObserved,
            shutdown: false,
            kvp: false,
            kvp_probe: false,
            ic_engine: false,
            ic_engine_config: Engine::default(),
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
            extras: Extras {
                gpu: None,
                net_mac: None,
            },
            ide_compat: IdeCompat::Strict,
            windows_netvsc: false,
            netvsc_trailing_pad: 0,
            netvsc_initial_link: None,
            windows_display: false,
        }
    }
}

const DEFAULT_LIMITS: Limits = Limits {
    unknown_msr: UnknownMsr::Fault,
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
                dialect: Dialect::Windows,
                offer_profile: OfferSet::WindowsShaped,
                hypercall_profile: HypercallSet::WindowsShaped,
                ic_engine: true,
                ic_engine_config: Engine::windows_host(),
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
