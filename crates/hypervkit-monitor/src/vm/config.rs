//! The configuration of a [`Vm`]: [`VmConfig`], the factories it carries, and the limit on guest memory it implies.

#[cfg(doc)]
use super::Vm;
use super::VmError;
use super::multiboot_boot::MultibootBoot;
use super::offers::OfferProfile;
use crate::chipset_host::IdeFactory;
use crate::hypercall::HypercallProfile;
use crate::msr::UnknownMsrPolicy;
#[cfg(doc)]
use crate::pci_host::PciHost;
use crate::pci_host::{BoxedNetBackend, PciDevices, PciExtras};
use crate::services::IcKind;
use crate::storvsc::disk::{DiskError, DiskStats, ReadOnlyDisk};
use crate::storvsc::{StorProfile, StorvscResponder, StorvscStats};
use hypervkit_hv::ic::IcProfile;
use hypervkit_hv::ic::engine::EngineConfig;
use hypervkit_hv::ic::timesync::ClockSource;
use hypervkit_netvsc::{NetProfile, NetvscLink, NetvscResponder, NetvscStats, RECV_SECTION_SIZE};
use hypervkit_virtio::ata::AtaCompat;
use hypervkit_virtio::blk::{BlkError, BlockBackend, ReadOnlyMemBackend, SECTOR};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
pub use hypervkit_vmbus::probe_spec::{ProbeResponderFactory, ProbeSpec};
use hypervkit_vmbus_protocol::packet::Packet;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The lowest address of the I/O APIC page (`0xFEC0_0000`; the HPET at `0xFED0_0000` and the local APIC page at
/// `0xFEE0_0000` are above it): guest memory may not reach it.
pub const LOWEST_CHIPSET_MMIO: u64 = 0xFEC0_0000;

/// The most guest memory `config` allows: up to the 32-bit PCI window at [`crate::pci_host::MEM32_BASE`] (`0xC000_0000`)
/// when the configuration has a PCI device (one of [`PciDevices`] or one of [`PciExtras`], such as a GPU), else up to [`LOWEST_CHIPSET_MMIO`]. The boot plan alone accepts up to
/// 4 GiB, which would put RAM under those windows (the e820 map would claim memory the monitor answers as MMIO).
#[must_use]
pub fn ram_limit(config: &VmConfig) -> u64 {
    if config.pci_devices().any() || config.extras.any() || config.legacy_nic.is_some() {
        crate::pci_host::MEM32_BASE
    } else {
        LOWEST_CHIPSET_MMIO
    }
}

pub(super) fn check_ram(ram: u64, config: &VmConfig) -> Result<(), VmError> {
    let limit = ram_limit(config);
    if ram > limit {
        return Err(VmError::RamOverlapsMmio { ram, limit });
    }
    Ok(())
}

/// The devices a [`Vm`] is built with, beyond the always-present serial port, PIT, CMOS and `VMBus` services.
#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent on/off switches for independent devices, not a state machine
pub struct VmConfig {
    /// Declare a PCI host bridge and put one virtio console (modern virtio-pci, MSI-X) on it. The PCI devices
    /// (console, `net`, `balloon`) take consecutive slots from [`crate::pci_host::FIRST_DEVICE_SLOT`] in that order.
    pub console: bool,
    /// Bytes the console hands the guest as input, from the first receive buffer it supplies.
    pub console_input: Vec<u8>,
    /// Bytes the console hands the guest only after the guest has written something to it: a port nobody has opened
    /// discards its input, so a host that wants a reply read (or echoed) sends it once the guest is demonstrably there.
    pub console_reply: Vec<u8>,
    /// Put a virtio network device on the PCI host (declaring the bridge): an echo peer behind it, MAC address
    /// [`crate::pci_host::NET_MAC`]. Every frame the guest sends comes back with source and destination swapped.
    pub net: bool,
    /// Put a virtio memory balloon on the PCI host (declaring the bridge). Its target starts at zero pages.
    pub balloon: bool,
    /// A balloon target the monitor sets the moment the balloon driver reaches DRIVER_OK, so that the driver learns of
    /// it through a configuration-change interrupt after probe. Needs `balloon`.
    pub balloon_target_pages: Option<u32>,
    /// Which integration components are offered before the switches below: [`OfferProfile::LinuxObserved`] (the default, the
    /// set offered before profiles existed) or [`OfferProfile::WindowsShaped`].
    pub offer_profile: OfferProfile,
    /// Also offer the RDV pipe channel (class `276aacf4-...`, instance `f5bee29c-...` as instance id and as the first 16
    /// user-data bytes, flag `0x10`, relid 5) under [`OfferProfile::WindowsShaped`]; ignored under
    /// [`OfferProfile::LinuxObserved`]. Off by default, and **no responder serves it**: a guest that opens it finds a
    /// silent pipe. Whether `icsvcext` and `vmrdvcore` share this one offer is unresolved
    /// (`docs/ghidra-vmrdvcore-findings.md`), so it is not offered unless asked.
    pub offer_rdv: bool,
    /// Integration components never to offer, whatever the profile and the switches say. Empty by default; a repeated entry
    /// has no further effect. A guest that never opens an offered channel does not stall the run, and neither does a
    /// channel that is not offered.
    pub disabled_services: Vec<IcKind>,
    /// One switch for the guest the monitor is shaped for: [`GuestDialect::Linux`] (the default, every byte as before) or
    /// [`GuestDialect::Windows`], which selects [`OfferProfile::WindowsShaped`] (over `offer_profile`), gives every
    /// integration channel the monitor opens [`IcProfile::WindowsShaped`], and is the profile
    /// [`VmConfig::storvsc_factory`] and [`VmConfig::netvsc_factory`] build their responders with.
    pub dialect: GuestDialect,
    /// Offer the shutdown integration component (relid 3). Once its channel is negotiated the host sends one shutdown
    /// request (flags 0, reason 0) when [`Vm::request_shutdown`]'s handle is used or [`VmConfig::shutdown_after`] has passed.
    pub shutdown: bool,
    /// Send the shutdown request this long after the shutdown channel opened (or at negotiation, if later). Implies
    /// `shutdown`.
    pub shutdown_after: Option<Duration>,
    /// Offer the data-exchange (KVP) integration component (relid 4) and negotiate it. No daemon answers for the guest:
    /// see `docs/vmbus-observed.md`.
    pub kvp: bool,
    /// Send one KVP enumerate request (pool 0, index 0) once the KVP channel is negotiated, and record the answer or its
    /// absence. Implies `kvp`.
    pub kvp_probe: bool,
    /// Attach an I/O APIC (MMIO `0xFEC0_0000`), an HPET (`0xFED0_0000`) and a CMOS RTC (ports 0x70 and 0x71, replacing the
    /// stub that reads zero). The MADT then carries an I/O APIC structure (ID = the processor count, GSI base 0, no source
    /// override: the ISA interrupts are identity-mapped) and the DSDT a `PNP0B00` RTC device with IRQ 8. **No `HPET` ACPI table is built**: its layout is in the IA-PC HPET
    /// specification, which is not in the `primarysource` catalogue, so a guest does not discover the HPET (see
    /// [`crate::chipset_host`]). Off by default; with it off the ACPI bytes and every device are as before.
    pub chipset: bool,
    /// Attach the legacy interrupt devices to the chipset: the 8254's channel 0 (ports 0x40 and 0x43, shared with the
    /// channel-2 model on the bus), the 8259 pair (0x20, 0x21, 0xA0, 0xA1, 0x4D0, 0x4D1) and a receive-capable 16550 at COM1
    /// (0x3F8 to 0x3FF, IRQ 4, replacing the transmit-only one on the bus). **Needs [`VmConfig::chipset`]** (the boot is
    /// refused otherwise). Off by default; with it off every port is answered as before. The rules, and what is
    /// unconfirmed, are in [`crate::chipset_host`].
    pub legacy_irq: bool,
    /// Attach the legacy PC devices on top of [`VmConfig::legacy_irq`]: the 8042 keyboard controller, port 0x92, the DMA and
    /// VGA stubs and the CMOS RAM bytes, and end the run as a guest reset on a reset request. **Needs
    /// [`VmConfig::legacy_irq`] and [`VmConfig::multiboot`]** ([`VmConfig::check_legacy`]): a Linux guest never gets them.
    /// `false` by default; the command line sets it with `--legacy-irq` for a `--multiboot-kernel` run.
    pub legacy_pc: bool,
    /// Bytes queued for the guest to read on the legacy COM1 at start. Needs [`VmConfig::legacy_irq`]. Empty by default.
    pub com1_input: Vec<u8>,
    /// Attach an ATA PIO disk at the legacy primary IDE ports (0x1F0 to 0x1F7 and 0x3F6, IRQ 14) over the backend the factory
    /// makes. **Needs [`VmConfig::legacy_irq`]** (the interrupt goes through the 8259) and [`VmConfig::chipset`]. `None`
    /// (the default) leaves those ports unanswered, as before.
    pub ide: Option<IdeFactory>,
    /// How many commands beyond the core set the IDE disk answers ([`AtaCompat`], unconfirmed, from memory). `Strict` (the
    /// default) aborts every command outside the core set, as before this field existed; `Legacy` also completes an older
    /// driver's probe commands. Needs [`VmConfig::ide`] when it is `Legacy`.
    pub ide_compat: AtaCompat,
    /// VMBus probe channels to offer, after the integration components (relids from the next free one up, in this order).
    /// Each is a channel the host accepts and records and, without a responder, never writes to
    /// (`hypervkit_vmbus::probe`). Empty by default; empty, the offers and every other behaviour are as before.
    pub probe: Vec<ProbeSpec>,
    /// Receives the serial port's and the console's output as it arrives, while [`Vm::run`] is running. The report holds
    /// the same bytes afterwards and its caps are unchanged. `None` by default.
    pub follow: Option<crate::follow::FollowHandle>,
    /// Reserve the top of guest RAM as a linear framebuffer and describe it to the guest through `screen_info`
    /// (`docs/graphics-plan.md`, milestone 1); [`Vm::framebuffer`] copies what the guest drew. `None` by default: the
    /// guest has no display and the boot plan is as before.
    pub framebuffer: Option<crate::fb::FbConfig>,
    /// PCI devices beyond [`PciDevices`]: a virtio-gpu and the network device's MAC address. They count for [`ram_limit`]
    /// like any PCI device. Empty by default.
    pub extras: PciExtras,
    /// Makes the network device's backend (called once, at boot) instead of the echo peer; needs `net`. `None` by default.
    pub net_backend: Option<NetBackendFactory>,
    /// A hook the monitor calls to move frames through whatever the backend is attached to (see [`NetPump`]). `None` by
    /// default.
    pub net_pump: Option<NetPump>,
    /// What the monitor does with an MSR access its table does not cover: [`UnknownMsrPolicy::Fault`] (inject `#GP`, the
    /// default) or [`UnknownMsrPolicy::ReadZeroWriteIgnore`] (an experiment: the guest sees the MSR as present and zero).
    pub unknown_msr: UnknownMsrPolicy,
    /// Drive the integration channels with the periodic engine ([`hypervkit_hv::ic::engine::IcEngine`]) instead of the
    /// single request each channel sends once: heartbeats at a cadence with a liveness verdict, time samples (only with
    /// [`VmConfig::guest_clock`]), a KVP harvest and the shutdown request, with a counter for everything the engine drops.
    /// Off by default; [`GuestDialect::Windows`] turns it on (see [`VmConfig::ic_engine_enabled`]). With it off every byte
    /// the channels write is as before.
    pub ic_engine: bool,
    /// The engine's intervals, limits and clock-step switch. Its `profile` field is ignored: the engine speaks the profile
    /// of [`VmConfig::dialect`]. Only read when the engine is on.
    pub ic_engine_config: EngineConfig,
    /// The clock a time-sync sample is read from. `None` (the default) sends **no time sample at all**: the guest is never
    /// handed the host's real time unless this is set (`docs/windows-guest-services-plan.md` W15, an owner decision).
    pub guest_clock: Option<GuestClock>,
    /// A read-only SCSI disk for a Windows guest (see [`WindowsDisk`]): offered as a synthetic SCSI channel
    /// ([`WINDOWS_DISK_INSTANCE`], after the integration components and [`VmConfig::probe`]) whose responder serves it.
    /// **Needs [`GuestDialect::Windows`]** (the boot is refused otherwise). `None` by default: no channel is added and every
    /// byte is as before. Never written to; the report carries counters and never a path.
    pub windows_disk: Option<WindowsDisk>,
    /// Offer a synthetic network channel ([`WINDOWS_NETVSC_INSTANCE`]) behind a host-owned [`NetvscLink`], served by the
    /// Windows-shaped responder with [`VmConfig::netvsc_trailing_pad`] and [`VmConfig::netvsc_initial_link`]. No frame goes
    /// anywhere: the link has no peer. **Needs [`GuestDialect::Windows`]**. Off by default.
    pub windows_netvsc: bool,
    /// Zero bytes the netvsc responder appends after every frame it delivers (`NetvscResponder::with_trailing_pad`; up to
    /// `RECV_SECTION_SIZE`). 0, the default, is the tight layout. Used by [`VmConfig::netvsc_factory`] too; non-zero needs
    /// [`GuestDialect::Windows`] at boot.
    pub netvsc_trailing_pad: usize,
    /// The media state [`VmConfig::netvsc_factory`] asks the link to announce (`NetvscLink::set_link`): `Some(true)` up,
    /// `Some(false)` down. `None`, the default, asks for nothing. Needs [`GuestDialect::Windows`] at boot.
    pub netvsc_initial_link: Option<bool>,
    // ---- windows_display: begin (own block) ----
    /// Offer the synthetic display and input channels of a Windows guest: video (`DA0A7802-...`, protocol 3.5), the HID
    /// pointer (`CFA8B69E-...`) and the keyboard (`f912ad6d-...`), each with its responder (`crate::synthdev`), after every
    /// other offer. Host input reaches them through [`Vm::display_input`]. **Needs [`GuestDialect::Windows`]** (the boot is
    /// refused otherwise). Off by default: no channel is added and every byte and report line is as before. **Unconfirmed**:
    /// no Windows guest has run against these responders.
    pub windows_display: bool,
    // ---- windows_display: end ----
    // ---- windows_clock: begin (own block) ----
    /// Offer the frequency registers to the guest: sets synthetic feature bit 11 (`AccessFrequencyRegs`) in the partition
    /// mask ([`crate::vm::clock_mask::synthetic_mask`]). **Needs [`GuestDialect::Windows`]**. Off by default: the mask is
    /// the constant it always was. **From decompile, unconfirmed against a running partition**: the Windows kernel reads
    /// MSRs `0x4000_0022` and `0x4000_0023` only if leaf `0x4000_0003` EDX bit 8 is set (K22); that this bit makes WHP set
    /// it, and what values WHP then serves, are predictions.
    pub windows_frequency_msrs: bool,
    /// Offer the reference TSC page: sets synthetic feature bit 9 (`AccessPartitionReferenceTsc`) in the partition mask.
    /// **Needs [`GuestDialect::Windows`]**. Off by default. **From decompile, unconfirmed against a running partition**:
    /// Windows enables the page (MSR `0x4000_0021`) only if leaf `0x4000_0003` EAX bits 1 and 9 are both set (K20), and
    /// boots without it. Nothing in the monitor serves the page; WHP would.
    pub windows_reference_tsc: bool,
    /// The processor (TSC) clock, in Hz, to set as partition property `ProcessorClockFrequency` (0x1007) when
    /// [`VmConfig::windows_frequency_msrs`] is set. `None` (the default) means the host's own value, read through
    /// `WHvGetCapability(ProcessorClockFrequency)`; the boot is refused if that cannot be read. **Needs
    /// `windows_frequency_msrs`**, and must lie in `MIN_PROCESSOR_CLOCK_HZ` to `MAX_PROCESSOR_CLOCK_HZ` of `hypervkit-whv`.
    /// The unit (Hz) is **unconfirmed** by the header.
    pub tsc_hz: Option<u64>,
    // ---- windows_clock: end ----
    // ---- multiboot: begin (own block) ----
    /// Boot a Multiboot kernel and modules instead of a Linux bzImage (see [`MultibootBoot`]; entered with
    /// [`Vm::boot_multiboot_with_config`]). `None` by default: the boot is Linux and every byte is as before. Refused
    /// together with a Linux kernel, PCI devices, the framebuffer, the Windows profile and the `VMBus` services
    /// ([`VmConfig::check_multiboot`]). **Unverified**: no partition has run this.
    pub multiboot: Option<MultibootBoot>,
    /// Place the processor-discovery tables (an MP floating pointer and configuration table, and an RSDP with RSDT, XSDT and
    /// MADT) in the BIOS area 0xE0000 to 0xFFFFF for as many processors as the boot has, so a Multiboot kernel that scans
    /// for them finds its application processors. `false` by default. Needs [`VmConfig::multiboot`] and at least two
    /// processors ([`VmConfig::check_multiboot_smp`]). The local APIC is at 0xFEE00000 and the I/O APIC at the chipset's base.
    /// **Unverified**: whether a kernel finds its processors through them is settled only by a partition run.
    pub multiboot_smp_tables: bool,
    /// A network card on a legacy PCI bus ([`crate::legacy_pci`], `docs/targets/legacy.md` 16.32): an NE2000 or an e1000 with its
    /// interrupt on IRQ 11 of the 8259 pair. `None` by default, and then no run changes. **Needs [`VmConfig::legacy_pc`]**
    /// ([`VmConfig::check_legacy`]). **Unverified**: no guest has run against either card.
    pub legacy_nic: Option<crate::legacy_pci::LegacyNic>,
    // ---- multiboot: end ----
    // ---- hypercall_profile: begin (own block) ----
    /// The hypercall dispatcher's profile ([`HypercallProfile`]). [`HypercallProfile::LinuxObserved`] by default.
    /// [`GuestDialect::Windows`] gives [`HypercallProfile::WindowsShaped`] whatever this says
    /// ([`VmConfig::effective_hypercall_profile`]); setting it to `WindowsShaped` under the Linux dialect is refused
    /// ([`VmConfig::check_windows`]).
    pub hypercall_profile: HypercallProfile,
    // ---- hypercall_profile: end ----
}

/// The instance GUID bytes of the synthetic SCSI channel [`VmConfig::windows_disk`] offers. **Chosen**: a `--probe` may not
/// use it.
pub const WINDOWS_DISK_INSTANCE: [u8; 16] = [0x5d; 16];
/// The instance GUID bytes of the synthetic network channel [`VmConfig::windows_netvsc`] offers. **Chosen**.
pub const WINDOWS_NETVSC_INSTANCE: [u8; 16] = [0x5e; 16];
/// The disk id a [`WindowsDisk`] has unless [`WindowsDisk::with_id`] says otherwise: what the guest keeps to recognise the
/// disk (serial and device designator), never derived from a host path. **Chosen**; stable across runs.
pub const WINDOWS_DISK_ID: [u8; 16] = *b"hvworker-wdisk-0";

/// Why a [`WindowsDisk`] could not be made. The messages name no host path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsDiskError {
    /// No bytes: READ CAPACITY cannot express an empty disk.
    Empty,
    /// The size is not a whole number of 512-byte sectors.
    NotWholeSectors(u64),
    /// The path is not a regular file (a directory, or a link whose target is not one).
    NotAFile,
    /// The path names a network share (`\\server\share`, `\\?\UNC\...`), or resolves to one through a link, a junction
    /// or a mapped drive. Refused so that opening the disk never makes Windows authenticate to another machine.
    NetworkPath,
    /// The path names a device or a stream rather than a file (`\\.\`, `\\?\GLOBALROOT`, `NUL`, `CON`, `name:stream`).
    DevicePath,
    /// The file could not be opened or measured; the kind of the I/O error.
    Io(std::io::ErrorKind),
}

impl fmt::Display for WindowsDiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the disk image is empty"),
            Self::NotWholeSectors(n) => write!(
                f,
                "the disk image is {n} bytes, not a whole number of {SECTOR}-byte sectors"
            ),
            Self::NotAFile => f.write_str("the disk image is not a regular file"),
            Self::NetworkPath => {
                f.write_str("the disk image is on a network path, which is refused")
            }
            Self::DevicePath => {
                f.write_str("the disk image names a device or a stream, which is refused")
            }
            Self::Io(kind) => write!(f, "the disk image cannot be read: {kind}"),
        }
    }
}

impl std::error::Error for WindowsDiskError {}

type DiskBackendMaker = dyn Fn() -> Box<dyn BlockBackend + Send> + Send + Sync;

/// The read-only disk of [`VmConfig::windows_disk`]: a factory of backends (so that [`VmConfig`] stays `Clone` and every
/// clone builds its own disk) and the id the guest recognises it by. The disk is only ever read: the responder answers every
/// write with DATA PROTECT before the backend is asked, and a file is opened read-only.
#[derive(Clone)]
pub struct WindowsDisk {
    make: Arc<DiskBackendMaker>,
    id: [u8; 16],
}

impl WindowsDisk {
    /// A disk over backends that `make` produces, with the id [`WINDOWS_DISK_ID`].
    pub fn from_backend(
        make: impl Fn() -> Box<dyn BlockBackend + Send> + Send + Sync + 'static,
    ) -> Self {
        Self {
            make: Arc::new(make),
            id: WINDOWS_DISK_ID,
        }
    }

    /// A disk held in memory.
    ///
    /// # Errors
    ///
    /// [`WindowsDiskError::Empty`], or [`WindowsDiskError::NotWholeSectors`] when `image` is not a multiple of 512 bytes.
    pub fn from_image(image: Vec<u8>) -> Result<Self, WindowsDiskError> {
        check_image_len(image.len() as u64)?;
        let image = Arc::new(image);
        Ok(Self::from_backend(move || {
            Box::new(ReadOnlyMemBackend::from_bytes(image.as_ref().clone()))
        }))
    }

    /// A disk over the file at `path`, opened read-only (never created, truncated or written) and read on demand. The path
    /// is not kept and not in any error.
    ///
    /// The path is refused, before the file system is touched, when it names a network share or a device
    /// (by the text of the path alone). The file is then opened (links and junctions followed) and the **final path of the
    /// open handle** is held to the same rule, so a link to a share or a device is refused too and a link to a regular local
    /// file is accepted; there is no resolve step before the open, so a directory swapped for a link in between cannot
    /// redirect the read. (A link to a network path is still opened before it is judged: Windows contacts the server for
    /// that open, and the file is then refused unread. Only someone who may create links can set that up.) The file is
    /// opened with the share mode `FILE_SHARE_READ` on Windows: for as long as the disk lives another process can read the
    /// image but cannot open it for writing (it gets a sharing violation), and a file another process already has open for
    /// writing cannot be opened here, so the image cannot change under the guest.
    ///
    /// # Errors
    ///
    /// [`WindowsDiskError`]: a network or device path, not a regular file, empty, not a whole number of sectors, or an I/O
    /// error opening it.
    pub fn from_file(path: &Path) -> Result<Self, WindowsDiskError> {
        let file = open_judged(path)?;
        let meta = file
            .metadata()
            .map_err(|e| WindowsDiskError::Io(e.kind()))?;
        let len = meta.len();
        check_image_len(len)?;
        let file = Arc::new(file);
        Ok(Self::from_backend(move || {
            Box::new(ReadOnlyFile {
                file: Arc::clone(&file),
                sectors: len / SECTOR as u64,
            })
        }))
    }

    /// The same disk under another id.
    #[must_use]
    pub fn with_id(mut self, id: [u8; 16]) -> Self {
        self.id = id;
        self
    }

    /// The id the guest recognises the disk by.
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Builds one disk for a responder.
    ///
    /// # Errors
    ///
    /// [`DiskError::Empty`] when the backend has no sectors.
    pub fn make_disk(&self) -> Result<ReadOnlyDisk, DiskError> {
        ReadOnlyDisk::new((self.make)(), self.id)
    }
}

impl fmt::Debug for WindowsDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WindowsDisk")
    }
}

fn check_image_len(len: u64) -> Result<(), WindowsDiskError> {
    if len == 0 {
        Err(WindowsDiskError::Empty)
    } else if len % SECTOR as u64 != 0 {
        Err(WindowsDiskError::NotWholeSectors(len))
    } else {
        Ok(())
    }
}

/// The share mode of the disk image: other processes may read it, none may write it (`FILE_SHARE_READ`).
#[cfg(windows)]
const SHARE_READ_ONLY: u32 = 1;

pub(crate) fn open_shared_read(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(SHARE_READ_ONLY);
    }
    options.open(path)
}

/// The names Windows resolves to a device in every directory.
const RESERVED_DEVICE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_reserved_device_name(component: &str) -> bool {
    // `NUL.txt` is the device too: the name is what comes before the first dot.
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if RESERVED_DEVICE_NAMES.contains(&upper.as_str()) {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
}

/// The syntactic policy of a disk path, judged on the text alone (no file system access, no network access): a network
/// path is [`WindowsDiskError::NetworkPath`]; a device namespace path, a reserved device name or a stream name is
/// [`WindowsDiskError::DevicePath`]. Forward slashes count as backslashes. The only `\\?\` form accepted is the extended
/// form of a drive letter path (`\\?\C:\...`).
///
/// # Errors
///
/// As above.
pub(crate) fn path_policy(path: &Path) -> Result<(), WindowsDiskError> {
    let text = path.to_string_lossy().replace('/', "\\");
    let rest = if let Some(after) = text.strip_prefix("\\\\") {
        let lower = after.to_ascii_lowercase();
        if let Some(verbatim) = lower.strip_prefix("?\\") {
            if verbatim.starts_with("unc\\") || verbatim == "unc" {
                return Err(WindowsDiskError::NetworkPath);
            }
            let bytes = verbatim.as_bytes();
            let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            if !drive || bytes.get(2).is_some_and(|&b| b != b'\\') {
                return Err(WindowsDiskError::DevicePath);
            }
            &after[2..]
        } else if lower.starts_with(".\\") || lower == "." || lower.starts_with('?') {
            return Err(WindowsDiskError::DevicePath);
        } else {
            return Err(WindowsDiskError::NetworkPath);
        }
    } else if text.starts_with("\\??\\") {
        return Err(WindowsDiskError::DevicePath);
    } else {
        text.as_str()
    };
    // A drive prefix is the one colon a path may have.
    let bytes = rest.as_bytes();
    let tail = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &rest[2..]
    } else {
        rest
    };
    if tail.contains(':') {
        return Err(WindowsDiskError::DevicePath);
    }
    if tail.split('\\').any(is_reserved_device_name) {
        return Err(WindowsDiskError::DevicePath);
    }
    Ok(())
}

/// Opens the regular file at `path` for reading and judges what was opened: the text of `path` against [`path_policy`]
/// first (no file system access when it fails), then the file opened with the share mode, then the **final path of the open
/// handle** against the same policy (links, junctions and mapped drives followed by the system, once, by the open itself),
/// then that the handle is a regular file. Used by every input file of the program.
///
/// # Errors
///
/// [`WindowsDiskError`]: a network or device path, not a regular file, or the kind of the I/O error.
pub(crate) fn open_judged(path: &Path) -> Result<std::fs::File, WindowsDiskError> {
    path_policy(path)?;
    let file = match open_shared_read(path) {
        Ok(file) => file,
        Err(e) => {
            // A directory cannot be opened as a file on Windows; say what it is.
            return Err(if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                WindowsDiskError::NotAFile
            } else {
                WindowsDiskError::Io(e.kind())
            });
        }
    };
    match hypervkit_whv::final_path_of_file(&file) {
        Ok(resolved) => path_policy(&resolved)?,
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        Err(e) => return Err(WindowsDiskError::Io(e.kind())),
    }
    let meta = file
        .metadata()
        .map_err(|e| WindowsDiskError::Io(e.kind()))?;
    if !meta.is_file() {
        return Err(WindowsDiskError::NotAFile);
    }
    Ok(file)
}

/// Reads exactly `buf.len()` bytes at `offset` without touching a cursor that anyone else could share.
#[cfg(any(windows, unix))]
fn read_exact_at(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, buf, offset);
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(file, buf, offset);
        match n {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn read_exact_at(_file: &std::fs::File, _buf: &mut [u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// A file read on demand. Each read is positional (`seek_read`), so backends that share one handle share no cursor and
/// concurrent reads cannot interleave.
struct ReadOnlyFile {
    file: Arc<std::fs::File>,
    sectors: u64,
}

impl BlockBackend for ReadOnlyFile {
    fn len_sectors(&self) -> u64 {
        self.sectors
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        let sectors = (buf.len() / SECTOR) as u64;
        if sector
            .checked_add(sectors)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(BlkError::OutOfRange);
        }
        read_exact_at(&self.file, buf, sector * SECTOR as u64).map_err(|_| BlkError::Io)
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        Err(BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
    fn read_only(&self) -> bool {
        true
    }
}

/// A [`StorvscResponder`] that also publishes its disk's counters after every packet, so the report can show them: the
/// responder itself publishes only [`StorvscStats`].
pub(super) struct DiskReporting {
    inner: StorvscResponder,
    disk: Arc<Mutex<DiskStats>>,
}

impl DiskReporting {
    pub(super) fn new(inner: StorvscResponder, disk: Arc<Mutex<DiskStats>>) -> Self {
        Self { inner, disk }
    }

    fn publish(&self) {
        if let Some(stats) = self.inner.disk_stats() {
            if let Ok(mut guard) = self.disk.lock() {
                *guard = stats;
            }
        }
    }
}

impl ProbeResponder for DiskReporting {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let out = self.inner.on_packet(packet);
        self.publish();
        out
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let out = self.inner.on_packet_with_memory(packet, memory);
        self.publish();
        out
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        self.inner.on_poll(memory)
    }
}

/// The clock a time-sync sample is read from ([`VmConfig::guest_clock`]): a shared [`ClockSource`], so that
/// [`VmConfig`] stays `Clone`.
#[derive(Clone)]
pub struct GuestClock(pub Arc<dyn ClockSource + Send + Sync>);

impl GuestClock {
    /// A guest clock from a source.
    pub fn new(source: impl ClockSource + Send + Sync + 'static) -> Self {
        Self(Arc::new(source))
    }
}

impl fmt::Debug for GuestClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuestClock")
    }
}

/// Which guest the monitor and its responders are shaped for: the one place that picks the `Linux` or `Windows` profile of
/// every layer that has one. The Windows dialect is **unconfirmed**: no Windows guest has run against any of its profiles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuestDialect {
    /// [`OfferProfile::LinuxObserved`], [`IcProfile::LinuxObserved`], [`StorProfile::LinuxObserved`] and
    /// [`NetProfile::LinuxObserved`]: the bytes the Linux runs recorded. The default.
    #[default]
    Linux,
    /// [`OfferProfile::WindowsShaped`], [`IcProfile::WindowsShaped`], [`StorProfile::WindowsShaped`] and
    /// [`NetProfile::WindowsShaped`].
    Windows,
}

impl GuestDialect {
    /// The offer profile of this dialect.
    #[must_use]
    pub const fn offer_profile(self) -> OfferProfile {
        match self {
            Self::Linux => OfferProfile::LinuxObserved,
            Self::Windows => OfferProfile::WindowsShaped,
        }
    }

    /// The integration-component codec profile of this dialect.
    #[must_use]
    pub const fn ic_profile(self) -> IcProfile {
        match self {
            Self::Linux => IcProfile::LinuxObserved,
            Self::Windows => IcProfile::WindowsShaped,
        }
    }

    /// The storage responder profile of this dialect.
    #[must_use]
    pub const fn stor_profile(self) -> StorProfile {
        match self {
            Self::Linux => StorProfile::LinuxObserved,
            Self::Windows => StorProfile::WindowsShaped,
        }
    }

    /// The network responder profile of this dialect.
    #[must_use]
    pub const fn net_profile(self) -> NetProfile {
        match self {
            Self::Linux => NetProfile::LinuxObserved,
            Self::Windows => NetProfile::WindowsShaped,
        }
    }
}

/// Makes the [`BoxedNetBackend`] of a [`VmConfig`] when the [`Vm`] is created: a factory rather than the backend so that
/// [`VmConfig`] stays `Clone` (every clone builds its own port).
#[derive(Clone)]
pub struct NetBackendFactory(pub(super) Arc<dyn Fn() -> BoxedNetBackend + Send + Sync>);

impl NetBackendFactory {
    /// A factory from a closure that makes a fresh backend each time.
    pub fn new(make: impl Fn() -> BoxedNetBackend + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl fmt::Debug for NetBackendFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetBackendFactory")
    }
}

/// The hook that drives what a network backend is attached to, from the monitor's own thread and on its existing wake
/// cadence (no thread is started for it). `hypervkit-monitor` cannot depend on the switch crate, so the caller closes over its own
/// `SwitchHandle` and peer and does the work in the closure: typically `handle.pump(secs, budget)`, `peer.poll(secs)`,
/// `handle.pump(secs, budget)`.
///
/// **Unit.** The closure is given *milliseconds*. The switch's ageing (300 ticks) and move hold-down (10 ticks) are tuned for
/// seconds, so a closure that passes the argument to `SwitchHandle::pump` unchanged ages a MAC out after 300 ms: convert
/// with `millis / 1000` first (`hypervkit::netsim` does).
///
/// The closure gets the monitor clock in milliseconds since the [`Vm`] was created (the clock of [`Vm::boot_linux_with_clock`], monotonic). It is
/// called once per servicing pass (a wake-up with no exit, which with a hook installed happens at least every 50 ms) and once
/// per memory-access exit, never in a loop, so the work per pass is the closure's own bound. Clones share the one closure.
#[derive(Clone)]
pub struct NetPump(Arc<Mutex<PumpFn>>);

type PumpFn = Box<dyn FnMut(u64) + Send>;

impl NetPump {
    /// A pump hook from a closure.
    pub fn new(hook: impl FnMut(u64) + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(hook))))
    }

    /// Calls the hook once with `millis`. The monitor does this; a test or another driver may too.
    pub fn call(&self, millis: u64) {
        let mut hook = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (*hook)(millis);
    }
}

impl fmt::Debug for NetPump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetPump")
    }
}

// --- multiboot boot mode ---
impl WindowsDisk {
    /// One backend over the disk, for a user other than the Windows responder (the legacy IDE channel of the multiboot mode).
    pub(super) fn backend(&self) -> Box<dyn BlockBackend + Send> {
        (self.make)()
    }
}

impl VmConfig {
    /// With `on`, runs the integration engine host-shaped: [`VmConfig::ic_engine_config`] becomes
    /// [`EngineConfig::windows_host`] (every `HostPolicy` switch on, the host's heartbeat and time-sync cadences), which
    /// also gives the channels the host's negotiation timing. Only a [`GuestDialect::Windows`] monitor reads it
    /// ([`VmConfig::check_windows`] does not refuse it otherwise: the policy is ignored under the Linux profile).
    /// From decompile of the host binaries; no Windows guest has run. `false` returns `self` unchanged.
    #[must_use]
    pub fn with_ic_host_shaped(mut self, on: bool) -> Self {
        if on {
            self.ic_engine_config = EngineConfig::windows_host();
        }
        self
    }
}

impl VmConfig {
    /// Why [`VmConfig::multiboot`] cannot be honoured, if it cannot: the request itself ([`MultibootBoot::validate`]) and what
    /// a Multiboot guest has no use for and the monitor would describe to it as Linux or Windows hardware (PCI devices, the
    /// framebuffer, the Windows profile, probe channels and the integration services). `Ok` when the field is unset.
    ///
    /// # Errors
    ///
    /// A message naming what is refused. It names no path.
    pub fn check_multiboot(&self) -> Result<(), String> {
        let Some(boot) = &self.multiboot else {
            return Ok(());
        };
        boot.validate().map_err(|e| e.to_string())?;
        let refuse = |what: &str| Err(format!("multiboot cannot be combined with {what}"));
        if self.pci_devices().any() || self.extras.any() || self.net_backend.is_some() {
            return refuse("PCI devices (the guest is given no ACPI tables to find them)");
        }
        if self.framebuffer.is_some() {
            return refuse("the Linux framebuffer (screen_info)");
        }
        if self.dialect != GuestDialect::Linux
            || self.windows_disk.is_some()
            || self.windows_netvsc
            || self.ic_engine
        {
            return refuse("the Windows profile");
        }
        if self.shutdown || self.shutdown_after.is_some() || self.kvp || self.kvp_probe {
            return refuse("the VMBus integration services");
        }
        if !self.probe.is_empty() {
            return refuse("VMBus probe channels");
        }
        Ok(())
    }
}

impl VmConfig {
    /// Why [`VmConfig::multiboot_smp_tables`] cannot be honoured for a boot with `cpus` processors, if it cannot: it needs
    /// [`VmConfig::multiboot`] and at least two processors. `Ok` when the field is unset.
    ///
    /// # Errors
    ///
    /// A message naming what is missing.
    pub fn check_multiboot_smp(&self, cpus: u8) -> Result<(), String> {
        if !self.multiboot_smp_tables {
            return Ok(());
        }
        if self.multiboot.is_none() {
            return Err("multiboot_smp_tables needs multiboot".to_owned());
        }
        if cpus < 2 {
            return Err(format!(
                "multiboot_smp_tables needs at least 2 processors, not {cpus}"
            ));
        }
        Ok(())
    }
}
// --- end multiboot boot mode ---

impl VmConfig {
    /// Why the legacy-device fields cannot be honoured, if they cannot: each needs the one before it.
    ///
    /// # Errors
    ///
    /// A message naming the field that is set without what it needs.
    pub fn check_legacy(&self) -> Result<(), String> {
        if self.legacy_irq && !self.chipset {
            return Err("legacy_irq needs chipset".to_owned());
        }
        if self.legacy_pc && !self.legacy_irq {
            return Err("legacy_pc needs legacy_irq".to_owned());
        }
        if self.legacy_pc && self.multiboot.is_none() {
            return Err("legacy_pc needs multiboot".to_owned());
        }
        if self.legacy_nic.is_some() && !self.legacy_pc {
            return Err(
                "legacy_nic needs legacy_pc (--legacy-irq and a Multiboot kernel)".to_owned(),
            );
        }
        if self.ide.is_some() && !self.legacy_irq {
            return Err(
                "an ide disk needs legacy_irq (its interrupt goes through the 8259)".to_owned(),
            );
        }
        if self.ide_compat != AtaCompat::Strict && self.ide.is_none() {
            return Err("ide_compat other than Strict needs an ide disk".to_owned());
        }
        if !self.com1_input.is_empty() && !self.legacy_irq {
            return Err("com1_input needs legacy_irq".to_owned());
        }
        self.check_windows()
    }

    /// Why the Windows-profile fields cannot be honoured, if they cannot (also part of [`VmConfig::check_legacy`], which the
    /// boot calls): each needs [`GuestDialect::Windows`], the pad is at most `RECV_SECTION_SIZE` and the disk is not empty.
    ///
    /// # Errors
    ///
    /// A message naming the field that is set without what it needs.
    pub fn check_windows(&self) -> Result<(), String> {
        let windows = self.dialect == GuestDialect::Windows;
        if self.windows_disk.is_some() && !windows {
            return Err("windows_disk needs dialect Windows (the Windows-shaped storage responder serves it)".to_owned());
        }
        if self.windows_netvsc && !windows {
            return Err("windows_netvsc needs dialect Windows".to_owned());
        }
        if self.netvsc_trailing_pad > 0 && !windows {
            return Err("netvsc_trailing_pad needs dialect Windows".to_owned());
        }
        if self.netvsc_trailing_pad > RECV_SECTION_SIZE as usize {
            return Err(format!(
                "netvsc_trailing_pad {} is above the receive section size {RECV_SECTION_SIZE}",
                self.netvsc_trailing_pad
            ));
        }
        if self.netvsc_initial_link.is_some() && !windows {
            return Err("netvsc_initial_link needs dialect Windows".to_owned());
        }
        if let Some(disk) = &self.windows_disk {
            disk.make_disk().map_err(|e| format!("windows_disk: {e}"))?;
        }
        // ---- windows_display check: begin ----
        if self.windows_display && !windows {
            return Err("windows_display needs dialect Windows".to_owned());
        }
        // ---- windows_display check: end ----
        // ---- windows_clock check: begin ----
        if self.windows_frequency_msrs && !windows {
            return Err("windows_frequency_msrs needs dialect Windows".to_owned());
        }
        if self.windows_reference_tsc && !windows {
            return Err("windows_reference_tsc needs dialect Windows".to_owned());
        }
        if let Some(hz) = self.tsc_hz {
            if !self.windows_frequency_msrs {
                return Err("tsc_hz needs windows_frequency_msrs".to_owned());
            }
            if !hypervkit_whv::processor_clock_hz_is_valid(hz) {
                return Err(format!(
                    "tsc_hz {hz} is outside {} to {} Hz",
                    hypervkit_whv::MIN_PROCESSOR_CLOCK_HZ,
                    hypervkit_whv::MAX_PROCESSOR_CLOCK_HZ
                ));
            }
        }
        // ---- windows_clock check: end ----
        // ---- hypercall_profile check: begin ----
        if self.hypercall_profile == HypercallProfile::WindowsShaped && !windows {
            return Err("hypercall_profile WindowsShaped needs dialect Windows".to_owned());
        }
        // ---- hypercall_profile check: end ----
        Ok(())
    }

    /// The offer profile in force: [`GuestDialect::Windows`] gives [`OfferProfile::WindowsShaped`] whatever
    /// [`VmConfig::offer_profile`] says; with [`GuestDialect::Linux`] it is `offer_profile`, so a configuration that sets
    /// only that field behaves as before.
    #[must_use]
    pub fn effective_offer_profile(&self) -> OfferProfile {
        match self.dialect {
            GuestDialect::Windows => OfferProfile::WindowsShaped,
            GuestDialect::Linux => self.offer_profile,
        }
    }

    // ---- hypercall_profile: begin (own block) ----
    /// The hypercall profile in force: [`GuestDialect::Windows`] gives [`HypercallProfile::WindowsShaped`] whatever
    /// [`VmConfig::hypercall_profile`] says; with [`GuestDialect::Linux`] it is `hypercall_profile`.
    #[must_use]
    pub fn effective_hypercall_profile(&self) -> HypercallProfile {
        match self.dialect {
            GuestDialect::Windows => HypercallProfile::WindowsShaped,
            GuestDialect::Linux => self.hypercall_profile,
        }
    }
    // ---- hypercall_profile: end ----

    /// The codec profile the integration channels the monitor opens speak (that of [`VmConfig::dialect`]).
    #[must_use]
    pub fn ic_profile(&self) -> IcProfile {
        self.dialect.ic_profile()
    }

    /// Whether the integration channels run under the periodic engine: [`VmConfig::ic_engine`], or the Windows dialect
    /// (which implies it).
    #[must_use]
    pub fn ic_engine_enabled(&self) -> bool {
        self.ic_engine || self.dialect == GuestDialect::Windows
    }

    /// A factory of storage responders in the profile of [`VmConfig::dialect`], for a [`ProbeSpec`].
    #[must_use]
    pub fn storvsc_factory(&self, shared: Arc<Mutex<StorvscStats>>) -> ProbeResponderFactory {
        StorvscResponder::factory_with_profile(self.dialect.stor_profile(), shared)
    }

    /// A factory of network responders in the profile of [`VmConfig::dialect`], for a [`ProbeSpec`], with
    /// [`VmConfig::netvsc_trailing_pad`] applied and, when [`VmConfig::netvsc_initial_link`] is set, `link` asked once now
    /// (here, not per responder) to announce that state.
    #[must_use]
    pub fn netvsc_factory(
        &self,
        link: NetvscLink,
        shared: Arc<Mutex<NetvscStats>>,
    ) -> ProbeResponderFactory {
        if let Some(up) = self.netvsc_initial_link {
            link.set_link(up);
        }
        let profile = self.dialect.net_profile();
        let pad = self.netvsc_trailing_pad;
        if pad == 0 {
            return NetvscResponder::factory_with_profile(profile, link, shared);
        }
        ProbeResponderFactory::new(move || {
            Box::new(
                NetvscResponder::with_link_and_stats(link.clone(), Arc::clone(&shared))
                    .with_profile(profile)
                    .with_trailing_pad(pad),
            )
        })
    }

    /// The PCI devices this configuration asks for (the console, the network device and the balloon; the GPU is in
    /// [`VmConfig::extras`]). [`Vm::boot_linux_with_config`] builds its [`PciHost`] from this and `extras`.
    #[must_use]
    pub fn pci_devices(&self) -> PciDevices {
        PciDevices {
            console: self.console,
            console_input: self.console_input.clone(),
            console_reply: self.console_reply.clone(),
            net: self.net,
            balloon: self.balloon,
            balloon_target_pages: self.balloon_target_pages,
        }
    }
}
