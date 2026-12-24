//! Argument parsing and validation for the `hypervkit` program. Everything here is pure: no file is opened and no
//! partition is made, so it is all unit-tested.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |---|---|
//! | 0 | success: the guest ran until the deadline, halted, powered off or asked for a reset, or `info` / `--help` printed |
//! | 2 | usage error: bad or missing argument, unreadable file |
//! | 3 | boot error: the partition could not be built or started |
//! | 4 | the run ended in a failed run call or an exit the monitor does not handle |

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use crate::netsim::{
    DEFAULT_MIRROR_PORT, DEFAULT_POOL, MAX_MIRROR_NAMES, MirrorOption, NatOption, PeerOption,
};
use hypervkit_monitor::UnknownMsrPolicy;
use hypervkit_monitor::assemble::AtaCompat;
use hypervkit_monitor::assemble::multiboot_boot::{
    MAX_BOOT_CMDLINE, MAX_BOOT_MODULE_STRING, MAX_BOOT_MODULES,
};
use hypervkit_monitor::assemble::{
    GuestDialect, LINUX_DISK_INSTANCE, VmConfig, WINDOWS_DISK_INSTANCE, WINDOWS_NETVSC_INSTANCE,
    ram_limit,
};
use hypervkit_monitor::fb::{FbConfig, MAX_SNAPSHOT_FILES};
use hypervkit_monitor::legacy_pci::{CARD_MAC, LegacyNic, LegacyNicKind};
use hypervkit_monitor::pci_host::{
    GPU_MAX_HEIGHT, GPU_MAX_WIDTH, GPU_MIN_DIMENSION, GpuConfig, PciExtras,
};
use hypervkit_monitor::vm::{
    HEARTBEAT_INSTANCE, KVP_INSTANCE, SHUTDOWN_INSTANCE, TIMESYNC_INSTANCE,
};

/// Success.
pub const EXIT_OK: u8 = 0;
/// Usage error.
pub const EXIT_USAGE: u8 = 2;
/// Boot error.
pub const EXIT_BOOT: u8 = 3;
/// The guest ended with an unhandled exit (or a failed run call).
pub const EXIT_UNHANDLED: u8 = 4;

/// Fewest virtual processors.
pub const MIN_CPUS: u8 = 1;
/// Most virtual processors (the monitor's own limit).
pub const MAX_CPUS: u8 = 8;
/// Smallest guest memory, in MiB.
pub const MIN_MEM_MIB: u64 = 64;
/// Largest guest memory, in MiB.
pub const MAX_MEM_MIB: u64 = 16_384;
/// Longest `--timeout-secs`.
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Default guest memory in MiB.
pub const DEFAULT_MEM_MIB: u64 = 256;
/// Default processor count.
pub const DEFAULT_CPUS: u8 = 1;
/// Default run time limit in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// The kernel command line of `hypervkit-monitor/tests/linux.rs`.
pub const DEFAULT_CMDLINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
/// Where `--kernel wsl` looks, in order.
pub const WSL_KERNEL_CANDIDATES: &[&str] = &[r"C:\Program Files\WSL\tools\kernel"];
/// The `--console-of-record hvc0` command line: the recipe of `docs/irq-clash-notes.md` section 7 (the virtio console
/// is `/dev/console`, the 8250 ports are off, and the bootconsole stays so that early messages are kept).
pub const CMDLINE_HVC0_RECORD: &str = "earlycon=uart8250,io,0x3f8,115200 keep_bootcon console=ttyS0 console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
/// The `--console-of-record hvc0-only` command line: [`CMDLINE_HVC0_RECORD`] without the serial port, so a byte of console
/// output costs no port exits. What the kernel logs before the virtio console registers is not written out anywhere
/// (`docs/exit-count-2026-12-23.md`).
pub const CMDLINE_HVC0_ONLY: &str = "console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
/// What `hvc0-replay` says when the initrd is not a built-in one.
pub const REPLAY_NOTE: &str = "hypervkit: --console-of-record hvc0-replay: only a built-in initrd copies the early log; yours must run `dmesg > /dev/hvc0` to get it (lines already shown on hvc0 then appear twice)";

/// The initrd to boot for `preset`: `initrd` as it is, except that `hvc0-replay` gives a built-in one the `/init` that
/// copies the early kernel log to `/dev/hvc0` ([`hypervkit_initrd::replay`]). With any other initrd the copy is the
/// initrd's to make, and the second value is the note to print.
#[must_use]
pub fn preset_initrd(
    preset: Option<ConsoleOfRecord>,
    source: &InitrdSource,
    initrd: Vec<u8>,
) -> (Vec<u8>, Option<&'static str>) {
    if preset != Some(ConsoleOfRecord::Hvc0Replay) {
        return (initrd, None);
    }
    if matches!(source, InitrdSource::None | InitrdSource::Path(_)) {
        return (initrd, Some(REPLAY_NOTE));
    }
    match hypervkit_initrd::replay::with_log_replay(&initrd) {
        Some(replaying) => (replaying, None),
        None => (initrd, Some(REPLAY_NOTE)),
    }
}
/// Largest `--netvsc-trailing-pad`: the receive section a frame and its pad must fit
/// (`hypervkit_netvsp::RECV_SECTION_SIZE`).
pub const MAX_NETVSC_TRAILING_PAD: usize = hypervkit_monitor::netvsp::RECV_SECTION_SIZE as usize;
/// Most `--probe` channels.
pub const MAX_PROBES: usize = 4;
/// Longest probe name, in bytes.
pub const MAX_PROBE_NAME: usize = 32;
/// Longest `--kvp-daemon-seconds` (the initrd's own limit is 127; this leaves room inside the default 60 s run).
pub const MAX_KVP_DAEMON_SECONDS: u8 = 50;
/// Seconds the guest is given to boot before the built-in KVP daemon's clock starts counting: `--kvp-daemon-seconds` plus
/// this must fit in `--timeout-secs`, or the run ends before the daemon does. The host's choice, not an observed value.
pub const KVP_DAEMON_MARGIN_SECS: u64 = 10;
/// The console the kernel is asked to draw on the framebuffer. The command-line preset gets it in front of its first
/// `console=` so that the serial port stays the console of record (the last `console=` names `/dev/console`).
pub const FB_CONSOLE: &str = "console=tty0";
/// What the `builtin-hvc-writer` initrd writes to the console.
pub const HVC_WRITER_MESSAGE: &[u8] = b"hello from hvmkit\n";

/// Where the kernel comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelSource {
    /// A file.
    Path(PathBuf),
    /// The first existing of [`WSL_KERNEL_CANDIDATES`].
    Wsl,
    /// No Linux kernel: `--multiboot-kernel` was given and is in [`RunOptions::multiboot`].
    Multiboot,
}

/// Where the initial ramdisk comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitrdSource {
    /// None: an empty initrd.
    None,
    /// `hypervkit_initrd::sleeper_initrd()`.
    BuiltinSleeper,
    /// `hypervkit_initrd::hvc_writer_initrd(`[`HVC_WRITER_MESSAGE`]`)`.
    BuiltinHvcWriter,
    /// `hypervkit_initrd::kvp_daemon_initrd_for(`[`RunOptions::kvp_daemon_seconds`]`)`; implies `--kvp`.
    BuiltinKvpDaemon,
    /// `hypervkit_initrd::net::net_probe_initrd()`: ARP, DHCP and ICMP echo against the `--net-peer`.
    BuiltinNetProbe,
    /// `hypervkit_initrd::tty::serial_echo_initrd()`: echoes the lines typed into `ttyS0`; needs `--serial-stdin`.
    BuiltinSerialEcho,
    /// A file.
    Path(PathBuf),
}

/// One `--probe`: a `VMBus` channel that offers any device class and says nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOption {
    /// Class GUID bytes, mixed-endian (as `hypervkit_vmbus_protocol::message::Offer` holds them).
    pub class: [u8; 16],
    /// Instance GUID bytes, mixed-endian.
    pub instance: [u8; 16],
    /// The name for the log.
    pub name: String,
}

/// One `--multiboot-module <path>[=<string>]`. The file is opened by `main`, never by the parser; the path appears in no
/// message or report.
#[derive(Clone, PartialEq, Eq)]
pub struct MultibootModule {
    /// The file.
    pub path: PathBuf,
    /// The string the information structure carries for the module: the text after the first `=`, else the file's name.
    pub string: String,
}

/// The Multiboot boot mode (`--multiboot-kernel`, `--multiboot-module`, `--multiboot-cmdline`).
#[derive(Clone, PartialEq, Eq)]
pub struct MultibootOptions {
    /// The kernel file (ELF32 with a Multiboot header); opened by `main`, read-only.
    pub kernel: PathBuf,
    /// The modules, in order; at most [`MAX_BOOT_MODULES`].
    pub modules: Vec<MultibootModule>,
    /// The kernel command line; empty when `--multiboot-cmdline` was not given.
    pub cmdline: String,
}

/// A named kernel command-line preset for `--console-of-record`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleOfRecord {
    /// The virtio console (`/dev/hvc0`) is the console of record: [`CMDLINE_HVC0_RECORD`].
    Hvc0,
    /// The virtio console is the only console: [`CMDLINE_HVC0_ONLY`].
    Hvc0Only,
    /// As `Hvc0Only`, and the guest copies the earlier kernel log to the console: [`preset_initrd`].
    Hvc0Replay,
}

/// `--terminal-control`: whether the followed serial output of a `--serial-stdin` run keeps its terminal controls
/// ([`hypervkit_term::output`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TerminalControl {
    /// When standard output is a console that accepts VT sequences and there are no `--timestamps`.
    #[default]
    Auto,
    /// Also when standard output is not such a console (a terminal reached through a pipe).
    On,
    /// Never: controls are shown as `.`.
    Off,
}

/// Stands for a file path in a `Debug` print: the paths of the command line never reach a log or a panic message.
struct Hidden;

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<path>")
    }
}

/// A [`KernelSource`] in a `Debug` print of the options: the variant, never the path. (The type's own `Debug` is derived and
/// is what the golden transcript of the default run prints, so the redaction is done where the options are printed.)
struct KernelShown<'a>(&'a KernelSource);

impl fmt::Debug for KernelShown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            KernelSource::Path(_) => f.debug_tuple("Path").field(&Hidden).finish(),
            KernelSource::Wsl => f.write_str("Wsl"),
            KernelSource::Multiboot => f.write_str("Multiboot"),
        }
    }
}

/// An [`InitrdSource`] in a `Debug` print of the options: the variant, never the path.
struct InitrdShown<'a>(&'a InitrdSource);

impl fmt::Debug for InitrdShown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            InitrdSource::Path(_) => f.debug_tuple("Path").field(&Hidden).finish(),
            other => other.fmt(f),
        }
    }
}

impl fmt::Debug for MultibootModule {
    /// The path is not printed; the string is (it is not a path, and is what the guest is told).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultibootModule")
            .field("path", &Hidden)
            .field("string", &self.string)
            .finish()
    }
}

/// The most sectors `--ide-write ram` keeps in memory: 64 MiB of 512-byte sectors (`docs/hurd-plan.md` 6.2).
pub const IDE_OVERLAY_CAP_SECTORS: u64 = 64 * 1024 * 1024 / 512;

/// What a write to the `--ide-disk` does. Only [`IdeWrite::File`] writes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdeWrite {
    /// The disk is read-only: a write command aborts.
    ReadOnly,
    /// Writes are kept in memory, up to [`IDE_OVERLAY_CAP_SECTORS`], and discarded when the run ends.
    Ram,
    /// Writes go to the image file: **the host file is modified.**
    File,
}

impl fmt::Debug for MultibootOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultibootOptions")
            .field("kernel", &Hidden)
            .field("modules", &self.modules)
            .field("cmdline", &self.cmdline)
            .finish()
    }
}

impl fmt::Debug for RunOptions {
    /// Every field, with the file paths (`--fb-snapshot`, `--windows-disk`, `--ide-disk`, `--ide-cdrom`, and those inside the kernel,
    /// initrd and Multiboot fields) printed as `<path>`. The destructuring has no `..`: a new field fails to compile
    /// here until it is placed.
    #[allow(clippy::too_many_lines)] // one line per field
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            kernel,
            initrd,
            cmdline,
            cpus,
            mem_mib,
            console,
            timeout_secs,
            stdin_console,
            serial_stdin,
            terminal_control,
            net,
            balloon,
            balloon_target_pages,
            shutdown,
            shutdown_after_secs,
            kvp,
            kvp_daemon_seconds,
            probes,
            follow,
            timestamps,
            verbose,
            console_of_record,
            framebuffer,
            fb_snapshot,
            fb_every_secs,
            gpu,
            net_switch,
            net_peer,
            unknown_msr,
            guest_dialect,
            ic_engine,
            ic_host_shaped,
            windows_disk,
            linux_disk,
            netvsc_trailing_pad,
            windows_frequency_msrs,
            windows_reference_tsc,
            tsc_hz,
            multiboot,
            legacy_irq,
            multiboot_smp_tables,
            ide_disk,
            ide_compat,
            ide_write,
            ide_cdrom,
            net_mirror,
            net_nat,
            legacy_nic,
            dump_guest,
        } = self;
        let mut shown = f.debug_struct("RunOptions");
        shown
            .field("kernel", &KernelShown(kernel))
            .field("initrd", &InitrdShown(initrd))
            .field("cmdline", cmdline)
            .field("cpus", cpus)
            .field("mem_mib", mem_mib)
            .field("console", console)
            .field("timeout_secs", timeout_secs)
            .field("stdin_console", stdin_console)
            .field("serial_stdin", serial_stdin)
            .field("net", net)
            .field("balloon", balloon)
            .field("balloon_target_pages", balloon_target_pages)
            .field("shutdown", shutdown)
            .field("shutdown_after_secs", shutdown_after_secs)
            .field("kvp", kvp)
            .field("kvp_daemon_seconds", kvp_daemon_seconds)
            .field("probes", probes)
            .field("follow", follow)
            .field("timestamps", timestamps)
            .field("verbose", verbose)
            .field("console_of_record", console_of_record)
            .field("framebuffer", framebuffer)
            .field("fb_snapshot", &fb_snapshot.as_ref().map(|_| Hidden))
            .field("fb_every_secs", fb_every_secs)
            .field("gpu", gpu)
            .field("net_switch", net_switch)
            .field("net_peer", net_peer)
            .field("unknown_msr", unknown_msr)
            .field("guest_dialect", guest_dialect)
            .field("ic_engine", ic_engine)
            .field("ic_host_shaped", ic_host_shaped)
            .field("windows_disk", &windows_disk.as_ref().map(|_| Hidden))
            .field("netvsc_trailing_pad", netvsc_trailing_pad)
            .field("windows_frequency_msrs", windows_frequency_msrs)
            .field("windows_reference_tsc", windows_reference_tsc)
            .field("tsc_hz", tsc_hz)
            .field("multiboot", multiboot)
            .field("legacy_irq", legacy_irq)
            .field("multiboot_smp_tables", multiboot_smp_tables)
            .field("ide_disk", &ide_disk.as_ref().map(|_| Hidden))
            .field("ide_compat", ide_compat);
        // Printed only when given, so that the transcripts of runs without the flag are what they were.
        if *ide_write != IdeWrite::ReadOnly {
            shown.field("ide_write", ide_write);
        }
        // Printed only when given, so that the transcripts of runs without the flag are what they were.
        if linux_disk.is_some() {
            shown.field("linux_disk", &Hidden);
        }
        if ide_cdrom.is_some() {
            shown.field("ide_cdrom", &Hidden);
        }
        if net_mirror.is_some() {
            shown.field("net_mirror", net_mirror);
        }
        if net_nat.is_some() {
            shown.field("net_nat", net_nat);
        }
        if legacy_nic.is_some() {
            shown.field("legacy_nic", legacy_nic);
        }
        if dump_guest.is_some() {
            shown.field("dump_guest", &Hidden);
        }
        if *terminal_control != TerminalControl::Auto {
            shown.field("terminal_control", terminal_control);
        }
        shown.finish()
    }
}

/// The options of `hypervkit run`.
#[derive(Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent on/off switches for independent devices, not a state machine
pub struct RunOptions {
    /// The kernel.
    pub kernel: KernelSource,
    /// The initrd.
    pub initrd: InitrdSource,
    /// The kernel command line.
    pub cmdline: String,
    /// Virtual processors, 1 to 8.
    pub cpus: u8,
    /// Guest memory in MiB.
    pub mem_mib: u64,
    /// Attach the virtio console and print its output.
    pub console: bool,
    /// Seconds before the run is stopped.
    pub timeout_secs: u64,
    /// Push stdin lines to the console.
    pub stdin_console: bool,
    /// Give the bytes of stdin to the guest's COM1 receiver, with the console in raw mode when stdin is a terminal. Needs
    /// `legacy_irq`; implies `follow`.
    pub serial_stdin: bool,
    /// `--terminal-control`; needs `serial_stdin` when not [`TerminalControl::Auto`].
    pub terminal_control: TerminalControl,
    /// Put the echo virtio network device on the PCI host.
    pub net: bool,
    /// Put the virtio memory balloon on the PCI host.
    pub balloon: bool,
    /// Balloon target in pages, set once the driver is up. Needs `balloon`.
    pub balloon_target_pages: Option<u32>,
    /// Offer the shutdown integration channel.
    pub shutdown: bool,
    /// Send the shutdown request this many seconds after the channel opened. Implies `shutdown`.
    pub shutdown_after_secs: Option<u64>,
    /// Offer the KVP integration channel.
    pub kvp: bool,
    /// Seconds the built-in KVP daemon waits before powering off, 1 to [`MAX_KVP_DAEMON_SECONDS`]; `None` is the
    /// initrd's default. Only with `--initrd builtin-kvp-daemon`.
    pub kvp_daemon_seconds: Option<u8>,
    /// `VMBus` probe channels, in the order given; at most [`MAX_PROBES`].
    pub probes: Vec<ProbeOption>,
    /// Stream the serial (and, with `console`, the virtio console) output to stdout while the guest runs.
    pub follow: bool,
    /// Prefix each followed line with the seconds since the run started. Needs `follow`.
    pub timestamps: bool,
    /// Print the long end-of-run report (every dump) instead of the short one.
    pub verbose: bool,
    /// The named command-line preset in use, if any (already reflected in `cmdline`).
    pub console_of_record: Option<ConsoleOfRecord>,
    /// Reserve a linear framebuffer of this size (`--framebuffer WxH`, 32 bits per pixel).
    pub framebuffer: Option<FbConfig>,
    /// Write the framebuffer as a PPM here when the run ends (`--fb-snapshot`); needs `framebuffer`.
    pub fb_snapshot: Option<PathBuf>,
    /// Also write one numbered snapshot every this many seconds (`--fb-every-secs`); needs `fb_snapshot`.
    pub fb_every_secs: Option<u64>,
    /// A virtio-gpu (2D) of this display size (`--gpu WxH`).
    pub gpu: Option<GpuConfig>,
    /// Put the virtio network device on an in-process switch instead of the echo peer (`--net-switch`).
    pub net_switch: bool,
    /// An ARP, ICMP and DHCP peer on the switch (`--net-peer`, `--net-dhcp`); needs `net_switch`.
    pub net_peer: Option<PeerOption>,
    /// What the monitor does with an MSR access its table does not cover (`--unknown-msr`); default
    /// [`UnknownMsrPolicy::Fault`].
    pub unknown_msr: UnknownMsrPolicy,
    /// Which guest the monitor is shaped for (`--guest-dialect`); default [`GuestDialect::Linux`], every byte as before.
    pub guest_dialect: GuestDialect,
    /// Drive the integration channels with the periodic engine (`--ic-engine`); the Windows dialect implies it.
    pub ic_engine: bool,
    /// Run the integration engine with the host-shaped behaviours (`--ic-host-shaped`): `EngineConfig::windows_host()` and
    /// the host's negotiation timing. Needs the Windows dialect. Off by default.
    pub ic_host_shaped: bool,
    /// A read-only disk image served to a Windows guest (`--windows-disk`); needs the Windows dialect. The file is opened
    /// by `main`, never by the parser, and the path appears in no report.
    pub windows_disk: Option<PathBuf>,
    /// A read-only disk image served to a Linux guest (`--linux-disk`); needs the Linux dialect, the default. The file is
    /// opened by `main`, never by the parser, and the path appears in no report.
    pub linux_disk: Option<PathBuf>,
    /// Offer a Windows-shaped network channel whose frames carry this many trailing zero bytes (`--netvsc-trailing-pad`, 0 to
    /// [`MAX_NETVSC_TRAILING_PAD`]); needs the Windows dialect.
    pub netvsc_trailing_pad: Option<usize>,
    // ---- windows_clock: begin (own block) ----
    /// Offer the frequency registers (`--windows-frequency-msrs`; synthetic feature bit 11); needs the Windows dialect.
    /// **From decompile, unconfirmed against a running partition.**
    pub windows_frequency_msrs: bool,
    /// Offer the reference TSC page (`--windows-reference-tsc`; synthetic feature bit 9); needs the Windows dialect.
    /// **From decompile, unconfirmed against a running partition.**
    pub windows_reference_tsc: bool,
    /// The processor clock, in Hz, to set as a partition property (`--tsc-hz`); needs `--windows-frequency-msrs`. `None`: the
    /// host's own value is used. The unit is **unconfirmed**.
    pub tsc_hz: Option<u64>,
    // ---- windows_clock: end ----
    /// Boot a Multiboot kernel and modules instead of a Linux kernel (`--multiboot-kernel`); then [`RunOptions::kernel`] is
    /// [`KernelSource::Multiboot`] and the Linux, PCI, framebuffer, `VMBus` and Windows options are refused.
    pub multiboot: Option<MultibootOptions>,
    /// Attach the legacy interrupt devices (`--legacy-irq`: the chipset, the 8254 channel 0, the 8259 pair and a receive-capable
    /// COM1); needs `--multiboot-kernel`.
    pub legacy_irq: bool,
    /// Place the MP and ACPI processor-discovery tables in the BIOS area (`--multiboot-smp-tables`); needs `--multiboot-kernel`.
    pub multiboot_smp_tables: bool,
    /// A read-only disk image on the legacy IDE channel (`--ide-disk`); needs `--legacy-irq`. Opened by `main`; the path
    /// appears in no report.
    pub ide_disk: Option<PathBuf>,
    /// The ATA compatibility level of the IDE disk (`--ide-compat`); [`AtaCompat::Strict`] unless `legacy` is given; needs
    /// `--ide-disk`.
    pub ide_compat: AtaCompat,
    /// What a write to the IDE disk does (`--ide-write`); [`IdeWrite::ReadOnly`] unless `ram` or `file` is given; needs
    /// `--ide-disk`.
    pub ide_write: IdeWrite,
    /// A read-only image in an ATAPI CD-ROM, device 1 of the legacy IDE channel (`--ide-cdrom`); needs `--legacy-irq`.
    /// Opened by `main`; the path appears in no report.
    pub ide_cdrom: Option<PathBuf>,
    /// A directory the net peer serves as a package mirror (`--net-mirror` and its two companions); needs `net_peer`.
    pub net_mirror: Option<MirrorOption>,
    /// A user-mode NAT on the switch (`--net-nat` and its two companions); needs `net_switch`, never with `net_peer`.
    pub net_nat: Option<NatOption>,
    /// A network card on the legacy PCI bus (`--legacy-nic <ne2000|e1000>`); needs `--multiboot-kernel` and `--legacy-irq`. With it
    /// `--net-switch`, `--net-peer` and `--net-dhcp` are allowed beside a Multiboot kernel and connect the card, not a virtio device.
    /// `None` unless given.
    pub legacy_nic: Option<LegacyNicKind>,
    /// Write the guest's RAM here, and its registers to `<path>.regs.txt`, when the run ends (`--dump-guest`).
    pub dump_guest: Option<PathBuf>,
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one value per process, built once
pub enum Command {
    /// Print the usage text.
    Help,
    /// Print what the platform offers.
    Info,
    /// Boot a guest.
    Run(RunOptions),
}

/// A usage error; the text is for the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn usage<T>(why: impl Into<String>) -> Result<T, UsageError> {
    Err(UsageError(why.into()))
}

/// Parses a GUID in the canonical `8-4-4-4-12` hex form into the 16 mixed-endian bytes of a Windows `GUID` (the first
/// three groups little-endian, the last two as written), the layout the `VMBus` offer carries.
///
/// # Errors
///
/// [`UsageError`] for any other form (braces, missing dashes, wrong length, a non-hex digit).
pub fn parse_guid(text: &str) -> Result<[u8; 16], UsageError> {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 5 || parts.iter().zip(GROUPS).any(|(p, n)| p.len() != n) {
        return usage(format!(
            "{text:?} is not a GUID of the form 8-4-4-4-12 hex digits"
        ));
    }
    if !text.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()) {
        return usage(format!("{text:?} is not a GUID: non-hex digit"));
    }
    let hex: String = parts.concat();
    let mut be = [0u8; 16];
    for (i, byte) in be.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .or_else(|_| usage(format!("{text:?} is not a GUID")))?;
    }
    let mut out = be;
    out[0..4].copy_from_slice(&[be[3], be[2], be[1], be[0]]);
    out[4..6].copy_from_slice(&[be[5], be[4]]);
    out[6..8].copy_from_slice(&[be[7], be[6]]);
    Ok(out)
}

/// Parses one `--probe` value, `<class-guid>[,<instance-guid>][:<name>]`. Without an instance the bytes are
/// `0x50 + index` repeated 16 times; without a name the name is `probe<index>`.
///
/// # Errors
///
/// [`UsageError`] for a bad GUID, an empty or overlong name or a name with a character outside `[A-Za-z0-9_.-]`.
pub fn parse_probe(value: &str, index: usize) -> Result<ProbeOption, UsageError> {
    let (guids, name) = match value.split_once(':') {
        Some((g, n)) => (g, Some(n)),
        None => (value, None),
    };
    let (class, instance) = match guids.split_once(',') {
        Some((c, i)) => (c, Some(i)),
        None => (guids, None),
    };
    let class = parse_guid(class).map_err(|e| UsageError(format!("--probe: class: {e}")))?;
    let instance = match instance {
        Some(i) => parse_guid(i).map_err(|e| UsageError(format!("--probe: instance: {e}")))?,
        None => [0x50 + u8::try_from(index).unwrap_or(0); 16],
    };
    let name = match name {
        None => format!("probe{index}"),
        Some("") => return usage("--probe: the name after ':' is empty"),
        Some(n) if n.len() > MAX_PROBE_NAME => {
            return usage(format!(
                "--probe: name is longer than {MAX_PROBE_NAME} bytes"
            ));
        }
        Some(n)
            if !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) =>
        {
            return usage("--probe: name may hold only letters, digits, '_', '.' and '-'");
        }
        Some(n) => n.to_owned(),
    };
    Ok(ProbeOption {
        class,
        instance,
        name,
    })
}

/// Parses a `--framebuffer` value, `<width>x<height>` in decimal digits.
///
/// # Errors
///
/// [`UsageError`] for any other form, or a size outside the framebuffer caps.
pub fn parse_framebuffer(value: &str) -> Result<FbConfig, UsageError> {
    let digits = |t: &str| !t.is_empty() && t.len() <= 5 && t.bytes().all(|b| b.is_ascii_digit());
    let Some((w, h)) = value.split_once(['x', 'X']) else {
        return usage(format!("--framebuffer: {value:?} is not <width>x<height>"));
    };
    if !digits(w) || !digits(h) {
        return usage(format!(
            "--framebuffer: {value:?} is not <width>x<height> in decimal digits"
        ));
    }
    let (w, h) = (w.parse().unwrap_or(u32::MAX), h.parse().unwrap_or(u32::MAX));
    FbConfig::new(w, h).map_err(|e| UsageError(format!("--framebuffer: {e}")))
}

/// Parses a `--gpu` value, `<width>x<height>` in decimal digits, each from [`GPU_MIN_DIMENSION`] to the model's maximum.
///
/// # Errors
///
/// [`UsageError`] for any other form, or a size outside the GPU model's range.
pub fn parse_gpu(value: &str) -> Result<GpuConfig, UsageError> {
    let digits = |t: &str| !t.is_empty() && t.len() <= 5 && t.bytes().all(|b| b.is_ascii_digit());
    let Some((w, h)) = value.split_once(['x', 'X']) else {
        return usage(format!("--gpu: {value:?} is not <width>x<height>"));
    };
    if !digits(w) || !digits(h) {
        return usage(format!(
            "--gpu: {value:?} is not <width>x<height> in decimal digits"
        ));
    }
    let (width, height): (u32, u32) =
        (w.parse().unwrap_or(u32::MAX), h.parse().unwrap_or(u32::MAX));
    if !(GPU_MIN_DIMENSION..=GPU_MAX_WIDTH).contains(&width)
        || !(GPU_MIN_DIMENSION..=GPU_MAX_HEIGHT).contains(&height)
    {
        return usage(format!(
            "--gpu: {width}x{height} is outside {GPU_MIN_DIMENSION}x{GPU_MIN_DIMENSION} to {GPU_MAX_WIDTH}x{GPU_MAX_HEIGHT}"
        ));
    }
    Ok(GpuConfig { width, height })
}

/// Parses a dotted-quad IPv4 address (four decimal octets, no signs or spaces).
fn parse_ipv4(flag: &str, value: &str) -> Result<[u8; 4], UsageError> {
    let mut out = [0u8; 4];
    let mut parts = value.split('.');
    for slot in &mut out {
        let part = parts.next().unwrap_or("");
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return usage(format!("{flag}: {value:?} is not a dotted IPv4 address"));
        }
        *slot = part
            .parse()
            .or_else(|_| usage(format!("{flag}: {value:?} has an octet above 255")))?;
    }
    if parts.next().is_some() {
        return usage(format!("{flag}: {value:?} is not a dotted IPv4 address"));
    }
    if out[0] == 0 || out[0] >= 224 || out[3] == 0 || out[3] == 255 {
        return usage(format!(
            "{flag}: {value:?} is not a usable unicast host address (first octet 1 to 223, last octet 1 to 254)"
        ));
    }
    Ok(out)
}

/// The most addresses `--net-dhcp` accepts (the peer's `MAX_LEASES`).
pub const MAX_DHCP_POOL: u64 = crate::netsim::MAX_LEASES as u64;

/// Parses `--net-dhcp` as `<first>:<size>` (the last octet of the first pool address, and the count) or `off` (`None`).
fn parse_dhcp(value: &str) -> Result<Option<(u8, u8)>, UsageError> {
    if value == "off" {
        return Ok(None);
    }
    let bad = || {
        usage(format!(
            "--net-dhcp: {value:?} is not <first>:<size> or off"
        ))
    };
    let Some((first, size)) = value.split_once(':') else {
        return bad();
    };
    let digits = |t: &str| !t.is_empty() && t.len() <= 3 && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(first) || !digits(size) {
        return bad();
    }
    let first = number("--net-dhcp first", first, 1, 254)?;
    let size = number("--net-dhcp size", size, 1, MAX_DHCP_POOL)?;
    if first + size - 1 > 254 {
        return usage(format!("--net-dhcp: the pool {value} runs past .254"));
    }
    Ok(Some((
        u8::try_from(first).unwrap_or(1),
        u8::try_from(size).unwrap_or(1),
    )))
}

/// The most guest memory, in MiB, that the devices these options ask for leave below the PCI window (the monitor's own
/// [`ram_limit`], so that the command line and the boot agree).
#[must_use]
pub fn ram_limit_mib(options: &RunOptions) -> u64 {
    ram_limit(&device_config(options)) >> 20
}

/// The part of the monitor's configuration that the device flags decide: the PCI devices (`--console`, `--net` or
/// `--net-switch`, `--balloon`, `--balloon-target-pages`, `--gpu`), the boot framebuffer and the Windows-profile flags
/// (`--guest-dialect`, `--ic-engine`, `--netvsc-trailing-pad`; `--windows-disk` is opened by `main`). There is no
/// `--guest-clock`: whether the guest is ever handed the host's time is an owner decision (W15 of
/// `docs/windows-guest-services-plan.md`), so [`VmConfig::guest_clock`] stays `None` here. `main` fills in the rest (the
/// switch's backend and pump, the integration channels, probes, `--follow`) on top of this, and [`ram_limit_mib`] sizes
/// memory from it, so the program, the memory check and the tests read the devices from one place.
#[must_use]
pub fn device_config(options: &RunOptions) -> VmConfig {
    VmConfig {
        console: options.console,
        // With a legacy card the switch connects the card; there is no virtio device.
        net: (options.net || options.net_switch) && options.legacy_nic.is_none(),
        balloon: options.balloon,
        balloon_target_pages: options.balloon_target_pages,
        extras: PciExtras {
            gpu: options.gpu,
            ..PciExtras::default()
        },
        framebuffer: options.framebuffer,
        dialect: options.guest_dialect,
        ic_engine: options.ic_engine,
        windows_netvsc: options.netvsc_trailing_pad.is_some(),
        netvsc_trailing_pad: options.netvsc_trailing_pad.unwrap_or(0),
        windows_frequency_msrs: options.windows_frequency_msrs,
        windows_reference_tsc: options.windows_reference_tsc,
        tsc_hz: options.tsc_hz,
        chipset: options.legacy_irq,
        legacy_irq: options.legacy_irq,
        legacy_pc: options.legacy_irq && options.multiboot.is_some(),
        multiboot_smp_tables: options.multiboot_smp_tables,
        ide_compat: options.ide_compat,
        legacy_nic: options.legacy_nic.map(|kind| LegacyNic {
            kind,
            mac: CARD_MAC,
            link: None,
        }),
        ..VmConfig::default()
    }
    .with_ic_host_shaped(options.ic_host_shaped)
}

/// The command line with the framebuffer console added: `console=tty0` in front of the first `console=` (so the last one,
/// the serial port of the default preset, stays the console of record), or at the end when there is none. A line that
/// already names `console=tty0` is returned unchanged.
#[must_use]
pub fn with_framebuffer_console(cmdline: &str) -> String {
    if cmdline.split_whitespace().any(|w| w == FB_CONSOLE) {
        return cmdline.to_owned();
    }
    let first = cmdline
        .split(' ')
        .scan(0usize, |at, word| {
            let here = *at;
            *at += word.len() + 1;
            Some((here, word))
        })
        .find(|(_, word)| word.starts_with("console="))
        .map(|(at, _)| at);
    match first {
        Some(at) => format!("{}{FB_CONSOLE} {}", &cmdline[..at], &cmdline[at..]),
        None if cmdline.is_empty() => FB_CONSOLE.to_owned(),
        None => format!("{cmdline} {FB_CONSOLE}"),
    }
}

/// The exit-code table at the end of `hypervkit --help`.
const HELP_EXIT_CODES: &str = "
EXIT CODES:
    0  ok (deadline reached, guest halted or guest powered off; info and --help)
    2  usage error
    3  boot error (partition could not be built or started)
    4  run ended with a failed call or an exit the monitor does not handle
";

/// The text of `hypervkit --help`.
#[must_use]
#[allow(clippy::too_many_lines)] // one entry per flag, in one literal
pub fn help_text() -> String {
    let options = format!(
        "hypervkit {version}: a user-mode virtual machine monitor on the Windows Hypervisor Platform

USAGE:
    hypervkit run --kernel <path|wsl> [OPTIONS]
    hypervkit run --multiboot-kernel <path> [OPTIONS]
    hypervkit info
    hypervkit --help

RUN OPTIONS:
    --kernel <path|wsl>     bzImage to boot (required); 'wsl' uses the first existing of:
                            {wsl}
    --initrd <path|builtin-sleeper|builtin-hvc-writer|builtin-kvp-daemon|builtin-net-probe>
                            initial ramdisk; default none; builtin-hvc-writer needs --console;
                            builtin-kvp-daemon registers with the guest's hv_kvp driver, logs to /dev/kmsg,
                            never answers a request, and implies --kvp; builtin-net-probe: ARP, DHCP, ICMP on eth0 (--net-peer)
                            also builtin-serial-echo: echoes lines typed into ttyS0 (needs --serial-stdin)
    --cmdline <str>         kernel command line; default is the one of hypervkit-monitor/tests/linux.rs
    --cpus <N>              virtual processors, {min_cpus} to {max_cpus}; default {cpus}
    --mem-mib <N>           guest memory in MiB, {min_mem} to {max_mem}; default {mem}
    --console               attach the virtio console; its output is printed to stdout after the run
                            (as it arrives with --follow)
    --follow                stream the serial output (and the console's, with --console) to stdout while the
                            guest runs; non-printable bytes are shown as '.'. The serial text and console output
                            are not printed a second time after the run
    --verbose               print the long end-of-run report (I/O port and hypercall counts, the VMBus and
                            hypercall logs, the PCI and chipset logs) instead of the short one
    --timestamps            prefix each followed line with [seconds.millis] since the run started; needs --follow
    --stdin-console         push lines of stdin to the console (needs --console)
    --serial-stdin          type into the guest's COM1: stdin goes to the serial receiver, a terminal is put in
                            raw mode (restored at the end), a pipe is passed through and its end leaves the guest
                            running. Ctrl-] then . ends the run; Ctrl-] Ctrl-] sends one Ctrl-]. A Linux guest is
                            given a receiving COM1 on the I/O APIC (its ttyS0); --multiboot-kernel needs
                            --legacy-irq. Implies --follow
    --terminal-control <auto|on|off>
                            with --serial-stdin, let the serial output move the cursor, erase and colour (and
                            nothing else: no title, clipboard, query or character-set sequence; see
                            docs/console-attach-2026-12-20.md). auto (default): when stdout is a console and
                            there are no --timestamps. on: also when stdout is not a console. off: show '.'
    --timeout-secs <N>      stop the guest after N seconds, 1 to {max_timeout}; default {timeout}
    --cmdline-append <str>  text appended (after a space) to the default command line or to the
                            --console-of-record preset; not with --cmdline
    --console-of-record hvc0
                            use the preset command line that makes the virtio console the console of record
                            (docs/irq-clash-notes.md section 7); needs --console; not with --cmdline;
                            --cmdline-append adds to it
    --console-of-record hvc0-only
                            as hvc0 without the serial port: far fewer exits, and nothing the kernel logs before the
                            virtio console registers is shown; needs --console; not with --cmdline
    --console-of-record hvc0-replay
                            as hvc0-only, and a built-in initrd copies the earlier kernel log to hvc0 once it runs
                            (after the lines already there). Your own initrd must run `dmesg > /dev/hvc0` itself.
                            A guest that dies before /init shows nothing: the default, on the serial port, shows it
    --net                   put the virtio network device (an echo peer) on the PCI host
    --balloon               put the virtio memory balloon on the PCI host
    --balloon-target-pages <N>
                            balloon target in pages, 1 to the guest's page count; needs --balloon
    --shutdown              offer the shutdown integration channel
    --shutdown-after <N>    send the shutdown request N seconds after the channel opened, 1 to the
                            --timeout-secs value minus 1; implies --shutdown
    --kvp                   offer the data-exchange (KVP) integration channel
    --kvp-daemon-seconds <N>
                            the built-in KVP daemon powers the guest off after N seconds, 1 to {max_kvp};
                            default 12; needs --initrd builtin-kvp-daemon
    --probe <class-guid>[,<instance-guid>][:<name>]
                            offer a silent VMBus channel of any device class (GUIDs as 8-4-4-4-12 hex, e.g.
                            0e0b6031-5213-4934-818b-38d90ced39db for shutdown); the instance defaults to a
                            fixed pattern, the name to probeN (letters, digits, _ . -, at most {max_name} bytes).
                            Repeatable, at most {max_probes}, no duplicate instance; what the guest sent is
                            printed after the run
    --framebuffer <W>x<H>   reserve a linear framebuffer at the top of guest RAM, 32 bits per pixel, W and H from
                            {fb_min} up to {fb_max_w} and {fb_max_h}; the kernel binds it (efifb) and, with the
                            default or --console-of-record command line, gets console=tty0 in front of its first
                            console= (the serial port stays the console of record). Not added to a --cmdline
    --gpu <W>x<H>           put a virtio-gpu (2D, one scanout) on the PCI host with this preferred display size,
                            W and H from {gpu_min} up to {gpu_max_w} and {gpu_max_h}. Like every PCI device it keeps
                            guest memory below 3072 MiB
    --net-switch            put the virtio network device on an in-process Ethernet switch instead of the echo peer
                            (--net); it adds the device itself and cannot be combined with --net
    --net-peer <ipv4>       attach a peer to the switch with this address: ARP, ICMP echo and a DHCP server; needs
                            --net-switch. Without --net-dhcp it serves {pool_first_ip} .{pool_first} to .{pool_last} of the same /24
    --net-dhcp <first>:<size>|off
                            the DHCP pool as the last octet of the first address and the count (1 to 16), or no DHCP;
                            needs --net-peer
    --net-mirror <dir>      the peer also serves the files under this directory over HTTP, read-only, and answers DNS for
                            the --net-mirror-name names with its own address; a link that leaves the directory is
                            refused and the path is not printed. No traffic leaves the process. Needs --net-peer
    --net-mirror-name <name>
                            a name the peer resolves to itself, repeatable, at most {max_names}; every other name does
                            not exist. Needs --net-mirror and --net-peer
    --net-mirror-port <n>   the mirror's TCP port, 1 to 65535; default {mirror_port}. Needs --net-mirror and --net-peer
    --net-nat               give the guest outbound networking through a user-mode NAT on the switch (DHCP, DNS, ICMP to
                            the gateway, UDP, outbound TCP over ordinary host sockets; 10.0.2.0/24, gateway 10.0.2.2,
                            name server 10.0.2.3). **This reaches the network.** The host's loopback and addresses and
                            the private LAN are refused. Needs --net-switch; not with --net-peer or --net-dhcp
    --net-nat-allow-private let the NAT reach private and shared address space (the local network); the host's own
                            addresses stay refused. Needs --net-nat
    --net-nat-dns <ip[:port]>
                            forward the guest's DNS to this server (port 53 by default) instead of asking the host's
                            resolver; the destination policy does not judge it. Needs --net-nat
    --unknown-msr <fault|read-zero-write-ignore>
                            what to do with an MSR access the monitor's table does not cover: fault injects #GP
                            (default); read-zero-write-ignore reads 0 and ignores writes, which can change the
                            guest's feature detection (an experiment option; case-insensitive, '_' allowed)
    --guest-dialect <windows|linux>
                            which guest the monitor is shaped for; default linux (every byte as before). windows
                            selects the Windows-shaped offers, integration channels and responders together and
                            turns on the periodic integration engine; **unconfirmed**: no Windows guest has run
    --ic-engine             drive the integration channels with the periodic engine (heartbeats with a liveness
                            verdict, a KVP harvest, the shutdown request); implied by --guest-dialect windows. No
                            time sample is ever sent to the guest (there is no --guest-clock)
    --ic-host-shaped        run the integration engine with the behaviours decompiled from the Windows host (heartbeat
                            sequence and back-off, shutdown version gate, KVP push, strict receive, the negotiation
                            request at once and again after 60 s); needs --guest-dialect windows. Off by default.
                            **From decompile, unconfirmed**: no Windows guest has run
    --windows-disk <path>   serve this file to a Windows guest as a read-only SCSI disk (a synthetic SCSI channel);
                            needs --guest-dialect windows. The file is opened read-only, must be a regular file of a
                            whole number of 512-byte sectors, and is never written; its path is not printed
    --linux-disk <path>     serve this file to a Linux guest as a read-only SCSI disk (a synthetic SCSI channel);
                            the Linux dialect (the default). Opened as --windows-disk opens its file, never written,
                            path not printed. One Linux guest read such a disk's partition table, in a test
    --netvsc-trailing-pad <N>
                            offer a Windows-shaped synthetic network channel (no peer: no frame goes anywhere) whose
                            received frames carry N trailing zero bytes, 0 to {max_pad}; needs --guest-dialect windows
    --windows-frequency-msrs
                            offer the Windows guest the frequency registers (synthetic feature bit 11); needs
                            --guest-dialect windows. Off by default. **From decompile, unconfirmed**: no partition
                            has shown what the platform then serves
    --windows-reference-tsc
                            offer the Windows guest the reference TSC page (synthetic feature bit 9); needs
                            --guest-dialect windows. Off by default. **From decompile, unconfirmed**
    --tsc-hz <N>            with --windows-frequency-msrs, set the partition's processor clock to N Hz (100000000 to
                            10000000000) instead of the host's own value. The unit is **unconfirmed**. Needs
                            --windows-frequency-msrs
    --multiboot-kernel <path>
                            boot a Multiboot (version 1) kernel, ELF32, instead of a Linux bzImage, entered in 32-bit
                            protected mode with its modules and information structure placed by hypervkit. Opt-in and
                            **unverified**: no partition has run it, and whether the hypervisor accepts its entry
                            registers is not known. Not with --kernel or any Linux, PCI, framebuffer, VMBus-service or
                            Windows option. The file is opened read-only, at most 1 GiB; its path is not printed
    --multiboot-module <path>[=<string>]
                            a module for the kernel, repeatable, at most {max_modules}; the string (default: the file's
                            name; at most {max_mstr} bytes) is split off at the first '=', so a path with '=' is not
                            accepted. Opened read-only, at most 1 GiB each and in total; the path is not printed.
                            Needs --multiboot-kernel
    --multiboot-cmdline <text>
                            the kernel command line of the information structure (at most {max_mcmd} bytes); default
                            none. Needs --multiboot-kernel
    --multiboot-smp-tables  place an Intel MultiProcessor floating pointer and configuration table and an ACPI RSDP, RSDT,
                            XSDT and MADT in the BIOS area (0xE0000 to 0xFFFFF, reserved in the memory map) for the
                            --cpus processors, local APIC 0xFEE00000, I/O APIC 0xFEC00000, so a kernel that scans for
                            them finds its processors; off by default. A Hurd guest needs it even with one processor:
                            without an RSDP its acpi server exits and is restarted for ever. Needs --multiboot-kernel
    --legacy-irq            attach the legacy interrupt devices: the 8254 channel 0, the 8259 pair and a
                            receive-capable COM1, with the chipset (I/O APIC, HPET, CMOS RTC); off by default. Needs
                            --multiboot-kernel
    --ide-disk <path>       a read-only ATA PIO disk at the legacy primary IDE ports; the file is opened read-only, must
                            be a regular file of a whole number of 512-byte sectors, is never written, and its path is
                            not printed. Needs --legacy-irq
    --ide-write <ro|ram|file>
                            what a write to the --ide-disk does: ro (default) aborts it; ram keeps it in memory, at most
                            64 MiB of distinct sectors (further writes are aborted), discarded when the run ends; the
                            file is not written by either. file writes it to the image: THIS MODIFIES THE HOST IMAGE
                            FILE (never grown, flushed when the run ends; a failed flush is reported and exits 4). A
                            run that is killed leaves the image partly written. Needs --ide-disk
    --ide-cdrom <path>      a read-only ATAPI CD-ROM (an ISO image, say) as device 1 of the legacy primary IDE channel,
                            with or without --ide-disk; the file is opened read-only, must be a regular file of a whole
                            number of 512-byte sectors, is never written, and its path is not printed. **Unconfirmed**:
                            no real driver has run against it. Needs --multiboot-kernel and --legacy-irq
    --legacy-nic <ne2000|e1000>
                            put a network card on a legacy PCI bus: an NE2000 (RealTek RTL-8029) or an Intel e1000, with its
                            interrupt on IRQ 11. **Unverified**: no guest has run against either. With it --net-switch,
                            --net-peer and --net-dhcp are allowed beside --multiboot-kernel and connect the card (so are
                            the --net-mirror and --net-nat flags). Needs --multiboot-kernel and --legacy-irq
    --dump-guest <path>     when the run ends, write the guest's RAM, byte for byte from guest-physical 0, to this file
                            and every processor's registers as text to <path>.regs.txt, for reading a guest that went
                            quiet without booting it again. The RAM file is as large as --mem-mib. An existing file is
                            replaced; the path must not be a directory and its directory must exist
    --ide-compat <strict|legacy>
                            how many ATA commands the --ide-disk answers beyond the core set: strict (default) aborts
                            every other command; legacy also completes an older driver's probe commands (RECALIBRATE,
                            EXECUTE DEVICE DIAGNOSTIC, SEEK, READ VERIFY, FLUSH CACHE, IDLE, STANDBY, CHECK POWER MODE),
                            **from memory, unconfirmed**; the report notes it. Needs --ide-disk
    --fb-snapshot <path.ppm>
                            write the framebuffer as a PPM (P6) to this file when the run ends; needs --framebuffer
                            or --gpu; with --gpu the frame is the GPU's scanout once the guest has flushed it, else the
                            boot framebuffer (--framebuffer), else nothing;
                            the path must end in .ppm, must not be a directory and its directory must exist
    --fb-every-secs <N>     also write <path>-1.ppm, <path>-2.ppm ... every N seconds (at most {fb_periodic} of
                            them, so --timeout-secs / N must not exceed {fb_periodic}); needs --fb-snapshot
",
        version = env!("CARGO_PKG_VERSION"),
        wsl = WSL_KERNEL_CANDIDATES.join(", "),
        min_cpus = MIN_CPUS,
        max_cpus = MAX_CPUS,
        cpus = DEFAULT_CPUS,
        min_mem = MIN_MEM_MIB,
        max_mem = MAX_MEM_MIB,
        mem = DEFAULT_MEM_MIB,
        max_timeout = MAX_TIMEOUT_SECS,
        timeout = DEFAULT_TIMEOUT_SECS,
        max_kvp = MAX_KVP_DAEMON_SECONDS,
        max_probes = MAX_PROBES,
        max_name = MAX_PROBE_NAME,
        fb_min = hypervkit_monitor::fb::FB_MIN_DIMENSION,
        fb_max_w = hypervkit_monitor::fb::FB_MAX_WIDTH,
        fb_max_h = hypervkit_monitor::fb::FB_MAX_HEIGHT,
        fb_periodic = MAX_SNAPSHOT_FILES - 1,
        max_pad = MAX_NETVSC_TRAILING_PAD,
        max_names = MAX_MIRROR_NAMES,
        mirror_port = DEFAULT_MIRROR_PORT,
        max_modules = MAX_BOOT_MODULES,
        max_mstr = MAX_BOOT_MODULE_STRING,
        max_mcmd = MAX_BOOT_CMDLINE,
        gpu_min = GPU_MIN_DIMENSION,
        gpu_max_w = GPU_MAX_WIDTH,
        gpu_max_h = GPU_MAX_HEIGHT,
        pool_first_ip = "the peer's /24:",
        pool_first = DEFAULT_POOL.0,
        pool_last = DEFAULT_POOL.0 + DEFAULT_POOL.1 - 1,
    );
    options + HELP_EXIT_CODES
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// [`UsageError`] for an unknown subcommand or flag, a repeated flag, a missing or malformed value, a value out of
/// range, a missing `--kernel`, or a flag whose prerequisite or exclusive partner is wrong (`--stdin-console` without
/// `--console`, `--balloon-target-pages` without `--balloon`, `--cmdline` with `--cmdline-append` or
/// `--console-of-record`, ...).
pub fn parse<S: AsRef<str>>(args: &[S]) -> Result<Command, UsageError> {
    let mut it = args.iter().map(AsRef::as_ref);
    match it.next() {
        None => usage("no subcommand; try --help"),
        Some("--help" | "-h" | "help") => Ok(Command::Help),
        Some("info") => match it.next() {
            None => Ok(Command::Info),
            Some("--help" | "-h") => Ok(Command::Help),
            Some(other) => usage(format!("info takes no argument, got {other}")),
        },
        Some("run") => parse_run(it).map(Command::Run),
        Some(other) => usage(format!("unknown subcommand {other}; try --help")),
    }
}

fn number(flag: &str, value: &str, min: u64, max: u64) -> Result<u64, UsageError> {
    let n: u64 = value
        .parse()
        .or_else(|_| usage(format!("{flag}: {value:?} is not a number")))?;
    if (min..=max).contains(&n) {
        Ok(n)
    } else {
        usage(format!("{flag}: {n} is outside {min} to {max}"))
    }
}

#[allow(clippy::too_many_lines)] // one flat flag table and its cross-checks; splitting it would scatter them
fn parse_run<'a>(mut it: impl Iterator<Item = &'a str>) -> Result<RunOptions, UsageError> {
    let mut kernel = None;
    let mut initrd = None;
    let mut cmdline = None;
    let mut cpus = None;
    let mut mem_mib = None;
    let mut timeout_secs = None;
    let mut cmdline_append = None;
    let mut console_of_record = None;
    let mut balloon_target = None;
    let mut shutdown_after = None;
    let mut console = false;
    let mut stdin_console = false;
    let mut serial_stdin = false;
    let mut net = false;
    let mut balloon = false;
    let mut shutdown = false;
    let mut kvp = false;
    let mut follow = false;
    let mut timestamps = false;
    let mut verbose = false;
    let mut kvp_daemon_seconds = None;
    let mut framebuffer = None;
    let mut fb_snapshot = None;
    let mut fb_every = None;
    let mut gpu = None;
    let mut net_peer = None;
    let mut net_dhcp = None;
    let mut unknown_msr = None;
    let mut net_switch = false;
    let mut ic_engine = false;
    let mut ic_host_shaped = false;
    let mut guest_dialect = None;
    let mut windows_disk = None;
    let mut linux_disk = None;
    let mut netvsc_pad = None;
    let mut windows_frequency_msrs = false;
    let mut windows_reference_tsc = false;
    let mut tsc_hz = None;
    let mut mb_kernel = None;
    let mut mb_cmdline = None;
    let mut ide_disk = None;
    let mut ide_compat = None;
    let mut ide_write = None;
    let mut ide_cdrom = None;
    let mut net_mirror = None;
    let mut net_mirror_port = None;
    let mut mirror_names: Vec<&str> = Vec::new();
    let mut net_nat = false;
    let mut net_nat_allow_private = false;
    let mut net_nat_dns = None;
    let mut legacy_nic = None;
    let mut dump_guest = None;
    let mut terminal_control = None;
    let mut legacy_irq = false;
    let mut multiboot_smp_tables = false;
    let mut mb_modules: Vec<&str> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let mut probe_values: Vec<&str> = Vec::new();
    while let Some(flag) = it.next() {
        seen.push(flag);
        match flag {
            "--help" | "-h" => return usage("--help must be the only argument"),
            "--console"
            | "--stdin-console"
            | "--serial-stdin"
            | "--net"
            | "--balloon"
            | "--shutdown"
            | "--kvp"
            | "--follow"
            | "--timestamps"
            | "--verbose"
            | "--net-switch"
            | "--ic-engine"
            | "--ic-host-shaped"
            | "--legacy-irq"
            | "--multiboot-smp-tables"
            | "--windows-frequency-msrs"
            | "--windows-reference-tsc"
            | "--net-nat"
            | "--net-nat-allow-private" => {
                let slot = match flag {
                    "--console" => &mut console,
                    "--stdin-console" => &mut stdin_console,
                    "--serial-stdin" => &mut serial_stdin,
                    "--net" => &mut net,
                    "--balloon" => &mut balloon,
                    "--shutdown" => &mut shutdown,
                    "--follow" => &mut follow,
                    "--timestamps" => &mut timestamps,
                    "--verbose" => &mut verbose,
                    "--net-switch" => &mut net_switch,
                    "--ic-engine" => &mut ic_engine,
                    "--ic-host-shaped" => &mut ic_host_shaped,
                    "--legacy-irq" => &mut legacy_irq,
                    "--multiboot-smp-tables" => &mut multiboot_smp_tables,
                    "--windows-frequency-msrs" => &mut windows_frequency_msrs,
                    "--windows-reference-tsc" => &mut windows_reference_tsc,
                    "--net-nat" => &mut net_nat,
                    "--net-nat-allow-private" => &mut net_nat_allow_private,
                    _ => &mut kvp,
                };
                if *slot {
                    return usage(format!("{flag} given twice"));
                }
                *slot = true;
            }
            "--kernel"
            | "--initrd"
            | "--cmdline"
            | "--cpus"
            | "--mem-mib"
            | "--timeout-secs"
            | "--cmdline-append"
            | "--console-of-record"
            | "--balloon-target-pages"
            | "--shutdown-after"
            | "--kvp-daemon-seconds"
            | "--framebuffer"
            | "--fb-snapshot"
            | "--fb-every-secs"
            | "--gpu"
            | "--net-peer"
            | "--net-dhcp"
            | "--unknown-msr"
            | "--guest-dialect"
            | "--windows-disk"
            | "--linux-disk"
            | "--netvsc-trailing-pad"
            | "--tsc-hz"
            | "--multiboot-kernel"
            | "--multiboot-cmdline"
            | "--ide-disk"
            | "--ide-compat"
            | "--ide-write"
            | "--ide-cdrom"
            | "--net-mirror"
            | "--net-mirror-port"
            | "--net-nat-dns"
            | "--legacy-nic"
            | "--dump-guest"
            | "--terminal-control" => {
                let Some(value) = it.next() else {
                    return usage(format!("{flag} needs a value"));
                };
                let taken = match flag {
                    "--kernel" => kernel.replace(value).is_some(),
                    "--initrd" => initrd.replace(value).is_some(),
                    "--cmdline" => cmdline.replace(value).is_some(),
                    "--cpus" => cpus.replace(value).is_some(),
                    "--mem-mib" => mem_mib.replace(value).is_some(),
                    "--cmdline-append" => cmdline_append.replace(value).is_some(),
                    "--console-of-record" => console_of_record.replace(value).is_some(),
                    "--balloon-target-pages" => balloon_target.replace(value).is_some(),
                    "--shutdown-after" => shutdown_after.replace(value).is_some(),
                    "--kvp-daemon-seconds" => kvp_daemon_seconds.replace(value).is_some(),
                    "--framebuffer" => framebuffer.replace(value).is_some(),
                    "--fb-snapshot" => fb_snapshot.replace(value).is_some(),
                    "--fb-every-secs" => fb_every.replace(value).is_some(),
                    "--gpu" => gpu.replace(value).is_some(),
                    "--net-peer" => net_peer.replace(value).is_some(),
                    "--net-dhcp" => net_dhcp.replace(value).is_some(),
                    "--unknown-msr" => unknown_msr.replace(value).is_some(),
                    "--guest-dialect" => guest_dialect.replace(value).is_some(),
                    "--windows-disk" => windows_disk.replace(value).is_some(),
                    "--linux-disk" => linux_disk.replace(value).is_some(),
                    "--netvsc-trailing-pad" => netvsc_pad.replace(value).is_some(),
                    "--tsc-hz" => tsc_hz.replace(value).is_some(),
                    "--multiboot-kernel" => mb_kernel.replace(value).is_some(),
                    "--multiboot-cmdline" => mb_cmdline.replace(value).is_some(),
                    "--ide-disk" => ide_disk.replace(value).is_some(),
                    "--ide-compat" => ide_compat.replace(value).is_some(),
                    "--ide-write" => ide_write.replace(value).is_some(),
                    "--ide-cdrom" => ide_cdrom.replace(value).is_some(),
                    "--net-mirror" => net_mirror.replace(value).is_some(),
                    "--net-mirror-port" => net_mirror_port.replace(value).is_some(),
                    "--net-nat-dns" => net_nat_dns.replace(value).is_some(),
                    "--legacy-nic" => legacy_nic.replace(value).is_some(),
                    "--dump-guest" => dump_guest.replace(value).is_some(),
                    "--terminal-control" => terminal_control.replace(value).is_some(),
                    _ => timeout_secs.replace(value).is_some(),
                };
                if taken {
                    return usage(format!("{flag} given twice"));
                }
            }
            "--multiboot-module" => {
                let Some(value) = it.next() else {
                    return usage("--multiboot-module needs a value");
                };
                if mb_modules.len() == MAX_BOOT_MODULES {
                    return usage(format!(
                        "--multiboot-module given more than {MAX_BOOT_MODULES} times"
                    ));
                }
                mb_modules.push(value);
            }
            "--net-mirror-name" => {
                let Some(value) = it.next() else {
                    return usage("--net-mirror-name needs a value");
                };
                if mirror_names.len() == MAX_MIRROR_NAMES {
                    return usage(format!(
                        "--net-mirror-name given more than {MAX_MIRROR_NAMES} times"
                    ));
                }
                mirror_names.push(value);
            }
            "--probe" => {
                let Some(value) = it.next() else {
                    return usage("--probe needs a value");
                };
                if probe_values.len() == MAX_PROBES {
                    return usage(format!("--probe given more than {MAX_PROBES} times"));
                }
                probe_values.push(value);
            }
            // There is deliberately no `--guest-clock`: whether the guest is ever handed the host's real time is an owner
            // decision (W15 of docs/windows-guest-services-plan.md: no clock unless `VmConfig::guest_clock` is set, and no
            // clock step), so the flag is not added until the owner answers. It is an unknown option here.
            other => return usage(format!("unknown option {other}")),
        }
    }
    if serial_stdin {
        check_serial_stdin(
            stdin_console,
            mb_kernel.is_some() && !legacy_irq,
            matches!(
                console_of_record,
                Some("hvc0" | "hvc0-only" | "hvc0-replay")
            ),
        )?;
    }
    let terminal_control = parse_terminal_control(terminal_control, serial_stdin, timestamps)?;
    // The serial output is the other half of the terminal.
    let follow = follow || serial_stdin;
    let (multiboot, ide_disk, ide_cdrom) = parse_multiboot(
        &seen,
        &MultibootFlags {
            kernel: mb_kernel,
            cmdline: mb_cmdline,
            modules: &mb_modules,
            legacy_irq,
            ide_disk,
            ide_cdrom,
            legacy_nic: legacy_nic.is_some(),
        },
    )?;
    let legacy_nic = parse_legacy_nic(legacy_nic, multiboot.is_some(), legacy_irq)?;
    let dump_guest = match dump_guest {
        None => None,
        Some("") => return usage("--dump-guest is empty"),
        Some(path) => Some(PathBuf::from(path)),
    };
    let ide_compat = parse_ide_compat(ide_compat, ide_disk.is_some())?;
    let ide_write = parse_ide_write(ide_write, ide_disk.is_some())?;
    if multiboot_smp_tables && multiboot.is_none() {
        return usage("--multiboot-smp-tables needs --multiboot-kernel");
    }
    // With `--multiboot-kernel` there is no `--kernel` (`parse_multiboot` refused both); the placeholder is never read.
    let Some(kernel) = kernel.or(multiboot.as_ref().map(|_| "")) else {
        return usage("--kernel is required (a path, or 'wsl'), or --multiboot-kernel");
    };
    if stdin_console && !console {
        return usage("--stdin-console needs --console");
    }
    if timestamps && !follow {
        return usage("--timestamps needs --follow");
    }
    let kernel = if multiboot.is_some() {
        KernelSource::Multiboot
    } else if kernel == "wsl" {
        KernelSource::Wsl
    } else if kernel.is_empty() {
        return usage("--kernel is empty");
    } else {
        KernelSource::Path(PathBuf::from(kernel))
    };
    let initrd = match initrd {
        None => InitrdSource::None,
        Some("builtin-sleeper") => InitrdSource::BuiltinSleeper,
        Some("builtin-hvc-writer") => InitrdSource::BuiltinHvcWriter,
        Some("builtin-kvp-daemon") => InitrdSource::BuiltinKvpDaemon,
        Some("builtin-net-probe") => InitrdSource::BuiltinNetProbe,
        Some("builtin-serial-echo") => InitrdSource::BuiltinSerialEcho,
        Some("") => return usage("--initrd is empty"),
        Some(path) => InitrdSource::Path(PathBuf::from(path)),
    };
    if initrd == InitrdSource::BuiltinSerialEcho && !serial_stdin {
        return usage("--initrd builtin-serial-echo reads ttyS0 and needs --serial-stdin");
    }
    if initrd == InitrdSource::BuiltinHvcWriter && !console {
        return usage("--initrd builtin-hvc-writer writes to the console and needs --console");
    }
    let kvp_daemon_seconds = match kvp_daemon_seconds {
        None => None,
        Some(v) => {
            if initrd != InitrdSource::BuiltinKvpDaemon {
                return usage("--kvp-daemon-seconds needs --initrd builtin-kvp-daemon");
            }
            Some(
                u8::try_from(number(
                    "--kvp-daemon-seconds",
                    v,
                    1,
                    u64::from(MAX_KVP_DAEMON_SECONDS),
                )?)
                .unwrap_or(MAX_KVP_DAEMON_SECONDS),
            )
        }
    };
    let unknown_msr = match unknown_msr {
        None => UnknownMsrPolicy::default(),
        Some(v) => v.parse::<UnknownMsrPolicy>().map_err(|e| {
            UsageError(format!(
                "--unknown-msr: {e} (accepted values: fault, read-zero-write-ignore)"
            ))
        })?,
    };
    let guest_dialect = match guest_dialect {
        None => GuestDialect::Linux,
        Some(v) if v.eq_ignore_ascii_case("linux") => GuestDialect::Linux,
        Some(v) if v.eq_ignore_ascii_case("windows") => GuestDialect::Windows,
        Some(v) => {
            return usage(format!(
                "--guest-dialect: {v:?} is not a dialect (accepted values: windows, linux)"
            ));
        }
    };
    let windows = guest_dialect == GuestDialect::Windows;
    let windows_disk = match windows_disk {
        None => None,
        Some("") => return usage("--windows-disk is empty"),
        Some(_) if !windows => {
            return usage(
                "--windows-disk needs --guest-dialect windows: only the Windows-shaped storage responder serves a disk",
            );
        }
        Some(path) => Some(PathBuf::from(path)),
    };
    let linux_disk = match linux_disk {
        None => None,
        Some("") => return usage("--linux-disk is empty"),
        Some(_) if windows => {
            return usage(
                "--linux-disk needs --guest-dialect linux (the default); see --windows-disk",
            );
        }
        Some(path) => Some(PathBuf::from(path)),
    };
    let netvsc_trailing_pad = match netvsc_pad {
        None => None,
        Some(_) if !windows => {
            return usage("--netvsc-trailing-pad needs --guest-dialect windows");
        }
        Some(v) => {
            let max = MAX_NETVSC_TRAILING_PAD as u64;
            Some(
                usize::try_from(number("--netvsc-trailing-pad", v, 0, max)?)
                    .unwrap_or(MAX_NETVSC_TRAILING_PAD),
            )
        }
    };
    for (given, flag) in [
        (windows_frequency_msrs, "--windows-frequency-msrs"),
        (windows_reference_tsc, "--windows-reference-tsc"),
        (ic_host_shaped, "--ic-host-shaped"),
    ] {
        if given && !windows {
            return usage(format!("{flag} needs --guest-dialect windows"));
        }
    }
    let tsc_hz = match tsc_hz {
        None => None,
        Some(_) if !windows_frequency_msrs => {
            return usage("--tsc-hz needs --windows-frequency-msrs");
        }
        Some(v) => Some(number(
            "--tsc-hz",
            v,
            hypervkit_whv::MIN_PROCESSOR_CLOCK_HZ,
            hypervkit_whv::MAX_PROCESSOR_CLOCK_HZ,
        )?),
    };
    let mut probes: Vec<ProbeOption> = Vec::new();
    for (index, value) in probe_values.into_iter().enumerate() {
        let probe = parse_probe(value, index)?;
        if probes.iter().any(|p| p.instance == probe.instance) {
            return usage(format!(
                "--probe {value:?}: another --probe has the same instance GUID"
            ));
        }
        if probes.iter().any(|p| p.name == probe.name) {
            return usage(format!(
                "--probe {value:?}: another --probe has the same name {:?}",
                probe.name
            ));
        }
        probes.push(probe);
    }
    let kvp = kvp || initrd == InitrdSource::BuiltinKvpDaemon;
    let cpus = match cpus {
        None => DEFAULT_CPUS,
        Some(v) => u8::try_from(number(
            "--cpus",
            v,
            u64::from(MIN_CPUS),
            u64::from(MAX_CPUS),
        )?)
        .unwrap_or(DEFAULT_CPUS),
    };
    let mem_mib = mem_mib.map_or(Ok(DEFAULT_MEM_MIB), |v| {
        number("--mem-mib", v, MIN_MEM_MIB, MAX_MEM_MIB)
    })?;
    let timeout_secs = timeout_secs.map_or(Ok(DEFAULT_TIMEOUT_SECS), |v| {
        number("--timeout-secs", v, 1, MAX_TIMEOUT_SECS)
    })?;
    let console_of_record = match console_of_record {
        None => None,
        Some("hvc0") => Some(ConsoleOfRecord::Hvc0),
        Some("hvc0-only") => Some(ConsoleOfRecord::Hvc0Only),
        Some("hvc0-replay") => Some(ConsoleOfRecord::Hvc0Replay),
        Some(other) => {
            return usage(format!(
                "--console-of-record: {other:?} is not a preset (hvc0, hvc0-only or hvc0-replay)"
            ));
        }
    };
    if console_of_record.is_some() && !console {
        return usage("--console-of-record hvc0 needs --console");
    }
    if cmdline.is_some() && (cmdline_append.is_some() || console_of_record.is_some()) {
        return usage(
            "--cmdline replaces the command line and cannot be combined with --cmdline-append or --console-of-record",
        );
    }
    let explicit_cmdline = cmdline.is_some();
    let framebuffer = framebuffer.map(parse_framebuffer).transpose()?;
    let mut cmdline = match (cmdline, console_of_record) {
        (Some(""), _) => return usage("--cmdline is empty"),
        (Some(c), _) => c.to_owned(),
        (None, Some(ConsoleOfRecord::Hvc0)) => CMDLINE_HVC0_RECORD.to_owned(),
        (None, Some(ConsoleOfRecord::Hvc0Only | ConsoleOfRecord::Hvc0Replay)) => {
            CMDLINE_HVC0_ONLY.to_owned()
        }
        (None, None) => DEFAULT_CMDLINE.to_owned(),
    };
    if framebuffer.is_some() && !explicit_cmdline {
        cmdline = with_framebuffer_console(&cmdline);
    }
    if let Some(extra) = cmdline_append {
        if extra.trim().is_empty() {
            return usage("--cmdline-append is empty");
        }
        cmdline.push(' ');
        cmdline.push_str(extra);
    }
    let balloon_target_pages = match balloon_target {
        None => None,
        Some(v) => {
            if !balloon {
                return usage("--balloon-target-pages needs --balloon");
            }
            // One page is 4 KiB: 256 pages per MiB.
            let n = number("--balloon-target-pages", v, 1, mem_mib * 256)?;
            Some(u32::try_from(n).or_else(|_| usage("--balloon-target-pages: too large"))?)
        }
    };
    let shutdown_after_secs = match shutdown_after {
        None => None,
        Some(v) => {
            if timeout_secs < 2 {
                return usage("--shutdown-after needs --timeout-secs of at least 2");
            }
            Some(number("--shutdown-after", v, 1, timeout_secs - 1)?)
        }
    };
    if let Some(seconds) = kvp_daemon_seconds {
        if u64::from(seconds) + KVP_DAEMON_MARGIN_SECS > timeout_secs {
            return usage(format!(
                "--kvp-daemon-seconds {seconds} plus {KVP_DAEMON_MARGIN_SECS} s for the guest to boot is more than --timeout-secs {timeout_secs}: the run would end before the daemon does"
            ));
        }
    }
    let gpu = gpu.map(parse_gpu).transpose()?;
    if net_switch && net {
        return usage(
            "--net-switch and --net are alternatives: --net is the echo peer, --net-switch the in-process switch (it adds the virtio network device itself)",
        );
    }
    let net_nat = parse_net_nat(&NatFlags {
        on: net_nat,
        allow_private: net_nat_allow_private,
        dns: net_nat_dns,
        net_switch,
        peer: net_peer.is_some(),
        dhcp: net_dhcp.is_some(),
    })?;
    let peer_ip = net_peer.map(|v| parse_ipv4("--net-peer", v)).transpose()?;
    if peer_ip.is_some() && !net_switch {
        return usage("--net-peer needs --net-switch");
    }
    if net_dhcp.is_some() && peer_ip.is_none() {
        return usage("--net-dhcp needs --net-peer");
    }
    let net_peer = match peer_ip {
        None => None,
        Some(ip) => {
            let dhcp = match net_dhcp {
                Some(v) => parse_dhcp(v)?,
                None => Some(DEFAULT_POOL),
            };
            if let Some((first, size)) = dhcp {
                if (first..first + size).contains(&ip[3]) {
                    return usage(format!(
                        "--net-peer {}.{}.{}.{} is inside the DHCP pool .{first} to .{}: give --net-dhcp another pool, or off",
                        ip[0],
                        ip[1],
                        ip[2],
                        ip[3],
                        first + size - 1
                    ));
                }
            }
            Some(PeerOption { ip, dhcp })
        }
    };
    let net_mirror = parse_net_mirror(
        net_mirror,
        &mirror_names,
        net_mirror_port,
        net_peer.is_some(),
    )?;
    let fb_snapshot = match fb_snapshot {
        None => None,
        Some(_) if framebuffer.is_none() && gpu.is_none() => {
            return usage("--fb-snapshot needs --framebuffer or --gpu");
        }
        Some("") => return usage("--fb-snapshot is empty"),
        Some(path) => Some(PathBuf::from(path)),
    };
    let fb_every_secs = match fb_every {
        None => None,
        Some(_) if fb_snapshot.is_none() => return usage("--fb-every-secs needs --fb-snapshot"),
        Some(v) => {
            let n = number("--fb-every-secs", v, 1, timeout_secs)?;
            let periodic = timeout_secs / n;
            if periodic >= u64::from(MAX_SNAPSHOT_FILES) {
                return usage(format!(
                    "--fb-every-secs {n} with --timeout-secs {timeout_secs} would write {periodic} periodic snapshots; at most {} (use at least {} seconds)",
                    MAX_SNAPSHOT_FILES - 1,
                    timeout_secs.div_ceil(u64::from(MAX_SNAPSHOT_FILES) - 1)
                ));
            }
            Some(n)
        }
    };
    let shutdown_wanted = shutdown || shutdown_after_secs.is_some();
    for probe in &probes {
        let builtin = [
            Some(("heartbeat", HEARTBEAT_INSTANCE)),
            Some(("time sync", TIMESYNC_INSTANCE)),
            shutdown_wanted.then_some(("shutdown", SHUTDOWN_INSTANCE)),
            kvp.then_some(("KVP", KVP_INSTANCE)),
            windows_disk
                .is_some()
                .then_some(("Windows disk", WINDOWS_DISK_INSTANCE)),
            linux_disk
                .is_some()
                .then_some(("Linux disk", LINUX_DISK_INSTANCE)),
            netvsc_trailing_pad
                .is_some()
                .then_some(("Windows network", WINDOWS_NETVSC_INSTANCE)),
        ];
        if let Some((name, _)) = builtin
            .into_iter()
            .flatten()
            .find(|(_, instance)| *instance == probe.instance)
        {
            return usage(format!(
                "--probe {:?}: its instance GUID is the {name} service's, which this run offers",
                probe.name
            ));
        }
    }
    let options = RunOptions {
        kernel,
        initrd,
        cmdline: if multiboot.is_some() {
            String::new()
        } else {
            cmdline
        },
        cpus,
        mem_mib,
        console,
        timeout_secs,
        stdin_console,
        serial_stdin,
        terminal_control,
        net,
        balloon,
        balloon_target_pages,
        shutdown: shutdown_wanted,
        shutdown_after_secs,
        kvp,
        kvp_daemon_seconds,
        probes,
        follow,
        timestamps,
        verbose,
        console_of_record,
        framebuffer,
        fb_snapshot,
        fb_every_secs,
        gpu,
        net_switch,
        net_peer,
        unknown_msr,
        guest_dialect,
        ic_engine,
        ic_host_shaped,
        windows_disk,
        linux_disk,
        netvsc_trailing_pad,
        windows_frequency_msrs,
        windows_reference_tsc,
        tsc_hz,
        multiboot,
        legacy_irq,
        multiboot_smp_tables,
        ide_disk,
        ide_compat,
        ide_write,
        ide_cdrom,
        net_mirror,
        net_nat,
        legacy_nic,
        dump_guest,
    };
    let limit = ram_limit_mib(&options);
    if options.mem_mib > limit {
        return usage(format!(
            "--mem-mib {}: guest memory may not reach the device windows at {limit} MiB (a PCI device, such as --console, --net, --net-switch, --balloon or --gpu, puts its registers there); use {limit} or less",
            options.mem_mib
        ));
    }
    Ok(options)
}

/// What `--serial-stdin` needs: a COM1 that receives, and standard input to itself. A Linux guest gets one for the flag
/// alone; a Multiboot guest's is the legacy one of `--legacy-irq`.
fn check_serial_stdin(
    stdin_console: bool,
    multiboot_without_legacy_irq: bool,
    ttys0_removed: bool,
) -> Result<(), UsageError> {
    if stdin_console {
        return usage("--serial-stdin and --stdin-console both read standard input; give one");
    }
    if multiboot_without_legacy_irq {
        return usage("--serial-stdin with --multiboot-kernel needs --legacy-irq");
    }
    if ttys0_removed {
        return usage(
            "--serial-stdin types into ttyS0, which --console-of-record hvc0 removes; use --stdin-console there",
        );
    }
    Ok(())
}

/// The `--terminal-control` value: `auto` (the default), `on` or `off`, and only with `--serial-stdin`. `on` is refused with
/// `--timestamps`, whose prefixes would land in the middle of a screen.
fn parse_terminal_control(
    value: Option<&str>,
    serial_stdin: bool,
    timestamps: bool,
) -> Result<TerminalControl, UsageError> {
    let Some(value) = value else {
        return Ok(TerminalControl::Auto);
    };
    if !serial_stdin {
        return usage("--terminal-control needs --serial-stdin");
    }
    match value {
        "auto" => Ok(TerminalControl::Auto),
        "on" if timestamps => usage("--terminal-control on cannot be combined with --timestamps"),
        "on" => Ok(TerminalControl::On),
        "off" => Ok(TerminalControl::Off),
        other => usage(format!(
            "--terminal-control: {other:?} is not auto, on or off"
        )),
    }
}

/// Whether this run's serial stream keeps its terminal controls. `vt_console` is whether standard output is a console that
/// has been put in VT processing.
#[must_use]
pub fn terminal_control_applies(options: &RunOptions, vt_console: bool) -> bool {
    options.serial_stdin
        && match options.terminal_control {
            TerminalControl::Auto => vt_console && !options.timestamps,
            TerminalControl::On => true,
            TerminalControl::Off => false,
        }
}

/// The `--legacy-nic` value: `ne2000` or `e1000`, and only with a Multiboot kernel and `--legacy-irq`.
fn parse_legacy_nic(
    value: Option<&str>,
    multiboot: bool,
    legacy_irq: bool,
) -> Result<Option<LegacyNicKind>, UsageError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if !multiboot {
        return usage("--legacy-nic needs --multiboot-kernel and --legacy-irq");
    }
    if !legacy_irq {
        return usage("--legacy-nic needs --legacy-irq (its interrupt goes through the 8259)");
    }
    match value {
        "ne2000" => Ok(Some(LegacyNicKind::Ne2000)),
        "e1000" => Ok(Some(LegacyNicKind::E1000)),
        other => usage(format!(
            "--legacy-nic: {other:?} is not a card (accepted values: ne2000, e1000)"
        )),
    }
}

/// The `--net-nat` family as the parser collected it.
#[allow(clippy::struct_excessive_bools)] // which flags were seen
struct NatFlags<'a> {
    on: bool,
    allow_private: bool,
    dns: Option<&'a str>,
    net_switch: bool,
    peer: bool,
    dhcp: bool,
}

/// The NAT options: they need `--net-nat`, which needs the switch and excludes the peer and its DHCP server.
fn parse_net_nat(flags: &NatFlags<'_>) -> Result<Option<NatOption>, UsageError> {
    if !flags.on {
        if flags.allow_private {
            return usage("--net-nat-allow-private needs --net-nat");
        }
        if flags.dns.is_some() {
            return usage("--net-nat-dns needs --net-nat");
        }
        return Ok(None);
    }
    if !flags.net_switch {
        return usage("--net-nat needs --net-switch");
    }
    for (given, flag) in [(flags.peer, "--net-peer"), (flags.dhcp, "--net-dhcp")] {
        if given {
            return usage(format!(
                "--net-nat cannot be combined with {flag}: the NAT and the peer would both serve DHCP and ARP"
            ));
        }
    }
    Ok(Some(NatOption {
        allow_private: flags.allow_private,
        dns: flags.dns.map(parse_nat_dns).transpose()?,
    }))
}

/// The `--net-nat-dns` value, `<ip>[:<port>]`.
fn parse_nat_dns(value: &str) -> Result<SocketAddrV4, UsageError> {
    let parsed = value.parse::<SocketAddrV4>().ok().or_else(|| {
        value
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| SocketAddrV4::new(ip, 53))
    });
    match parsed {
        Some(a)
            if a.port() != 0
                && !a.ip().is_unspecified()
                && !a.ip().is_multicast()
                && !a.ip().is_broadcast() =>
        {
            Ok(a)
        }
        _ => usage(format!(
            "--net-nat-dns: {value:?} is not <ipv4> or <ipv4>:<port> of a server"
        )),
    }
}

/// The `--net-mirror` family: all need `--net-peer`, and the name and port need `--net-mirror`.
fn parse_net_mirror(
    dir: Option<&str>,
    names: &[&str],
    port: Option<&str>,
    has_peer: bool,
) -> Result<Option<MirrorOption>, UsageError> {
    let given = [
        (dir.is_some(), "--net-mirror"),
        (!names.is_empty(), "--net-mirror-name"),
        (port.is_some(), "--net-mirror-port"),
    ];
    let Some((_, first)) = given.into_iter().find(|(given, _)| *given) else {
        return Ok(None);
    };
    if !has_peer {
        return usage(format!("{first} needs --net-peer"));
    }
    let Some(dir) = dir else {
        return usage(format!("{first} needs --net-mirror"));
    };
    if dir.is_empty() {
        return usage("--net-mirror is empty");
    }
    let port = match port {
        None => DEFAULT_MIRROR_PORT,
        Some(v) => u16::try_from(number("--net-mirror-port", v, 1, u64::from(u16::MAX))?)
            .unwrap_or(DEFAULT_MIRROR_PORT),
    };
    Ok(Some(MirrorOption {
        dir: PathBuf::from(dir),
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        port,
    }))
}

/// The `--ide-compat` value: `strict` (the default) or `legacy`, and only with `--ide-disk`.
fn parse_ide_compat(value: Option<&str>, has_disk: bool) -> Result<AtaCompat, UsageError> {
    let Some(value) = value else {
        return Ok(AtaCompat::Strict);
    };
    if !has_disk {
        return usage("--ide-compat needs --ide-disk");
    }
    if value.eq_ignore_ascii_case("strict") {
        Ok(AtaCompat::Strict)
    } else if value.eq_ignore_ascii_case("legacy") {
        Ok(AtaCompat::Legacy)
    } else {
        usage(format!(
            "--ide-compat: {value:?} is not a level (accepted values: strict, legacy)"
        ))
    }
}

/// The `--ide-write` value: `ro` (the default), `ram` or `file`, and only with `--ide-disk`.
fn parse_ide_write(value: Option<&str>, has_disk: bool) -> Result<IdeWrite, UsageError> {
    let Some(value) = value else {
        return Ok(IdeWrite::ReadOnly);
    };
    if !has_disk {
        return usage("--ide-write needs --ide-disk");
    }
    if value.eq_ignore_ascii_case("ro") {
        Ok(IdeWrite::ReadOnly)
    } else if value.eq_ignore_ascii_case("ram") {
        Ok(IdeWrite::Ram)
    } else if value.eq_ignore_ascii_case("file") {
        Ok(IdeWrite::File)
    } else {
        usage(format!(
            "--ide-write: {value:?} is not a policy (accepted values: ro, ram, file)"
        ))
    }
}

/// The options of the Multiboot boot mode, as the parser collected them.
struct MultibootFlags<'a> {
    kernel: Option<&'a str>,
    cmdline: Option<&'a str>,
    modules: &'a [&'a str],
    legacy_irq: bool,
    ide_disk: Option<&'a str>,
    ide_cdrom: Option<&'a str>,
    /// `--legacy-nic` was given: the switch flags are then allowed.
    legacy_nic: bool,
}

/// The flags a Multiboot guest has no use for: Linux boot inputs, PCI devices (it is given no ACPI tables), the Linux
/// framebuffer, the `VMBus` services and probes, and the Windows profile. Each is refused with `--multiboot-kernel`.
const REFUSED_WITH_MULTIBOOT: &[&str] = &[
    "--kernel",
    "--initrd",
    "--cmdline",
    "--cmdline-append",
    "--console-of-record",
    "--console",
    "--stdin-console",
    "--net",
    "--net-switch",
    "--net-peer",
    "--net-dhcp",
    "--balloon",
    "--balloon-target-pages",
    "--gpu",
    "--framebuffer",
    "--fb-snapshot",
    "--fb-every-secs",
    "--shutdown",
    "--shutdown-after",
    "--kvp",
    "--kvp-daemon-seconds",
    "--probe",
    "--guest-dialect",
    "--ic-engine",
    "--ic-host-shaped",
    "--windows-disk",
    "--linux-disk",
    "--netvsc-trailing-pad",
    "--windows-frequency-msrs",
    "--windows-reference-tsc",
    "--tsc-hz",
];

/// Parses one `--multiboot-module` value, `<path>[=<string>]`, split at the first `=`. Errors name the module by its number
/// (from 1), never by its path.
///
/// The rule, exactly: the value is cut at the **first** `=` of the whole text. What is before it is the path, what is after it
/// (further `=` included, so `a=b=c` is the path `a` and the string `b=c`) is the string. There is no escape, so a path that
/// itself contains `=` cannot be named: `dir=x\\mod.bin` is read as the path `dir` with the string `x\\mod.bin`, which is
/// then a different file (or none), never the intended one. A value with no `=` is all path, and the string is the file's name.
///
/// # Errors
///
/// [`UsageError`] for an empty path, an empty or overlong string, or no string and no file name to take it from.
pub fn parse_multiboot_module(value: &str, index: usize) -> Result<MultibootModule, UsageError> {
    let n = index + 1;
    let (path, string) = match value.split_once('=') {
        Some((p, s)) => (p, Some(s)),
        None => (value, None),
    };
    if path.is_empty() {
        return usage(format!("--multiboot-module #{n}: the path is empty"));
    }
    let path = PathBuf::from(path);
    let string = match string {
        Some("") => {
            return usage(format!(
                "--multiboot-module #{n}: the string after '=' is empty"
            ));
        }
        Some(s) => s.to_owned(),
        None => match path.file_name().and_then(|f| f.to_str()) {
            Some(name) => name.to_owned(),
            None => {
                return usage(format!(
                    "--multiboot-module #{n}: the path has no file name to use as the string; give one after '='"
                ));
            }
        },
    };
    if string.len() > MAX_BOOT_MODULE_STRING {
        return usage(format!(
            "--multiboot-module #{n}: the string is longer than {MAX_BOOT_MODULE_STRING} bytes"
        ));
    }
    Ok(MultibootModule { path, string })
}

/// The Multiboot options, the IDE disk path and the CD-ROM image path.
type MultibootParsed = (Option<MultibootOptions>, Option<PathBuf>, Option<PathBuf>);

/// The Multiboot options and the IDE paths from the flags; refuses a combination with a Linux, PCI, framebuffer,
/// `VMBus` or Windows option and a flag whose prerequisite is missing.
fn parse_multiboot(
    seen: &[&str],
    flags: &MultibootFlags<'_>,
) -> Result<MultibootParsed, UsageError> {
    let Some(kernel) = flags.kernel else {
        if !flags.modules.is_empty() {
            return usage("--multiboot-module needs --multiboot-kernel");
        }
        if flags.cmdline.is_some() {
            return usage("--multiboot-cmdline needs --multiboot-kernel");
        }
        if flags.legacy_irq {
            return usage("--legacy-irq needs --multiboot-kernel");
        }
        if flags.ide_disk.is_some() {
            return usage("--ide-disk needs --multiboot-kernel and --legacy-irq");
        }
        if flags.ide_cdrom.is_some() {
            return usage("--ide-cdrom needs --multiboot-kernel and --legacy-irq");
        }
        return Ok((None, None, None));
    };
    if kernel.is_empty() {
        return usage("--multiboot-kernel is empty");
    }
    // A legacy card is what the switch flags connect, so they are not Linux/PCI options then.
    let switch_flags = ["--net-switch", "--net-peer", "--net-dhcp"];
    if let Some(flag) = REFUSED_WITH_MULTIBOOT
        .iter()
        .find(|f| seen.contains(*f) && !(flags.legacy_nic && switch_flags.contains(*f)))
    {
        return usage(format!(
            "{flag} cannot be combined with --multiboot-kernel: it is a Linux, PCI, framebuffer, VMBus or Windows option, and a Multiboot guest is given none of those"
        ));
    }
    let ide_disk = match flags.ide_disk {
        None => None,
        Some(_) if !flags.legacy_irq => {
            return usage("--ide-disk needs --legacy-irq (its interrupt goes through the 8259)");
        }
        Some("") => return usage("--ide-disk is empty"),
        Some(path) => Some(PathBuf::from(path)),
    };
    let ide_cdrom = match flags.ide_cdrom {
        None => None,
        Some(_) if !flags.legacy_irq => {
            return usage("--ide-cdrom needs --legacy-irq (its interrupt goes through the 8259)");
        }
        Some("") => return usage("--ide-cdrom is empty"),
        Some(path) => Some(PathBuf::from(path)),
    };
    let cmdline = match flags.cmdline {
        None => String::new(),
        Some("") => return usage("--multiboot-cmdline is empty"),
        Some(c) if c.len() > MAX_BOOT_CMDLINE => {
            return usage(format!(
                "--multiboot-cmdline is longer than {MAX_BOOT_CMDLINE} bytes"
            ));
        }
        Some(c) => c.to_owned(),
    };
    let modules = flags
        .modules
        .iter()
        .enumerate()
        .map(|(i, v)| parse_multiboot_module(v, i))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        Some(MultibootOptions {
            kernel: PathBuf::from(kernel),
            modules,
            cmdline,
        }),
        ide_disk,
        ide_cdrom,
    ))
}

/// Resolves the kernel to a path that `exists` says is there.
///
/// # Errors
///
/// [`UsageError`] if the file is missing, or for `wsl` if no candidate exists.
pub fn resolve_kernel(
    source: &KernelSource,
    exists: impl Fn(&Path) -> bool,
) -> Result<PathBuf, UsageError> {
    match source {
        KernelSource::Path(path) if exists(path) => Ok(path.clone()),
        KernelSource::Path(path) => usage(format!("kernel {} does not exist", path.display())),
        KernelSource::Multiboot => {
            usage("the Multiboot kernel is opened by --multiboot-kernel, not resolved")
        }
        KernelSource::Wsl => WSL_KERNEL_CANDIDATES
            .iter()
            .map(Path::new)
            .find(|p| exists(p))
            .map(Path::to_path_buf)
            .map_or_else(
                || {
                    usage(format!(
                        "no WSL kernel found at {}",
                        WSL_KERNEL_CANDIDATES.join(", ")
                    ))
                },
                Ok,
            ),
    }
}

/// Checks that a file initrd, if any, `exists`.
///
/// # Errors
///
/// [`UsageError`] naming the missing file.
pub fn check_initrd(
    source: &InitrdSource,
    exists: impl Fn(&Path) -> bool,
) -> Result<(), UsageError> {
    match source {
        InitrdSource::Path(path) if !exists(path) => {
            usage(format!("initrd {} does not exist", path.display()))
        }
        _ => Ok(()),
    }
}

/// The process exit code for how a run ended.
#[must_use]
pub fn exit_code(ending: &hypervkit_monitor::Ending) -> u8 {
    use hypervkit_monitor::Ending;
    match ending {
        Ending::Deadline
        | Ending::Halt { .. }
        | Ending::GuestPoweredOff
        | Ending::GuestReset
        | Ending::HostStopped => EXIT_OK,
        Ending::Failed(_) | Ending::Unhandled(_) => EXIT_UNHANDLED,
    }
}

/// Guest memory in bytes.
#[must_use]
pub const fn mem_bytes(options: &RunOptions) -> u64 {
    options.mem_mib * 1024 * 1024
}

/// What the program prints after a run without `--follow`: the console output (when there is one), then the `--- serial ---`
/// line and the serial text. Both streams are guest output and untrusted, so each goes through the same filter as the
/// `--follow` stream ([`hypervkit_monitor::follow::sanitise`]): no escape, OSC or other control byte reaches the person's terminal.
#[must_use]
pub fn stream_output(console: Option<&[u8]>, serial: &[u8]) -> Vec<u8> {
    use hypervkit_monitor::follow::sanitise;
    let mut out = Vec::new();
    if let Some(console) = console {
        out.extend_from_slice(&sanitise(console));
    }
    out.extend_from_slice(b"--- serial ---\n");
    out.extend_from_slice(&sanitise(serial));
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests;
