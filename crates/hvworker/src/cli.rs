//! Argument parsing and validation for the `hvworker` program. Everything here is pure: no file is opened and no
//! partition is made, so it is all unit-tested.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |---|---|
//! | 0 | success: the guest ran until the deadline, halted or powered off, or `info` / `--help` printed |
//! | 2 | usage error: bad or missing argument, unreadable file |
//! | 3 | boot error: the partition could not be built or started |
//! | 4 | the run ended in a failed run call or an exit the monitor does not handle |

use std::path::{Path, PathBuf};

use crate::netsim::{DEFAULT_POOL, PeerOption};
use hvworker_vm::fb::{FbConfig, MAX_SNAPSHOT_FILES};
use hvworker_vm::pci_host::{
    GPU_MAX_HEIGHT, GPU_MAX_WIDTH, GPU_MIN_DIMENSION, GpuConfig, PciExtras,
};
use hvworker_vm::vm::{HEARTBEAT_INSTANCE, KVP_INSTANCE, SHUTDOWN_INSTANCE, TIMESYNC_INSTANCE};
use hvworker_vm::vm::{VmConfig, ram_limit};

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
/// The kernel command line of `hvworker-vm/tests/linux.rs`.
pub const DEFAULT_CMDLINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
/// Where `--kernel wsl` looks, in order.
pub const WSL_KERNEL_CANDIDATES: &[&str] = &[r"C:\Program Files\WSL\tools\kernel"];
/// The `--console-of-record hvc0` command line: the recipe of `docs/irq-clash-notes.md` section 7 (the virtio console
/// is `/dev/console`, the 8250 ports are off, and the bootconsole stays so that early messages are kept).
pub const CMDLINE_HVC0_RECORD: &str = "earlycon=uart8250,io,0x3f8,115200 keep_bootcon console=ttyS0 console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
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
pub const HVC_WRITER_MESSAGE: &[u8] = b"hello from hvworker\n";

/// Where the kernel comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelSource {
    /// A file.
    Path(PathBuf),
    /// The first existing of [`WSL_KERNEL_CANDIDATES`].
    Wsl,
}

/// Where the initial ramdisk comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitrdSource {
    /// None: an empty initrd.
    None,
    /// `hvworker_vm::initrd::sleeper_initrd()`.
    BuiltinSleeper,
    /// `hvworker_vm::initrd::hvc_writer_initrd(`[`HVC_WRITER_MESSAGE`]`)`.
    BuiltinHvcWriter,
    /// `hvworker_vm::initrd::kvp_daemon_initrd_for(`[`RunOptions::kvp_daemon_seconds`]`)`; implies `--kvp`.
    BuiltinKvpDaemon,
    /// `hvworker_vm::initrd_net::net_probe_initrd()`: ARP, DHCP and ICMP echo against the `--net-peer`.
    BuiltinNetProbe,
    /// A file.
    Path(PathBuf),
}

/// One `--probe`: a `VMBus` channel that offers any device class and says nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOption {
    /// Class GUID bytes, mixed-endian (as `hvworker_vmbus::message::Offer` holds them).
    pub class: [u8; 16],
    /// Instance GUID bytes, mixed-endian.
    pub instance: [u8; 16],
    /// The name for the log.
    pub name: String,
}

/// A named kernel command-line preset for `--console-of-record`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleOfRecord {
    /// The virtio console (`/dev/hvc0`) is the console of record: [`CMDLINE_HVC0_RECORD`].
    Hvc0,
}

/// The options of `hvworker run`.
#[derive(Clone, Debug, PartialEq, Eq)]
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
pub const MAX_DHCP_POOL: u64 = hvworker_netpeer::MAX_LEASES as u64;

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
/// `--net-switch`, `--balloon`, `--balloon-target-pages`, `--gpu`) and the boot framebuffer. `main` fills in the rest (the
/// switch's backend and pump, the integration channels, probes, `--follow`) on top of this, and [`ram_limit_mib`] sizes
/// memory from it, so the program, the memory check and the tests read the devices from one place.
#[must_use]
pub fn device_config(options: &RunOptions) -> VmConfig {
    VmConfig {
        console: options.console,
        net: options.net || options.net_switch,
        balloon: options.balloon,
        balloon_target_pages: options.balloon_target_pages,
        extras: PciExtras {
            gpu: options.gpu,
            ..PciExtras::default()
        },
        framebuffer: options.framebuffer,
        ..VmConfig::default()
    }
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

/// The text of `hvworker --help`.
#[must_use]
pub fn help_text() -> String {
    format!(
        "hvworker {version}: a user-mode virtual machine monitor on the Windows Hypervisor Platform

USAGE:
    hvworker run --kernel <path|wsl> [OPTIONS]
    hvworker info
    hvworker --help

RUN OPTIONS:
    --kernel <path|wsl>     bzImage to boot (required); 'wsl' uses the first existing of:
                            {wsl}
    --initrd <path|builtin-sleeper|builtin-hvc-writer|builtin-kvp-daemon|builtin-net-probe>
                            initial ramdisk; default none; builtin-hvc-writer needs --console;
                            builtin-kvp-daemon registers with the guest's hv_kvp driver, logs to /dev/kmsg,
                            never answers a request, and implies --kvp; builtin-net-probe: ARP, DHCP, ICMP on eth0 (--net-peer)
    --cmdline <str>         kernel command line; default is the one of hvworker-vm/tests/linux.rs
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
    --timeout-secs <N>      stop the guest after N seconds, 1 to {max_timeout}; default {timeout}
    --cmdline-append <str>  text appended (after a space) to the default command line or to the
                            --console-of-record preset; not with --cmdline
    --console-of-record hvc0
                            use the preset command line that makes the virtio console the console of record
                            (docs/irq-clash-notes.md section 7); needs --console; not with --cmdline;
                            --cmdline-append adds to it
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
    --fb-snapshot <path.ppm>
                            write the framebuffer as a PPM (P6) to this file when the run ends; needs --framebuffer
                            or --gpu; with --gpu the frame is the GPU's scanout once the guest has flushed it, else the
                            boot framebuffer (--framebuffer), else nothing;
                            the path must end in .ppm, must not be a directory and its directory must exist
    --fb-every-secs <N>     also write <path>-1.ppm, <path>-2.ppm ... every N seconds (at most {fb_periodic} of
                            them, so --timeout-secs / N must not exceed {fb_periodic}); needs --fb-snapshot

EXIT CODES:
    0  ok (deadline reached, guest halted or guest powered off; info and --help)
    2  usage error
    3  boot error (partition could not be built or started)
    4  run ended with a failed call or an exit the monitor does not handle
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
        fb_min = hvworker_vm::fb::FB_MIN_DIMENSION,
        fb_max_w = hvworker_vm::fb::FB_MAX_WIDTH,
        fb_max_h = hvworker_vm::fb::FB_MAX_HEIGHT,
        fb_periodic = MAX_SNAPSHOT_FILES - 1,
        gpu_min = GPU_MIN_DIMENSION,
        gpu_max_w = GPU_MAX_WIDTH,
        gpu_max_h = GPU_MAX_HEIGHT,
        pool_first_ip = "the peer's /24:",
        pool_first = DEFAULT_POOL.0,
        pool_last = DEFAULT_POOL.0 + DEFAULT_POOL.1 - 1,
    )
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
    let mut net_switch = false;
    let mut probe_values: Vec<&str> = Vec::new();
    while let Some(flag) = it.next() {
        match flag {
            "--help" | "-h" => return usage("--help must be the only argument"),
            "--console" | "--stdin-console" | "--net" | "--balloon" | "--shutdown" | "--kvp"
            | "--follow" | "--timestamps" | "--verbose" | "--net-switch" => {
                let slot = match flag {
                    "--console" => &mut console,
                    "--stdin-console" => &mut stdin_console,
                    "--net" => &mut net,
                    "--balloon" => &mut balloon,
                    "--shutdown" => &mut shutdown,
                    "--follow" => &mut follow,
                    "--timestamps" => &mut timestamps,
                    "--verbose" => &mut verbose,
                    "--net-switch" => &mut net_switch,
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
            | "--net-dhcp" => {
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
                    _ => timeout_secs.replace(value).is_some(),
                };
                if taken {
                    return usage(format!("{flag} given twice"));
                }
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
            other => return usage(format!("unknown option {other}")),
        }
    }
    let Some(kernel) = kernel else {
        return usage("--kernel is required (a path, or 'wsl')");
    };
    if stdin_console && !console {
        return usage("--stdin-console needs --console");
    }
    if timestamps && !follow {
        return usage("--timestamps needs --follow");
    }
    let kernel = if kernel == "wsl" {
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
        Some("") => return usage("--initrd is empty"),
        Some(path) => InitrdSource::Path(PathBuf::from(path)),
    };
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
        Some(other) => {
            return usage(format!(
                "--console-of-record: {other:?} is not a preset (only hvc0)"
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
        cmdline,
        cpus,
        mem_mib,
        console,
        timeout_secs,
        stdin_console,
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
pub fn exit_code(ending: &hvworker_vm::Ending) -> u8 {
    use hvworker_vm::Ending;
    match ending {
        Ending::Deadline | Ending::Halt { .. } | Ending::GuestPoweredOff => EXIT_OK,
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
/// `--follow` stream ([`hvworker_vm::follow::sanitise`]): no escape, OSC or other control byte reaches the person's terminal.
#[must_use]
pub fn stream_output(console: Option<&[u8]>, serial: &[u8]) -> Vec<u8> {
    use hvworker_vm::follow::sanitise;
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
mod tests {
    use super::*;

    #[test]
    fn the_printed_streams_carry_no_escape_osc_or_other_terminal_control() {
        // An OSC 52 clipboard write, a CSI colour, a title set, a C1 CSI, a bell and DEL, in both streams.
        let osc52 = b"\x1b]52;c;aGVsbG8=\x07 ok\n";
        let csi = b"\x1b[31mred\x1b[0m \x9b2J \x7f\x00 end";
        let out = stream_output(Some(osc52), csi);
        for b in &out {
            assert!(
                matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e),
                "byte {b:#x} reached the terminal: {out:?}"
            );
        }
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(".]52;c;aGVsbG8=. ok\n--- serial ---\n"),
            "{text}"
        );
        assert!(text.contains(".[31mred.[0m"), "{text}");
        assert!(text.ends_with(" end\n"), "{text}");
    }

    #[test]
    fn without_a_console_only_the_serial_stream_is_printed() {
        assert_eq!(
            stream_output(None, b"login: "),
            b"--- serial ---\nlogin: \n"
        );
    }

    fn run(args: &[&str]) -> Result<RunOptions, UsageError> {
        let mut all = vec!["run"];
        all.extend_from_slice(args);
        match parse(&all)? {
            Command::Run(o) => Ok(o),
            other => panic!("not a run: {other:?}"),
        }
    }

    fn err(args: &[&str]) -> String {
        run(args).expect_err("should be refused").0
    }

    #[test]
    fn defaults() {
        let o = run(&["--kernel", "k"]).unwrap();
        assert_eq!(o.kernel, KernelSource::Path("k".into()));
        assert_eq!(o.initrd, InitrdSource::None);
        assert_eq!(o.cmdline, DEFAULT_CMDLINE);
        assert_eq!((o.cpus, o.mem_mib, o.timeout_secs), (1, 256, 60));
        assert!(!o.console && !o.stdin_console);
        assert_eq!(mem_bytes(&o), 256 << 20);
    }

    #[test]
    fn everything_given() {
        let o = run(&[
            "--kernel",
            "wsl",
            "--initrd",
            "builtin-sleeper",
            "--cmdline",
            "a b",
            "--cpus",
            "8",
            "--mem-mib",
            "512",
            "--console",
            "--stdin-console",
            "--timeout-secs",
            "5",
        ])
        .unwrap();
        assert_eq!(o.kernel, KernelSource::Wsl);
        assert_eq!(o.initrd, InitrdSource::BuiltinSleeper);
        assert_eq!(o.cmdline, "a b");
        assert_eq!((o.cpus, o.mem_mib, o.timeout_secs), (8, 512, 5));
        assert!(o.console && o.stdin_console);
    }

    const SHUTDOWN: &str = "0e0b6031-5213-4934-818b-38d90ced39db";
    const SHUTDOWN_BYTES: [u8; 16] = [
        0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39,
        0xdb,
    ];

    #[test]
    fn guid_is_mixed_endian() {
        assert_eq!(parse_guid(SHUTDOWN).unwrap(), SHUTDOWN_BYTES);
        assert_eq!(
            parse_guid(&SHUTDOWN.to_uppercase()).unwrap(),
            SHUTDOWN_BYTES
        );
        // The same layout the monitor's own constant uses.
        assert_eq!(
            parse_guid("a9a0f4e7-5a45-4d96-b827-8a841e8c03e6").unwrap(),
            [
                0xe7, 0xf4, 0xa0, 0xa9, 0x45, 0x5a, 0x96, 0x4d, 0xb8, 0x27, 0x8a, 0x84, 0x1e, 0x8c,
                0x03, 0xe6
            ]
        );
    }

    #[test]
    fn guid_forms_are_strict() {
        for bad in [
            "",
            "{0e0b6031-5213-4934-818b-38d90ced39db}",
            "0e0b6031521349348-18b-38d90ced39db",
            "0e0b6031-5213-4934-818b-38d90ced39d",
            "0e0b6031-5213-4934-818b-38d90ced39dbb",
            "0e0b6031-5213-4934-818b38d90ced39db-",
            "0e0b6031-5213-4934-818b-38d90ced39dg",
            "0e0b603-15213-4934-818b-38d90ced39db",
            "0e0b6031-5213-4934-818b-38d90ced39d+",
            " 0e0b6031-5213-4934-818b-38d90ced39db",
        ] {
            assert!(parse_guid(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn probe_forms() {
        let o = run(&["--kernel", "k", "--probe", SHUTDOWN]).unwrap();
        assert_eq!(o.probes.len(), 1);
        assert_eq!(o.probes[0].class, SHUTDOWN_BYTES);
        assert_eq!(o.probes[0].instance, [0x50; 16]);
        assert_eq!(o.probes[0].name, "probe0");
        let inst = "11111111-2222-3333-4444-555555555555";
        let o = run(&[
            "--kernel",
            "k",
            "--probe",
            &format!("{SHUTDOWN},{inst}:sd"),
            "--probe",
            &format!("{SHUTDOWN}:other"),
        ])
        .unwrap();
        assert_eq!(o.probes[0].name, "sd");
        assert_eq!(o.probes[0].instance, parse_guid(inst).unwrap());
        assert_eq!(o.probes[1].instance, [0x51; 16]);
        assert_eq!(o.probes[1].name, "other");
        assert_eq!(run(&["--kernel", "k"]).unwrap().probes.len(), 0);
    }

    #[test]
    fn probe_refusals() {
        let k = |p: &str| err(&["--kernel", "k", "--probe", p]);
        assert!(k("nonsense").contains("class"));
        assert!(k(&format!("{SHUTDOWN},bad")).contains("instance"));
        assert!(k(&format!("{SHUTDOWN}:")).contains("empty"));
        assert!(k(&format!("{SHUTDOWN}:a b")).contains("letters"));
        assert!(k(&format!("{SHUTDOWN}:{}", "n".repeat(33))).contains("longer"));
        assert!(err(&["--kernel", "k", "--probe"]).contains("needs a value"));
        // The same instance twice (the default instance of a second probe is another one).
        let dup = format!("{SHUTDOWN},11111111-2222-3333-4444-555555555555");
        assert!(
            err(&["--kernel", "k", "--probe", &dup, "--probe", &dup]).contains("same instance")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--probe",
                &format!("{SHUTDOWN}:x"),
                "--probe",
                &format!("{SHUTDOWN},11111111-2222-3333-4444-555555555555:x"),
            ])
            .contains("same name")
        );
        let mut args = vec!["--kernel", "k"];
        let values: Vec<String> = (0..5).map(|i| format!("{SHUTDOWN}:p{i}")).collect();
        for v in values.iter().take(4) {
            args.extend(["--probe", v]);
        }
        assert_eq!(run(&args).unwrap().probes.len(), 4);
        args.extend(["--probe", &values[4]]);
        assert!(err(&args).contains("more than 4"));
    }

    #[test]
    fn kvp_daemon_initrd_rules() {
        let o = run(&["--kernel", "k", "--initrd", "builtin-kvp-daemon"]).unwrap();
        assert_eq!(o.initrd, InitrdSource::BuiltinKvpDaemon);
        assert!(o.kvp, "the daemon implies --kvp");
        assert_eq!(o.kvp_daemon_seconds, None);
        let o = run(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-kvp-daemon",
            "--kvp",
            "--kvp-daemon-seconds",
            "50",
        ])
        .unwrap();
        assert_eq!(o.kvp_daemon_seconds, Some(50));
        let with = |s: &str| {
            err(&[
                "--kernel",
                "k",
                "--initrd",
                "builtin-kvp-daemon",
                "--kvp-daemon-seconds",
                s,
            ])
        };
        assert!(with("0").contains("outside"));
        assert!(with("51").contains("outside"));
        assert!(with("x").contains("not a number"));
        assert!(
            err(&["--kernel", "k", "--kvp-daemon-seconds", "5"])
                .contains("needs --initrd builtin-kvp-daemon")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--initrd",
                "builtin-sleeper",
                "--kvp-daemon-seconds",
                "5"
            ])
            .contains("needs --initrd builtin-kvp-daemon")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--initrd",
                "builtin-kvp-daemon",
                "--kvp-daemon-seconds",
                "5",
                "--kvp-daemon-seconds",
                "6"
            ])
            .contains("twice")
        );
        assert!(check_initrd(&InitrdSource::BuiltinKvpDaemon, |_| false).is_ok());
    }

    #[test]
    fn a_probe_cannot_take_the_instance_of_a_service_this_run_offers() {
        // A GUID of one repeated byte is that byte sixteen times in either endianness.
        let inst = |b: u8| {
            let h = format!("{b:02x}");
            format!(
                "{SHUTDOWN},{}-{}-{}-{}-{}",
                h.repeat(4),
                h.repeat(2),
                h.repeat(2),
                h.repeat(2),
                h.repeat(6)
            )
        };
        let base = ["--kernel", "k"];
        let with = |extra: &[&str], probe: &str| {
            let mut args = base.to_vec();
            args.extend_from_slice(extra);
            args.extend(["--probe", probe]);
            run(&args)
        };
        // Heartbeat (0x11) and time sync (0x22) are always offered.
        for b in [0x11u8, 0x22] {
            let e = with(&[], &inst(b)).unwrap_err().to_string();
            assert!(e.contains("instance GUID is the"), "{e}");
        }
        // Shutdown (0x33) and KVP (0x44) only when asked for.
        assert!(with(&[], &inst(0x33)).is_ok());
        assert!(with(&[], &inst(0x44)).is_ok());
        assert!(with(&["--shutdown"], &inst(0x33)).is_err());
        assert!(with(&["--shutdown-after", "5"], &inst(0x33)).is_err());
        assert!(with(&["--kvp"], &inst(0x44)).is_err());
        assert!(with(&["--initrd", "builtin-kvp-daemon"], &inst(0x44)).is_err());
        // The default instance of a probe is none of them.
        assert!(with(&["--shutdown", "--kvp"], SHUTDOWN).is_ok());
    }

    #[test]
    fn the_kvp_daemon_must_finish_inside_the_timeout_with_room_to_boot() {
        let daemon = |secs: &str, timeout: &str| {
            run(&[
                "--kernel",
                "k",
                "--initrd",
                "builtin-kvp-daemon",
                "--kvp-daemon-seconds",
                secs,
                "--timeout-secs",
                timeout,
            ])
        };
        assert!(daemon("12", "22").is_ok());
        let e = daemon("12", "21").unwrap_err().to_string();
        assert!(e.contains("--timeout-secs 21"), "{e}");
        assert!(daemon("50", "30").is_err());
        assert!(daemon("50", "60").is_ok());
    }

    #[test]
    fn help_lists_probe_and_daemon() {
        let h = help_text();
        for t in [
            "--probe <class-guid>",
            "--kvp-daemon-seconds",
            "builtin-kvp-daemon",
            "--follow",
            "--timestamps",
        ] {
            assert!(h.contains(t), "{t}");
        }
    }

    #[test]
    fn follow_and_timestamps_parse_and_default_off() {
        let o = run(&["--kernel", "k"]).unwrap();
        assert!(!o.follow && !o.timestamps);
        let o = run(&["--kernel", "k", "--follow"]).unwrap();
        assert!(o.follow && !o.timestamps);
        let o = run(&["--timestamps", "--kernel", "k", "--follow"]).unwrap();
        assert!(o.follow && o.timestamps);
        let o = run(&["--kernel", "k", "--follow", "--console", "--timestamps"]).unwrap();
        assert!(o.follow && o.timestamps && o.console);
    }

    #[test]
    fn verbose_parses_defaults_off_and_does_not_repeat() {
        assert!(!run(&["--kernel", "k"]).unwrap().verbose);
        assert!(run(&["--verbose", "--kernel", "k"]).unwrap().verbose);
        assert!(
            run(&["--kernel", "k", "--follow", "--verbose"])
                .unwrap()
                .verbose
        );
        assert!(err(&["--kernel", "k", "--verbose", "--verbose"]).contains("twice"));
        assert!(help_text().contains("--verbose"));
    }

    #[test]
    fn timestamps_need_follow_and_neither_repeats() {
        assert!(err(&["--kernel", "k", "--timestamps"]).contains("--timestamps needs --follow"));
        assert!(err(&["--kernel", "k", "--follow", "--follow"]).contains("twice"));
        assert!(
            err(&["--kernel", "k", "--follow", "--timestamps", "--timestamps"]).contains("twice")
        );
        // A value is not taken by the switch: the next word is still a flag.
        assert!(err(&["--kernel", "k", "--follow", "x"]).contains("unknown option"));
    }

    #[test]
    fn initrd_forms() {
        let o = run(&["--kernel", "k", "--initrd", "x.cpio"]).unwrap();
        assert_eq!(o.initrd, InitrdSource::Path("x.cpio".into()));
        let o = run(&[
            "--kernel",
            "k",
            "--initrd",
            "builtin-hvc-writer",
            "--console",
        ])
        .unwrap();
        assert_eq!(o.initrd, InitrdSource::BuiltinHvcWriter);
    }

    #[test]
    fn kernel_is_never_implicit() {
        assert!(err(&[]).contains("--kernel is required"));
        assert!(err(&["--cpus", "2"]).contains("--kernel is required"));
    }

    #[test]
    fn cpus_range() {
        for bad in ["0", "9", "-1", "x", ""] {
            assert!(
                err(&["--kernel", "k", "--cpus", bad]).contains("--cpus"),
                "{bad}"
            );
        }
        for good in ["1", "8"] {
            assert!(run(&["--kernel", "k", "--cpus", good]).is_ok());
        }
    }

    #[test]
    fn mem_and_timeout_range() {
        assert!(err(&["--kernel", "k", "--mem-mib", "63"]).contains("outside"));
        assert!(err(&["--kernel", "k", "--mem-mib", "16385"]).contains("outside"));
        assert!(run(&["--kernel", "k", "--mem-mib", "64"]).is_ok());
        assert!(err(&["--kernel", "k", "--timeout-secs", "0"]).contains("outside"));
        assert!(err(&["--kernel", "k", "--timeout-secs", "86401"]).contains("outside"));
    }

    #[test]
    fn dependent_and_repeated_flags() {
        assert!(err(&["--kernel", "k", "--stdin-console"]).contains("needs --console"));
        assert!(err(&["--kernel", "k", "--initrd", "builtin-hvc-writer"]).contains("--console"));
        assert!(err(&["--kernel", "a", "--kernel", "b"]).contains("twice"));
        assert!(err(&["--kernel", "k", "--console", "--console"]).contains("twice"));
        assert!(err(&["--kernel"]).contains("needs a value"));
        assert!(err(&["--kernel", "k", "--bogus"]).contains("unknown option"));
        assert!(err(&["--kernel", "k", "--help"]).contains("only argument"));
    }

    #[test]
    fn device_flags_default_off() {
        let o = run(&["--kernel", "k"]).unwrap();
        assert!(!o.net && !o.balloon && !o.shutdown && !o.kvp);
        assert_eq!(
            (
                o.balloon_target_pages,
                o.shutdown_after_secs,
                o.console_of_record
            ),
            (None, None, None)
        );
    }

    #[test]
    fn device_flags_given() {
        let o = run(&[
            "--kernel",
            "k",
            "--net",
            "--balloon",
            "--balloon-target-pages",
            "1000",
            "--shutdown",
            "--kvp",
        ])
        .unwrap();
        assert!(o.net && o.balloon && o.shutdown && o.kvp);
        assert_eq!(o.balloon_target_pages, Some(1000));
        assert_eq!(o.shutdown_after_secs, None);
        assert!(err(&["--kernel", "k", "--net", "--net"]).contains("twice"));
        assert!(err(&["--kernel", "k", "--kvp", "--kvp"]).contains("twice"));
    }

    #[test]
    fn balloon_target_rules() {
        assert!(err(&["--kernel", "k", "--balloon-target-pages", "5"]).contains("needs --balloon"));
        let b = ["--kernel", "k", "--balloon", "--balloon-target-pages"];
        let with = |v: &'static str| {
            let mut a = b.to_vec();
            a.push(v);
            run(&a)
        };
        for bad in ["0", "x", "-1", "", "65537", "4294967296"] {
            assert!(with(bad).is_err(), "{bad}");
        }
        // 256 MiB is 65536 pages.
        assert_eq!(with("65536").unwrap().balloon_target_pages, Some(65536));
        assert_eq!(with("1").unwrap().balloon_target_pages, Some(1));
        assert!(
            err(&["--kernel", "k", "--balloon", "--balloon-target-pages"])
                .contains("needs a value")
        );
        assert!(
            run(&[
                "--kernel",
                "k",
                "--balloon",
                "--mem-mib",
                "512",
                "--balloon-target-pages",
                "131072"
            ])
            .is_ok()
        );
    }

    #[test]
    fn shutdown_after_implies_shutdown_and_is_bounded() {
        let o = run(&["--kernel", "k", "--shutdown-after", "10"]).unwrap();
        assert!(o.shutdown);
        assert_eq!(o.shutdown_after_secs, Some(10));
        let o = run(&["--kernel", "k", "--shutdown", "--shutdown-after", "59"]).unwrap();
        assert!(o.shutdown);
        for bad in ["0", "60", "x", "-1", ""] {
            assert!(
                err(&["--kernel", "k", "--shutdown-after", bad]).contains("--shutdown-after"),
                "{bad}"
            );
        }
        assert!(err(&["--kernel", "k", "--shutdown-after"]).contains("needs a value"));
        assert!(
            err(&[
                "--kernel",
                "k",
                "--shutdown-after",
                "1",
                "--shutdown-after",
                "2"
            ])
            .contains("twice")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--timeout-secs",
                "1",
                "--shutdown-after",
                "1"
            ])
            .contains("at least 2")
        );
        assert!(
            run(&[
                "--kernel",
                "k",
                "--timeout-secs",
                "2",
                "--shutdown-after",
                "1"
            ])
            .is_ok()
        );
    }

    #[test]
    fn cmdline_append_extends_the_default() {
        let o = run(&["--kernel", "k", "--cmdline-append", "quiet"]).unwrap();
        assert_eq!(o.cmdline, format!("{DEFAULT_CMDLINE} quiet"));
        assert!(err(&["--kernel", "k", "--cmdline-append", "  "]).contains("empty"));
        assert!(err(&["--kernel", "k", "--cmdline-append"]).contains("needs a value"));
        assert!(
            err(&[
                "--kernel",
                "k",
                "--cmdline-append",
                "a",
                "--cmdline-append",
                "b"
            ])
            .contains("twice")
        );
        let e = err(&["--kernel", "k", "--cmdline", "x", "--cmdline-append", "y"]);
        assert!(e.contains("--cmdline replaces"));
        assert!(err(&["--kernel", "k", "--cmdline", ""]).contains("empty"));
        // --cmdline alone still replaces.
        assert_eq!(
            run(&["--kernel", "k", "--cmdline", "x"]).unwrap().cmdline,
            "x"
        );
    }

    #[test]
    fn console_of_record_preset() {
        let o = run(&["--kernel", "k", "--console", "--console-of-record", "hvc0"]).unwrap();
        assert_eq!(o.console_of_record, Some(ConsoleOfRecord::Hvc0));
        assert_eq!(o.cmdline, CMDLINE_HVC0_RECORD);
        assert!(o.cmdline.contains("console=hvc0") && o.cmdline.contains("8250.nr_uarts=0"));
        let o = run(&[
            "--kernel",
            "k",
            "--console",
            "--console-of-record",
            "hvc0",
            "--cmdline-append",
            "quiet",
        ])
        .unwrap();
        assert_eq!(o.cmdline, format!("{CMDLINE_HVC0_RECORD} quiet"));
        assert!(err(&["--kernel", "k", "--console-of-record", "hvc0"]).contains("needs --console"));
        assert!(
            err(&["--kernel", "k", "--console", "--console-of-record", "ttyS0"])
                .contains("not a preset")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--console",
                "--console-of-record",
                "console=hvc0 x"
            ])
            .contains("not a preset")
        );
        assert!(
            err(&["--kernel", "k", "--console", "--console-of-record"]).contains("needs a value")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--console",
                "--console-of-record",
                "hvc0",
                "--cmdline",
                "x"
            ])
            .contains("--cmdline replaces")
        );
    }

    #[test]
    fn subcommands() {
        assert_eq!(
            parse::<&str>(&[]).unwrap_err().0,
            "no subcommand; try --help"
        );
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["info"]), Ok(Command::Info));
        assert!(parse(&["info", "x"]).is_err());
        assert!(parse(&["boot"]).is_err());
    }

    #[test]
    fn kernel_resolution() {
        let none = |_: &Path| false;
        let all = |_: &Path| true;
        let p = KernelSource::Path("k".into());
        assert_eq!(resolve_kernel(&p, all), Ok(PathBuf::from("k")));
        assert!(
            resolve_kernel(&p, none)
                .unwrap_err()
                .0
                .contains("does not exist")
        );
        assert_eq!(
            resolve_kernel(&KernelSource::Wsl, all),
            Ok(PathBuf::from(WSL_KERNEL_CANDIDATES[0]))
        );
        assert!(resolve_kernel(&KernelSource::Wsl, none).is_err());
    }

    #[test]
    fn initrd_check() {
        let none = |_: &Path| false;
        assert!(check_initrd(&InitrdSource::Path("x".into()), none).is_err());
        assert!(check_initrd(&InitrdSource::Path("x".into()), |_| true).is_ok());
        assert!(check_initrd(&InitrdSource::BuiltinSleeper, none).is_ok());
        assert!(check_initrd(&InitrdSource::None, none).is_ok());
    }

    #[test]
    fn help_mentions_exit_codes() {
        let h = help_text();
        assert!(h.contains("EXIT CODES") && h.contains("--stdin-console"));
        for flag in [
            "--net",
            "--balloon ",
            "--balloon-target-pages",
            "--shutdown ",
            "--shutdown-after",
            "--kvp",
            "--cmdline-append",
            "--console-of-record hvc0",
        ] {
            assert!(h.contains(flag), "{flag}");
        }
    }

    #[test]
    fn exit_code_of_an_ending() {
        use hvworker_vm::Ending;
        assert_eq!(exit_code(&Ending::GuestPoweredOff), EXIT_OK);
        assert_eq!(exit_code(&Ending::Deadline), EXIT_OK);
        assert_eq!(exit_code(&Ending::Halt { rip: 1 }), EXIT_OK);
        assert_eq!(exit_code(&Ending::Failed("x".into())), EXIT_UNHANDLED);
        assert_eq!(exit_code(&Ending::Unhandled("x".into())), EXIT_UNHANDLED);
    }

    #[test]
    fn framebuffer_flags_parse_and_default_to_off() {
        let o = run(&["--kernel", "k"]).unwrap();
        assert_eq!(
            (o.framebuffer, o.fb_snapshot, o.fb_every_secs),
            (None, None, None)
        );
        assert_eq!(
            o.cmdline, DEFAULT_CMDLINE,
            "no framebuffer, no console=tty0"
        );
        let o = run(&[
            "--kernel",
            "k",
            "--framebuffer",
            "1024x768",
            "--fb-snapshot",
            "out/boot.ppm",
            "--fb-every-secs",
            "10",
        ])
        .unwrap();
        let fb = o.framebuffer.unwrap();
        assert_eq!((fb.width(), fb.height(), fb.stride()), (1024, 768, 4096));
        assert_eq!(o.fb_snapshot, Some(PathBuf::from("out/boot.ppm")));
        assert_eq!(o.fb_every_secs, Some(10));
        assert!(run(&["--kernel", "k", "--framebuffer", "1920X1200"]).is_ok());
    }

    #[test]
    fn framebuffer_sizes_are_bounded_and_strict() {
        assert!(parse_framebuffer("1920x1200").is_ok());
        assert!(parse_framebuffer("64x64").is_ok());
        for bad in [
            "1921x1200",
            "1920x1201",
            "63x768",
            "1024x63",
            "0x0",
            "1024",
            "x768",
            "1024x",
            "1024x768x2",
            "-1x768",
            "+1024x768",
            " 1024x768",
            "1024 x768",
            "99999x99999",
            "100000x100000",
            "99999999999999999999x1",
            "",
            "1e3x768",
            "0x400",
        ] {
            assert!(parse_framebuffer(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(err(&["--kernel", "k", "--framebuffer", "1921x1200"]).contains("outside"));
    }

    #[test]
    fn framebuffer_flags_need_their_prerequisites_and_are_not_repeated() {
        assert!(err(&["--kernel", "k", "--fb-snapshot", "a.ppm"]).contains("needs --framebuffer"));
        assert!(
            err(&[
                "--kernel",
                "k",
                "--framebuffer",
                "640x480",
                "--fb-every-secs",
                "5"
            ])
            .contains("needs --fb-snapshot")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--framebuffer",
                "640x480",
                "--fb-snapshot",
                ""
            ])
            .contains("empty")
        );
        assert!(
            err(&[
                "--kernel",
                "k",
                "--framebuffer",
                "640x480",
                "--framebuffer",
                "640x480"
            ])
            .contains("twice")
        );
        assert!(err(&["--kernel", "k", "--framebuffer"]).contains("needs a value"));
    }

    #[test]
    fn periodic_snapshots_are_at_most_seven() {
        let base = [
            "--kernel",
            "k",
            "--framebuffer",
            "640x480",
            "--fb-snapshot",
            "a.ppm",
        ];
        let with = |every: &str, timeout: &str| {
            let mut args = base.to_vec();
            args.extend(["--fb-every-secs", every, "--timeout-secs", timeout]);
            run(&args)
        };
        assert!(with("10", "60").is_ok(), "6 periodic files");
        assert!(with("9", "63").is_ok(), "7 periodic files");
        assert!(
            with("9", "72").unwrap_err().0.contains("at most 7"),
            "8 periodic files"
        );
        assert!(with("60", "60").is_ok());
        assert!(with("61", "60").unwrap_err().0.contains("outside"));
        assert!(with("0", "60").unwrap_err().0.contains("outside"));
        assert!(with("1", "60").unwrap_err().0.contains("60 periodic"));
    }

    #[test]
    fn the_framebuffer_console_goes_in_front_of_the_serial_one() {
        let o = run(&["--kernel", "k", "--framebuffer", "1024x768"]).unwrap();
        assert!(
            o.cmdline.contains("console=tty0 console=ttyS0"),
            "{}",
            o.cmdline
        );
        assert_eq!(o.cmdline.matches("console=").count(), 2);
        // The serial console stays last, so it is the console of record.
        assert!(o.cmdline.rfind("console=ttyS0") > o.cmdline.rfind("console=tty0"));
        let o = run(&[
            "--kernel",
            "k",
            "--framebuffer",
            "1024x768",
            "--console",
            "--console-of-record",
            "hvc0",
        ])
        .unwrap();
        assert!(
            o.cmdline
                .contains("console=tty0 console=ttyS0 console=hvc0"),
            "{}",
            o.cmdline
        );
        let o = run(&[
            "--kernel",
            "k",
            "--framebuffer",
            "1024x768",
            "--cmdline-append",
            "quiet",
        ])
        .unwrap();
        assert!(o.cmdline.ends_with(" quiet") && o.cmdline.contains("console=tty0 console=ttyS0"));
        // An explicit --cmdline is the caller's, untouched.
        let o = run(&[
            "--kernel",
            "k",
            "--framebuffer",
            "1024x768",
            "--cmdline",
            "console=ttyS0",
        ])
        .unwrap();
        assert_eq!(o.cmdline, "console=ttyS0");
        assert_eq!(
            with_framebuffer_console("a console=tty0 b"),
            "a console=tty0 b"
        );
        assert_eq!(with_framebuffer_console("a b"), "a b console=tty0");
        assert_eq!(with_framebuffer_console(""), "console=tty0");
        assert_eq!(
            with_framebuffer_console("console=ttyS0"),
            "console=tty0 console=ttyS0"
        );
        assert_eq!(
            with_framebuffer_console("x console=ttyS0 y"),
            "x console=tty0 console=ttyS0 y"
        );
    }

    #[test]
    fn gpu_and_net_switch_flags_parse_and_default_to_off() {
        let o = run(&["--kernel", "k"]).unwrap();
        assert_eq!((o.gpu, o.net_switch, o.net_peer), (None, false, None));
        let o = run(&["--kernel", "k", "--gpu", "1024x768", "--net-switch"]).unwrap();
        assert_eq!(
            o.gpu,
            Some(GpuConfig {
                width: 1024,
                height: 768
            })
        );
        assert!(o.net_switch && !o.net, "--net-switch is its own device");
        assert!(run(&["--kernel", "k", "--gpu", "64X64"]).is_ok());
        assert!(run(&["--kernel", "k", "--gpu", "1920x1200"]).is_ok());
    }

    #[test]
    fn gpu_sizes_are_bounded_and_strict() {
        for bad in [
            "",
            "x",
            "1024",
            "1024x",
            "x768",
            "0x0",
            "63x64",
            "64x63",
            "1921x1200",
            "1920x1201",
            "-1x64",
            "+64x64",
            " 64x64",
            "64x64 ",
            "64x64x64",
            "0x40x0",
            "99999x99999",
            "100000x64",
            "4294967296x64",
            "1e3x64",
            "64,64",
            "０64x64",
        ] {
            assert!(parse_gpu(bad).is_err(), "{bad:?} should be refused");
        }
        let e = err(&["--kernel", "k", "--gpu", "1921x1200"]);
        assert!(e.contains("outside 64x64 to 1920x1200"), "{e}");
        assert!(err(&["--kernel", "k", "--gpu"]).contains("needs a value"));
        assert!(err(&["--kernel", "k", "--gpu", "64x64", "--gpu", "64x64"]).contains("twice"));
    }

    #[test]
    fn net_switch_peer_and_dhcp_need_each_other_and_are_strict() {
        let o = run(&["--kernel", "k", "--net-switch", "--net-peer", "10.0.2.2"]).unwrap();
        assert_eq!(
            o.net_peer,
            Some(PeerOption {
                ip: [10, 0, 2, 2],
                dhcp: Some((15, 4))
            })
        );
        let o = run(&[
            "--kernel",
            "k",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            "30:2",
        ])
        .unwrap();
        assert_eq!(o.net_peer.unwrap().dhcp, Some((30, 2)));
        let o = run(&[
            "--kernel",
            "k",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            "off",
        ])
        .unwrap();
        assert_eq!(o.net_peer.unwrap().dhcp, None);
        assert!(err(&["--kernel", "k", "--net-peer", "10.0.2.2"]).contains("needs --net-switch"));
        assert!(
            err(&["--kernel", "k", "--net-switch", "--net-dhcp", "15:4"])
                .contains("needs --net-peer")
        );
        assert!(
            err(&["--kernel", "k", "--net", "--net-switch"]).contains("alternatives"),
            "the echo peer and the switch are two backends of one device"
        );
        for bad in [
            "",
            "10.0.2",
            "10.0.2.2.2",
            "10.0.2.256",
            "10.0.2.-1",
            "10.0.2.+1",
            "10..2.2",
            "10.0.2.0",
            "10.0.2.255",
            "0.0.2.2",
            "224.0.0.1",
            "255.255.255.255",
            "a.b.c.d",
            "010.0.2.0002",
            "10.0.2.2 ",
            "1000.0.2.2",
        ] {
            let e = err(&["--kernel", "k", "--net-switch", "--net-peer", bad]);
            assert!(e.contains("--net-peer"), "{bad:?}: {e}");
        }
        for bad in [
            "", "15", "15:", ":4", "0:4", "15:0", "15:17", "250:10", "255:1", "a:b", "15:4:1",
            "-1:4",
        ] {
            let e = err(&[
                "--kernel",
                "k",
                "--net-switch",
                "--net-peer",
                "10.0.2.2",
                "--net-dhcp",
                bad,
            ]);
            assert!(e.contains("--net-dhcp"), "{bad:?}: {e}");
        }
        // The peer may not sit inside the pool it serves.
        let e = err(&["--kernel", "k", "--net-switch", "--net-peer", "10.0.2.16"]);
        assert!(e.contains("inside the DHCP pool"), "{e}");
        assert!(
            run(&[
                "--kernel",
                "k",
                "--net-switch",
                "--net-peer",
                "10.0.2.16",
                "--net-dhcp",
                "off",
            ])
            .is_ok()
        );
    }

    #[test]
    fn memory_is_kept_below_the_pci_window_for_every_pci_device_including_a_gpu() {
        // 3072 MiB is the limit with a PCI device, the plain limit is higher.
        assert!(run(&["--kernel", "k", "--mem-mib", "4000"]).is_ok());
        for device in [
            &["--gpu", "64x64"][..],
            &["--net-switch"],
            &["--net"],
            &["--console"],
            &["--balloon"],
        ] {
            let mut args = vec!["--kernel", "k", "--mem-mib", "3073"];
            args.extend_from_slice(device);
            let e = err(&args);
            assert!(e.contains("3072 MiB"), "{device:?}: {e}");
            args[3] = "3072";
            assert!(run(&args).is_ok(), "{device:?}");
        }
        let o = run(&["--kernel", "k", "--gpu", "64x64"]).unwrap();
        assert_eq!(ram_limit_mib(&o), 3072);
    }

    #[test]
    fn a_snapshot_needs_a_framebuffer_or_a_gpu() {
        assert!(
            err(&["--kernel", "k", "--fb-snapshot", "a.ppm"]).contains("--framebuffer or --gpu")
        );
        let o = run(&["--kernel", "k", "--gpu", "64x64", "--fb-snapshot", "a.ppm"]).unwrap();
        assert_eq!(o.fb_snapshot, Some(PathBuf::from("a.ppm")));
        assert!(o.framebuffer.is_none());
    }
}
