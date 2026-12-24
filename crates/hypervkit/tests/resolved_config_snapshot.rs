//! The migration oracle (step M0): the resolved configuration of a documented matrix of command lines, as text.
//!
//! For each command line the test calls the public front end (`cli::parse`, then `cli::device_config`, `cli::ram_limit_mib`,
//! `cli::mem_bytes`), fills in what `main` adds on top (the shutdown and KVP switches, the probes, the unknown-MSR policy and
//! the three things `main` opens from files: the Windows disk, the Multiboot request and the IDE disk, here made from a
//! placeholder image and a placeholder kernel so that no path is read), asks the configuration for its `effective_*` and
//! `check_*` answers, and renders all of it as deterministic text. The text is compared with a checked-in file under
//! `tests/golden/resolved_config/`. A refused command line renders its usage-error text instead.
//!
//! A later step of the migration (`docs/targets/*.md`, M1 to M4) must leave every golden unchanged, or change it on purpose in
//! a reviewed diff. `docs/targets/migration-m0-2026-12-20.md` says how to regenerate and what this does not cover.
//!
//! No partition is created and no guest runs. A golden is written when it is missing or when `HVW_UPDATE_GOLDEN=1` is set.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hypervkit::cli::{self, Command, RunOptions};
use hypervkit_monitor::assemble::multiboot_boot::ide_factory_from_file;
use hypervkit_monitor::assemble::{MultibootBoot, VmConfig, WindowsDisk};
use hypervkit_monitor::{FollowHandle, SystemClock, TerminalFollow};

#[path = "resolved_config/conversion.rs"]
mod conversion;

// ---------------------------------------------------------------------------------------------------------------------
// The matrix. Each entry is a name and the arguments after `run`.
// ---------------------------------------------------------------------------------------------------------------------

type Case = (&'static str, &'static [&'static str]);

/// The Linux run: defaults, sizes, kernel and initrd sources, command lines, integration switches, the console of record.
const LINUX: &[Case] = &[
    ("linux-default", &["--kernel", "kernel"]),
    ("linux-wsl-kernel", &["--kernel", "wsl"]),
    (
        "linux-sizes-and-reporting",
        &[
            "--kernel",
            "kernel",
            "--cpus",
            "4",
            "--mem-mib",
            "512",
            "--timeout-secs",
            "5",
            "--verbose",
            "--follow",
            "--timestamps",
        ],
    ),
    (
        "linux-cmdline-replaced",
        &["--kernel", "kernel", "--cmdline", "console=ttyS0 quiet"],
    ),
    (
        "linux-cmdline-appended",
        &["--kernel", "kernel", "--cmdline-append", "debug"],
    ),
    (
        "linux-cmdline-replaced-and-appended",
        &[
            "--kernel",
            "kernel",
            "--cmdline",
            "a=1",
            "--cmdline-append",
            "b=2",
        ],
    ),
    (
        "linux-initrd-path",
        &["--kernel", "kernel", "--initrd", "rootfs.cpio"],
    ),
    (
        "linux-initrd-builtin-sleeper",
        &["--kernel", "kernel", "--initrd", "builtin-sleeper"],
    ),
    (
        "linux-initrd-builtin-hvc-writer",
        &[
            "--kernel",
            "kernel",
            "--initrd",
            "builtin-hvc-writer",
            "--console",
        ],
    ),
    (
        "linux-initrd-builtin-kvp-daemon",
        &[
            "--kernel",
            "kernel",
            "--initrd",
            "builtin-kvp-daemon",
            "--kvp",
            "--kvp-daemon-seconds",
            "5",
        ],
    ),
    (
        "linux-initrd-builtin-net-probe",
        &[
            "--kernel",
            "kernel",
            "--initrd",
            "builtin-net-probe",
            "--net",
        ],
    ),
    (
        "linux-console-of-record-hvc0",
        &[
            "--kernel",
            "kernel",
            "--console",
            "--console-of-record",
            "hvc0",
        ],
    ),
    (
        "linux-console-of-record-hvc0-without-console",
        &["--kernel", "kernel", "--console-of-record", "hvc0"],
    ),
    ("linux-shutdown", &["--kernel", "kernel", "--shutdown"]),
    (
        "linux-shutdown-after",
        &["--kernel", "kernel", "--shutdown", "--shutdown-after", "3"],
    ),
    ("linux-kvp", &["--kernel", "kernel", "--kvp"]),
    (
        "linux-probes",
        &[
            "--kernel",
            "kernel",
            "--probe",
            "11111111-2222-3333-4444-555555555555:alpha",
            "--probe",
            "11111111-2222-3333-4444-555555555556,66666666-7777-8888-9999-000000000000:beta",
        ],
    ),
    (
        "linux-unknown-msr-read-zero",
        &[
            "--kernel",
            "kernel",
            "--unknown-msr",
            "read-zero-write-ignore",
        ],
    ),
    (
        "linux-unknown-msr-fault",
        &["--kernel", "kernel", "--unknown-msr", "fault"],
    ),
    (
        "linux-timestamps-without-follow",
        &["--kernel", "kernel", "--timestamps"],
    ),
    ("linux-cpus-zero", &["--kernel", "kernel", "--cpus", "0"]),
    ("linux-cpus-max", &["--kernel", "kernel", "--cpus", "8"]),
    (
        "linux-cpus-over-max",
        &["--kernel", "kernel", "--cpus", "9"],
    ),
    ("linux-mem-min", &["--kernel", "kernel", "--mem-mib", "64"]),
    (
        "linux-mem-below-min",
        &["--kernel", "kernel", "--mem-mib", "63"],
    ),
    (
        "linux-mem-max",
        &["--kernel", "kernel", "--mem-mib", "16384"],
    ),
    (
        "linux-mem-device-window-edge",
        &["--kernel", "kernel", "--mem-mib", "4076"],
    ),
    (
        "linux-mem-over-device-window",
        &["--kernel", "kernel", "--mem-mib", "4077"],
    ),
    (
        "linux-mem-console-window-edge",
        &["--kernel", "kernel", "--console", "--mem-mib", "3072"],
    ),
    (
        "linux-mem-console-over-window",
        &["--kernel", "kernel", "--console", "--mem-mib", "3073"],
    ),
    (
        "linux-mem-over-max",
        &["--kernel", "kernel", "--mem-mib", "16385"],
    ),
    (
        "linux-timeout-over-max",
        &["--kernel", "kernel", "--timeout-secs", "86401"],
    ),
    ("linux-no-kernel", &[]),
    ("linux-unknown-option", &["--kernel", "kernel", "--vga"]),
    ("linux-kernel-twice", &["--kernel", "a", "--kernel", "b"]),
];

/// The optional PCI and graphics devices of the Linux run, in combinations that are accepted and in the pairs that are refused.
const DEVICES: &[Case] = &[
    ("dev-console", &["--kernel", "kernel", "--console"]),
    (
        "dev-console-stdin",
        &["--kernel", "kernel", "--console", "--stdin-console"],
    ),
    ("dev-net-echo", &["--kernel", "kernel", "--net"]),
    ("dev-net-switch", &["--kernel", "kernel", "--net-switch"]),
    (
        "dev-net-switch-peer",
        &[
            "--kernel",
            "kernel",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
        ],
    ),
    (
        "dev-net-switch-peer-dhcp-pool",
        &[
            "--kernel",
            "kernel",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            "20:4",
        ],
    ),
    (
        "dev-net-switch-peer-dhcp-off",
        &[
            "--kernel",
            "kernel",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
            "--net-dhcp",
            "off",
        ],
    ),
    ("dev-balloon", &["--kernel", "kernel", "--balloon"]),
    (
        "dev-balloon-target",
        &[
            "--kernel",
            "kernel",
            "--balloon",
            "--balloon-target-pages",
            "1024",
        ],
    ),
    ("dev-gpu", &["--kernel", "kernel", "--gpu", "1024x768"]),
    (
        "dev-framebuffer",
        &["--kernel", "kernel", "--framebuffer", "800x600"],
    ),
    (
        "dev-framebuffer-snapshot",
        &[
            "--kernel",
            "kernel",
            "--framebuffer",
            "800x600",
            "--fb-snapshot",
            "frame.ppm",
            "--fb-every-secs",
            "2",
            "--timeout-secs",
            "10",
        ],
    ),
    (
        "dev-framebuffer-snapshot-too-many-periodic",
        &[
            "--kernel",
            "kernel",
            "--framebuffer",
            "800x600",
            "--fb-snapshot",
            "frame.ppm",
            "--fb-every-secs",
            "2",
        ],
    ),
    (
        "dev-gpu-snapshot",
        &[
            "--kernel",
            "kernel",
            "--gpu",
            "640x480",
            "--fb-snapshot",
            "frame.ppm",
        ],
    ),
    (
        "dev-all-linux-devices",
        &[
            "--kernel",
            "kernel",
            "--console",
            "--stdin-console",
            "--net",
            "--balloon",
            "--gpu",
            "1024x768",
            "--framebuffer",
            "800x600",
            "--fb-snapshot",
            "frame.ppm",
        ],
    ),
    (
        "dev-net-and-net-switch",
        &["--kernel", "kernel", "--net", "--net-switch"],
    ),
    (
        "dev-net-peer-without-switch",
        &["--kernel", "kernel", "--net-peer", "10.0.2.2"],
    ),
    (
        "dev-net-dhcp-without-peer",
        &["--kernel", "kernel", "--net-switch", "--net-dhcp", "off"],
    ),
    (
        "dev-net-peer-inside-dhcp-pool",
        &[
            "--kernel",
            "kernel",
            "--net-switch",
            "--net-peer",
            "10.0.2.16",
        ],
    ),
    (
        "dev-snapshot-without-display",
        &["--kernel", "kernel", "--fb-snapshot", "frame.ppm"],
    ),
    (
        "dev-stdin-console-without-console",
        &["--kernel", "kernel", "--stdin-console"],
    ),
    (
        "dev-balloon-target-without-balloon",
        &["--kernel", "kernel", "--balloon-target-pages", "10"],
    ),
    (
        "dev-gpu-too-small",
        &["--kernel", "kernel", "--gpu", "63x64"],
    ),
    (
        "dev-framebuffer-too-small",
        &["--kernel", "kernel", "--framebuffer", "10x10"],
    ),
    (
        "dev-gpu-twice",
        &["--kernel", "kernel", "--gpu", "640x480", "--gpu", "800x600"],
    ),
];

/// The Windows-shaped run: the dialect, the engine, the host-shaped policy, the clock and disk switches, and each switch that
/// needs the dialect, without it.
const WINDOWS: &[Case] = &[
    (
        "win-dialect-linux-explicit",
        &["--kernel", "kernel", "--guest-dialect", "linux"],
    ),
    (
        "win-dialect-windows",
        &["--kernel", "kernel", "--guest-dialect", "windows"],
    ),
    (
        "win-dialect-windows-ic-host-shaped",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--ic-host-shaped",
        ],
    ),
    (
        "win-ic-host-shaped-under-linux",
        &["--kernel", "kernel", "--ic-host-shaped"],
    ),
    (
        "win-ic-engine-under-linux",
        &["--kernel", "kernel", "--ic-engine"],
    ),
    (
        "win-ic-engine-under-windows",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--ic-engine",
        ],
    ),
    (
        "win-ic-engine-and-host-shaped-under-linux",
        &["--kernel", "kernel", "--ic-engine", "--ic-host-shaped"],
    ),
    (
        "win-netvsc-pad-64",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--netvsc-trailing-pad",
            "64",
        ],
    ),
    (
        "win-netvsc-pad-zero",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--netvsc-trailing-pad",
            "0",
        ],
    ),
    (
        "win-netvsc-pad-without-windows",
        &["--kernel", "kernel", "--netvsc-trailing-pad", "64"],
    ),
    (
        "win-netvsc-pad-over-max",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--netvsc-trailing-pad",
            "999999",
        ],
    ),
    (
        "win-frequency-msrs",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-frequency-msrs",
        ],
    ),
    (
        "win-frequency-msrs-with-tsc-hz",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-frequency-msrs",
            "--tsc-hz",
            "3000000000",
        ],
    ),
    (
        "win-reference-tsc",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-reference-tsc",
        ],
    ),
    (
        "win-clock-everything",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-frequency-msrs",
            "--windows-reference-tsc",
            "--tsc-hz",
            "2500000000",
            "--ic-host-shaped",
        ],
    ),
    (
        "win-disk",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-disk",
            "disk.img",
        ],
    ),
    (
        "win-disk-with-pci-devices",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-disk",
            "disk.img",
            "--console",
            "--net",
        ],
    ),
    (
        "win-disk-without-windows",
        &["--kernel", "kernel", "--windows-disk", "disk.img"],
    ),
    (
        "win-frequency-msrs-without-windows",
        &["--kernel", "kernel", "--windows-frequency-msrs"],
    ),
    (
        "win-reference-tsc-without-windows",
        &["--kernel", "kernel", "--windows-reference-tsc"],
    ),
    (
        "win-tsc-hz-without-frequency-msrs",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--tsc-hz",
            "3000000000",
        ],
    ),
    (
        "win-tsc-hz-out-of-range",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--windows-frequency-msrs",
            "--tsc-hz",
            "1",
        ],
    ),
    (
        "win-dialect-unknown",
        &["--kernel", "kernel", "--guest-dialect", "solaris"],
    ),
    (
        "win-dialect-twice",
        &[
            "--kernel",
            "kernel",
            "--guest-dialect",
            "windows",
            "--guest-dialect",
            "linux",
        ],
    ),
];

/// The Multiboot and legacy-PC run: the bare kernel, modules, the legacy interrupt devices, the IDE disk and its compatibility
/// level, the processor tables, and every pair of flags the parser refuses.
const LEGACY: &[Case] = &[
    ("mb-bare", &["--multiboot-kernel", "kernel"]),
    (
        "mb-cmdline",
        &[
            "--multiboot-kernel",
            "kernel",
            "--multiboot-cmdline",
            "root=/dev/hd0 -s",
        ],
    ),
    (
        "mb-modules",
        &[
            "--multiboot-kernel",
            "kernel",
            "--multiboot-module",
            "a.img",
            "--multiboot-module",
            "b.img=ext2fs --readonly",
        ],
    ),
    (
        "mb-sizes",
        &[
            "--multiboot-kernel",
            "kernel",
            "--cpus",
            "2",
            "--mem-mib",
            "128",
        ],
    ),
    (
        "mb-smp-tables-two-cpus",
        &[
            "--multiboot-kernel",
            "kernel",
            "--cpus",
            "2",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-smp-tables-eight-cpus",
        &[
            "--multiboot-kernel",
            "kernel",
            "--cpus",
            "8",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-smp-tables-one-cpu",
        &[
            "--multiboot-kernel",
            "kernel",
            "--cpus",
            "1",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-smp-tables-default-cpus",
        &["--multiboot-kernel", "kernel", "--multiboot-smp-tables"],
    ),
    (
        "mb-smp-tables-without-multiboot",
        &[
            "--kernel",
            "kernel",
            "--cpus",
            "2",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-legacy-irq",
        &["--multiboot-kernel", "kernel", "--legacy-irq"],
    ),
    (
        "mb-legacy-irq-smp-tables",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--cpus",
            "2",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-legacy-nic-ne2000",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--legacy-nic",
            "ne2000",
        ],
    ),
    (
        "mb-legacy-nic-e1000-switch-peer",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--legacy-nic",
            "e1000",
            "--net-switch",
            "--net-peer",
            "10.0.2.2",
        ],
    ),
    (
        "mb-legacy-nic-without-legacy-irq",
        &["--multiboot-kernel", "kernel", "--legacy-nic", "e1000"],
    ),
    (
        "mb-switch-without-a-card",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--net-switch",
        ],
    ),
    (
        "mb-legacy-ide-strict",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--ide-disk",
            "disk.img",
        ],
    ),
    (
        "mb-legacy-ide-compat-legacy",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--ide-disk",
            "disk.img",
            "--ide-compat",
            "legacy",
        ],
    ),
    (
        "mb-legacy-ide-compat-strict",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--ide-disk",
            "disk.img",
            "--ide-compat",
            "strict",
        ],
    ),
    (
        "mb-hurd-shaped",
        &[
            "--multiboot-kernel",
            "kernel",
            "--multiboot-module",
            "ext2fs=ext2fs --readonly",
            "--multiboot-module",
            "exec",
            "--multiboot-cmdline",
            "root=device:hd0s1",
            "--legacy-irq",
            "--ide-disk",
            "disk.img",
            "--ide-compat",
            "legacy",
            "--cpus",
            "2",
            "--mem-mib",
            "256",
            "--multiboot-smp-tables",
        ],
    ),
    (
        "mb-ram-max",
        &["--multiboot-kernel", "kernel", "--mem-mib", "4095"],
    ),
    (
        "mb-ram-over-boot-limit",
        &["--multiboot-kernel", "kernel", "--mem-mib", "4096"],
    ),
    (
        "mb-ram-below-min",
        &["--multiboot-kernel", "kernel", "--mem-mib", "63"],
    ),
    // Refusals: a flag that needs another.
    (
        "mb-refuse-module-without-kernel",
        &["--multiboot-module", "m"],
    ),
    (
        "mb-refuse-cmdline-without-kernel",
        &["--multiboot-cmdline", "x"],
    ),
    ("mb-refuse-legacy-irq-without-multiboot", &["--legacy-irq"]),
    (
        "mb-refuse-legacy-irq-with-linux-kernel",
        &["--kernel", "kernel", "--legacy-irq"],
    ),
    ("mb-refuse-ide-without-multiboot", &["--ide-disk", "d"]),
    (
        "mb-refuse-ide-without-legacy-irq",
        &["--multiboot-kernel", "kernel", "--ide-disk", "d"],
    ),
    (
        "mb-refuse-ide-compat-without-disk",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--ide-compat",
            "legacy",
        ],
    ),
    (
        "mb-refuse-ide-compat-unknown-value",
        &[
            "--multiboot-kernel",
            "kernel",
            "--legacy-irq",
            "--ide-disk",
            "d",
            "--ide-compat",
            "loose",
        ],
    ),
    ("mb-refuse-empty-kernel", &["--multiboot-kernel", ""]),
    (
        "mb-refuse-empty-cmdline",
        &["--multiboot-kernel", "kernel", "--multiboot-cmdline", ""],
    ),
    (
        "mb-refuse-empty-module",
        &["--multiboot-kernel", "kernel", "--multiboot-module", ""],
    ),
    (
        "mb-refuse-empty-module-string",
        &[
            "--multiboot-kernel",
            "kernel",
            "--multiboot-module",
            "a=",
            "--multiboot-module",
            "b",
        ],
    ),
    (
        "mb-refuse-kernel-twice",
        &[
            "--multiboot-kernel",
            "kernel",
            "--multiboot-kernel",
            "other",
        ],
    ),
    (
        "mb-unknown-msr-read-zero",
        &[
            "--multiboot-kernel",
            "kernel",
            "--unknown-msr",
            "read-zero-write-ignore",
        ],
    ),
    // Refusals: a Multiboot kernel with each flag of the Linux and Windows runs.
    (
        "mb-refuse-with-linux-kernel",
        &["--multiboot-kernel", "kernel", "--kernel", "k"],
    ),
    (
        "mb-refuse-with-initrd",
        &[
            "--multiboot-kernel",
            "kernel",
            "--initrd",
            "builtin-sleeper",
        ],
    ),
    (
        "mb-refuse-with-cmdline",
        &["--multiboot-kernel", "kernel", "--cmdline", "x"],
    ),
    (
        "mb-refuse-with-cmdline-append",
        &["--multiboot-kernel", "kernel", "--cmdline-append", "x"],
    ),
    (
        "mb-refuse-with-console",
        &["--multiboot-kernel", "kernel", "--console"],
    ),
    (
        "mb-refuse-with-net",
        &["--multiboot-kernel", "kernel", "--net"],
    ),
    (
        "mb-refuse-with-net-switch",
        &["--multiboot-kernel", "kernel", "--net-switch"],
    ),
    (
        "mb-refuse-with-balloon",
        &["--multiboot-kernel", "kernel", "--balloon"],
    ),
    (
        "mb-refuse-with-gpu",
        &["--multiboot-kernel", "kernel", "--gpu", "640x480"],
    ),
    (
        "mb-refuse-with-framebuffer",
        &["--multiboot-kernel", "kernel", "--framebuffer", "640x480"],
    ),
    (
        "mb-refuse-with-shutdown",
        &["--multiboot-kernel", "kernel", "--shutdown"],
    ),
    (
        "mb-refuse-with-kvp",
        &["--multiboot-kernel", "kernel", "--kvp"],
    ),
    (
        "mb-refuse-with-probe",
        &[
            "--multiboot-kernel",
            "kernel",
            "--probe",
            "11111111-2222-3333-4444-555555555555:alpha",
        ],
    ),
    (
        "mb-refuse-with-windows-dialect",
        &["--multiboot-kernel", "kernel", "--guest-dialect", "windows"],
    ),
    (
        "mb-refuse-with-ic-engine",
        &["--multiboot-kernel", "kernel", "--ic-engine"],
    ),
    (
        "mb-refuse-with-ic-host-shaped",
        &["--multiboot-kernel", "kernel", "--ic-host-shaped"],
    ),
    (
        "mb-refuse-with-console-of-record",
        &[
            "--multiboot-kernel",
            "kernel",
            "--console-of-record",
            "hvc0",
        ],
    ),
    (
        "mb-unknown-msr-fault-is-accepted",
        &["--multiboot-kernel", "kernel", "--unknown-msr", "fault"],
    ),
];

fn all_cases() -> Vec<Case> {
    let mut all = Vec::new();
    for group in [LINUX, DEVICES, WINDOWS, LEGACY] {
        all.extend_from_slice(group);
    }
    all
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering.
// ---------------------------------------------------------------------------------------------------------------------

/// The placeholder files `main` would open: a whole-sector image, never read for its content and never named in the text.
struct Scratch {
    image: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let image =
            std::env::temp_dir().join(format!("hvw-m0-snapshot-{}-{n}.img", std::process::id()));
        std::fs::write(&image, vec![0u8; 512]).expect("a scratch image in the temporary directory");
        Self { image }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.image);
    }
}

/// A Multiboot header with flags 0 (magic, flags, checksum): the smallest kernel image the request check accepts.
fn placeholder_kernel() -> Vec<u8> {
    let magic: u32 = 0x1BAD_B002;
    let mut image = Vec::new();
    image.extend_from_slice(&magic.to_le_bytes());
    image.extend_from_slice(&0u32.to_le_bytes());
    image.extend_from_slice(&magic.wrapping_neg().to_le_bytes());
    image
}

fn command_line(case: &[&str]) -> Vec<String> {
    let mut args = vec!["run".to_owned()];
    args.extend(case.iter().map(|s| (*s).to_owned()));
    args
}

fn parse_run(args: &[String]) -> Result<RunOptions, String> {
    match cli::parse(args) {
        Ok(Command::Run(options)) => Ok(options),
        Ok(other) => panic!("{args:?} parsed as {other:?}, not a run"),
        Err(e) => Err(e.0),
    }
}

/// What `main` does on top of `cli::device_config` (its private `vm_config` and the file-opening steps of `run`), without a
/// switch backend and without reading any path named on the command line.
fn main_fills(options: &RunOptions, scratch: &Scratch) -> VmConfig {
    let mut config = VmConfig {
        shutdown: options.shutdown,
        shutdown_after: options.shutdown_after_secs.map(Duration::from_secs),
        kvp: options.kvp,
        probe: options
            .probes
            .iter()
            .map(|p| hypervkit_monitor::assemble::ProbeSpec::new(p.class, p.instance, &p.name))
            .collect(),
        follow: options.follow.then(|| {
            FollowHandle::new(TerminalFollow::new(
                std::io::sink(),
                Arc::new(SystemClock::new()),
                options.timestamps,
            ))
        }),
        unknown_msr: options.unknown_msr,
        ..cli::device_config(options)
    };
    if options.windows_disk.is_some() {
        config.windows_disk = Some(WindowsDisk::from_file(&scratch.image).expect("scratch disk"));
    }
    if let Some(mb) = &options.multiboot {
        config.multiboot = Some(MultibootBoot {
            kernel: placeholder_kernel().into(),
            modules: mb
                .modules
                .iter()
                .map(|m| (m.string.clone(), Arc::from(vec![0u8; 1])))
                .collect(),
            cmdline: mb.cmdline.clone(),
            ram_mib: options.mem_mib,
        });
    }
    if options.ide_disk.is_some() {
        config.ide = Some(ide_factory_from_file(&scratch.image).expect("scratch ide disk"));
    }
    config
}

/// Joins the pretty-printed lists of numbers (a GUID is sixteen lines) onto one line, so that a golden stays readable.
fn collapse_number_lists(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.ends_with('[') {
            let mut j = i + 1;
            let mut numbers = Vec::new();
            while j < lines.len() {
                let item = lines[j].trim().trim_end_matches(',');
                if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                    break;
                }
                numbers.push(item);
                j += 1;
            }
            if !numbers.is_empty() && j < lines.len() && lines[j].trim().starts_with(']') {
                let _ = writeln!(out, "{line}{}{}", numbers.join(", "), lines[j].trim());
                i = j + 1;
                continue;
            }
        }
        let _ = writeln!(out, "{line}");
        i += 1;
    }
    out
}

fn verdict<E: std::fmt::Display>(result: Result<(), E>) -> String {
    match result {
        Ok(()) => "ok".to_owned(),
        Err(e) => format!("refused: {e}"),
    }
}

fn render_case(out: &mut String, name: &str, case: &[&str], scratch: &Scratch) {
    let args = command_line(case);
    let _ = writeln!(out, "=== {name}");
    let _ = writeln!(out, "args: {}", args.join(" "));
    let options = match parse_run(&args) {
        Ok(options) => options,
        Err(message) => {
            let _ = writeln!(out, "parse: usage error");
            let _ = writeln!(out, "message: {message}");
            let _ = writeln!(out);
            return;
        }
    };
    let _ = writeln!(out, "parse: ok");
    let _ = write!(
        out,
        "options: {}",
        collapse_number_lists(&format!("{options:#?}"))
    );
    let config = main_fills(&options, scratch);
    let _ = write!(
        out,
        "config: {}",
        collapse_number_lists(&format!("{config:#?}"))
    );
    let _ = writeln!(out, "derived:");
    let _ = writeln!(out, "  ram_limit_mib: {}", cli::ram_limit_mib(&options));
    let _ = writeln!(out, "  mem_bytes: {}", cli::mem_bytes(&options));
    let _ = writeln!(
        out,
        "  offer_profile: {:?}",
        config.effective_offer_profile()
    );
    let _ = writeln!(
        out,
        "  hypercall_profile: {:?}",
        config.effective_hypercall_profile()
    );
    let _ = writeln!(out, "  ic_profile: {:?}", config.ic_profile());
    let _ = writeln!(out, "  ic_engine_enabled: {}", config.ic_engine_enabled());
    let _ = writeln!(out, "  pci_devices: {:?}", config.pci_devices());
    let _ = writeln!(out, "  extras_any: {}", config.extras.any());
    let _ = writeln!(out, "checks:");
    let _ = writeln!(
        out,
        "  check_multiboot: {}",
        verdict(config.check_multiboot())
    );
    let _ = writeln!(
        out,
        "  check_multiboot_smp({}): {}",
        options.cpus,
        verdict(config.check_multiboot_smp(options.cpus))
    );
    let _ = writeln!(out, "  check_legacy: {}", verdict(config.check_legacy()));
    let _ = writeln!(out, "  check_windows: {}", verdict(config.check_windows()));
    let _ = writeln!(out);
}

fn render_matrix(scratch: &Scratch) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Resolved configuration of {} command lines (hypervkit run). Generated; see docs/targets/migration-m0-2026-12-20.md.\n",
        all_cases().len()
    );
    for (name, case) in all_cases() {
        render_case(&mut out, name, case, scratch);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// The 512 subsets of the nine optional device switches (the set device_combinations.rs enumerates).
// ---------------------------------------------------------------------------------------------------------------------

const ATOMS: [(&str, &[&str]); 9] = [
    ("console", &["--console"]),
    ("net", &["--net"]),
    ("net-switch", &["--net-switch"]),
    ("net-peer", &["--net-peer", "10.0.2.2"]),
    ("balloon", &["--balloon"]),
    ("gpu", &["--gpu", "1024x768"]),
    ("framebuffer", &["--framebuffer", "800x600"]),
    ("fb-snapshot", &["--fb-snapshot", "frame.ppm"]),
    ("stdin-console", &["--stdin-console"]),
];

fn render_subsets() -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# The 512 subsets of nine device switches: result, devices, memory limit. Generated.\n"
    );
    for n in 0..1u32 << ATOMS.len() {
        let on: Vec<usize> = (0..ATOMS.len()).filter(|i| n >> i & 1 == 1).collect();
        let mut case: Vec<&str> = vec!["--kernel", "kernel"];
        for &i in &on {
            case.extend_from_slice(ATOMS[i].1);
        }
        let names: Vec<&str> = on.iter().map(|&i| ATOMS[i].0).collect();
        let _ = write!(out, "{n:03} [{}] -> ", names.join(" "));
        match parse_run(&command_line(&case)) {
            Err(message) => {
                let _ = writeln!(out, "usage error: {message}");
            }
            Ok(options) => {
                let config = cli::device_config(&options);
                let _ = writeln!(
                    out,
                    "ok pci={:?} extras_any={} net_flag={} framebuffer={:?} gpu={:?} ram_limit_mib={} cmdline_tty0={}",
                    config.pci_devices(),
                    config.extras.any(),
                    config.net,
                    config.framebuffer,
                    config.extras.gpu,
                    cli::ram_limit_mib(&options),
                    options.cmdline.contains("console=tty0"),
                );
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// Comparison with the checked-in golden files.
// ---------------------------------------------------------------------------------------------------------------------

fn golden_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join("resolved_config")
        .join(file)
}

/// `\r\n` to `\n`, so a checkout with converted line endings still compares equal.
fn normalised(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn compare_with_golden(file: &str, actual: &str) {
    let path = golden_path(file);
    let update = std::env::var("HVW_UPDATE_GOLDEN").is_ok_and(|v| v == "1");
    if update || !path.exists() {
        std::fs::create_dir_all(path.parent().expect("a parent directory"))
            .expect("golden directory");
        std::fs::write(&path, actual).expect("write the golden file");
        eprintln!("wrote {} (review it before committing)", path.display());
        return;
    }
    let expected = normalised(&std::fs::read_to_string(&path).expect("read the golden file"));
    if expected != actual {
        let first = expected
            .lines()
            .zip(actual.lines())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| expected.lines().count().min(actual.lines().count()));
        let show = |text: &str| {
            text.lines()
                .skip(first.saturating_sub(2))
                .take(8)
                .collect::<Vec<_>>()
                .join("\n")
        };
        panic!(
            "the resolved configuration differs from {file} at line {}.\n--- golden ---\n{}\n--- now ---\n{}\n\
             If the change is intended, run with HVW_UPDATE_GOLDEN=1 and review the diff of the golden.",
            first + 1,
            show(&expected),
            show(actual),
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_resolved_configuration_of_the_command_line_matrix_is_what_the_golden_says() {
    let scratch = Scratch::new();
    compare_with_golden("cli_matrix.txt", &render_matrix(&scratch));
}

#[test]
fn the_resolved_device_subsets_are_what_the_golden_says() {
    compare_with_golden("device_subsets.txt", &render_subsets());
}

#[test]
fn the_rendering_is_deterministic_and_names_no_path() {
    let scratch = Scratch::new();
    let first = render_matrix(&scratch);
    assert_eq!(first, render_matrix(&scratch), "two renderings differ");
    let temp = std::env::temp_dir().display().to_string();
    assert!(
        !first.contains(&temp),
        "the temporary directory leaked into the text"
    );
    assert!(
        !first.contains("hvw-m0-snapshot"),
        "the scratch image's name leaked"
    );
    assert!(!first.contains(":\\"), "a Windows path leaked");
    assert!(
        !first.contains("/home/") && !first.contains("/tmp/"),
        "a Unix path leaked"
    );
}

#[test]
fn the_matrix_has_unique_names_and_both_kinds_of_outcome() {
    let cases = all_cases();
    let mut names: Vec<&str> = cases.iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(before, names.len(), "a case name is used twice");
    let scratch = Scratch::new();
    let text = render_matrix(&scratch);
    let accepted = text.matches("\nparse: ok\n").count();
    let refused = text.matches("\nparse: usage error\n").count();
    assert_eq!(accepted + refused, cases.len());
    assert!(
        accepted > 40 && refused > 40,
        "{accepted} accepted, {refused} refused"
    );
}
