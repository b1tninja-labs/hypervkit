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
    /// A file.
    Path(PathBuf),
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
    /// The named command-line preset in use, if any (already reflected in `cmdline`).
    pub console_of_record: Option<ConsoleOfRecord>,
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    --initrd <path|builtin-sleeper|builtin-hvc-writer>
                            initial ramdisk; default none
    --cmdline <str>         kernel command line; default is the one of hvworker-vm/tests/linux.rs
    --cpus <N>              virtual processors, {min_cpus} to {max_cpus}; default {cpus}
    --mem-mib <N>           guest memory in MiB, {min_mem} to {max_mem}; default {mem}
    --console               attach the virtio console; its output is printed to stdout after the run
    --stdin-console         push lines of stdin to the console (needs --console)
    --timeout-secs <N>      stop the guest after N seconds, 1 to {max_timeout}; default {timeout}
    --cmdline-append <str>  text appended (after a space) to the default command line; not with --cmdline or
                            --console-of-record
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
    while let Some(flag) = it.next() {
        match flag {
            "--help" | "-h" => return usage("--help must be the only argument"),
            "--console" | "--stdin-console" | "--net" | "--balloon" | "--shutdown" | "--kvp" => {
                let slot = match flag {
                    "--console" => &mut console,
                    "--stdin-console" => &mut stdin_console,
                    "--net" => &mut net,
                    "--balloon" => &mut balloon,
                    "--shutdown" => &mut shutdown,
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
            | "--shutdown-after" => {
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
                    _ => timeout_secs.replace(value).is_some(),
                };
                if taken {
                    return usage(format!("{flag} given twice"));
                }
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
        Some("") => return usage("--initrd is empty"),
        Some(path) => InitrdSource::Path(PathBuf::from(path)),
    };
    if initrd == InitrdSource::BuiltinHvcWriter && !console {
        return usage("--initrd builtin-hvc-writer writes to the console and needs --console");
    }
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
    let mut cmdline = match (cmdline, console_of_record) {
        (Some(""), _) => return usage("--cmdline is empty"),
        (Some(c), _) => c.to_owned(),
        (None, Some(ConsoleOfRecord::Hvc0)) => CMDLINE_HVC0_RECORD.to_owned(),
        (None, None) => DEFAULT_CMDLINE.to_owned(),
    };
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
    Ok(RunOptions {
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
        shutdown: shutdown || shutdown_after_secs.is_some(),
        shutdown_after_secs,
        kvp,
        console_of_record,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
