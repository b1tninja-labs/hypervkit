//! Golden regression test for the default command line: the usage text and the options a run gets when no Windows flag
//! is given.
//!
//! `OLD_HELP` is `hvmkit --help` (`cli::help_text()`) of `git archive 4f875d9`, captured by running this same file
//! there; `DEFAULTS` is the transcript of the default options of the same tree. Both passed on 4f875d9 and on HEAD.
//! Since then the program was renamed, and the four name lines of `OLD_HELP` say `hypervkit` where 4f875d9 said `hvmkit`.
//!
//! | `hypervkit --help` | 4f875d9 | HEAD |
//! |---|---|---|
//! | `--guest-dialect <windows\|linux>` and its 3 continuation lines | absent | added (default `linux`) |
//! | `--ic-engine` and its 2 continuation lines | absent | added |
//! | `--windows-disk <path>` and its 2 continuation lines | absent | added |
//! | `--netvsc-trailing-pad <N>` and its 2 continuation lines | absent | added |
//!
//! Every other line of the old text is still present, verbatim and in the same order. The new lines are 13 in all, none
//! of them in the middle of an old paragraph. `LINUX_GOLDEN_DUMP=<dir>` writes the transcripts instead of comparing.
//! The old tree's copy of this file is this file with the lines tagged head-only and the blocks bracketed by the
//! head-begin and head-end comments (written with an at sign) removed.

use hypervkit::cli::{self, Command, RunOptions, UsageError};

fn run(args: &[&str]) -> Result<RunOptions, UsageError> {
    let mut all = vec!["run"];
    all.extend_from_slice(args);
    match cli::parse(&all)? {
        Command::Run(o) => Ok(o),
        other => panic!("not a run: {other:?}"),
    }
}

/// The options of a run, field by field, those that exist at 4f875d9 only.
fn options_line(o: &RunOptions) -> String {
    format!(
        "kernel {:?} initrd {:?} cmdline {:?} cpus {} mem {} console {} timeout {} stdin {} net {} balloon {} balloon_target {:?} shutdown {} shutdown_after {:?} kvp {} kvp_daemon {:?} probes {} follow {} timestamps {} verbose {} record {:?} fb {:?} snap {:?} every {:?} gpu {:?} switch {} peer {:?} msr {:?}",
        o.kernel,
        o.initrd,
        o.cmdline,
        o.cpus,
        o.mem_mib,
        o.console,
        o.timeout_secs,
        o.stdin_console,
        o.net,
        o.balloon,
        o.balloon_target_pages,
        o.shutdown,
        o.shutdown_after_secs,
        o.kvp,
        o.kvp_daemon_seconds,
        o.probes.len(),
        o.follow,
        o.timestamps,
        o.verbose,
        o.console_of_record,
        o.framebuffer,
        o.fb_snapshot,
        o.fb_every_secs,
        o.gpu,
        o.net_switch,
        o.net_peer,
        o.unknown_msr
    )
}

fn defaults_transcript() -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let o = run(&["--kernel", "k"]).unwrap();
    line(options_line(&o));
    line(format!("ram_limit_mib {}", cli::ram_limit_mib(&o)));
    let config = cli::device_config(&o);
    line(format!(
        "device config console {} net {} balloon {} balloon_target {:?} framebuffer {:?} chipset {} probes {} shutdown {} kvp {} offer_profile {:?} offer_rdv {} disabled {:?}",
        config.console,
        config.net,
        config.balloon,
        config.balloon_target_pages,
        config.framebuffer,
        config.chipset,
        config.probe.len(),
        config.shutdown,
        config.kvp,
        config.offer_profile,
        config.offer_rdv,
        config.disabled_services
    ));
    let o = run(&[
        "--kernel",
        "wsl",
        "--console",
        "--net",
        "--balloon",
        "--gpu",
        "640x480",
    ])
    .unwrap();
    line(options_line(&o));
    line(format!("ram_limit_mib {}", cli::ram_limit_mib(&o)));
    // The usage errors a Linux user can meet, unchanged.
    for args in [
        &["--kernel", "k", "--cpus", "0"][..],
        &["--kernel", "k", "--cpus", "9"],
        &["--kernel", "k", "--mem-mib", "1"],
        &["--kernel", "k", "--bogus"],
        &["--kernel", "k", "--timeout-secs", "0"],
        &["--kernel", "k", "--net-peer", "10.0.2.2"],
        &["--kernel", "k", "--timestamps"],
        &["--kernel", "k", "--fb-snapshot", "f.ppm"],
        &["--initrd", "builtin-sleeper"],
    ] {
        match run(args) {
            Ok(_) => line(format!("{args:?} -> accepted")),
            Err(e) => line(format!("{args:?} -> {e}")),
        }
    }
    line(format!("{:?}", cli::parse(&["--help"])));
    line(format!("{:?}", cli::parse(&["info"])));
    line(format!(
        "{:?}",
        cli::parse::<&str>(&[]).map(|c| matches!(c, Command::Help))
    ));
    out
}

fn dump_or_none(name: &str, text: &str) -> bool {
    if let Ok(dir) = std::env::var("LINUX_GOLDEN_DUMP") {
        std::fs::write(std::path::Path::new(&dir).join(format!("{name}.txt")), text).expect("dump");
        return true;
    }
    false
}

#[test]
fn the_default_options_and_the_old_usage_errors_are_unchanged() {
    let got = defaults_transcript();
    if dump_or_none("cli_defaults", &got) {
        return;
    }
    assert_eq!(got, DEFAULTS.strip_prefix('\n').unwrap_or(DEFAULTS));
}

// @head-begin
#[test]
fn the_windows_options_are_off_in_the_default_run() {
    use hypervkit_monitor::GuestDialect;
    let o = run(&["--kernel", "k"]).unwrap();
    assert_eq!(o.guest_dialect, GuestDialect::Linux);
    assert!(!o.ic_engine);
    assert!(o.windows_disk.is_none());
    assert_eq!(o.netvsc_trailing_pad, None);
    let config = cli::device_config(&o);
    assert_eq!(config.dialect, GuestDialect::Linux);
    assert!(!config.ic_engine);
    assert!(!config.ic_engine_enabled());
    assert!(!config.windows_netvsc);
    assert_eq!(config.netvsc_trailing_pad, 0);
    assert!(config.windows_disk.is_none());
    assert!(
        config.guest_clock.is_none(),
        "no flag hands the guest the host's time (W15)"
    );
    assert!(!config.legacy_irq);
    // The Windows flags are usage errors without the Windows dialect.
    assert!(run(&["--kernel", "k", "--netvsc-trailing-pad", "8"]).is_err());
    assert!(run(&["--kernel", "k", "--windows-disk", "d.img"]).is_err());
}
// @head-end

#[test]
fn every_old_help_line_is_still_there_verbatim_and_in_order() {
    let new = cli::help_text();
    if dump_or_none("cli_help", &new) {
        return;
    }
    let old = OLD_HELP.strip_prefix('\n').unwrap_or(OLD_HELP);
    let new_lines: Vec<&str> = new.lines().collect();
    let mut at = 0;
    let mut added = Vec::new();
    for line in &new_lines {
        if old.lines().nth(at) == Some(*line) {
            at += 1;
        } else {
            added.push(*line);
        }
    }
    assert_eq!(
        at,
        old.lines().count(),
        "old help line {} ({:?}) is missing or moved",
        at + 1,
        old.lines().nth(at)
    );
    // @head-begin
    // 13 lines from the Windows flags, more from the later opt-in Multiboot flags: every old line is still there.
    assert!(added.len() >= 13, "{added:#?}");
    for flag in [
        "--guest-dialect",
        "--ic-engine",
        "--windows-disk",
        "--netvsc-trailing-pad",
        "--multiboot-kernel",
    ] {
        assert!(
            added.iter().any(|l| l.trim_start().starts_with(flag)),
            "{flag}"
        );
    }
    // @head-end
    // On the old tree nothing is added.
    assert!(added.len() <= 13 + 101);
}

const OLD_HELP: &str = r"
hypervkit 0.1.0: a user-mode virtual machine monitor on the Windows Hypervisor Platform

USAGE:
    hypervkit run --kernel <path|wsl> [OPTIONS]
    hypervkit info
    hypervkit --help

RUN OPTIONS:
    --kernel <path|wsl>     bzImage to boot (required); 'wsl' uses the first existing of:
                            C:\Program Files\WSL\tools\kernel
    --initrd <path|builtin-sleeper|builtin-hvc-writer|builtin-kvp-daemon|builtin-net-probe>
                            initial ramdisk; default none; builtin-hvc-writer needs --console;
                            builtin-kvp-daemon registers with the guest's hv_kvp driver, logs to /dev/kmsg,
                            never answers a request, and implies --kvp; builtin-net-probe: ARP, DHCP, ICMP on eth0 (--net-peer)
    --cmdline <str>         kernel command line; default is the one of hypervkit-monitor/tests/linux.rs
    --cpus <N>              virtual processors, 1 to 8; default 1
    --mem-mib <N>           guest memory in MiB, 64 to 16384; default 256
    --console               attach the virtio console; its output is printed to stdout after the run
                            (as it arrives with --follow)
    --follow                stream the serial output (and the console's, with --console) to stdout while the
                            guest runs; non-printable bytes are shown as '.'. The serial text and console output
                            are not printed a second time after the run
    --verbose               print the long end-of-run report (I/O port and hypercall counts, the VMBus and
                            hypercall logs, the PCI and chipset logs) instead of the short one
    --timestamps            prefix each followed line with [seconds.millis] since the run started; needs --follow
    --stdin-console         push lines of stdin to the console (needs --console)
    --timeout-secs <N>      stop the guest after N seconds, 1 to 86400; default 60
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
                            the built-in KVP daemon powers the guest off after N seconds, 1 to 50;
                            default 12; needs --initrd builtin-kvp-daemon
    --probe <class-guid>[,<instance-guid>][:<name>]
                            offer a silent VMBus channel of any device class (GUIDs as 8-4-4-4-12 hex, e.g.
                            0e0b6031-5213-4934-818b-38d90ced39db for shutdown); the instance defaults to a
                            fixed pattern, the name to probeN (letters, digits, _ . -, at most 32 bytes).
                            Repeatable, at most 4, no duplicate instance; what the guest sent is
                            printed after the run
    --framebuffer <W>x<H>   reserve a linear framebuffer at the top of guest RAM, 32 bits per pixel, W and H from
                            64 up to 1920 and 1200; the kernel binds it (efifb) and, with the
                            default or --console-of-record command line, gets console=tty0 in front of its first
                            console= (the serial port stays the console of record). Not added to a --cmdline
    --gpu <W>x<H>           put a virtio-gpu (2D, one scanout) on the PCI host with this preferred display size,
                            W and H from 64 up to 1920 and 1200. Like every PCI device it keeps
                            guest memory below 3072 MiB
    --net-switch            put the virtio network device on an in-process Ethernet switch instead of the echo peer
                            (--net); it adds the device itself and cannot be combined with --net
    --net-peer <ipv4>       attach a peer to the switch with this address: ARP, ICMP echo and a DHCP server; needs
                            --net-switch. Without --net-dhcp it serves the peer's /24: .15 to .18 of the same /24
    --net-dhcp <first>:<size>|off
                            the DHCP pool as the last octet of the first address and the count (1 to 16), or no DHCP;
                            needs --net-peer
    --unknown-msr <fault|read-zero-write-ignore>
                            what to do with an MSR access the monitor's table does not cover: fault injects #GP
                            (default); read-zero-write-ignore reads 0 and ignores writes, which can change the
                            guest's feature detection (an experiment option; case-insensitive, '_' allowed)
    --fb-snapshot <path.ppm>
                            write the framebuffer as a PPM (P6) to this file when the run ends; needs --framebuffer
                            or --gpu; with --gpu the frame is the GPU's scanout once the guest has flushed it, else the
                            boot framebuffer (--framebuffer), else nothing;
                            the path must end in .ppm, must not be a directory and its directory must exist
    --fb-every-secs <N>     also write <path>-1.ppm, <path>-2.ppm ... every N seconds (at most 7 of
                            them, so --timeout-secs / N must not exceed 7); needs --fb-snapshot

EXIT CODES:
    0  ok (deadline reached, guest halted or guest powered off; info and --help)
    2  usage error
    3  boot error (partition could not be built or started)
    4  run ended with a failed call or an exit the monitor does not handle
";

const DEFAULTS: &str = r#"
kernel Path("k") initrd None cmdline "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init" cpus 1 mem 256 console false timeout 60 stdin false net false balloon false balloon_target None shutdown false shutdown_after None kvp false kvp_daemon None probes 0 follow false timestamps false verbose false record None fb None snap None every None gpu None switch false peer None msr Fault
ram_limit_mib 4076
device config console false net false balloon false balloon_target None framebuffer None chipset false probes 0 shutdown false kvp false offer_profile LinuxObserved offer_rdv false disabled []
kernel Wsl initrd None cmdline "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init" cpus 1 mem 256 console true timeout 60 stdin false net true balloon true balloon_target None shutdown false shutdown_after None kvp false kvp_daemon None probes 0 follow false timestamps false verbose false record None fb None snap None every None gpu Some(GpuConfig { width: 640, height: 480 }) switch false peer None msr Fault
ram_limit_mib 3072
["--kernel", "k", "--cpus", "0"] -> --cpus: 0 is outside 1 to 8
["--kernel", "k", "--cpus", "9"] -> --cpus: 9 is outside 1 to 8
["--kernel", "k", "--mem-mib", "1"] -> --mem-mib: 1 is outside 64 to 16384
["--kernel", "k", "--bogus"] -> unknown option --bogus
["--kernel", "k", "--timeout-secs", "0"] -> --timeout-secs: 0 is outside 1 to 86400
["--kernel", "k", "--net-peer", "10.0.2.2"] -> --net-peer needs --net-switch
["--kernel", "k", "--timestamps"] -> --timestamps needs --follow
["--kernel", "k", "--fb-snapshot", "f.ppm"] -> --fb-snapshot needs --framebuffer or --gpu
["--initrd", "builtin-sleeper"] -> --kernel is required (a path, or 'wsl'), or --multiboot-kernel
Ok(Help)
Ok(Info)
Err(UsageError("no subcommand; try --help"))
"#;
