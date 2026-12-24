//! The `hypervkit` program. See [`hypervkit::cli`] for the arguments and exit codes.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypervkit::cli::{self, Command, InitrdSource, RunOptions};
use hypervkit::netsim;
use hypervkit::serial_attach::{self, PumpEnd, ZeroRead};
use hypervkit_initrd::{
    KVP_DAEMON_SECONDS, hvc_writer_initrd, kvp_daemon_initrd_for, sleeper_initrd,
};
use hypervkit_monitor::assemble::multiboot_boot::{
    IdeFlush, OverlayCounters, ide_cdrom_factory_from_file, ide_factory_from_file,
    ide_factory_from_file_with_overlay, ide_factory_from_file_writable,
};
use hypervkit_monitor::assemble::{windows_clock_text, windows_tsc_hz_text};
use hypervkit_monitor::{
    Ending, FollowHandle, FrameSource, ProbeSpec, SystemClock, TerminalFollow, Vm, VmConfig,
    VmError,
};
use hypervkit_term::output::TERMINAL_RESET;
use hypervkit_winsys::{RawConsole, RawModeError, VtConsole};

fn main() -> ExitCode {
    // `args_os`, not `args`: an argument that is not Unicode is a usage error, not a panic.
    let mut args: Vec<String> = Vec::new();
    for (i, arg) in std::env::args_os().skip(1).enumerate() {
        if let Ok(text) = arg.into_string() {
            args.push(text);
        } else {
            eprintln!("hypervkit: argument {} is not valid Unicode", i + 1);
            return ExitCode::from(cli::EXIT_USAGE);
        }
    }
    match cli::parse(&args) {
        Ok(Command::Help) => {
            print!("{}", cli::help_text());
            ExitCode::from(cli::EXIT_OK)
        }
        Ok(Command::Info) => {
            info();
            ExitCode::from(cli::EXIT_OK)
        }
        Ok(Command::Run(options)) => run(&options),
        Err(error) => {
            eprintln!("hypervkit: {error}");
            ExitCode::from(cli::EXIT_USAGE)
        }
    }
}

fn info() {
    println!("hypervkit {}", env!("CARGO_PKG_VERSION"));
    match hypervkit_whv::hypervisor_present() {
        Ok(true) => println!("Windows Hypervisor Platform: present"),
        Ok(false) => println!("Windows Hypervisor Platform: not present"),
        Err(error) => println!("Windows Hypervisor Platform: unknown ({error:?})"),
    }
    println!("cpus: {} to {}", cli::MIN_CPUS, cli::MAX_CPUS);
    println!("memory: {} to {} MiB", cli::MIN_MEM_MIB, cli::MAX_MEM_MIB);
    println!("timeout: 1 to {} s", cli::MAX_TIMEOUT_SECS);
}

fn usage_failure(error: &cli::UsageError) -> ExitCode {
    eprintln!("hypervkit: {error}");
    ExitCode::from(cli::EXIT_USAGE)
}

/// Reads the files of the Multiboot boot mode, read-only and under the loader's caps, and checks the request. Every message
/// names a file by its flag and number, never by its path.
fn multiboot_boot(
    options: &cli::MultibootOptions,
    mem_mib: u64,
) -> Result<hypervkit_monitor::assemble::MultibootBoot, cli::UsageError> {
    use hypervkit_monitor::assemble::multiboot_boot::{
        MAX_KERNEL_FILE_BYTES, MAX_MODULE_FILE_BYTES, check_input_path, read_file_capped,
        read_files_within,
    };
    let fail = |what: String, e: hypervkit_monitor::assemble::multiboot_boot::ReadCapError| {
        cli::UsageError(format!("{what} {e}"))
    };
    // Every path is judged by its text before any file is touched, so a network path is never contacted.
    check_input_path(&options.kernel).map_err(|e| fail("--multiboot-kernel".to_owned(), e))?;
    for (i, m) in options.modules.iter().enumerate() {
        check_input_path(&m.path).map_err(|e| fail(format!("--multiboot-module #{}", i + 1), e))?;
    }
    let kernel = read_file_capped(&options.kernel, MAX_KERNEL_FILE_BYTES)
        .map_err(|e| fail("--multiboot-kernel".to_owned(), e))?;
    // The modules are measured together before any is read: the total cap is the single-file cap.
    let paths: Vec<&Path> = options.modules.iter().map(|m| m.path.as_path()).collect();
    let datas = read_files_within(&paths, MAX_MODULE_FILE_BYTES, MAX_MODULE_FILE_BYTES)
        .map_err(|(i, e)| fail(format!("--multiboot-module #{}", i + 1), e))?;
    let modules = options
        .modules
        .iter()
        .zip(datas)
        .map(|(m, data)| (m.string.clone(), data))
        .collect();
    let boot = hypervkit_monitor::assemble::MultibootBoot {
        kernel: kernel.into(),
        modules,
        cmdline: options.cmdline.clone(),
        ram_mib: mem_mib,
    };
    boot.validate()
        .map_err(|e| cli::UsageError(e.to_string()))?;
    Ok(boot)
}

/// The in-process switch for `--net-switch`; a legacy card has its own MAC, which the peer must not share.
fn build_sim(options: &RunOptions) -> Result<netsim::NetSim, String> {
    let guest_mac = if options.legacy_nic.is_some() {
        hypervkit_monitor::legacy_pci::CARD_MAC
    } else {
        hypervkit_monitor::pci_host::NET_MAC
    };
    netsim::build_with_services(
        options.net_peer.as_ref(),
        guest_mac,
        options.net_mirror.as_ref(),
        options.net_nat.as_ref(),
    )
}

/// Opens the files of `--windows-disk` and `--linux-disk`, read-only here and nowhere else; the error names the kind of
/// failure, not the path.
fn attach_disks(options: &RunOptions, config: &mut VmConfig) -> Result<(), cli::UsageError> {
    use hypervkit_monitor::assemble::{WindowsDisk, linux_disk_probe};
    let open = |flag: &str, path: &Path| {
        WindowsDisk::from_file(path).map_err(|error| cli::UsageError(format!("{flag}: {error}")))
    };
    if let Some(path) = &options.windows_disk {
        config.windows_disk = Some(open("--windows-disk", path)?);
    }
    if let Some(path) = &options.linux_disk {
        let disk = open("--linux-disk", path)?;
        config.probe.push(linux_disk_probe(disk));
    }
    Ok(())
}

fn run(options: &RunOptions) -> ExitCode {
    let (kernel, initrd) = if options.multiboot.is_some() {
        (Vec::new(), Vec::new())
    } else {
        match read_linux_inputs(options) {
            Ok(inputs) => inputs,
            Err(code) => return code,
        }
    };
    if let Some(path) = &options.fb_snapshot {
        if let Err(error) = hypervkit_monitor::fb::check_snapshot_path(path, Path::is_dir) {
            return usage_failure(&cli::UsageError(format!("--fb-snapshot {error}")));
        }
    }
    let sim = if options.net_switch {
        match build_sim(options) {
            Ok(sim) => Some(sim),
            Err(error) => return usage_failure(&cli::UsageError(error)),
        }
    } else {
        None
    };
    let mut config = vm_config(options, sim.as_ref());
    // Held until the run has ended and the screen is put right: VT processing on the console for the guest's sequences.
    let screen = start_screen(options);
    if cli::terminal_control_applies(options, screen.is_some()) {
        config.follow = Some(follow_sink(options, true));
    }
    if let Err(error) = attach_disks(options, &mut config) {
        return usage_failure(&error);
    }
    if let Some(mb) = &options.multiboot {
        match multiboot_boot(mb, options.mem_mib) {
            Ok(boot) => config.multiboot = Some(boot),
            Err(error) => return usage_failure(&error),
        }
    }
    let ide = match attach_ide(options, &mut config) {
        Ok(ide) => ide,
        Err(error) => return usage_failure(&error),
    };
    let booted = boot(options, &kernel, &initrd, &config);
    let mut vm = match booted {
        Ok(vm) => vm,
        Err(error) => {
            eprintln!("hypervkit: boot failed: {error}");
            return ExitCode::from(cli::EXIT_BOOT);
        }
    };
    if let Some(report) = vm.multiboot_report() {
        eprint!("{}", report.text());
    }
    if options.stdin_console {
        let input = vm.console_input();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                input.push(line.as_bytes());
                input.push(b"\n");
            }
        });
    }
    // Held for the run: dropping it (here, or in an unwinding panic) puts the terminal back.
    let terminal = options.serial_stdin.then(|| start_serial_stdin(&vm));
    let report = run_with_snapshots(&mut vm, options);
    // What the guest left set on the screen is undone before anything else is printed.
    if let Some(follow) = &config.follow {
        follow.finish();
    }
    drop(screen);
    drop(terminal);
    print_streams(options, &report);
    // The summary writes the probe records too, once. It never repeats the serial text: that was printed above, or streamed.
    eprint!(
        "{}",
        if options.verbose {
            report.verbose_summary()
        } else {
            report.summary()
        }
    );
    // Where a Multiboot kernel was when the run ended; a Linux run has none.
    if options.verbose {
        print_verbose_extras(&vm);
    }
    print_ide_overlay(ide.overlay.as_deref());
    // Every processor has stopped: what the guest wrote to the image is made stable before the verdict.
    let flushed = flush_ide(ide.flush);
    write_guest_dump(&vm, options.dump_guest.as_deref());
    // The windows clock line: empty unless one of the two clock flags is set.
    eprint!("{}", windows_clock_text(&config));
    eprint!("{}", windows_tsc_hz_text(&config));
    if let Some(sim) = &sim {
        eprint!("{}", sim.summary(options.verbose));
    }
    if report.ending == Ending::GuestPoweredOff {
        println!("guest powered off");
    }
    if report.ending == Ending::GuestReset {
        println!("guest reset");
    }
    let code = cli::exit_code(&report.ending);
    ExitCode::from(if flushed || code != cli::EXIT_OK {
        code
    } else {
        cli::EXIT_UNHANDLED
    })
}

/// What the IDE devices leave for the end of the run.
#[derive(Default)]
struct IdeKept {
    /// The counters of `--ide-write ram`.
    overlay: Option<Arc<OverlayCounters>>,
    /// The image of `--ide-write file`, to be flushed.
    flush: Option<IdeFlush>,
}

/// `--ide-disk` and `--ide-cdrom`: puts the devices into `config`.
fn attach_ide(options: &RunOptions, config: &mut VmConfig) -> Result<IdeKept, cli::UsageError> {
    let mut kept = IdeKept::default();
    // Only `--ide-write file` opens anything for writing, and the error names the kind of failure, not the path.
    if let Some(path) = &options.ide_disk {
        let made = match options.ide_write {
            cli::IdeWrite::ReadOnly => ide_factory_from_file(path),
            cli::IdeWrite::Ram => {
                ide_factory_from_file_with_overlay(path, cli::IDE_OVERLAY_CAP_SECTORS).map(
                    |(factory, counters)| {
                        kept.overlay = Some(counters);
                        factory
                    },
                )
            }
            cli::IdeWrite::File => ide_factory_from_file_writable(path).map(|(factory, flush)| {
                kept.flush = Some(flush);
                factory
            }),
        };
        config.ide = Some(made.map_err(|error| cli::UsageError(format!("--ide-disk: {error}")))?);
    }
    if let Some(path) = &options.ide_cdrom {
        config.ide_cdrom = Some(
            ide_cdrom_factory_from_file(path)
                .map_err(|error| cli::UsageError(format!("--ide-cdrom: {error}")))?,
        );
    }
    Ok(kept)
}

/// Flushes the image of `--ide-write file`; `false`, having said so, when that failed and writes may be lost.
fn flush_ide(flush: Option<IdeFlush>) -> bool {
    let Some(mut flush) = flush else {
        return true;
    };
    match flush.flush() {
        Ok(()) => true,
        Err(error) => {
            eprintln!(
                "hypervkit: --ide-write file: flushing the image failed ({error:?}): writes may be lost"
            );
            false
        }
    }
}

/// What the `--ide-write ram` overlay held and refused; nothing without one.
fn print_ide_overlay(overlay: Option<&OverlayCounters>) {
    if let Some(overlay) = overlay {
        eprintln!(
            "ide overlay: {} of {} sectors held in memory, {} writes refused at the cap",
            overlay.sectors_held(),
            cli::IDE_OVERLAY_CAP_SECTORS,
            overlay.writes_refused()
        );
    }
}

/// What `--verbose` prints besides the report: where a Multiboot guest stood, and the exit counts.
fn print_verbose_extras(vm: &Vm) {
    if let Some(text) = vm.stop_state_text() {
        eprint!("{text}");
    }
    eprint!("{}", vm.exit_tally().text());
}

/// `--dump-guest` (a copy of the guest after the run, for reading it offline; not part of the run's verdict): writes the guest's RAM to `path` and its registers to `<path>.regs.txt`. A failure is reported and does
/// not change the exit code of the run; neither message carries a path.
fn write_guest_dump(vm: &Vm, path: Option<&std::path::Path>) {
    let Some(path) = path else {
        return;
    };
    let mut regs_path = path.as_os_str().to_owned();
    regs_path.push(".regs.txt");
    let result = std::fs::File::create(path).and_then(|file| {
        let mut ram = std::io::BufWriter::new(file);
        let dump = vm.dump_guest(&mut ram)?;
        ram.into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        std::fs::write(&regs_path, dump.registers.as_bytes())?;
        Ok(dump.ram_bytes)
    });
    match result {
        Ok(bytes) => {
            eprintln!("hypervkit: guest dump: {bytes} bytes of RAM and the registers written");
        }
        Err(error) => eprintln!("hypervkit: --dump-guest: {error}"),
    }
}

/// Boots what the options name: the Multiboot kernel of `config`, or Linux, with a receiving COM1 for `--serial-stdin`.
fn boot(
    options: &RunOptions,
    kernel: &[u8],
    initrd: &[u8],
    config: &VmConfig,
) -> Result<Vm, VmError> {
    if config.multiboot.is_some() {
        return Vm::boot_multiboot_with_config(options.cpus, config);
    }
    let boot_linux = if options.serial_stdin {
        Vm::boot_linux_with_serial_input
    } else {
        Vm::boot_linux_with_config
    };
    boot_linux(
        kernel,
        initrd,
        &options.cmdline,
        cli::mem_bytes(options),
        options.cpus,
        config,
    )
}

/// `--serial-stdin`: puts a console in raw mode and starts the thread that carries standard input to COM1. The returned
/// guard restores the console's mode when dropped (`None` when stdin is not a console or the mode cannot be changed).
fn start_serial_stdin(vm: &Vm) -> Option<RawConsole> {
    let (terminal, zero) = match RawConsole::enter() {
        Ok(terminal) => {
            eprintln!("hypervkit: serial stdin: raw terminal; Ctrl-] . ends the run");
            (Some(terminal), ZeroRead::CtrlZ)
        }
        Err(RawModeError::NotAConsole) => (None, ZeroRead::Eof),
        Err(error) => {
            eprintln!(
                "hypervkit: serial stdin: {error}; input is passed through as the console gives it"
            );
            (None, ZeroRead::Eof)
        }
    };
    let input = vm.serial_input();
    // Not joined: a console read cannot be interrupted, and the process ends when the run does.
    std::thread::spawn(move || {
        let end = serial_attach::pump(std::io::stdin().lock(), zero, &input, || {
            std::thread::sleep(Duration::from_millis(1));
        });
        match end {
            PumpEnd::Quit => input.stop_run(),
            // Nothing reads any more, so give the keys (Ctrl-C included) back to the system.
            PumpEnd::Eof => hypervkit_winsys::restore_now(),
            PumpEnd::Failed(why) => {
                hypervkit_winsys::restore_now();
                eprintln!("hypervkit: serial stdin: reading failed: {why}");
            }
        }
    });
    terminal
}

/// The most the boot planner can place: it refuses RAM above 4 GiB (`hypervkit_boot` `plan_core`), so no kernel or initramfs
/// file larger than that can ever be loaded. The host's choice, not an observed value.
const MAX_LINUX_INPUT_BYTES: u64 = 4 << 30;

/// The largest `--kernel` or `--initrd` file that is read: the guest's RAM, and never more than [`MAX_LINUX_INPUT_BYTES`].
/// A file over it could not be placed, so it is refused before it is read.
fn linux_input_cap(options: &RunOptions) -> u64 {
    cli::mem_bytes(options).min(MAX_LINUX_INPUT_BYTES)
}

/// Reads the file at `path` under `cap` bytes (the length is checked first, and the read is bounded as well). The error names
/// the flag, never the path.
fn read_linux_file(path: &Path, cap: u64, flag: &str) -> Result<Vec<u8>, cli::UsageError> {
    hypervkit_monitor::assemble::multiboot_boot::read_file_capped(path, cap)
        .map_err(|e| cli::UsageError(format!("{flag} {e}")))
}

/// The Linux kernel and initrd bytes of `options`, or the exit code of the usage error that stopped it.
fn read_linux_inputs(options: &RunOptions) -> Result<(Vec<u8>, Vec<u8>), ExitCode> {
    // The path policy first: `exists` below touches the file system, and a network path must not be contacted.
    let refuse = |path: &Path, flag: &str| -> Result<(), ExitCode> {
        hypervkit_monitor::assemble::multiboot_boot::check_input_path(path)
            .map_err(|e| usage_failure(&cli::UsageError(format!("{flag} {e}"))))
    };
    if let cli::KernelSource::Path(path) = &options.kernel {
        refuse(path, "--kernel")?;
    }
    if let InitrdSource::Path(path) = &options.initrd {
        refuse(path, "--initrd")?;
    }
    let exists = |p: &Path| p.is_file();
    let kernel_path = match cli::resolve_kernel(&options.kernel, exists) {
        Ok(path) => path,
        Err(error) => return Err(usage_failure(&error)),
    };
    if let Err(error) = cli::check_initrd(&options.initrd, exists) {
        return Err(usage_failure(&error));
    }
    let cap = linux_input_cap(options);
    let kernel = match read_linux_file(&kernel_path, cap, "--kernel") {
        Ok(bytes) => bytes,
        Err(error) => return Err(usage_failure(&error)),
    };
    let initrd = match &options.initrd {
        InitrdSource::None => Vec::new(),
        InitrdSource::BuiltinSleeper => sleeper_initrd(),
        InitrdSource::BuiltinHvcWriter => hvc_writer_initrd(cli::HVC_WRITER_MESSAGE),
        InitrdSource::BuiltinNetProbe => hypervkit_initrd::net::net_probe_initrd(),
        InitrdSource::BuiltinSerialEcho => hypervkit_initrd::tty::serial_echo_initrd(),
        InitrdSource::BuiltinKvpDaemon => {
            kvp_daemon_initrd_for(options.kvp_daemon_seconds.unwrap_or(KVP_DAEMON_SECONDS))
        }
        InitrdSource::Path(path) => match read_linux_file(path, cap, "--initrd") {
            Ok(bytes) => bytes,
            Err(error) => return Err(usage_failure(&error)),
        },
    };
    let (initrd, note) = cli::preset_initrd(options.console_of_record, &options.initrd, initrd);
    if let Some(note) = note {
        eprintln!("{note}");
    }
    Ok((kernel, initrd))
}

/// The monitor's configuration for `options`, with the switch's backend and pump when `--net-switch` built one.
fn vm_config(options: &RunOptions, sim: Option<&netsim::NetSim>) -> VmConfig {
    let mut legacy_nic = cli::device_config(options).legacy_nic;
    if let (Some(nic), Some(sim)) = (legacy_nic.as_mut(), sim) {
        nic.link = Some(sim.legacy_link());
    }
    VmConfig {
        // With a legacy card the switch connects the card, not a virtio device.
        net_backend: sim
            .filter(|_| legacy_nic.is_none())
            .map(|s| s.backend.clone()),
        legacy_nic,
        net_pump: sim.map(|s| s.pump.clone()),
        shutdown: options.shutdown,
        shutdown_after: options.shutdown_after_secs.map(Duration::from_secs),
        kvp: options.kvp,
        probe: options
            .probes
            .iter()
            .map(|p| ProbeSpec::new(p.class, p.instance, &p.name))
            .collect(),
        follow: options.follow.then(|| follow_sink(options, false)),
        unknown_msr: options.unknown_msr,
        ..cli::device_config(options)
    }
}

/// The sink of the followed output; `terminal_control` keeps the serial stream's terminal controls.
fn follow_sink(options: &RunOptions, terminal_control: bool) -> FollowHandle {
    FollowHandle::new(
        TerminalFollow::new(
            std::io::stdout(),
            Arc::new(SystemClock::new()),
            options.timestamps,
        )
        .with_terminal_control(terminal_control),
    )
}

/// Turns on VT processing when this run's serial output is to act on a console. `None` when it is not wanted, standard
/// output is not a console, or the console refuses.
fn start_screen(options: &RunOptions) -> Option<VtConsole> {
    if !cli::terminal_control_applies(options, true) {
        return None;
    }
    match VtConsole::enter(TERMINAL_RESET) {
        Ok(screen) => Some(screen),
        Err(RawModeError::NotAConsole) => None,
        Err(error) => {
            eprintln!("hypervkit: serial stdin: standard output: {error}");
            None
        }
    }
}

/// Runs the guest for `--timeout-secs`, writing the framebuffer snapshots: one numbered file every `--fb-every-secs` (the run is
/// made in slices of that length; at most seven files) and the final one at the path itself when the run has ended, however
/// it ended. The report is the last slice's, with the monitor's counters over the whole run and `elapsed` the whole run's.
fn run_with_snapshots(vm: &mut Vm, options: &RunOptions) -> hypervkit_monitor::RunReport {
    let started = Instant::now();
    let report = hypervkit_monitor::assemble::report::run_sliced(
        vm,
        Duration::from_secs(options.timeout_secs),
        options.fb_every_secs.map(Duration::from_secs),
        || started.elapsed(),
        Vm::run,
        |vm, index| {
            let Some(base) = &options.fb_snapshot else {
                return false;
            };
            let Some(path) = hypervkit_monitor::fb::snapshot_path(base, index) else {
                return false;
            };
            write_snapshot(vm, &path);
            true
        },
    );
    if let Some(base) = &options.fb_snapshot {
        write_snapshot(vm, base);
    }
    report
}

/// Writes the framebuffer to `path` and says what was written: the pixel counts are the only evidence a guest drew.
fn write_snapshot(vm: &Vm, path: &Path) {
    let Some((frame, source)) = vm.snapshot_frame() else {
        eprintln!(
            "hypervkit: no framebuffer to snapshot (no flushed GPU scanout, no boot framebuffer)"
        );
        return;
    };
    let from = match source {
        FrameSource::Gpu => "gpu scanout",
        FrameSource::BootFramebuffer => "boot framebuffer",
    };
    match hypervkit_monitor::fb::write_ppm(path, &frame) {
        Ok(()) => eprintln!(
            "hypervkit: {from} {}x{} written to {} ({} non-black pixels)",
            frame.width(),
            frame.height(),
            path.display(),
            frame.non_black_pixels()
        ),
        Err(error) => eprintln!("hypervkit: framebuffer snapshot failed: {error}"),
    }
}

/// Prints the serial text and console output, or, with `--follow`, a note that they were streamed while the guest ran.
fn print_streams(options: &RunOptions, report: &hypervkit_monitor::RunReport) {
    // Without `--follow`, `Vm::run` blocks and the report is the only place the output is, so it is printed here. With
    // it the same bytes were streamed (sanitised) while the guest ran, and a one-line note stands in for the repeat.
    if options.follow {
        println!();
        println!("--- serial ---");
        println!(
            "(streamed above with --follow: {} bytes{})",
            report.serial.len(),
            if options.console {
                format!(", console {} bytes", report.console_output.len())
            } else {
                String::new()
            }
        );
    } else {
        let console = options.console.then_some(report.console_output.as_slice());
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&cli::stream_output(console, &report.serial));
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_monitor::UnknownMsrPolicy;

    fn options(extra: &[&str]) -> RunOptions {
        let mut args = vec!["run", "--kernel", "k"];
        args.extend_from_slice(extra);
        match cli::parse(&args).unwrap() {
            Command::Run(o) => o,
            other => panic!("not a run: {other:?}"),
        }
    }

    #[test]
    fn the_multiboot_files_are_refused_by_flag_and_number_and_never_by_path() {
        let opts = |kernel: &str, modules: &[&str]| cli::MultibootOptions {
            kernel: kernel.into(),
            modules: modules
                .iter()
                .map(|m| cli::MultibootModule {
                    path: (*m).into(),
                    string: "s".to_owned(),
                })
                .collect(),
            cmdline: String::new(),
        };
        let e = multiboot_boot(&opts("no-such-secret-kernel", &[]), 64).unwrap_err();
        assert_eq!(e.0, "--multiboot-kernel cannot be read: entity not found");
        let own = std::env::current_exe().unwrap();
        let own = own.to_str().unwrap();
        // The test binary is a file without a Multiboot header: it is read, then refused, and the message has no path.
        let e = multiboot_boot(&opts(own, &[]), 64).unwrap_err().0;
        assert!(e.contains("multiboot") && !e.contains(own), "{e}");
        let e = multiboot_boot(&opts(own, &["no-such-secret-module"]), 64).unwrap_err();
        assert!(!e.0.contains("secret"), "{}", e.0);
    }

    #[test]
    fn the_monitor_config_carries_the_unknown_msr_policy() {
        assert_eq!(
            vm_config(&options(&[]), None).unknown_msr,
            UnknownMsrPolicy::Fault
        );
        let config = vm_config(&options(&["--unknown-msr", "read-zero-write-ignore"]), None);
        assert_eq!(config.unknown_msr, UnknownMsrPolicy::ReadZeroWriteIgnore);
    }

    /// A scratch directory for one test, removed on drop.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("hvw-main-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_linux_input_over_the_cap_is_refused_by_flag_before_it_is_read() {
        let dir = Scratch::new("cap");
        let path = dir.0.join("secret-kernel-name.bin");
        std::fs::write(&path, [7u8; 17]).unwrap();
        let e = read_linux_file(&path, 16, "--kernel").unwrap_err().0;
        assert_eq!(e, "--kernel larger than the cap");
        assert!(!e.contains("secret"), "{e}");
        assert_eq!(read_linux_file(&path, 17, "--initrd").unwrap(), [7u8; 17]);
        let missing = dir.0.join("secret-missing");
        let e = read_linux_file(&missing, 16, "--initrd").unwrap_err().0;
        assert!(e.starts_with("--initrd cannot be read"), "{e}");
        assert!(!e.contains("secret"), "{e}");
    }

    #[test]
    fn the_linux_input_cap_is_the_guest_ram_within_the_planners_four_gib() {
        let o = options(&["--mem-mib", "64"]);
        assert_eq!(linux_input_cap(&o), 64 << 20);
        let o = options(&["--mem-mib", "4076"]);
        assert_eq!(linux_input_cap(&o), 4076 << 20);
        assert!(linux_input_cap(&o) <= MAX_LINUX_INPUT_BYTES);
        assert_eq!(MAX_LINUX_INPUT_BYTES, 4 << 30);
    }
}
