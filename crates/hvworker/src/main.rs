//! The `hvworker` program. See [`hvworker::cli`] for the arguments and exit codes.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hvworker::cli::{self, Command, InitrdSource, RunOptions};
use hvworker::netsim;
use hvworker_vm::initrd::{
    KVP_DAEMON_SECONDS, hvc_writer_initrd, kvp_daemon_initrd_for, sleeper_initrd,
};
use hvworker_vm::{
    Ending, FollowHandle, FrameSource, ProbeSpec, SystemClock, TerminalFollow, Vm, VmConfig,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
            eprintln!("hvworker: {error}");
            ExitCode::from(cli::EXIT_USAGE)
        }
    }
}

fn info() {
    println!("hvworker {}", env!("CARGO_PKG_VERSION"));
    match hvworker_sys::hypervisor_present() {
        Ok(true) => println!("Windows Hypervisor Platform: present"),
        Ok(false) => println!("Windows Hypervisor Platform: not present"),
        Err(error) => println!("Windows Hypervisor Platform: unknown ({error:?})"),
    }
    println!("cpus: {} to {}", cli::MIN_CPUS, cli::MAX_CPUS);
    println!("memory: {} to {} MiB", cli::MIN_MEM_MIB, cli::MAX_MEM_MIB);
    println!("timeout: 1 to {} s", cli::MAX_TIMEOUT_SECS);
}

fn usage_failure(error: &cli::UsageError) -> ExitCode {
    eprintln!("hvworker: {error}");
    ExitCode::from(cli::EXIT_USAGE)
}

fn run(options: &RunOptions) -> ExitCode {
    let exists = |p: &Path| p.is_file();
    let kernel_path = match cli::resolve_kernel(&options.kernel, exists) {
        Ok(path) => path,
        Err(error) => return usage_failure(&error),
    };
    if let Err(error) = cli::check_initrd(&options.initrd, exists) {
        return usage_failure(&error);
    }
    let kernel = match std::fs::read(&kernel_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return usage_failure(&cli::UsageError(format!(
                "cannot read {}: {error}",
                kernel_path.display()
            )));
        }
    };
    let initrd = match &options.initrd {
        InitrdSource::None => Vec::new(),
        InitrdSource::BuiltinSleeper => sleeper_initrd(),
        InitrdSource::BuiltinHvcWriter => hvc_writer_initrd(cli::HVC_WRITER_MESSAGE),
        InitrdSource::BuiltinNetProbe => hvworker_vm::initrd_net::net_probe_initrd(),
        InitrdSource::BuiltinKvpDaemon => {
            kvp_daemon_initrd_for(options.kvp_daemon_seconds.unwrap_or(KVP_DAEMON_SECONDS))
        }
        InitrdSource::Path(path) => match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return usage_failure(&cli::UsageError(format!(
                    "cannot read {}: {error}",
                    path.display()
                )));
            }
        },
    };
    if let Some(path) = &options.fb_snapshot {
        if let Err(error) = hvworker_vm::fb::check_snapshot_path(path, Path::is_dir) {
            return usage_failure(&cli::UsageError(format!("--fb-snapshot {error}")));
        }
    }
    let sim = if options.net_switch {
        match netsim::build(options.net_peer.as_ref()) {
            Ok(sim) => Some(sim),
            Err(error) => return usage_failure(&cli::UsageError(error)),
        }
    } else {
        None
    };
    let mut config = vm_config(options, sim.as_ref());
    if let Some(path) = &options.windows_disk {
        // Opened read-only here and nowhere else; the error names the kind of failure, not the path.
        match hvworker_vm::vm::WindowsDisk::from_file(path) {
            Ok(disk) => config.windows_disk = Some(disk),
            Err(error) => {
                return usage_failure(&cli::UsageError(format!("--windows-disk: {error}")));
            }
        }
    }
    let mut vm = match Vm::boot_linux_with_config(
        &kernel,
        &initrd,
        &options.cmdline,
        cli::mem_bytes(options),
        options.cpus,
        &config,
    ) {
        Ok(vm) => vm,
        Err(error) => {
            eprintln!("hvworker: boot failed: {error}");
            return ExitCode::from(cli::EXIT_BOOT);
        }
    };
    if options.stdin_console {
        let input = vm.console_input();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                input.push(line.as_bytes());
                input.push(b"\n");
            }
        });
    }
    let report = run_with_snapshots(&mut vm, options);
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
    if let Some(sim) = &sim {
        eprint!("{}", sim.summary(options.verbose));
    }
    if report.ending == Ending::GuestPoweredOff {
        println!("guest powered off");
    }
    ExitCode::from(cli::exit_code(&report.ending))
}

/// The monitor's configuration for `options`, with the switch's backend and pump when `--net-switch` built one.
fn vm_config(options: &RunOptions, sim: Option<&netsim::NetSim>) -> VmConfig {
    VmConfig {
        net_backend: sim.map(|s| s.backend.clone()),
        net_pump: sim.map(|s| s.pump.clone()),
        shutdown: options.shutdown,
        shutdown_after: options.shutdown_after_secs.map(Duration::from_secs),
        kvp: options.kvp,
        probe: options
            .probes
            .iter()
            .map(|p| ProbeSpec::new(p.class, p.instance, &p.name))
            .collect(),
        follow: options.follow.then(|| {
            FollowHandle::new(TerminalFollow::new(
                std::io::stdout(),
                Arc::new(SystemClock::new()),
                options.timestamps,
            ))
        }),
        unknown_msr: options.unknown_msr,
        ..cli::device_config(options)
    }
}

/// Runs the guest for `--timeout-secs`, writing the framebuffer snapshots: one numbered file every `--fb-every-secs` (the run is
/// made in slices of that length; at most seven files) and the final one at the path itself when the run has ended, however
/// it ended. The report is the last slice's, with the monitor's counters over the whole run and `elapsed` the whole run's.
fn run_with_snapshots(vm: &mut Vm, options: &RunOptions) -> hvworker_vm::RunReport {
    let started = Instant::now();
    let report = hvworker_vm::report::run_sliced(
        vm,
        Duration::from_secs(options.timeout_secs),
        options.fb_every_secs.map(Duration::from_secs),
        || started.elapsed(),
        Vm::run,
        |vm, index| {
            let Some(base) = &options.fb_snapshot else {
                return false;
            };
            let Some(path) = hvworker_vm::fb::snapshot_path(base, index) else {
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
            "hvworker: no framebuffer to snapshot (no flushed GPU scanout, no boot framebuffer)"
        );
        return;
    };
    let from = match source {
        FrameSource::Gpu => "gpu scanout",
        FrameSource::BootFramebuffer => "boot framebuffer",
    };
    match hvworker_vm::fb::write_ppm(path, &frame) {
        Ok(()) => eprintln!(
            "hvworker: {from} {}x{} written to {} ({} non-black pixels)",
            frame.width(),
            frame.height(),
            path.display(),
            frame.non_black_pixels()
        ),
        Err(error) => eprintln!("hvworker: framebuffer snapshot failed: {error}"),
    }
}

/// Prints the serial text and console output, or, with `--follow`, a note that they were streamed while the guest ran.
fn print_streams(options: &RunOptions, report: &hvworker_vm::RunReport) {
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
    use hvworker_vm::UnknownMsrPolicy;

    fn options(extra: &[&str]) -> RunOptions {
        let mut args = vec!["run", "--kernel", "k"];
        args.extend_from_slice(extra);
        match cli::parse(&args).unwrap() {
            Command::Run(o) => o,
            other => panic!("not a run: {other:?}"),
        }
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
}
