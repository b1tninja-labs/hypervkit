//! The `hvworker` program. See [`hvworker::cli`] for the arguments and exit codes.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use hvworker::cli::{self, Command, InitrdSource, RunOptions};
use hvworker_vm::initrd::{
    KVP_DAEMON_SECONDS, hvc_writer_initrd, kvp_daemon_initrd_for, sleeper_initrd,
};
use hvworker_vm::{Ending, ProbeSpec, Vm, VmConfig, probe_report_text};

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
    let config = VmConfig {
        console: options.console,
        net: options.net,
        balloon: options.balloon,
        balloon_target_pages: options.balloon_target_pages,
        shutdown: options.shutdown,
        shutdown_after: options.shutdown_after_secs.map(Duration::from_secs),
        kvp: options.kvp,
        probe: options
            .probes
            .iter()
            .map(|p| ProbeSpec::new(p.class, p.instance, &p.name))
            .collect(),
        ..VmConfig::default()
    };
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
    let report = vm.run(Duration::from_secs(options.timeout_secs));
    // `Vm::run` blocks and the report is only available when it returns, so the console output is printed here.
    if options.console {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&report.console_output);
        let _ = out.flush();
    }
    println!("--- serial ---");
    println!("{}", report.serial_text());
    report.print();
    let probe_text = probe_report_text(&report);
    if !probe_text.is_empty() {
        println!("--- probe ---");
        print!("{probe_text}");
    }
    if report.ending == Ending::GuestPoweredOff {
        println!("guest powered off");
    }
    ExitCode::from(cli::exit_code(&report.ending))
}
