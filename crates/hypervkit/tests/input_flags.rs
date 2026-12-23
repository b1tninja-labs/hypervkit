//! F14 and F20 of `docs/security-review-2-2026-12-20.md`, through the program and the parser: the path policy reaches
//! `--kernel`, `--initrd`, `--multiboot-kernel` and `--multiboot-module` before any file is probed; a non-Unicode argument
//! is a usage error, not a panic; `Debug` of the options prints no path; the `=` rule of `--multiboot-module` is pinned.
//! No partition is started: every run below ends in the argument checks.

use hypervkit::cli::{self, Command, EXIT_USAGE, parse, parse_multiboot_module};
use std::process::Command as Process;

const BIN: &str = env!("CARGO_BIN_EXE_hypervkit");
const UNC: &str = r"\\nonexistent-host.invalid\share\file";

fn run(args: &[&str]) -> (i32, String) {
    let out = Process::new(BIN).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn usage_refusal(args: &[&str], flag: &str) {
    let (code, err) = run(args);
    assert_eq!(code, i32::from(EXIT_USAGE), "{args:?}: {err}");
    assert!(
        err.contains(&format!("{flag} is on a network path, which is refused")),
        "{args:?}: {err}"
    );
    assert!(!err.contains("nonexistent"), "the path leaked: {err}");
}

#[test]
fn every_input_flag_refuses_a_network_path_and_names_itself() {
    usage_refusal(&["run", "--kernel", UNC], "--kernel");
    usage_refusal(
        &["run", "--kernel", r"C:\hvw-no-such-kernel", "--initrd", UNC],
        "--initrd",
    );
    usage_refusal(&["run", "--multiboot-kernel", UNC], "--multiboot-kernel");
    usage_refusal(
        &[
            "run",
            "--multiboot-kernel",
            r"C:\hvw-no-such-kernel",
            "--multiboot-module",
            &format!("{UNC}=m"),
        ],
        "--multiboot-module #1",
    );
}

#[test]
fn a_device_path_names_its_flag_too() {
    let (code, err) = run(&["run", "--kernel", r"\\.\PhysicalDrive0"]);
    assert_eq!(code, i32::from(EXIT_USAGE), "{err}");
    assert!(
        err.contains("--kernel names a device or a stream, which is refused"),
        "{err}"
    );
}

#[cfg(windows)]
#[test]
fn a_non_unicode_argument_is_a_usage_error_not_a_panic() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    let bad = OsString::from_wide(&[0x68, 0xD800, 0x69]);
    let out = Process::new(BIN).arg("run").arg(&bad).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_USAGE)), "{err}");
    assert!(err.contains("argument 2 is not valid Unicode"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

fn options(args: &[&str]) -> cli::RunOptions {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    match parse(&args).unwrap() {
        Command::Run(o) => o,
        other => panic!("{other:?}"),
    }
}

#[test]
fn debug_of_the_options_prints_no_path() {
    let o = options(&[
        "run",
        "--kernel",
        r"C:\secret-dir\kernel-name",
        "--initrd",
        r"C:\secret-dir\initrd-name",
        "--gpu",
        "640x480",
        "--fb-snapshot",
        r"C:\secret-dir\snap-name",
    ]);
    let text = format!("{o:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(!text.contains("kernel-name"), "{text}");
    assert!(text.contains("<path>"), "{text}");
    // The rest of the options is still there.
    assert!(text.contains("cpus"), "{text}");

    let o = options(&[
        "run",
        "--kernel",
        "wsl",
        "--guest-dialect",
        "windows",
        "--windows-disk",
        r"C:\secret-dir\disk-name",
    ]);
    let text = format!("{o:?}");
    assert!(
        !text.contains("secret") && !text.contains("disk-name"),
        "{text}"
    );

    let o = options(&[
        "run",
        "--multiboot-kernel",
        r"C:\secret-dir\mb-kernel",
        "--multiboot-module",
        r"C:\secret-dir\mod-file=modstring",
        "--legacy-irq",
        "--ide-disk",
        r"C:\secret-dir\ide-name",
    ]);
    let text = format!("{o:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(
        !text.contains("mod-file") && !text.contains("ide-name"),
        "{text}"
    );
    // The module string is what the guest is told; it is not a path and stays visible.
    assert!(text.contains("modstring"), "{text}");
}

#[test]
fn a_module_value_splits_at_the_first_equals_and_a_path_with_equals_names_another_file() {
    let m = parse_multiboot_module(r"C:\mods\a.bin=name", 0).unwrap();
    assert_eq!(m.path.to_str(), Some(r"C:\mods\a.bin"));
    assert_eq!(m.string, "name");
    // Further `=` belong to the string.
    let m = parse_multiboot_module(r"C:\mods\a.bin=k=v=w", 0).unwrap();
    assert_eq!(m.path.to_str(), Some(r"C:\mods\a.bin"));
    assert_eq!(m.string, "k=v=w");
    // A path that contains `=` is cut there: the path is the text before it, a different file.
    let m = parse_multiboot_module(r"C:\dir=x\mod.bin", 0).unwrap();
    assert_eq!(m.path.to_str(), Some(r"C:\dir"));
    assert_eq!(m.string, r"x\mod.bin");
    // No `=`: all path, the file name is the string.
    let m = parse_multiboot_module(r"C:\mods\plain.bin", 0).unwrap();
    assert_eq!(m.path.to_str(), Some(r"C:\mods\plain.bin"));
    assert_eq!(m.string, "plain.bin");
    // A leading `=` leaves an empty path, which is refused, and so is an empty string.
    assert!(parse_multiboot_module("=name", 0).is_err());
    assert!(parse_multiboot_module(r"C:\a.bin=", 0).is_err());
}
