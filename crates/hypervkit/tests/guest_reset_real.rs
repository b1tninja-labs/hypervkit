//! The built `hvmkit` binary booting a hand-assembled Multiboot kernel that asks the legacy PC platform for a reset: the
//! 8042 command 0xFE, and bit 0 of system control port A (0x92). With `--legacy-irq` (which attaches the small PC devices)
//! the run ends as `Ending::GuestReset` at the exit that wrote the request: the text after the write never appears, the
//! report says `ended: guest reset` and the program prints `guest reset`. Without `--legacy-irq`, and for a write to port
//! 0x92 that leaves bit 0 clear, nothing is recorded and the guest runs on to its power-off.
//!
//! `#[ignore]`: each test creates a hypervisor partition (owner approved 2026-12-20). Run with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter guest_reset`. The kernel is assembled in
//! `stub_asm/mod.rs` (read-only here); nothing is written to disk but the kernel itself, under the temp directory and removed
//! afterwards. 64 MiB, one processor, at most 20 s per guest; no network, no disk, no existing VM.

mod stub_asm;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::{Asm, flat_prologue, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hypervkit");

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hypervkit-reset-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_cli(dir: &Scratch, args: &[&str]) -> Outcome {
    let out = dir.0.join("out.txt");
    let err = dir.0.join("err.txt");
    let started = Instant::now();
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).unwrap())
        .stderr(std::fs::File::create(&err).unwrap())
        .spawn()
        .expect("start hvmkit");
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break Some(status);
        }
        if started.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let outcome = Outcome {
        code: status.and_then(|s| s.code()),
        stdout: std::fs::read_to_string(&out).unwrap_or_default(),
        stderr: std::fs::read_to_string(&err).unwrap_or_default(),
    };
    eprintln!("--- args: {args:?}");
    eprintln!("--- exit code: {:?}", outcome.code);
    eprintln!("--- stdout:\n{}", outcome.stdout);
    eprintln!("--- stderr:\n{}", outcome.stderr);
    outcome
}

/// `mov dx, port; mov al, value; out dx, al`.
fn out_port(a: &mut Asm, port: u16, value: u8) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xB0, value, 0xEE]);
}

/// A kernel that says `before`, writes `value` to `port`, says `after` and powers off.
fn kernel(port: u16, value: u8) -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    flat_prologue(&mut a);
    a.say("LD OK\n", "k_ok");
    a.say("before\n", "k_before");
    out_port(&mut a, port, value);
    a.say("after\n", "k_after");
    a.call("power_off");
    subroutines(&mut a);
    wrap(&a.finish())
}

fn run_kernel(tag: &str, port: u16, value: u8, extra: &[&str]) -> Outcome {
    let dir = Scratch::new(tag);
    let path = dir.0.join("k.elf");
    std::fs::write(&path, kernel(port, value)).unwrap();
    let path = path.to_str().unwrap().to_owned();
    let mut args = vec![
        "run",
        "--multiboot-kernel",
        &path,
        "--mem-mib",
        "64",
        "--timeout-secs",
        "20",
        "--verbose",
    ];
    args.extend_from_slice(extra);
    run_cli(&dir, &args)
}

fn assert_reset(out: &Outcome) {
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("before\n"), "{}", out.stdout);
    assert!(
        !out.stdout.contains("after\n"),
        "the run ends at the write: {}",
        out.stdout
    );
    assert!(out.stdout.contains("guest reset\n"), "{}", out.stdout);
    assert!(!out.stdout.contains("guest powered off"), "{}", out.stdout);
    assert!(out.stderr.contains("ended: guest reset"), "{}", out.stderr);
    assert!(out.stderr.contains("reset requests 1"), "{}", out.stderr);
}

fn assert_ran_on(out: &Outcome) {
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("after\n"), "{}", out.stdout);
    assert!(out.stdout.contains("guest powered off"), "{}", out.stdout);
    assert!(!out.stdout.contains("guest reset"), "{}", out.stdout);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn guest_reset_by_the_8042_command_0xfe_ends_the_run() {
    assert_reset(&run_kernel("kbc", 0x64, 0xFE, &["--legacy-irq"]));
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn guest_reset_by_port_0x92_bit_0_ends_the_run() {
    assert_reset(&run_kernel("p92", 0x92, 0x03, &["--legacy-irq"]));
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn guest_reset_is_not_requested_by_a_port_0x92_write_that_leaves_bit_0_clear() {
    let out = run_kernel("p92a20", 0x92, 0x02, &["--legacy-irq"]);
    assert_ran_on(&out);
    assert!(out.stderr.contains("reset requests 0"), "{}", out.stderr);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn guest_reset_is_not_seen_without_legacy_irq() {
    let out = run_kernel("off", 0x64, 0xFE, &[]);
    assert_ran_on(&out);
    assert!(!out.stderr.contains("legacy pc:"), "{}", out.stderr);
}
