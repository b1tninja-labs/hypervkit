//! The built `hvworker` binary booting a hand-assembled Multiboot kernel that probes the small legacy PC devices a Mach or
//! BSD-era kernel reads at boot: the CMOS memory-size bytes, the 8042 and port 0x92 A20 gate, the DMA and page registers, the
//! VGA CRTC and status ports, the text buffer at 0xB8000 and ports of devices that are absent (floppy, second serial,
//! parallel). Every result is printed to COM1 and read back from the program's stdout.
//!
//! `#[ignore]`: each test creates a hypervisor partition (owner approved 2026-12-20). Run with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter legacy_devices`. The kernel is assembled in
//! `stub_asm/mod.rs` (read-only here); nothing is written to disk but the kernel itself, under the temp directory and removed
//! afterwards. 32 or 64 MiB, one processor, at most 20 s per guest; no network, no disk, no existing VM.

mod stub_asm;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::{Asm, field, flat_prologue, newline, show_mem, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hvworker");

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hvworker-legacy-{}-{tag}", std::process::id()));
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
        .expect("start hvworker");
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

/// Prints `key` and the byte read from `port`.
fn in_port(a: &mut Asm, key: &'static str, port: u16) {
    a.say(key, key);
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xEC, 0x0F, 0xB6, 0xC0]); // in al, dx; movzx eax, al
    a.call("print_hex");
    newline(a);
}

/// Prints `key` and the CMOS register `reg` read through 0x70 and 0x71 (`index` is what is written to 0x70, so the NMI bit
/// can be set).
fn cmos(a: &mut Asm, key: &'static str, index: u8) {
    out_port(a, 0x70, index);
    in_port(a, key, 0x71);
}

/// Reads `0xD0` (the 8042 output port) and prints its byte as `key`.
fn kbc_output_port(a: &mut Asm, key: &'static str) {
    out_port(a, 0x64, 0xD0);
    in_port(a, key, 0x60);
}

const WRAP_LOW: u32 = 0x1000;
const WRAP_HIGH: u32 = 0x10_1000;
const VGA_TEXT: u32 = 0xB_8000;

/// The probing kernel.
fn kernel() -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    flat_prologue(&mut a);
    a.say("LD OK\n", "k_ok");

    // CMOS: memory sizes, floppy, equipment, shutdown status; then the NMI-disable bit in the index.
    for (key, reg) in [
        ("c0f=", 0x0F),
        ("c10=", 0x10),
        ("c14=", 0x14),
        ("c15=", 0x15),
        ("c16=", 0x16),
        ("c17=", 0x17),
        ("c18=", 0x18),
        ("c30=", 0x30),
        ("c31=", 0x31),
        ("c34=", 0x34),
        ("c35=", 0x35),
    ] {
        cmos(&mut a, key, reg);
    }
    cmos(&mut a, "n15=", 0x80 | 0x15);
    cmos(&mut a, "c2e=", 0x2E);
    cmos(&mut a, "c2f=", 0x2F);

    // 8042: status, self-test, A20 by command and by output port, then by port 0x92.
    in_port(&mut a, "kst0=", 0x64);
    out_port(&mut a, 0x64, 0xAA);
    in_port(&mut a, "kaa=", 0x60);
    kbc_output_port(&mut a, "kd0a=");
    in_port(&mut a, "p92a=", 0x92);
    out_port(&mut a, 0x64, 0xDD);
    kbc_output_port(&mut a, "kd0b=");
    in_port(&mut a, "p92b=", 0x92);
    out_port(&mut a, 0x64, 0xD1);
    out_port(&mut a, 0x60, 0xDF);
    kbc_output_port(&mut a, "kd0c=");
    in_port(&mut a, "p92c=", 0x92);
    out_port(&mut a, 0x92, 0x00);
    in_port(&mut a, "p92d=", 0x92);
    kbc_output_port(&mut a, "kd0d=");
    out_port(&mut a, 0x92, 0x02);
    in_port(&mut a, "p92e=", 0x92);
    kbc_output_port(&mut a, "kd0e=");
    // Keyboard reset command, then the identify command.
    out_port(&mut a, 0x60, 0xFF);
    in_port(&mut a, "kack=", 0x60);
    in_port(&mut a, "kbat=", 0x60);

    // Does the A20 flag alias memory? Disable it, write 1 MiB apart, read the low one back.
    out_port(&mut a, 0x64, 0xDD);
    a.mov_mem32(WRAP_LOW, 0x1111_1111);
    a.mov_mem32(WRAP_HIGH, 0x2222_2222);
    show_mem(&mut a, "wrap=", "k_wrap", WRAP_LOW);
    out_port(&mut a, 0x64, 0xDF);

    // DMA registers, page registers, the POST port.
    out_port(&mut a, 0x0C, 0);
    out_port(&mut a, 0x04, 0x34);
    out_port(&mut a, 0x04, 0x12);
    out_port(&mut a, 0x0C, 0);
    in_port(&mut a, "dma0=", 0x04);
    in_port(&mut a, "dma1=", 0x04);
    out_port(&mut a, 0x81, 0x5A);
    in_port(&mut a, "page=", 0x81);
    out_port(&mut a, 0x80, 0xA5);
    in_port(&mut a, "dm_st=", 0x08);

    // VGA: the CRTC cursor register, the retrace bit, the text buffer.
    out_port(&mut a, 0x3D4, 0x0F);
    out_port(&mut a, 0x3D5, 0x21);
    out_port(&mut a, 0x3D4, 0x0F);
    in_port(&mut a, "crtc=", 0x3D5);
    in_port(&mut a, "vst1=", 0x3DA);
    in_port(&mut a, "vst2=", 0x3DA);
    a.b(&[0x66, 0xC7, 0x05])
        .dw(VGA_TEXT)
        .b(&0x0F41u16.to_le_bytes()); // mov word [0xB8000], 0x0F41
    a.say("vmem=", "k_vmem");
    a.b(&[0x0F, 0xB7, 0x05]).dw(VGA_TEXT); // movzx eax, word [0xB8000]
    a.call("print_hex");
    newline(&mut a);

    // Devices that are absent: floppy controller, second serial port, parallel port.
    in_port(&mut a, "fdc0=", 0x3F0);
    in_port(&mut a, "fdc4=", 0x3F4);
    in_port(&mut a, "com2=", 0x2F9);
    in_port(&mut a, "lpt=", 0x379);

    // The reset pulse is not sent here: with `--legacy-irq` it ends the run (`guest_reset_real.rs`).
    a.say("alive\n", "k_alive");
    a.say("END\n", "k_end");
    a.call("power_off");
    subroutines(&mut a);
    wrap(&a.finish())
}

fn run_kernel(tag: &str, extra: &[&str], mem_mib: &str) -> Outcome {
    let dir = Scratch::new(tag);
    let path = dir.0.join("k.elf");
    std::fs::write(&path, kernel()).unwrap();
    let path = path.to_str().unwrap().to_owned();
    let mut args = vec![
        "run",
        "--multiboot-kernel",
        &path,
        "--mem-mib",
        mem_mib,
        "--timeout-secs",
        "20",
        "--verbose",
    ];
    args.extend_from_slice(extra);
    run_cli(&dir, &args)
}

fn get(out: &Outcome, key: &str) -> Option<u32> {
    field(&out.stdout, key)
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn legacy_devices_answer_the_probes_of_a_mach_class_kernel_with_legacy_irq() {
    let out = run_kernel("on64", &["--legacy-irq"], "64");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("LD OK\n"), "{}", out.stdout);
    assert!(out.stdout.contains("END\n"), "{}", out.stdout);
    assert!(out.stdout.contains("guest powered off"), "{}", out.stdout);
    let g = |k| get(&out, k);
    // CMOS: 64 MiB of RAM.
    assert_eq!(g("c0f="), Some(0));
    assert_eq!(g("c10="), Some(0));
    assert_eq!(g("c14="), Some(0x02));
    assert_eq!((g("c15="), g("c16=")), (Some(0x80), Some(0x02)), "640 KiB");
    assert_eq!((g("c17="), g("c18=")), (Some(0x00), Some(0xFC)), "63 MiB");
    assert_eq!((g("c30="), g("c31=")), (Some(0x00), Some(0xFC)));
    assert_eq!(
        (g("c34="), g("c35=")),
        (Some(0x00), Some(0x03)),
        "48 MiB in 64 KiB units"
    );
    assert_eq!(
        g("n15="),
        Some(0x80),
        "the NMI-disable bit does not change the register read"
    );
    let sum = (g("c2e=").unwrap() << 8) | g("c2f=").unwrap();
    assert_ne!(sum, 0);
    // 8042 and port 0x92.
    assert_eq!(
        g("kst0=").unwrap() & 0x03,
        0,
        "no output, input buffer free"
    );
    assert_eq!(g("kaa="), Some(0x55));
    assert_eq!(g("kd0a="), Some(0x03));
    assert_eq!(g("p92a="), Some(0x02));
    assert_eq!(g("kd0b="), Some(0x01));
    assert_eq!(g("p92b="), Some(0x00));
    assert_eq!(g("kd0c="), Some(0x03));
    assert_eq!(g("p92c="), Some(0x02));
    assert_eq!(g("p92d="), Some(0x00));
    assert_eq!(g("kd0d="), Some(0x01));
    assert_eq!(g("p92e="), Some(0x02));
    assert_eq!(g("kd0e="), Some(0x03));
    assert_eq!((g("kack="), g("kbat=")), (Some(0xFA), Some(0xAA)));
    // The flag does not alias memory.
    assert_eq!(g("wrap="), Some(0x1111_1111));
    // DMA, VGA.
    assert_eq!((g("dma0="), g("dma1=")), (Some(0x34), Some(0x12)));
    assert_eq!(g("page="), Some(0x5A));
    assert_eq!(g("dm_st="), Some(0));
    assert_eq!(g("crtc="), Some(0x21));
    let (v1, v2) = (g("vst1=").unwrap(), g("vst2=").unwrap());
    assert_ne!(v1 & 8, v2 & 8, "the retrace bit alternates");
    assert_eq!(g("vmem="), Some(0x0F41), "0xB8000 is guest RAM");
    // Absent devices read all ones.
    for key in ["fdc0=", "fdc4=", "com2=", "lpt="] {
        assert_eq!(g(key), Some(0xFF), "{key}");
    }
    // No reset was requested (the pulse of 0xFE is exercised in `guest_reset_real.rs`).
    assert!(out.stdout.contains("alive\n"), "{}", out.stdout);
    assert!(out.stderr.contains("legacy pc: kbc"), "{}", out.stderr);
    assert!(out.stderr.contains("reset requests 0"), "{}", out.stderr);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn legacy_devices_cmos_memory_bytes_follow_the_memory_size() {
    let out = run_kernel("on128", &["--legacy-irq"], "128");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    // 127 MiB above 1 MiB is more than 65535 KiB: the 16-bit field saturates. 112 MiB above 16 MiB in 64 KiB units = 0x700.
    assert_eq!(get(&out, "c17="), Some(0xFF));
    assert_eq!(get(&out, "c18="), Some(0xFF));
    assert_eq!(get(&out, "c30="), Some(0xFF));
    assert_eq!(get(&out, "c31="), Some(0xFF));
    assert_eq!(get(&out, "c34="), Some(0x00));
    assert_eq!(get(&out, "c35="), Some(0x07));
    assert_eq!(get(&out, "c15="), Some(0x80), "base memory stays 640 KiB");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn legacy_devices_are_silent_without_legacy_irq() {
    let out = run_kernel("off64", &[], "64");
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("END\n"), "{}", out.stdout);
    for key in ["kst0=", "p92a=", "fdc0=", "com2=", "lpt="] {
        assert_eq!(get(&out, key), Some(0xFF), "{key}: {}", out.stdout);
    }
    assert_eq!(get(&out, "c15="), Some(0), "no CMOS memory bytes");
    assert!(!out.stderr.contains("legacy pc:"), "{}", out.stderr);
}
