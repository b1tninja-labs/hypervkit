//! The built `hvmkit` binary (not the library) booting a hand-assembled Multiboot kernel on a real partition:
//! `--multiboot-kernel`, `--multiboot-module`, `--multiboot-cmdline`, `--legacy-irq`, `--ide-disk` (a small image made under
//! the temp directory), and `--cpus 2`.
//!
//! `#[ignore]`: each of these tests creates a hypervisor partition. The owner approved running the ignored partition tests
//! on 2026-12-20. Run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot_cli`, or one at a time
//! with `cargo test -p hypervkit --test multiboot_cli_real -- --ignored --nocapture <name>`. The kernel is built in
//! `stub_asm/mod.rs` (a local copy of the assembler of `common/mod.rs`); the disk image and the module are written under
//! the temp directory by the test and removed afterwards. 64 MiB, one processor (two in one test), at most 20 s per guest;
//! no network, no existing VM, no image of anyone else's.

mod stub_asm;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::{Asm, EXPECTED_EAX, field, flat_prologue, newline, show_mem, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hypervkit");
const BUF: u32 = 0x20_0000;
const IDENT: u32 = 0x20_0400;
const TICKS: u32 = 0x20_0800;
const IDT_AT: u32 = 0x7_2000;
const SECTORS: usize = 4;

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hypervkit-mbcli-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A 4-sector image: sector `n` starts with `HVMKIT-SEC<n>`, the last two bytes of sector 0 are `55 AA`, the rest is a
/// counting pattern.
fn disk_image() -> Vec<u8> {
    let mut v = vec![0u8; 512 * SECTORS];
    for (i, b) in v.iter_mut().enumerate() {
        *b = u8::try_from(i % 251).unwrap();
    }
    for n in 0..SECTORS {
        let tag = format!("HVMKIT-SEC{n}");
        v[512 * n..512 * n + tag.len()].copy_from_slice(tag.as_bytes());
    }
    v[510] = 0x55;
    v[511] = 0xAA;
    v
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    seconds: f64,
}

fn run_cli(dir: &Scratch, args: &[&str]) -> Outcome {
    let out = dir.path("out.txt");
    let err = dir.path("err.txt");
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
        seconds: started.elapsed().as_secs_f64(),
    };
    eprintln!("--- args: {args:?}");
    eprintln!(
        "--- exit code: {:?} after {:.1} s",
        outcome.code, outcome.seconds
    );
    eprintln!("--- stdout:\n{}", outcome.stdout);
    eprintln!("--- stderr:\n{}", outcome.stderr);
    outcome
}

/// `out dx, al` after `mov dx, port; mov al, value`.
fn out_dx(a: &mut Asm, port: u16, value: u8) {
    a.b(&[0x66, 0xBA]).b(&port.to_le_bytes());
    a.b(&[0xB0, value, 0xEE]);
}

/// `out imm8, al` after `mov al, value`.
fn out8(a: &mut Asm, port: u8, value: u8) {
    a.b(&[0xB0, value, 0xE6, port]);
}

/// An ATA PIO command on the primary channel with one sector of data: reads 256 words to `dest` with `rep insw`.
fn ata_command(a: &mut Asm, command: u8, lba: u8, dest: u32, poll: &'static str) {
    out_dx(a, 0x1F6, 0xE0);
    out_dx(a, 0x1F2, 1);
    out_dx(a, 0x1F3, lba);
    out_dx(a, 0x1F4, 0);
    out_dx(a, 0x1F5, 0);
    out_dx(a, 0x1F7, command);
    a.label(poll);
    a.b(&[0xEC, 0xA8, 0x08]); // in al, dx; test al, 8
    a.j8(0x74, poll); // jz poll
    a.b(&[0xFC]); // cld
    a.mov_r(7, dest);
    a.mov_r(1, 256);
    a.b(&[0x66, 0xBA, 0xF0, 0x01]); // mov dx, 0x1f0
    a.b(&[0xF3, 0x66, 0x6D]); // rep insw
}

/// Prints `key`, the 16 bytes at `at` as text (NUL-terminated by the kernel) and the word at `at + 510` as `sig`.
fn show_sector(a: &mut Asm, key: &'static str, label: &'static str, at: u32, sig: &'static str) {
    a.b(&[0xC6, 0x05]).dw(at + 16).b(&[0x00]); // mov byte [at+16], 0
    a.say(key, label);
    a.mov_r(6, at);
    a.call("print_str");
    newline(a);
    a.say(sig, label_sig(label)); // before the load: print_str leaves AL = 0
    a.b(&[0x0F, 0xB7, 0x05]).dw(at + 510); // movzx eax, word [at+510]
    a.call("print_hex");
    newline(a);
}

fn label_sig(label: &'static str) -> &'static str {
    match label {
        "k_sec0" => "k_sig0",
        _ => "k_sig1",
    }
}

/// How the test kernel waits for its three PIT interrupts.
#[derive(Clone, Copy)]
enum TickWait {
    /// `sti`, then `hlt` until the count is reached (the guest is halted inside the hypervisor when the tick comes).
    Halt,
    /// `sti`, then `pause` until the count is reached (the guest is running when the tick comes).
    Spin,
    /// A busy loop of about 268 million iterations with interrupts off (the first ticks come while `IF` is clear), then
    /// `sti` and `hlt`: the tick waits until interrupts are on, and then wakes the halted guest.
    BusyThenHalt,
    /// The same busy loop, then `sti` and `pause` until the count is reached: the guest is running when interrupts come on.
    BusyThenSpin,
}

/// IDT with one gate (vector 0x20, the remapped IRQ 0), the 8259 pair remapped to 0x20 and 0x28 with only IRQ 0 unmasked,
/// the PIT's channel 0 in mode 2 at about 100 Hz, then the wait of `wait` until three interrupts were counted, and `ticks=`.
fn tick_section(a: &mut Asm, wait: TickWait) {
    a.mov_mem32(TICKS, 0);
    a.mov_mem32(IDT_AT + 0x100, 0x0010_0000);
    a.mov_mem32(IDT_AT + 0x104, 0x0000_8E00);
    a.mov_r_label(0, "isr");
    a.b(&[0x66, 0xA3]).dw(IDT_AT + 0x100); // mov [..], ax
    a.b(&[0xC1, 0xE8, 0x10]); // shr eax, 16
    a.b(&[0x66, 0xA3]).dw(IDT_AT + 0x106);
    a.mov_mem32(IDT_AT + 0x200, 0x107 | ((IDT_AT & 0xFFFF) << 16));
    a.mov_mem32(IDT_AT + 0x204, IDT_AT >> 16);
    a.b(&[0x0F, 0x01, 0x1D]).dw(IDT_AT + 0x200); // lidt
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x20),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xA0, 0x11),
        (0xA1, 0x28),
        (0xA1, 0x02),
        (0xA1, 0x01),
        (0x21, 0xFE),
        (0xA1, 0xFF),
        (0x43, 0x34),
        (0x40, 0x9C),
        (0x40, 0x2E),
    ] {
        out8(a, port, value);
    }
    if matches!(wait, TickWait::BusyThenHalt | TickWait::BusyThenSpin) {
        a.mov_r(1, 0x1000_0000); // mov ecx, 268435456
        a.label("busy");
        a.b(&[0x49]); // dec ecx
        a.j8(0x75, "busy"); // jnz
    }
    a.b(&[0xFB]); // sti
    a.label("tick_wait");
    match wait {
        TickWait::Halt | TickWait::BusyThenHalt => a.b(&[0xF4]), // hlt
        TickWait::Spin | TickWait::BusyThenSpin => a.b(&[0xF3, 0x90]), // pause
    };
    a.load_eax(TICKS);
    a.b(&[0x83, 0xF8, 0x03]); // cmp eax, 3
    a.j8(0x72, "tick_wait"); // jb
    a.b(&[0xFA]); // cli
    show_mem(a, "ticks=", "k_ticks", TICKS);
}

/// The CLI test kernel: checks the magic, prints the information structure (flags, command line, the first module's string
/// and bytes), reads sectors 0 and 1 and IDENTIFY from the IDE disk, then counts three PIT interrupts through the 8259
/// as `with_ticks` says (`None`: not at all), and powers off.
fn cli_kernel(with_disk: bool, with_ticks: Option<TickWait>) -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    a.b(&[0x3D]).dw(EXPECTED_EAX); // cmp eax, magic
    a.jcc32(0x85, "bad");
    flat_prologue(&mut a);
    a.say("MB OK\n", "k_ok");
    a.say("flags=", "k_flags");
    a.b(&[0x8B, 0x03]).call("print_hex");
    newline(&mut a);
    a.b(&[0x8B, 0x03, 0xA8, 0x04]); // mov eax,[ebx]; test al,4
    a.jcc32(0x84, "no_cmd");
    a.say("cmd=", "k_cmd");
    a.b(&[0x8B, 0x73, 0x10]).call("print_str"); // mov esi,[ebx+16]
    newline(&mut a);
    a.label("no_cmd");
    a.b(&[0x8B, 0x03, 0xA8, 0x08]); // test al, 8
    a.jcc32(0x84, "no_mods");
    show_field(&mut a, "mods=", "k_mods", 20);
    a.b(&[0x8B, 0x7B, 0x18]); // mov edi, [ebx+24]
    a.say("mstr=", "k_mstr");
    a.b(&[0x8B, 0x77, 0x08]).call("print_str"); // mov esi,[edi+8]
    newline(&mut a);
    a.say("mdat=", "k_mdat");
    a.b(&[0x8B, 0x37]); // mov esi, [edi]
    a.label("md_loop");
    a.b(&[0x3B, 0x77, 0x04]); // cmp esi, [edi+4]
    a.j8(0x73, "md_done");
    a.b(&[0xAC]).call("putc");
    a.j8(0xEB, "md_loop");
    a.label("md_done");
    newline(&mut a);
    a.label("no_mods");
    if with_disk {
        ata_command(&mut a, 0x20, 0, BUF, "poll0");
        show_sector(&mut a, "sec0=", "k_sec0", BUF, "sig0=");
        ata_command(&mut a, 0x20, 1, BUF, "poll1");
        show_sector(&mut a, "sec1=", "k_sec1", BUF, "sig1=");
        ata_command(&mut a, 0xEC, 0, IDENT, "poll2");
        show_mem(&mut a, "idsec=", "k_idsec", IDENT + 120);
    }
    if let Some(wait) = with_ticks {
        tick_section(&mut a, wait);
    }
    a.say("END\n", "k_end");
    a.call("power_off");
    a.label("bad");
    a.b(&[0x50]);
    a.say("MB BAD ", "k_bad");
    a.b(&[0x58]);
    a.call("print_hex");
    newline(&mut a);
    a.call("power_off");
    a.label("isr");
    a.b(&[0x50]); // push eax
    a.load_eax(TICKS);
    a.b(&[0x40]); // inc eax
    a.store_eax(TICKS);
    a.b(&[0xB0, 0x20, 0xE6, 0x20]); // EOI to the master
    a.b(&[0x58, 0xCF]); // pop eax; iretd
    subroutines(&mut a);
    wrap(&a.finish())
}

/// `say(key); mov eax, [ebx + off]; print_hex; newline`.
fn show_field(a: &mut Asm, key: &'static str, label: &'static str, off: u8) {
    a.say(key, label);
    a.b(&[0x8B, 0x43, off]).call("print_hex");
    newline(a);
}

fn write(dir: &Scratch, name: &str, bytes: &[u8]) -> String {
    let path = dir.path(name);
    std::fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

fn text_of(p: &Path) -> String {
    p.display().to_string()
}

#[test]
fn ide_disk_without_legacy_irq_is_a_usage_error_before_any_partition() {
    let dir = Scratch::new("usage");
    let kernel = write(&dir, "k.elf", &cli_kernel(false, None));
    let image = write(&dir, "d.img", &disk_image());
    let out = run_cli(
        &dir,
        &["run", "--multiboot-kernel", &kernel, "--ide-disk", &image],
    );
    assert_eq!(out.code, Some(2), "{}", out.stderr);
    assert!(
        out.stderr.contains("--ide-disk needs --legacy-irq"),
        "{}",
        out.stderr
    );
    assert!(
        !out.stderr.contains(&text_of(&dir.0)),
        "the path is not printed"
    );
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_kernel_with_module_cmdline_legacy_irq_and_ide_disk() {
    let dir = Scratch::new("full");
    let kernel = write(&dir, "k.elf", &cli_kernel(true, None));
    let module = write(&dir, "mod.bin", b"hello module");
    let module_arg = format!("{module}=mod one");
    let image = write(&dir, "d.img", &disk_image());
    let out = run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel,
            "--multiboot-module",
            &module_arg,
            "--multiboot-cmdline",
            "root=/dev/hd0 --verbose",
            "--legacy-irq",
            "--ide-disk",
            &image,
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
            "--verbose",
        ],
    );
    let text = &out.stdout;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(text.contains("MB OK\n"), "{text:?}");
    assert!(text.contains("cmd=root=/dev/hd0 --verbose\n"), "{text:?}");
    assert_eq!(field(text, "flags="), Some(0x24D), "{text:?}");
    assert_eq!(field(text, "mods="), Some(1), "{text:?}");
    assert!(text.contains("mstr=mod one\n"), "{text:?}");
    assert!(text.contains("mdat=hello module\n"), "{text:?}");
    assert!(text.contains("sec0=HVMKIT-SEC0"), "{text:?}");
    assert_eq!(field(text, "sig0="), Some(0xAA55), "{text:?}");
    assert!(text.contains("sec1=HVMKIT-SEC1"), "{text:?}");
    assert_eq!(field(text, "sig1="), Some(0x1312), "{text:?}");
    assert_eq!(field(text, "idsec="), Some(4), "{text:?}");
    assert!(text.contains("END\n"), "{text:?}");
    assert!(text.contains("guest powered off"), "{text:?}");
    // Three sector transfers of 256 words and six task-file writes each: the string port path served `rep insw`.
    assert!(out.stderr.contains("1f0: 768"), "{}", out.stderr);
}

/// Runs the tick kernel with `--legacy-irq` and checks that the guest's own handler counted three PIT interrupts.
///
/// History (`docs/multiboot-cli-real-run-2026-12-20.md`): until the fix of 2026-12-20 this scenario was pinned the other way
/// round by `multiboot_cli_pit_ticks_are_not_delivered_to_the_guest_observed_2026_12_20` (no `ticks=` line, `ended: deadline`,
/// `wakeups 0`). Three causes were found and each is needed: the PIT's wake-up time moved one period past `now` whenever the
/// monitor woke late, so the monitor never looked; the 8259's vector went to the emulated local APIC as a fixed interrupt,
/// which a guest that never enables its APIC drops; and an interruption written to a processor that executed `hlt` does not
/// wake it unless `HaltSuspend` is cleared with it.
fn assert_three_ticks(wait: TickWait, tag: &str) {
    let dir = Scratch::new(tag);
    let kernel = write(&dir, "k.elf", &cli_kernel(false, Some(wait)));
    let out = run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel,
            "--legacy-irq",
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
            "--verbose",
        ],
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("MB OK\n"), "{}", out.stdout);
    assert!(out.stdout.contains("ticks=00000003\n"), "{}", out.stdout);
    assert_eq!(field(&out.stdout, "ticks="), Some(3), "{}", out.stdout);
    assert!(out.stdout.contains("END\n"), "{}", out.stdout);
    assert!(out.stdout.contains("guest powered off"), "{}", out.stdout);
    assert!(
        !out.stderr.contains("ended: deadline"),
        "the run ended by itself: {}",
        out.stderr
    );
    // The handler's EOI (port 0x20) ran once per tick, on top of the kernel's own ICW1 write.
    let eois = out
        .stderr
        .split("io ports (port: count): {")
        .nth(1)
        .and_then(|rest| rest.split("20: ").nth(1))
        .and_then(|rest| rest.split([',', '}']).next())
        .and_then(|n| n.trim().parse::<u32>().ok());
    assert_eq!(eois, Some(4), "1 ICW1 + 3 EOIs: {}", out.stderr);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_pit_ticks_reach_the_guest_handler_while_it_is_halted() {
    assert_three_ticks(TickWait::Halt, "ticks-hlt");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_pit_ticks_reach_the_guest_handler_while_it_is_running() {
    assert_three_ticks(TickWait::Spin, "ticks-spin");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_pit_ticks_are_held_while_interrupts_are_off_and_delivered_after_sti() {
    assert_three_ticks(TickWait::BusyThenSpin, "ticks-window");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_pit_ticks_are_held_while_interrupts_are_off_and_delivered_to_a_halted_guest() {
    assert_three_ticks(TickWait::BusyThenHalt, "ticks-window-hlt");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_kernel_without_the_legacy_flags_boots_and_powers_off() {
    let dir = Scratch::new("plain");
    let kernel = write(&dir, "k.elf", &cli_kernel(false, None));
    let out = run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel,
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
        ],
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("MB OK\n"), "{}", out.stdout);
    assert!(out.stdout.contains("END\n"), "{}", out.stdout);
    assert!(out.stdout.contains("guest powered off"), "{}", out.stdout);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_cli_kernel_with_two_vcpus() {
    let dir = Scratch::new("smp");
    let kernel = write(&dir, "k.elf", &cli_kernel(false, None));
    let out = run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel,
            "--cpus",
            "2",
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
        ],
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stdout.contains("guest powered off"), "{}", out.stdout);
    assert!(out.stdout.contains("END\n"), "{}", out.stdout);
    // Processor 0 ran the kernel; processor 1 produced no exit at all.
    assert!(out.stderr.contains(", 0]"), "{}", out.stderr);
    assert!(out.stderr.contains("exits per vp: ["), "{}", out.stderr);
}
