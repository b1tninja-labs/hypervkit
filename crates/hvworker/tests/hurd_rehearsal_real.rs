//! The Hurd rehearsal: the built `hvworker` binary booting a hand-assembled Multiboot kernel that does, in order, what an early
//! gnumach is believed to do at boot (`stub_asm_gnumach/mod.rs`): parse the Multiboot information, read the CMOS memory bytes,
//! probe the 8042 and the A20 gate, reprogram both 8259s, program PIT channel 0, build a GDT, an IDT and paging with an
//! identity map and a 0xC0000000 alias, take PIT interrupts through vector 0x20 with `sti` and `hlt`, probe PCI configuration
//! mechanism #1, poll COM1, and power off. No gnumach binary was available, so this is the best rehearsal that can be made;
//! what it believes a kernel does is **unconfirmed (from memory)**.
//!
//! The non-ignored tests check the assembled bytes (header, size, stub table, the mutations) and the transcript checker, and
//! need no partition. The `#[ignore]` tests each create a hypervisor partition (owner approved 2026-12-20): run them with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter hurd_rehearsal`. 64 MiB, one processor (two in one test),
//! at most 20 s per guest (3 s for the mutations); no network, no disk, no existing VM. Everything written (the kernel and two
//! dummy module files) is under the temp directory and removed afterwards.
//!
//! `docs/hurd-rehearsal-real-run-2026-12-20.md` records the measured values and the gap list.

mod stub_asm;
mod stub_asm_gnumach;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::field;
use stub_asm_gnumach::{Mutation, STUB_SIZE, STUBS, kernel, kernel_rate};

const BIN: &str = env!("CARGO_BIN_EXE_hvworker");
const CMDLINE: &str = "console=com0 root=part:1:device:hd0";
const MOD0_STRING: &str = "ext2fs --readonly -T typed ${root} $(task-create) $(task-resume)";
const MOD1_STRING: &str = "exec /hurd/exec $(exec-task=task-create)";
const MOD0_BYTES: &[u8] = b"\x7fELF-dummy-ext2fs.static";
const MOD1_BYTES: &[u8] = b"\x7fELF-dummy-ld.so.1";

/// Every step the kernel reports, in the order it reports them.
const STEPS: &[&str] = &[
    "multiboot",
    "cpuid",
    "cmos_base",
    "cmos_ext",
    "kbc_selftest",
    "a20_8042",
    "a20_port92",
    "a20_wrap",
    "pic_masks",
    "pic_idle",
    "pit_count_moves",
    "pit_status",
    "port61_refresh_toggles",
    "pit2_oneshot",
    "gdt",
    "idt",
    "paging_high_eip",
    "high_alias",
    "pit_ticks",
    "pci_mech1",
    "pci_empty_slot",
    "com1_lsr",
    "com1_divisor",
    "com1_lcr",
    "com1_scratch",
];

/// A scratch directory under the temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hvworker-hurdreh-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        Self(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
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
    seconds: f64,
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
        seconds: started.elapsed().as_secs_f64(),
    };
    eprintln!("--- args: {args:?}");
    eprintln!(
        "--- exit code: {:?} after {:.2} s",
        outcome.code, outcome.seconds
    );
    eprintln!("--- stdout:\n{}", outcome.stdout);
    eprintln!("--- stderr:\n{}", outcome.stderr);
    outcome
}

/// Boots the rehearsal kernel with the Hurd-style command line and two modules, `--legacy-irq`, 64 MiB and the given extra
/// arguments.
fn boot(tag: &str, m: Mutation, extra: &[&str], timeout_secs: &str) -> Outcome {
    boot_kernel(tag, &kernel(m), extra, timeout_secs)
}

fn boot_kernel(tag: &str, image: &[u8], extra: &[&str], timeout_secs: &str) -> Outcome {
    let dir = Scratch::new(tag);
    let k = dir.write("k.elf", image);
    let m0 = dir.write("ext2fs.static", MOD0_BYTES);
    let m1 = dir.write("ld.so.1", MOD1_BYTES);
    let a0 = format!("{m0}={MOD0_STRING}");
    let a1 = format!("{m1}={MOD1_STRING}");
    let mut args = vec![
        "run",
        "--multiboot-kernel",
        &k,
        "--multiboot-module",
        &a0,
        "--multiboot-module",
        &a1,
        "--multiboot-cmdline",
        CMDLINE,
        "--legacy-irq",
        "--mem-mib",
        "64",
        "--timeout-secs",
        timeout_secs,
        "--verbose",
    ];
    args.extend_from_slice(extra);
    run_cli(&dir, &args)
}

/// The text after `key` on its line, if the transcript has one.
fn text(out: &str, key: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.strip_prefix(key).map(str::to_owned))
}

/// What a real PC (from memory, unconfirmed) and the kernel's own checks require of a transcript; every problem found is named.
/// Steps in `gaps` are the ones the monitor is known to serve differently from a PC (the gap list of
/// `docs/hurd-rehearsal-real-run-2026-12-20.md`); they are expected to report FAIL, and the checker says so if one passes.
fn problems(o: &Outcome, gaps: &[&str]) -> Vec<String> {
    let mut p = Vec::new();
    let s = &o.stdout;
    if o.code != Some(0) {
        p.push(format!("exit code {:?}", o.code));
    }
    if !s.contains("HURD-REHEARSAL\n") {
        p.push("the kernel did not start (no HURD-REHEARSAL)".into());
    }
    for step in STEPS {
        let ok = format!("STEP {step} OK\n");
        let bad = format!("STEP {step} FAIL\n");
        let gap = gaps.contains(step);
        match (s.contains(&ok), s.contains(&bad), gap) {
            (true, _, false) | (_, true, true) => {}
            (true, _, true) => p.push(format!("{step}: passed but is listed as a known gap")),
            (_, true, false) => p.push(format!("{step}: FAIL")),
            (false, false, _) => p.push(format!("{step}: no report")),
        }
    }
    if !s.contains("END fails=") {
        p.push("no END line".into());
    }
    if !s.contains("guest powered off") {
        p.push("the guest did not power off".into());
    }
    // The values the host knows.
    let eq = |p: &mut Vec<String>, key: &str, want: u32| {
        let got = field(s, key);
        if got != Some(want) {
            p.push(format!("{key} read {got:x?}, want {want:#x}"));
        }
    };
    if s.contains("HURD-REHEARSAL\n") {
        eq(&mut p, "mods=", 2);
        eq(&mut p, "args=", 2);
        eq(&mut p, "ticks=", u32::from(stub_asm_gnumach::TICKS_WANT));
        if text(s, "cmdline=").as_deref() != Some(CMDLINE) {
            p.push(format!(
                "cmdline= read {:?}",
                text(s, "cmdline=").unwrap_or_default()
            ));
        }
        let flags = field(s, "flags=").unwrap_or(0);
        if flags & 0x24D != 0x24D {
            p.push(format!("flags= {flags:#x} lacks 0x24D"));
        }
        if !s.contains(&format!("{MOD0_STRING}\n")) || !s.contains(&format!("{MOD1_STRING}\n")) {
            p.push("a module string did not arrive".into());
        }
    }
    p
}

#[test]
fn the_kernel_is_a_multiboot_elf_with_a_checksummed_header_and_a_small_image() {
    for m in [
        Mutation::None,
        Mutation::WrongIcw2,
        Mutation::WrongMask,
        Mutation::NoEoi,
        Mutation::WrongPitChannel,
    ] {
        let k = kernel(m);
        assert_eq!(&k[..4], b"\x7fELF", "{m:?}");
        let word = |at: usize| u32::from_le_bytes(k[at..at + 4].try_into().unwrap());
        assert_eq!(word(84), 0x1BAD_B002, "{m:?}: Multiboot magic at offset 84");
        assert_eq!(
            word(84).wrapping_add(word(88)).wrapping_add(word(92)),
            0,
            "{m:?}: the header checksum"
        );
        assert_eq!(word(88) & 2, 2, "{m:?}: memory information requested");
        // The A20 wrap test writes at 0x104000, so the image must end before it; the scratch variables are at 4 MiB.
        assert!(k.len() < 0x3000, "{m:?}: {} bytes", k.len());
        assert!(k.len() > 1500, "{m:?}: {} bytes", k.len());
    }
}

#[test]
fn the_exception_stub_table_has_one_distinct_stub_for_every_vector() {
    let k = kernel(Mutation::None);
    let first = [0x6Au8, 0x00, 0xE8];
    let at = k
        .windows(3)
        .position(|w| w == first)
        .expect("the stub table");
    let mut target = None;
    for v in 0..STUBS {
        let s = &k[at + usize::from(v) * STUB_SIZE..][..STUB_SIZE];
        assert_eq!(&s[..3], &[0x6A, v, 0xE8], "stub {v}");
        assert_eq!(s[7], 0x90, "stub {v} is padded");
        // The call's absolute target (file offset of the end of the call plus rel32) is the same for every stub.
        let rel = i32::from_le_bytes(s[3..7].try_into().unwrap());
        let end = i64::try_from(at + usize::from(v) * STUB_SIZE + 7).unwrap();
        let abs = end + i64::from(rel);
        assert_eq!(*target.get_or_insert(abs), abs, "stub {v}");
        assert!(abs > 0 && abs < i64::try_from(k.len()).unwrap(), "stub {v}");
    }
}

#[test]
fn each_mutation_changes_the_image_in_one_place_only() {
    let base = kernel(Mutation::None);
    for (m, want) in [
        (Mutation::WrongIcw2, 1usize),
        (Mutation::WrongMask, 1),
        (Mutation::WrongPitChannel, 1),
    ] {
        let k = kernel(m);
        assert_eq!(k.len(), base.len(), "{m:?} keeps the size");
        let diff = k.iter().zip(&base).filter(|(a, b)| a != b).count();
        assert_eq!(diff, want, "{m:?}");
    }
    // Removing the EOI removes four bytes of code (`mov al,0x20; out 0x20,al`): the image is shorter, never longer.
    let no_eoi = kernel(Mutation::NoEoi);
    assert_eq!(no_eoi.len() + 4, base.len());
}

#[test]
fn the_checker_names_every_kind_of_problem() {
    let ok_step = |name: &str| format!("STEP {name} OK\n");
    let mut good = String::from("HURD-REHEARSAL\nflags=0000024D\nmods=00000002\nargs=00000002\n");
    writeln!(good, "cmdline={CMDLINE}").unwrap();
    writeln!(good, "mod 00101000 00101010 {MOD0_STRING}").unwrap();
    writeln!(good, "mod 00102000 00102010 {MOD1_STRING}").unwrap();
    for s in STEPS {
        good.push_str(&ok_step(s));
    }
    good.push_str("ticks=0000000B\nEND fails=00000000\nguest powered off\n");
    let o = |stdout: String| Outcome {
        code: Some(0),
        stdout,
        stderr: String::new(),
        seconds: 0.0,
    };
    assert_eq!(problems(&o(good.clone()), &[]), Vec::<String>::new());
    let failed = good.replace("STEP gdt OK", "STEP gdt FAIL");
    assert_eq!(problems(&o(failed), &[]), vec!["gdt: FAIL".to_owned()]);
    let missing = good.replace("STEP idt OK\n", "");
    assert_eq!(
        problems(&o(missing), &[]),
        vec!["idt: no report".to_owned()]
    );
    let no_ticks = good.replace("ticks=0000000B", "ticks=00000001");
    assert_eq!(problems(&o(no_ticks), &[]).len(), 1);
    let gap_passes = problems(&o(good.clone()), &["gdt"]);
    assert_eq!(
        gap_passes,
        vec!["gdt: passed but is listed as a known gap".to_owned()]
    );
    let gap_fails = good.replace("STEP gdt OK", "STEP gdt FAIL");
    assert_eq!(problems(&o(gap_fails), &["gdt"]), Vec::<String>::new());
    let mut bad_exit = o(good);
    bad_exit.code = Some(1);
    assert_eq!(problems(&bad_exit, &[]).len(), 1);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_one_cpu_with_legacy_irq() {
    let out = boot("one", Mutation::None, &[], "20");
    let mut found = problems(&out, GAPS);
    found.extend(pins(&out));
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_two_cpus_with_smp_tables_still_completes_on_the_boot_processor() {
    let out = boot(
        "smp",
        Mutation::None,
        &["--cpus", "2", "--multiboot-smp-tables"],
        "20",
    );
    let found = problems(&out, GAPS);
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(
        field(&out.stdout, "mpfp="),
        Some(0xF_0000),
        "{}",
        out.stdout
    );
    assert_eq!(
        field(&out.stdout, "rsdp="),
        Some(0xE_0000),
        "{}",
        out.stdout
    );
    assert!(
        out.stderr.contains("multiboot smp tables: 2 cpus"),
        "{}",
        out.stderr
    );
}

/// What the monitor served on 2026-12-20 for the 64 MiB, one processor, `--legacy-irq` run, pinned so that a change is noticed.
/// Each is also what a PC with 64 MiB would plausibly give (unconfirmed), except where `docs/hurd-rehearsal-real-run-2026-12-20.md`
/// lists a difference (`mem_lower` 636 against the CMOS's 640).
fn pins(o: &Outcome) -> Vec<String> {
    let s = &o.stdout;
    let mut p = Vec::new();
    for (key, want) in [
        ("mem_lower=", 0x27C),
        ("mem_upper=", 0xFC00),
        ("mmaps=", 3),
        ("mmavail=", 0x03F9_F000),
        ("cmos_base=", 0x280),
        ("cmos_ext=", 0xFC00),
        ("cmos_ext2=", 0xFC00),
        ("cmos_hi64k=", 0x300),
        ("rtc_b=", 0x02),
        ("kbst=", 0x14),
        ("kaa=", 0x55),
        ("kd0=", 0x03),
        ("p92=", 0x02),
        ("wrap=", 0x1111_1111),
        ("imr=", 0xFFFF),
        ("irr=", 0),
        ("isr=", 0),
        ("pitst=", 0xB4),
        ("cr0=", 0x8001_0011),
        ("cf8=", 0x8000_0000),
        ("pcicount=", 1),
        ("pci31=", 0xFFFF_FFFF),
        ("ide1f7=", 0xFF),
        ("ide177=", 0xFF),
        ("ide3f6=", 0xFF),
        ("lsr=", 0x60),
        ("iir=", 0x01),
        ("msr=", 0x00),
    ] {
        let got = field(s, key);
        if got != Some(want) {
            p.push(format!("{key} read {got:x?}, pinned {want:#x}"));
        }
    }
    if !s.contains("pci 00000000 00081B36 06000000\n") {
        p.push("the one PCI function is not 1B36:0008, class 06 00 00".into());
    }
    if text(s, "loader=").as_deref() != Some("hvworker") {
        p.push(format!("loader= {:?}", text(s, "loader=")));
    }
    p
}

/// Steps the monitor serves differently from a PC; see `docs/hurd-rehearsal-real-run-2026-12-20.md`.
const GAPS: &[&str] = &[];

/// A defective kernel must be caught by the checker: the run either reports the failure or never finishes.
fn assert_mutation_is_caught(tag: &str, m: Mutation, must_name: &str) {
    let out = boot(tag, m, &[], "3");
    let found = problems(&out, GAPS);
    assert!(!found.is_empty(), "{m:?} went unnoticed:\n{}", out.stdout);
    assert!(
        found.iter().any(|f| f.contains(must_name)),
        "{m:?}: {found:#?}"
    );
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_mutation_wrong_icw2_is_caught() {
    assert_mutation_is_caught("m-icw2", Mutation::WrongIcw2, "pit_ticks");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_mutation_wrong_mask_is_caught() {
    assert_mutation_is_caught("m-mask", Mutation::WrongMask, "pit_ticks");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_mutation_missing_eoi_is_caught() {
    assert_mutation_is_caught("m-eoi", Mutation::NoEoi, "pit_ticks");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_mutation_wrong_pit_channel_is_caught() {
    assert_mutation_is_caught("m-pit", Mutation::WrongPitChannel, "pit_");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn hurd_rehearsal_tick_rate_against_the_rtc_seconds() {
    let mut rates = Vec::new();
    for i in 0..3 {
        let o = boot_kernel(&format!("rtc-rate-{i}"), &kernel_rate(), &[], "30");
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let run = field(&o.stdout, "ticks_per_s_run=").expect("ticks_per_s_run=");
        let hlt = field(&o.stdout, "ticks_per_s_hlt=").expect("ticks_per_s_hlt=");
        eprintln!(
            "RATE run {i}: PIT interrupts in one RTC second (programmed 100 Hz): {run} while the guest ran, {hlt} while it was halted"
        );
        rates.push((run, hlt));
    }
    eprintln!("RATE {rates:?}");
    for (run, hlt) in rates {
        // A PC gives 100 in both cases. While the guest runs the monitor delivers every tick (measured 100 in six runs).
        assert!((97..=103).contains(&run), "running: {run}");
        // GAP 1 (docs/hurd-rehearsal-real-run-2026-12-20.md): while the guest is halted only about 65 to 70 arrive (measured
        // 66, 69, 70, then 66, 66, 66), the rest are coalesced. This pins the observation; when the monitor's wait is fixed
        // the bound becomes 97..=103 like the running case.
        assert!((50..=85).contains(&hlt), "halted: {hlt}");
    }
}
