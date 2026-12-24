//! What an exit costs on a real partition: a hand-assembled guest times its own exits with `rdtsc` and prints the samples on
//! COM1 (step 19 of `docs/refactor-plan-2026-12-23.md`, run before step 20 and again after step 22). The figure is the whole
//! round trip a guest sees: the exit, the platform, the run loop, the monitor and the entry back.
//!
//! `#[ignore]`: it creates one hypervisor partition (1 processor, 64 MiB, at most 45 s, no disk, no network). Run only with
//! the owner's word, in a release build:
//!
//! ```text
//! cargo test --release -p hypervkit --test exit_cost_real -- --ignored --nocapture
//! ```
//!
//! Time comes from the guest's own TSC, scaled by a calibration against the HPET counter the monitor serves from the host's
//! monotonic clock over 0.2 s, and checked against the host's `ProcessorClockFrequency` capability. A loop with nothing in
//! it is timed the same way and subtracted.
//!
//! Not covered: virtio PCI devices (a Multiboot guest is given none) and `VMBus` posts and signals (a guest would need long
//! mode, the hypercall page, a `SynIC` and the channel handshake before one did the
//! work the refactor moves).

mod stub_asm;

use hypervkit_monitor::legacy_pci::{E1000_IO_BASE, E1000_MEM_BASE, LegacyNic, LegacyNicKind};
use hypervkit_monitor::{Ending, MultibootBoot, Vm, VmConfig};
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Duration;
use stub_asm::{Asm, flat_prologue, newline, subroutines, wrap};

/// Instructions that exit (or nothing) per timed sample.
const PER_SAMPLE: u32 = 500;
/// Samples of each case that count. One more is taken first and dropped.
const ROUNDS: u32 = 41;

const HPET_CAPS_PERIOD: u32 = 0xFED0_0004;
const HPET_CONF: u32 = 0xFED0_0010;
const HPET_COUNTER: u32 = 0xFED0_00F0;
const IOAPIC: u32 = 0xFEC0_0000;
/// Counter ticks the calibration waits for: 0.2 s at the 10 MHz the HPET model has by default.
const CALIBRATION_TICKS: u32 = 2_000_000;

/// The first TSC reading of the interval being timed.
const T0: u32 = 0x1F_0000;
/// Rounds left.
const LEFT: u32 = 0x1F_0004;
/// The calibration results: the HPET period in femtoseconds, the ticks waited and the TSC cycles they took.
const PERIOD: u32 = 0x1F_0008;
const TICKS: u32 = 0x1F_000C;
const CYCLES: u32 = 0x1F_0010;
/// The samples, one dword each, round by round.
const TABLE: u32 = 0x20_0000;

struct Case {
    label: &'static str,
    name: &'static str,
    /// The loop body. It may change EAX and EDX only.
    body: Vec<u8>,
}

/// `mov eax, imm32`.
fn eax(value: u32) -> Vec<u8> {
    [&[0xB8][..], &value.to_le_bytes()].concat()
}

/// `mov dx, port`.
fn dx(port: u16) -> Vec<u8> {
    [&[0x66, 0xBA][..], &port.to_le_bytes()].concat()
}

/// `mov eax, [address]`.
fn load(address: u32) -> Vec<u8> {
    [&[0xA1][..], &address.to_le_bytes()].concat()
}

/// `mov [address], eax`.
fn store(address: u32) -> Vec<u8> {
    [&[0xA3][..], &address.to_le_bytes()].concat()
}

/// The cases, the one that does not exit first.
fn cases() -> Vec<Case> {
    let nic = u32::try_from(E1000_MEM_BASE).expect("below 4 GiB");
    let case = |label, name, body| Case { label, name, body };
    vec![
        case("c_base", "no exit (loop and rdtsc)", Vec::new()),
        case("c_o80", "out 0x80, unclaimed", vec![0xE6, 0x80]),
        case("c_i21", "in 0x21, PIC mask", vec![0xE4, 0x21]),
        case(
            "c_o20",
            "out 0x20, PIC end of interrupt",
            vec![0xB0, 0x20, 0xE6, 0x20],
        ),
        case("c_i40", "in 0x40, PIT counter", vec![0xE4, 0x40]),
        case(
            "c_com",
            "in 0x3FD, COM1 status",
            [dx(0x3FD), vec![0xEC]].concat(),
        ),
        case(
            "c_cf8",
            "out 0xCF8, legacy PCI config",
            [dx(0xCF8), eax(0x8000_0000), vec![0xEF]].concat(),
        ),
        case(
            "c_nio",
            "in e1000 I/O BAR",
            [dx(E1000_IO_BASE), vec![0xED]].concat(),
        ),
        case("c_apl", "load, I/O APIC window", load(IOAPIC + 0x10)),
        case(
            "c_aps",
            "store, I/O APIC select",
            [eax(1), store(IOAPIC)].concat(),
        ),
        case("c_hpl", "load, HPET counter", load(HPET_COUNTER)),
        case("c_nml", "load, e1000 status", load(nic + 0x08)),
        case(
            "c_nms",
            "store, e1000 interrupt mask clear",
            [eax(u32::MAX), store(nic + 0xD8)].concat(),
        ),
    ]
}

/// `lfence; rdtsc`.
const STAMP: [u8; 5] = [0x0F, 0xAE, 0xE8, 0x0F, 0x31];

fn kernel() -> Vec<u8> {
    let cases = cases();
    let count = u32::try_from(cases.len()).expect("a few cases");
    let mut a = Asm::new(stub_asm::base());
    flat_prologue(&mut a);
    a.say("S\n", "s_start");

    // The TSC against the HPET counter.
    a.mov_mem32(HPET_CONF, 1);
    a.load_eax(HPET_CAPS_PERIOD).store_eax(PERIOD);
    a.load_eax(HPET_COUNTER);
    a.b(&[0x89, 0xC6]); // mov esi, eax
    a.b(&STAMP).store_eax(T0);
    a.label("cal_wait");
    a.load_eax(HPET_COUNTER);
    a.b(&[0x29, 0xF0]); // sub eax, esi
    a.b(&[0x3D]).dw(CALIBRATION_TICKS); // cmp eax, imm32
    a.j8(0x72, "cal_wait"); // jb
    a.store_eax(TICKS);
    a.b(&STAMP);
    a.b(&[0x2B, 0x05]).dw(T0); // sub eax, [T0]
    a.store_eax(CYCLES);

    // The samples: every case once per round, so that a slow spell of the host falls on all of them.
    a.b(&[0xFC]); // cld
    a.mov_r(7, TABLE);
    a.mov_mem32(LEFT, ROUNDS + 1);
    a.label("round");
    for c in &cases {
        a.call(c.label);
        a.b(&[0xAB]); // stosd
    }
    a.b(&[0xFF, 0x0D]).dw(LEFT); // dec dword [LEFT]
    a.jcc32(0x85, "round"); // jnz

    for (key, label, at) in [
        ("fs=", "k_fs", PERIOD),
        ("ticks=", "k_ticks", TICKS),
        ("tsc=", "k_tsc", CYCLES),
    ] {
        stub_asm::show_mem(&mut a, key, label, at);
    }
    a.say("SAMPLES\n", "s_samples");
    a.mov_r(6, TABLE);
    a.mov_r(5, count * (ROUNDS + 1));
    a.label("dump");
    a.b(&[0xAD]); // lodsd
    a.call("print_hex");
    newline(&mut a);
    a.b(&[0x4D]); // dec ebp
    a.j8(0x75, "dump");
    a.say("END\n", "s_end");
    a.call("power_off");

    // One subroutine per case: EAX is the TSC cycles of PER_SAMPLE iterations.
    for (c, again) in cases.iter().zip([
        "l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8", "l9", "l10", "l11", "l12",
    ]) {
        a.label(c.label);
        a.b(&STAMP).store_eax(T0);
        a.mov_r(5, PER_SAMPLE);
        a.label(again);
        a.b(&c.body);
        a.b(&[0x4D]); // dec ebp
        a.j8(0x75, again);
        a.b(&STAMP);
        a.b(&[0x2B, 0x05]).dw(T0);
        a.b(&[0xC3]); // ret
    }
    subroutines(&mut a);
    wrap(&a.finish())
}

/// What the guest printed: the calibration and, for each case, its samples without the first round.
struct Measured {
    tsc_hz: f64,
    samples: Vec<Vec<u32>>,
}

fn parse(text: &str, count: usize) -> Result<Measured, String> {
    let field = |key| stub_asm::field(text, key).ok_or_else(|| format!("no {key}"));
    let seconds = f64::from(field("fs=")?) * f64::from(field("ticks=")?) * 1e-15;
    if seconds < 0.05 {
        return Err(format!("the calibration lasted only {seconds} s"));
    }
    let tsc_hz = f64::from(field("tsc=")?) / seconds;
    let (_, rest) = text.split_once("SAMPLES\n").ok_or("no samples")?;
    let (rest, _) = rest.split_once("END\n").ok_or("no end")?;
    let values: Vec<u32> = rest
        .lines()
        .map(|l| u32::from_str_radix(l.trim(), 16).map_err(|e| format!("{l:?}: {e}")))
        .collect::<Result<_, _>>()?;
    let rounds = usize::try_from(ROUNDS + 1).map_err(|e| e.to_string())?;
    if values.len() != count * rounds {
        return Err(format!("{} samples, not {count} x {rounds}", values.len()));
    }
    let samples = (0..count)
        .map(|i| values.chunks_exact(count).skip(1).map(|r| r[i]).collect())
        .collect();
    Ok(Measured { tsc_hz, samples })
}

/// The table: cycles of one exit (the no-exit median taken off), then the median in microseconds.
fn table(names: &[&str], m: &Measured) -> String {
    let sorted = |s: &[u32]| {
        let mut s: Vec<f64> = s
            .iter()
            .map(|&v| f64::from(v) / f64::from(PER_SAMPLE))
            .collect();
        s.sort_by(f64::total_cmp);
        s
    };
    let at = |s: &[f64], percent: usize| s[(s.len() - 1) * percent / 100];
    let base = at(&sorted(&m.samples[0]), 50);
    let mut out = format!(
        "no-exit loop: {base:.2} cycles per iteration (subtracted below)\n\
         | Case | median cycles | p10 | p90 | min | max | median us |\n\
         |---|---:|---:|---:|---:|---:|---:|\n"
    );
    for (name, samples) in names.iter().zip(&m.samples).skip(1) {
        let s = sorted(samples);
        let c = |percent| at(&s, percent) - base;
        writeln!(
            out,
            "| {name} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.3} |",
            c(50),
            c(10),
            c(90),
            c(0),
            c(100),
            c(50) / m.tsc_hz * 1e6,
        )
        .expect("a string");
    }
    out
}

fn config() -> VmConfig {
    VmConfig {
        chipset: true,
        legacy_irq: true,
        legacy_pc: true,
        legacy_nic: Some(LegacyNic {
            kind: LegacyNicKind::E1000,
            mac: [0x02, 0, 0, 0, 0, 1],
            link: None,
        }),
        multiboot: Some(MultibootBoot {
            kernel: kernel().into(),
            modules: Vec::new(),
            cmdline: String::new(),
            ram_mib: 64,
        }),
        ..VmConfig::default()
    }
}

#[test]
#[ignore = "needs a partition: the owner's word first; measures, in a release build"]
fn exit_cost_of_port_io_and_mmio_on_a_real_partition() {
    assert!(
        black_box(!cfg!(debug_assertions)),
        "measure a release build: cargo test --release (nothing was started)"
    );
    let names: Vec<&str> = cases().iter().map(|c| c.name).collect();
    let mut vm = Vm::boot_multiboot_with_config(1, &config()).expect("boot");
    let report = vm.run(Duration::from_secs(45));
    let text = report.serial_text();
    eprintln!(
        "ending: {} after {} exits, {:?}",
        report.ending, report.exits, report.elapsed
    );
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    let measured = parse(&text, names.len()).unwrap_or_else(|e| panic!("{e}: {text:?}"));
    let host_hz = hypervkit_whv::Capabilities::processor_clock_frequency();
    eprintln!(
        "TSC against the HPET: {:.0} Hz; host capability: {host_hz:?} Hz",
        measured.tsc_hz
    );
    eprintln!("{PER_SAMPLE} exits per sample, {ROUNDS} samples per case");
    eprintln!("{}", table(&names, &measured));
    // Every case but the first left the guest each time, or the figures are not of exits.
    let cases = u32::try_from(names.len() - 1).expect("a few cases");
    assert!(
        report.exits >= cases * PER_SAMPLE * (ROUNDS + 1),
        "{}",
        report.exits
    );
    #[allow(clippy::cast_precision_loss)] // a frequency of a few GHz
    let host_hz = host_hz.expect("the capability") as f64;
    assert!(
        (measured.tsc_hz / host_hz - 1.0).abs() < 0.02,
        "the two frequencies differ by more than 2 %: do not trust the microseconds"
    );
}

#[test]
fn the_exit_cost_kernel_assembles_with_a_loop_for_every_case() {
    let kernel = kernel();
    assert_eq!(&kernel[..4], b"\x7fELF");
    assert_eq!(&kernel[84..88], &0x1BAD_B002u32.to_le_bytes());
    for c in cases() {
        // rdtsc; mov [T0], eax; mov ebp, PER_SAMPLE; body; dec ebp; jnz back to the body
        let back = u8::try_from(256 - (c.body.len() + 3)).expect("a short body");
        let expected = [
            &STAMP[..],
            &[0xA3],
            &T0.to_le_bytes(),
            &[0xBD],
            &PER_SAMPLE.to_le_bytes(),
            &c.body,
            &[0x4D, 0x75, back],
        ]
        .concat();
        let found = kernel
            .windows(expected.len())
            .filter(|w| *w == expected)
            .count();
        assert!(found >= 1, "{}", c.name);
    }
    assert!(config().check_legacy().is_ok());
    assert!(config().check_multiboot().is_ok());
}

#[test]
fn the_exit_cost_transcript_is_read_round_by_round() {
    let mut text = "fs=05F5E100\nticks=001E8480\ntsc=2FAF0800\nSAMPLES\n".to_owned();
    for round in 0..=ROUNDS {
        for case in 0..2 {
            writeln!(text, "{:08X}", round * 10 + case).expect("a string");
        }
    }
    text.push_str("END\n");
    let m = parse(&text, 2).expect("a transcript");
    assert!((m.tsc_hz - 4e9).abs() < 1.0, "{}", m.tsc_hz);
    assert_eq!(m.samples[1].len(), 41);
    assert_eq!((m.samples[0][0], m.samples[1][40]), (10, 411));
}
