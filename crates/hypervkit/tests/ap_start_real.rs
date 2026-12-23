//! A Multiboot kernel starts its own application processors through the library path (`hypervkit_monitor::Vm`), on a real partition.
//!
//! The boot processor copies a real-mode trampoline to 0x8000, writes the memory-mapped local APIC's interrupt command
//! register for each other processor (INIT, then SIPI with vector 8 twice, with delay loops between), and waits, bounded, for
//! a shared counter. Each application processor takes a ticket from a shared dword (`lock xadd`), writes `0x10 + ticket` to
//! port 0x80, increments a done counter and then halts (or spins). The boot processor prints `AP OK` to COM1 and powers off.
//! WHP starts the processors itself (local APIC emulation, no INIT/SIPI trap bit): `docs/smp-startup-2026-12-20.md`.
//! Results: `docs/ap-start-real-run-2026-12-20.md`.
//!
//! `#[ignore]`: each test creates a hypervisor partition. The owner approved running the ignored partition tests on
//! 2026-12-20. Run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter ap_start`. 64 MiB, 2 or 4
//! processors, at most 30 s, no disk, no network.

mod stub_asm;

use hypervkit_monitor::{Ending, MultibootBoot, RunReport, Vm, VmConfig};
use std::time::{Duration, Instant};
use stub_asm::{Asm, flat_prologue, show_mem, subroutines, wrap};

const TRAMPOLINE_AT: u32 = 0x8000;
/// The number of application processors that finished (the boot processor waits for it).
const DONE_AT: u32 = 0x9004;
/// The next ticket (the application processor's id, from 0).
const TICKET_AT: u32 = 0x9008;
const ICR_LOW: u32 = 0xFEE0_0300;
const ICR_HIGH: u32 = 0xFEE0_0310;
/// The ICR's destination shorthand "all excluding self" (bits 19:18 = 0b11).
const ALL_BUT_SELF: u32 = 0x000C_0000;

/// What an application processor does when it has finished.
#[derive(Clone, Copy)]
enum Park {
    Halt,
    Spin,
    /// Writes twenty `x` to COM1 (one exit each, from the second processor's thread), then halts.
    Serial,
}

/// How the boot processor addresses the application processors.
#[derive(Clone, Copy)]
enum Target {
    /// One INIT and two SIPIs per processor, destination APIC id 1 to `cpus - 1`.
    Each,
    /// One INIT and two SIPIs with the shorthand "all excluding self".
    AllButSelf,
    /// The boot processor starts nothing and spins for ever: only the deadline ends the run.
    Never,
}

fn trampoline(park: Park) -> Vec<u8> {
    let mut rm = Asm::new(TRAMPOLINE_AT);
    rm.b(&[0xB8, 0x01, 0x00]); // mov ax, 1
    rm.b(&[0xF0, 0x0F, 0xC1, 0x06])
        .b(&u16::try_from(TICKET_AT).unwrap().to_le_bytes()); // lock xadd [ticket], ax
    rm.b(&[0x04, 0x10]); // add al, 0x10
    rm.b(&[0xE6, 0x80]); // out 0x80, al
    if matches!(park, Park::Serial) {
        rm.b(&[0xB9, 20, 0]); // mov cx, 20
        rm.label("chatter");
        rm.b(&[0xBA, 0xF8, 0x03, 0xB0, b'x', 0xEE]); // mov dx, 0x3f8; mov al, 'x'; out dx, al
        rm.j8(0xE2, "chatter"); // loop chatter
    }
    rm.b(&[0xF0, 0xFF, 0x06])
        .b(&u16::try_from(DONE_AT).unwrap().to_le_bytes()); // lock inc word [done]
    match park {
        Park::Halt | Park::Serial => {
            rm.b(&[0xFA]); // cli
            rm.label("again");
            rm.b(&[0xF4]); // hlt
            rm.j8(0xEB, "again");
        }
        Park::Spin => {
            rm.label("spin");
            rm.j8(0xEB, "spin");
        }
    }
    rm.finish()
}

fn delay(a: &mut Asm, iterations: u32, label: &'static str) {
    a.mov_r(1, iterations);
    a.label(label);
    a.b(&[0x49]); // dec ecx
    a.j8(0x75, label); // jnz
}

fn icr(a: &mut Asm, high: u32, low: u32) {
    a.mov_mem32(ICR_HIGH, high);
    a.mov_mem32(ICR_LOW, low);
}

/// The boot processor's kernel for `cpus` processors.
fn kernel(cpus: u32, park: Park, target: Target) -> Vec<u8> {
    let blob = trampoline(park);
    let blob_len = u32::try_from(blob.len()).unwrap();
    let mut a = Asm::new(stub_asm::base());
    flat_prologue(&mut a);
    a.say("S\n", "s_start");
    if matches!(target, Target::Never) {
        a.label("never");
        a.j8(0xEB, "never");
    }
    a.mov_mem32(DONE_AT, 0);
    a.mov_mem32(TICKET_AT, 0);
    a.b(&[0xFC]); // cld
    a.mov_r_label(6, "rm_blob");
    a.mov_r(7, TRAMPOLINE_AT);
    a.mov_r(1, blob_len);
    a.b(&[0xF3, 0xA4]); // rep movsb
    match target {
        Target::Each => {
            for id in 1..cpus {
                let high = id << 24;
                icr(&mut a, high, 0x0000_4500); // INIT, level assert
                delay(
                    &mut a,
                    0x40_0000,
                    Box::leak(format!("d_init{id}").into_boxed_str()),
                );
                icr(&mut a, high, 0x0000_4608); // SIPI, vector 8
                delay(
                    &mut a,
                    0x10_0000,
                    Box::leak(format!("d_sipi1_{id}").into_boxed_str()),
                );
                icr(&mut a, high, 0x0000_4608);
                delay(
                    &mut a,
                    0x10_0000,
                    Box::leak(format!("d_sipi2_{id}").into_boxed_str()),
                );
            }
        }
        Target::Never => {}
        Target::AllButSelf => {
            icr(&mut a, 0, ALL_BUT_SELF | 0x4500);
            delay(&mut a, 0x40_0000, "d_init");
            icr(&mut a, 0, ALL_BUT_SELF | 0x4608);
            delay(&mut a, 0x10_0000, "d_sipi1");
            icr(&mut a, 0, ALL_BUT_SELF | 0x4608);
            delay(&mut a, 0x10_0000, "d_sipi2");
        }
    }
    a.mov_r(1, 0x4000_0000); // the bound of the wait
    a.label("wait");
    a.load_eax(DONE_AT);
    a.b(&[0x83, 0xF8, u8::try_from(cpus - 1).unwrap()]); // cmp eax, cpus-1
    a.j8(0x73, "arrived"); // jae
    a.b(&[0x49]); // dec ecx
    a.j8(0x75, "wait");
    a.say("AP TIMEOUT\n", "k_timeout");
    a.j8(0xEB, "finish");
    a.label("arrived");
    a.say("AP OK\n", "k_ok");
    a.label("finish");
    show_mem(&mut a, "done=", "k_done", DONE_AT);
    show_mem(&mut a, "tickets=", "k_tickets", TICKET_AT);
    a.say("END\n", "k_end");
    a.call("power_off");
    subroutines(&mut a);
    a.blob("rm_blob", blob);
    wrap(&a.finish())
}

struct Run {
    report: RunReport,
    seconds: f64,
}

fn run(cpus: u8, park: Park, target: Target, limit: Duration) -> Run {
    let config = VmConfig {
        multiboot: Some(MultibootBoot {
            kernel: kernel(u32::from(cpus), park, target).into(),
            modules: Vec::new(),
            cmdline: String::new(),
            ram_mib: 64,
        }),
        ..VmConfig::default()
    };
    let mut vm = Vm::boot_multiboot_with_config(cpus, &config).expect("boot");
    let started = Instant::now();
    let report = vm.run(limit);
    let seconds = started.elapsed().as_secs_f64();
    eprintln!("cpus {cpus}, ending: {}, {seconds:.2} s", report.ending);
    eprintln!("serial: {:?}", report.serial_text());
    eprintln!("exits per vp: {:?}", report.vp_exits);
    eprintln!("port counts: {:?}", report.port_counts);
    eprintln!("cancels: {}", report.cancels);
    Run { report, seconds }
}

fn check(cpus: u8, park: Park, target: Target) -> Run {
    let result = run(cpus, park, target, Duration::from_secs(30));
    let report = &result.report;
    let text = report.serial_text();
    let aps = u32::from(cpus) - 1;
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert!(text.contains("AP OK\n"), "{text:?}");
    assert!(!text.contains("AP TIMEOUT"), "{text:?}");
    assert!(text.contains(&format!("done={aps:08X}\n")), "{text:?}");
    assert!(text.contains(&format!("tickets={aps:08X}\n")), "{text:?}");
    assert!(text.ends_with("END\n"), "{text:?}");
    assert_eq!(report.vp_exits.len(), usize::from(cpus));
    // Port 0x80 is written by the application processors only, once each.
    assert_eq!(
        report.port_counts.get(&0x80),
        Some(&aps),
        "{:?}",
        report.port_counts
    );
    for (vp, exits) in report.vp_exits.iter().enumerate().skip(1) {
        assert!(
            *exits >= 1,
            "vp {vp} produced no exit: {:?}",
            report.vp_exits
        );
    }
    result
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_two_cpus_second_processor_runs_and_halts() {
    let result = check(2, Park::Halt, Target::Each);
    assert!(result.seconds < 20.0);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_four_cpus_each_processor_runs_and_halts() {
    check(4, Park::Halt, Target::Each);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_two_cpus_power_off_while_the_second_processor_spins() {
    let result = check(2, Park::Spin, Target::Each);
    assert!(
        result.report.cancels >= 1,
        "the spinning processor was cancelled"
    );
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_four_cpus_power_off_while_the_processors_spin() {
    check(4, Park::Spin, Target::Each);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_four_cpus_with_the_all_but_self_shorthand() {
    check(4, Park::Halt, Target::AllButSelf);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_one_cpu_is_unchanged_and_never_starts_anything() {
    // With one processor the kernel finds nothing to wait for: the wait passes at once (cpus - 1 = 0).
    let result = run(1, Park::Halt, Target::Each, Duration::from_secs(30));
    let text = result.report.serial_text();
    assert_eq!(result.report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert!(text.contains("AP OK\n"), "{text:?}");
    assert_eq!(result.report.vp_exits.len(), 1);
    assert_eq!(result.report.port_counts.get(&0x80), None);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_second_processor_writes_com1_from_its_own_thread() {
    let result = check(2, Park::Serial, Target::Each);
    let text = result.report.serial_text();
    assert_eq!(text.matches('x').count(), 20, "{text:?}");
    assert_eq!(
        result.report.vp_exits[1],
        20 + 1,
        "20 serial writes and the port 0x80 write"
    );
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn ap_start_deadline_ends_the_run_when_the_second_processor_was_never_started() {
    let result = run(2, Park::Halt, Target::Never, Duration::from_secs(2));
    assert_eq!(result.report.ending, Ending::Deadline);
    assert_eq!(result.report.vp_exits[1], 0, "{:?}", result.report.vp_exits);
    assert!(
        result.seconds >= 2.0 && result.seconds < 10.0,
        "{}",
        result.seconds
    );
}
