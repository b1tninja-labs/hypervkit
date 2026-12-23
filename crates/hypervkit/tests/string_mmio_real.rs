//! String instructions (`rep stos`, `rep movs`) against an MMIO window the monitor emulates, on a real partition.
//!
//! `#[ignore]`: each test creates a hypervisor partition. The owner approved running the ignored partition tests on
//! 2026-12-20. Run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter string_mmio`, or one at a time with
//! `cargo test -p hypervkit --test string_mmio_real -- --ignored --nocapture <name>`. Each test boots a hand-assembled
//! Multiboot kernel (`stub_asm/mod.rs`) with the chipset (I/O APIC at 0xFEC00000, HPET at 0xFED00000) and no legacy
//! interrupt device, runs one string instruction in protected mode without paging, in real mode with 32-bit or 16-bit
//! addressing, or with paging on, and prints what the instruction left in the registers and in guest RAM. 64 MiB, one
//! processor, 10 s; no disk, no network, no kernel of anyone else's.

mod stub_asm;

use hypervkit_monitor::{Ending, MultibootBoot, RunReport, Vm, VmConfig};
use std::time::Duration;
use stub_asm::{Asm, PD_AT, SEL_DATA, SEL_IOAPIC16, SEL_IOAPIC32, field, pm_kernel, rm_kernel};

const IOAPIC: u32 = 0xFEC0_0000;
const HPET: u32 = 0xFED0_0000;
const BUF: u32 = 0x20_0000;
const SEL_OUT: u32 = 0x20_0F00;

type Dump = (&'static str, &'static str, u32);

fn run(name: &str, kernel: Vec<u8>) -> (RunReport, String) {
    let config = VmConfig {
        chipset: true,
        multiboot: Some(MultibootBoot {
            kernel: kernel.into(),
            modules: Vec::new(),
            cmdline: String::new(),
            ram_mib: 64,
        }),
        ..VmConfig::default()
    };
    let mut vm = Vm::boot_multiboot_with_config(1, &config).expect("boot");
    let report = vm.run(Duration::from_secs(10));
    let text = report.serial_text();
    eprintln!("=== {name}");
    eprintln!("ending: {}", report.ending);
    eprintln!("serial: {text:?}");
    eprintln!("mmio_string_elements: {}", report.mmio_string_elements);
    eprintln!("mmio_refusals: {:?}", report.mmio_refusals);
    eprint!("{}", report.mmio_string_text());
    eprint!("{}", report.mmio_refusals_text());
    (report, text)
}

/// `mov eax/ecx/esi/edi, imm` in 32-bit code.
fn regs(a: &mut Asm, eax: u32, ecx: u32, esi: u32, edi: u32) {
    a.mov_r(0, eax).mov_r(1, ecx).mov_r(6, esi).mov_r(7, edi);
}

fn fill(a: &mut Asm, addr: u32, dwords: u32, value: u32) {
    a.b(&[0xFC]);
    regs(a, value, dwords, 0, addr);
    a.b(&[0xF3, 0xAB]);
}

/// The plain (non-string) read of the I/O APIC's `IOREGSEL`, parked at [`SEL_OUT`] for the epilogue.
fn read_sel(a: &mut Asm) {
    a.b(&[0xFC]);
    a.load_eax(IOAPIC).store_eax(SEL_OUT);
}

const SEL_DUMP: [Dump; 1] = [("sel=", "d_sel", SEL_OUT)];

fn ram_dumps(base: u32) -> Vec<Dump> {
    const KEYS: [(&str, &str); 8] = [
        ("r0=", "d_r0"),
        ("r1=", "d_r1"),
        ("r2=", "d_r2"),
        ("r3=", "d_r3"),
        ("r4=", "d_r4"),
        ("r5=", "d_r5"),
        ("r6=", "d_r6"),
        ("r7=", "d_r7"),
    ];
    KEYS.iter()
        .enumerate()
        .map(|(i, (k, l))| (*k, *l, base + 4 * u32::try_from(i).unwrap()))
        .collect()
}

fn mov_es(a: &mut Asm, sel: u16) {
    a.b(&[0x66, 0xB8]).b(&sel.to_le_bytes()).b(&[0x8E, 0xC0]);
}

fn mov_ds(a: &mut Asm, sel: u16) {
    a.b(&[0x66, 0xB8]).b(&sel.to_le_bytes()).b(&[0x8E, 0xD8]);
}

/// The run ended on an exit for the instruction's continuation: the same `rep` instruction at `gpa`.
fn assert_continuation_exit(report: &RunReport, gpa: &str, opcode: &str) {
    let Ending::Unhandled(why) = &report.ending else {
        panic!("expected an unhandled exit: {}", report.ending);
    };
    assert!(why.contains(&format!("gpa: {gpa}")), "{why}");
    assert!(
        why.contains(&format!("instruction_bytes: [{opcode}")),
        "{why}"
    );
    assert!(
        report.mmio_refusals.is_empty(),
        "{:?}",
        report.mmio_refusals
    );
}

fn report_line(text: &str, key: &str) -> u32 {
    field(text, key).unwrap_or_else(|| panic!("no {key} in {text:?}"))
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_stosd_8_to_the_ioapic_completes() {
    let kernel = pm_kernel(
        |a| {
            a.b(&[0xFC]);
            regs(a, 1, 8, 0, IOAPIC);
            a.b(&[0xF3, 0xAB]); // rep stosd
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_rep_stosd_8", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 32);
    assert_eq!(report_line(&text, "sel="), 1);
    assert_eq!(report.mmio_string_elements, 8);
    assert!(report.mmio_refusals.is_empty());
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_movsd_8_from_the_ioapic_completes() {
    let kernel = pm_kernel(
        |a| {
            a.mov_mem32(IOAPIC, 1); // IOREGSEL = 1 (the version register), a plain store
            fill(a, BUF, 8, 0xA5A5_A5A5);
            regs(a, 0, 8, IOAPIC, BUF);
            a.b(&[0xF3, 0xA5]); // rep movsd
        },
        |_| {},
        &ram_dumps(BUF),
    );
    let (report, text) = run("pm32_rep_movsd_8", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    // Element 0 is IOREGSEL (1), element 4 is IOWIN with the version register selected (24 pins, version 0x20); the
    // offsets in between are unmapped in the model and read as ones.
    assert_eq!(report_line(&text, "r0="), 1);
    assert_eq!(report_line(&text, "r4="), 0x0017_0020);
    for key in ["r1=", "r2=", "r3=", "r5=", "r6=", "r7="] {
        assert_eq!(report_line(&text, key), u32::MAX, "{key}");
    }
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "esi="), IOAPIC + 32);
    assert_eq!(report_line(&text, "edi="), BUF + 32);
    assert_eq!(report.mmio_string_elements, 8);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_stosb_16_to_the_ioapic_completes() {
    let kernel = pm_kernel(
        |a| {
            a.b(&[0xFC]);
            regs(a, 3, 16, 0, IOAPIC);
            a.b(&[0xF3, 0xAA]); // rep stosb
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_rep_stosb_16", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 16);
    assert_eq!(report.mmio_string_elements, 16);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_movsb_4_from_ram_to_the_ioapic_completes() {
    let kernel = pm_kernel(
        |a| {
            a.mov_mem32(BUF, 2);
            a.b(&[0xFC]);
            regs(a, 0, 4, BUF, IOAPIC);
            a.b(&[0xF3, 0xA4]); // rep movsb
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_rep_movsb_4_to_device", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "esi="), BUF + 4);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 4);
    assert_eq!(report.mmio_string_elements, 4);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_std_rep_stosd_5_walks_down_through_the_ioapic() {
    let kernel = pm_kernel(
        |a| {
            a.mov_mem32(IOAPIC, 0x11);
            a.b(&[0xFD]); // std
            regs(a, 0x0100_0000, 5, 0, IOAPIC + 0x10);
            a.b(&[0xF3, 0xAB]);
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_std_rep_stosd_5", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 0x10 - 20);
    assert_eq!(report.mmio_string_elements, 5);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_movs_from_the_hpet_equals_plain_reads() {
    let mut dumps = Vec::new();
    for (i, (k, l)) in [
        ("p0=", "d_p0"),
        ("p1=", "d_p1"),
        ("p2=", "d_p2"),
        ("p3=", "d_p3"),
    ]
    .iter()
    .enumerate()
    {
        dumps.push((*k, *l, 0x20_0100 + 4 * u32::try_from(i).unwrap()));
    }
    for (i, (k, l)) in [
        ("w0=", "d_w0"),
        ("w1=", "d_w1"),
        ("w2=", "d_w2"),
        ("w3=", "d_w3"),
    ]
    .iter()
    .enumerate()
    {
        dumps.push((*k, *l, 0x20_0200 + 4 * u32::try_from(i).unwrap()));
    }
    for (i, (k, l)) in [
        ("b0=", "d_b0"),
        ("b1=", "d_b1"),
        ("b2=", "d_b2"),
        ("b3=", "d_b3"),
    ]
    .iter()
    .enumerate()
    {
        dumps.push((*k, *l, 0x20_0300 + 4 * u32::try_from(i).unwrap()));
    }
    let kernel = pm_kernel(
        |a| {
            for i in 0..4 {
                a.load_eax(HPET + 4 * i).store_eax(0x20_0100 + 4 * i);
            }
            a.b(&[0xFC]);
            regs(a, 0, 4, HPET, 0x20_0200);
            a.b(&[0xF3, 0xA5]); // rep movsd
            regs(a, 0, 16, HPET, 0x20_0300);
            a.b(&[0xF3, 0xA4]); // rep movsb
        },
        |_| {},
        &dumps,
    );
    let (report, text) = run("pm32_hpet_movs", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    for i in 0..4 {
        assert_eq!(
            report_line(&text, &format!("w{i}=")),
            report_line(&text, &format!("p{i}=")),
            "dword {i}: {text:?}"
        );
        assert_eq!(
            report_line(&text, &format!("b{i}=")),
            report_line(&text, &format!("p{i}=")),
            "byte-wise dword {i}: {text:?}"
        );
    }
    assert_eq!(report.mmio_string_elements, 4 + 16);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_stosb_4096_to_the_ioapic_page_completes_exactly() {
    let kernel = pm_kernel(
        |a| {
            a.b(&[0xFC]);
            regs(a, 3, 4096, 0, IOAPIC);
            a.b(&[0xF3, 0xAA]);
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_rep_stosb_4096", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 4096);
    assert_eq!(report.mmio_string_elements, 4096);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_stosb_4097_hits_the_element_cap_and_the_next_exit_is_refused() {
    let kernel = pm_kernel(
        |a| {
            a.b(&[0xFC]);
            regs(a, 3, 4097, 0, IOAPIC);
            a.b(&[0xF3, 0xAA]);
        },
        |_| {},
        &[],
    );
    let (report, text) = run("pm32_rep_stosb_4097", kernel);
    assert_eq!(text, "S\n");
    assert_eq!(report.mmio_string_elements, 4096);
    // The registers were written back and RIP left on the instruction: the next exit is the same `rep stosb`, one byte
    // past the page. It is not claimed by any device, so the memory arm ends the run before the string path is entered.
    assert_continuation_exit(&report, "fec01000", "f3, aa");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_rep_stosd_1030_stops_at_the_end_of_the_page_after_1024_elements() {
    let kernel = pm_kernel(
        |a| {
            a.b(&[0xFC]);
            regs(a, 1, 1030, 0, IOAPIC);
            a.b(&[0xF3, 0xAB]);
        },
        |_| {},
        &[],
    );
    let (report, text) = run("pm32_rep_stosd_1030", kernel);
    assert_eq!(text, "S\n");
    assert_eq!(report.mmio_string_elements, 1024);
    assert_continuation_exit(&report, "fec01000", "f3, ab");
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_es_base_at_the_ioapic_is_added_to_edi() {
    let kernel = pm_kernel(
        |a| {
            mov_es(a, SEL_IOAPIC32);
            a.b(&[0xFC]);
            regs(a, 1, 4, 0, 0);
            a.b(&[0xF3, 0xAB]); // rep stosd with ES.base = 0xFEC00000
        },
        |a| {
            mov_es(a, SEL_DATA);
            read_sel(a);
        },
        &SEL_DUMP,
    );
    let (report, text) = run("pm32_es_base", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), 16);
    assert_eq!(report.mmio_string_elements, 4);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_ds_base_at_the_ioapic_is_added_to_esi() {
    let kernel = pm_kernel(
        |a| {
            a.mov_mem32(IOAPIC, 1);
            fill(a, BUF, 8, 0xA5A5_A5A5);
            mov_ds(a, SEL_IOAPIC32);
            regs(a, 0, 8, 0, BUF);
            a.b(&[0xF3, 0xA5]); // rep movsd, source DS:ESI with DS.base = 0xFEC00000
        },
        |a| mov_ds(a, SEL_DATA),
        &ram_dumps(BUF),
    );
    let (report, text) = run("pm32_ds_base", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "esi="), 32);
    assert_eq!(report.mmio_string_elements, 8);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_pm32_with_paging_on_the_string_exit_is_refused() {
    let kernel = pm_kernel(
        |a| {
            a.mov_mem32(PD_AT, 0x83); // 4 MiB page at 0
            a.mov_mem32(PD_AT + 0x3FB * 4, IOAPIC | 0x83); // 4 MiB page at 0xFEC00000, identity
            a.mov_r(0, PD_AT).b(&[0x0F, 0x22, 0xD8]); // mov cr3, eax
            a.b(&[0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x10, 0x0F, 0x22, 0xE0]); // cr4 |= PSE
            a.b(&[
                0x0F, 0x20, 0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0,
            ]); // cr0 |= PG
            a.b(&[0xFC]);
            regs(a, 1, 8, 0, IOAPIC);
            a.b(&[0xF3, 0xAB]);
        },
        |_| {},
        &[],
    );
    let (report, text) = run("pm32_paging_on", kernel);
    assert_eq!(text, "S\n");
    assert_eq!(report.mmio_string_elements, 0);
    assert_eq!(report.mmio_refusals.get("string mmio: paging on"), Some(&1));
    assert_eq!(report.mmio_refusals.len(), 1);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_real_mode_32bit_addressing_rep_stosd_8_to_the_ioapic() {
    let kernel = rm_kernel(
        |_| {},
        |rm| {
            rm.b(&[0xFC]); // cld
            rm.b(&[0x66, 0xB8]).dw(1); // mov eax, 1
            rm.b(&[0x66, 0xB9]).dw(8); // mov ecx, 8
            rm.b(&[0x66, 0xBF]).dw(IOAPIC); // mov edi, 0xFEC00000
            rm.b(&[0x67, 0x66, 0xF3, 0xAB]); // a32 o32 rep stosd
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("rm_a32_stosd_8", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), IOAPIC + 32);
    assert_eq!(report.mmio_string_elements, 8);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_real_mode_16bit_addressing_with_es_base_at_the_ioapic() {
    let kernel = rm_kernel(
        |a| mov_es(a, SEL_IOAPIC16),
        |rm| {
            rm.b(&[0xFC]);
            rm.b(&[0x66, 0xB8]).dw(1);
            rm.b(&[0x66, 0xB9]).dw(8);
            rm.b(&[0x66, 0xBF]).dw(0); // mov edi, 0
            rm.b(&[0x66, 0xF3, 0xAB]); // o32 rep stosd, 16-bit addresses: ES:DI, CX
        },
        read_sel,
        &SEL_DUMP,
    );
    let (report, text) = run("rm_a16_es_base_stosd_8", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report_line(&text, "edi="), 32);
    assert_eq!(report.mmio_string_elements, 8);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn string_mmio_real_mode_16bit_addressing_rep_movsd_from_the_ioapic_to_low_ram() {
    let kernel = rm_kernel(
        |a| {
            a.mov_mem32(IOAPIC, 1);
            a.mov_mem32(0x9000, 0xA5A5_A5A5);
            mov_ds(a, SEL_IOAPIC16);
        },
        |rm| {
            rm.b(&[0xFC]);
            rm.b(&[0x66, 0xB9]).dw(8);
            rm.b(&[0x66, 0xBE]).dw(0); // mov esi, 0 (DS.base = 0xFEC00000)
            rm.b(&[0x66, 0xBF]).dw(0x9000); // mov edi, 0x9000 (ES flat)
            rm.b(&[0x66, 0xF3, 0xA5]); // o32 rep movsd, 16-bit addresses
        },
        |_| {},
        &ram_dumps(0x9000),
    );
    let (report, text) = run("rm_a16_movsd_from_ioapic", kernel);
    assert_eq!(report.ending, Ending::GuestPoweredOff, "{text:?}");
    assert_eq!(report_line(&text, "ecx="), 0);
    assert_eq!(report.mmio_string_elements, 8);
}
