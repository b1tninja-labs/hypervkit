//! The built `hvmkit` binary booting a hand-assembled Multiboot kernel with `--multiboot-smp-tables` on a real partition.
//!
//! The kernel does what an SMP kernel's processor discovery does, in 32-bit protected mode with flat segments: it scans
//! 0xF0000 to 0xFFFFF in 16-byte steps for the `_MP_` floating pointer, checks its 16-byte checksum, follows it to the `PCMP`
//! configuration table, checks that table's checksum and counts the type-0 (processor) entries; then it scans 0xE0000 to
//! 0xFFFFF for the `RSD PTR ` RSDP, checks both RSDP checksums, follows the XSDT to the `APIC` table (MADT), checks its
//! checksum and counts the enabled Processor Local APIC structures and reads the I/O APIC address. It prints what it found to
//! COM1 and powers off. The tables are the host's; nothing here trusts a field the kernel did not check.
//!
//! `#[ignore]`: each real test creates a hypervisor partition. The owner approved running the ignored partition tests on
//! 2026-12-20. Run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot_smp` (the script's file list
//! needs `multiboot_smp_real.rs` added), or with `cargo test -p hypervkit --test multiboot_smp_real -- --ignored --nocapture`.
//! 64 MiB, 2 or 4 processors, at most 20 s per guest; no network, no disk, no existing VM.
//!
//! The kernel is built in `stub_asm/mod.rs` (read-only here).

mod stub_asm;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use stub_asm::{Asm, field, flat_prologue, newline, show_mem, subroutines, wrap};

const BIN: &str = env!("CARGO_BIN_EXE_hypervkit");
/// Where the kernel keeps the I/O APIC address it read from the MADT (above the 1 MiB kernel and its information block).
const SCRATCH: u32 = 0x30_0000;

/// `sum_bytes`: ESI = start, ECX = count (not zero); returns the byte sum in AL. Clobbers EAX, ESI, ECX.
fn sum_bytes(a: &mut Asm) {
    a.label("sum_bytes");
    a.b(&[0x31, 0xC0]); // xor eax, eax
    a.label("sb_loop");
    a.b(&[0x02, 0x06]); // add al, [esi]
    a.b(&[0x46]); // inc esi
    a.b(&[0x49]); // dec ecx
    a.j8(0x75, "sb_loop");
    a.b(&[0xC3]);
}

/// `call sum_bytes` over `len` bytes at ESI, keeping ESI; zero flag set (and AL = 0) when the sum is 0.
fn check_sum_esi(a: &mut Asm, len: u32) {
    a.b(&[0x56]); // push esi
    a.mov_r(1, len);
    a.call("sum_bytes");
    a.b(&[0x5E]); // pop esi
    a.b(&[0x84, 0xC0]); // test al, al
}

/// The scanning kernel.
#[allow(clippy::too_many_lines)] // one hand-assembled program
fn scan_kernel() -> Vec<u8> {
    let mut a = Asm::new(stub_asm::base());
    flat_prologue(&mut a);
    a.say("S\n", "s_start");

    // ---- MP floating pointer: 0xF0000..0x100000 ----
    a.mov_r(6, 0xF_0000);
    a.label("mp_loop");
    a.b(&[0x81, 0x3E]).dw(0x5F50_4D5F); // cmp dword [esi], "_MP_"
    a.j8(0x75, "mp_next");
    check_sum_esi(&mut a, 16);
    a.j8(0x74, "mp_found");
    a.label("mp_next");
    a.b(&[0x83, 0xC6, 0x10]); // add esi, 16
    a.b(&[0x81, 0xFE]).dw(0x10_0000); // cmp esi, 0x100000
    a.jcc32(0x82, "mp_loop"); // jb
    a.say("MPFPS=none\n", "s_mpnone");
    a.b(&[0x31, 0xC0]); // xor eax, eax: ZF set
    a.jcc32(0x84, "bad");
    a.label("mp_found");
    a.b(&[0x89, 0xF5]); // mov ebp, esi
    a.b(&[0x8B, 0x5E, 0x04]); // mov ebx, [esi+4]
    a.b(&[0x81, 0x3B]).dw(0x504D_4350); // cmp dword [ebx], "PCMP"
    a.jcc32(0x85, "bad");
    a.b(&[0x0F, 0xB7, 0x4B, 0x04]); // movzx ecx, word [ebx+4]
    a.b(&[0x89, 0xDE]); // mov esi, ebx
    a.b(&[0x56]); // push esi
    a.call("sum_bytes");
    a.b(&[0x5E]);
    a.b(&[0x84, 0xC0]);
    a.jcc32(0x85, "bad"); // the table checksum is not 0
    // Count the type-0 entries among `[ebx+34]` entries: type 0 is 20 bytes, every other type 8.
    a.b(&[0x0F, 0xB7, 0x53, 0x22]); // movzx edx, word [ebx+34]
    a.b(&[0x8D, 0x73, 0x2C]); // lea esi, [ebx+44]
    a.b(&[0x31, 0xFF]); // xor edi, edi
    a.label("cpu_loop");
    a.b(&[0x85, 0xD2]); // test edx, edx
    a.j8(0x74, "cpu_done");
    a.b(&[0x80, 0x3E, 0x00]); // cmp byte [esi], 0
    a.j8(0x75, "cpu_small");
    a.b(&[0x47]); // inc edi
    a.b(&[0x83, 0xC6, 0x14]); // add esi, 20
    a.b(&[0x4A]); // dec edx
    a.j8(0xEB, "cpu_loop");
    a.label("cpu_small");
    a.b(&[0x83, 0xC6, 0x08]); // add esi, 8
    a.b(&[0x4A]);
    a.j8(0xEB, "cpu_loop");
    a.label("cpu_done");
    a.say("MPFPS=", "s_mpfps");
    a.b(&[0x89, 0xE8]); // mov eax, ebp
    a.call("print_hex");
    newline(&mut a);
    a.say("MPCPUS=", "s_mpcpus");
    a.b(&[0x89, 0xF8]); // mov eax, edi
    a.call("print_hex");
    newline(&mut a);
    a.say("MPLAPIC=", "s_mplapic");
    a.b(&[0x8B, 0x43, 0x24]); // mov eax, [ebx+36]
    a.call("print_hex");
    newline(&mut a);

    // ---- RSDP: 0xE0000..0x100000 ----
    a.mov_r(6, 0xE_0000);
    a.label("rs_loop");
    a.b(&[0x81, 0x3E]).dw(0x2044_5352); // cmp dword [esi], "RSD "
    a.j8(0x75, "rs_next");
    a.b(&[0x81, 0x7E, 0x04]).dw(0x2052_5450); // cmp dword [esi+4], "PTR "
    a.j8(0x75, "rs_next");
    a.b(&[0x80, 0x7E, 0x0F, 0x02]); // cmp byte [esi+15], 2 (revision)
    a.j8(0x75, "rs_next");
    check_sum_esi(&mut a, 20);
    a.j8(0x75, "rs_next");
    check_sum_esi(&mut a, 36);
    a.j8(0x74, "rs_found");
    a.label("rs_next");
    a.b(&[0x83, 0xC6, 0x10]);
    a.b(&[0x81, 0xFE]).dw(0x10_0000);
    a.jcc32(0x82, "rs_loop");
    a.say("RSDP=none\n", "s_rsnone");
    a.b(&[0x31, 0xC0]);
    a.jcc32(0x84, "bad");
    a.label("rs_found");
    a.b(&[0x89, 0xF5]); // mov ebp, esi
    a.b(&[0x8B, 0x5E, 0x18]); // mov ebx, [esi+24] (XsdtAddress, low half)
    a.b(&[0x81, 0x3B]).dw(0x5444_5358); // cmp dword [ebx], "XSDT"
    a.jcc32(0x85, "bad");
    a.b(&[0x8B, 0x4B, 0x04]); // mov ecx, [ebx+4]
    a.b(&[0x89, 0xDE]);
    a.call("sum_bytes");
    a.b(&[0x84, 0xC0]);
    a.jcc32(0x85, "bad");
    a.b(&[0x8B, 0x5B, 0x24]); // mov ebx, [ebx+36] (first entry, low half)
    a.b(&[0x81, 0x3B]).dw(0x4349_5041); // cmp dword [ebx], "APIC"
    a.jcc32(0x85, "bad");
    a.b(&[0x8B, 0x4B, 0x04]); // mov ecx, [ebx+4]
    a.b(&[0x89, 0xDA]); // mov edx, ebx
    a.b(&[0x01, 0xCA]); // add edx, ecx  (end of the table)
    a.b(&[0x89, 0xDE]); // mov esi, ebx
    a.b(&[0x52]); // push edx
    a.call("sum_bytes");
    a.b(&[0x5A]); // pop edx
    a.b(&[0x84, 0xC0]);
    a.jcc32(0x85, "bad");
    a.b(&[0x8D, 0x73, 0x2C]); // lea esi, [ebx+44]
    a.b(&[0x31, 0xFF]); // xor edi, edi
    a.mov_mem32(SCRATCH, 0);
    a.label("ml");
    a.b(&[0x39, 0xD6]); // cmp esi, edx
    a.j8(0x73, "ml_done"); // jae
    a.b(&[0x0F, 0xB6, 0x4E, 0x01]); // movzx ecx, byte [esi+1]
    a.b(&[0x85, 0xC9]); // test ecx, ecx
    a.j8(0x74, "ml_done");
    a.b(&[0x80, 0x3E, 0x00]); // cmp byte [esi], 0 (Processor Local APIC)
    a.j8(0x75, "ml_io");
    a.b(&[0xF6, 0x46, 0x04, 0x01]); // test byte [esi+4], 1 (enabled)
    a.j8(0x74, "ml_adv");
    a.b(&[0x47]); // inc edi
    a.j8(0xEB, "ml_adv");
    a.label("ml_io");
    a.b(&[0x80, 0x3E, 0x01]); // cmp byte [esi], 1 (I/O APIC)
    a.j8(0x75, "ml_adv");
    a.b(&[0x8B, 0x46, 0x04]); // mov eax, [esi+4]
    a.store_eax(SCRATCH);
    a.label("ml_adv");
    a.b(&[0x01, 0xCE]); // add esi, ecx
    a.j8(0xEB, "ml");
    a.label("ml_done");
    a.say("RSDP=", "s_rsdp");
    a.b(&[0x89, 0xE8]); // mov eax, ebp
    a.call("print_hex");
    newline(&mut a);
    a.say("ACPICPUS=", "s_acpicpus");
    a.b(&[0x89, 0xF8]); // mov eax, edi
    a.call("print_hex");
    newline(&mut a);
    a.say("MADTLAPIC=", "s_madtlapic");
    a.b(&[0x8B, 0x43, 0x24]); // mov eax, [ebx+36]
    a.call("print_hex");
    newline(&mut a);
    show_mem(&mut a, "IOAPIC=", "s_ioapic", SCRATCH);
    a.say("END\n", "s_end");
    a.call("power_off");

    a.label("bad");
    a.say("BAD\n", "s_bad");
    a.call("power_off");

    subroutines(&mut a);
    sum_bytes(&mut a);
    wrap(&a.finish())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hypervkit-mbsmp-{}-{tag}", std::process::id()));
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
        if started.elapsed() > Duration::from_secs(60) {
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

fn run_with_cpus(tag: &str, cpus: &str) -> Outcome {
    let dir = Scratch::new(tag);
    let kernel = dir.0.join("k.elf");
    std::fs::write(&kernel, scan_kernel()).unwrap();
    let kernel = kernel.to_str().unwrap().to_owned();
    run_cli(
        &dir,
        &[
            "run",
            "--multiboot-kernel",
            &kernel,
            "--multiboot-smp-tables",
            "--cpus",
            cpus,
            "--mem-mib",
            "64",
            "--timeout-secs",
            "20",
        ],
    )
}

fn check_found(out: &Outcome, cpus: u32) {
    let text = &out.stdout;
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(!text.contains("BAD") && !text.contains("none"), "{text:?}");
    assert_eq!(field(text, "MPFPS="), Some(0xF_0000), "{text:?}");
    assert_eq!(field(text, "MPCPUS="), Some(cpus), "{text:?}");
    assert_eq!(field(text, "MPLAPIC="), Some(0xFEE0_0000), "{text:?}");
    assert_eq!(field(text, "RSDP="), Some(0xE_0000), "{text:?}");
    assert_eq!(field(text, "ACPICPUS="), Some(cpus), "{text:?}");
    assert_eq!(field(text, "MADTLAPIC="), Some(0xFEE0_0000), "{text:?}");
    assert_eq!(field(text, "IOAPIC="), Some(0xFEC0_0000), "{text:?}");
    assert!(text.contains("END\n"), "{text:?}");
    assert!(
        out.stderr
            .contains(&format!("multiboot smp tables: {cpus} cpus at 0x000e0000")),
        "{}",
        out.stderr
    );
}

#[test]
fn the_scanning_kernel_assembles_and_has_a_multiboot_header() {
    let k = scan_kernel();
    assert_eq!(&k[..4], b"\x7fELF");
    assert_eq!(&k[84..88], &0x1BAD_B002u32.to_le_bytes());
}

#[test]
fn one_cpu_with_the_smp_tables_is_a_usage_error_before_any_partition() {
    let out = run_with_cpus("one", "1");
    assert_eq!(out.code, Some(2), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("--multiboot-smp-tables needs --cpus of at least 2"),
        "{}",
        out.stderr
    );
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_smp_tables_two_cpus_are_found_by_a_scan() {
    check_found(&run_with_cpus("two", "2"), 2);
}

#[test]
#[ignore = "needs a partition: owner approved 2026-12-20"]
fn multiboot_smp_tables_four_cpus_are_found_by_a_scan() {
    check_found(&run_with_cpus("four", "4"), 4);
}
