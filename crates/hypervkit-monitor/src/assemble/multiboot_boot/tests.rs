//! In-memory tests of the Multiboot boot mode: a hand-built ELF kernel and modules loaded into a fake memory, the register
//! image, the report, the refusals and the default path. No partition is made: whether WHP accepts the register image is
//! **unverified**.

use super::*;
use crate::assemble::{GuestDialect, VmConfig};
use crate::vm::VmError;
use hypervkit_boot::bootinfo::RamKind;
use hypervkit_boot::bootinfo::{OFF_FLAGS, OFF_MODS_COUNT};
use hypervkit_boot::loader::flat_gdt;
use hypervkit_boot::multiboot::{HEADER_MAGIC, checksum_for};
use hypervkit_whv::reg;
use std::cell::RefCell;
use std::io::Read;

/// An ELF32 kernel at `paddr` with a Multiboot header at file offset 84, `body` payload bytes and `bss` zero bytes.
fn kernel_at(paddr: u32, body: usize, bss: u32) -> Vec<u8> {
    let total = 96 + body;
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&(paddr + 0x60).to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = [
        1u32,
        0,
        paddr,
        paddr,
        u32::try_from(total).unwrap(),
        u32::try_from(total).unwrap() + bss,
        5,
        0x1000,
    ];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&3u32.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(3).to_le_bytes());
    for (i, b) in v[96..].iter_mut().enumerate() {
        *b = 0x40 + u8::try_from(i % 16).unwrap();
    }
    v
}

fn kernel() -> Vec<u8> {
    kernel_at(0x10_0000, 0x234, 0x100)
}

fn boot(modules: Vec<(&str, Vec<u8>)>) -> MultibootBoot {
    MultibootBoot {
        kernel: kernel().into(),
        modules: modules
            .into_iter()
            .map(|(s, d)| (s.to_owned(), d.into()))
            .collect(),
        cmdline: "console=com0".to_owned(),
        ram_mib: 4,
    }
}

fn ram(boot: &MultibootBoot) -> Vec<u8> {
    vec![0xEE; usize::try_from(boot.ram_bytes()).unwrap()]
}

fn w32(b: &[u8], off: u64) -> u32 {
    let o = usize::try_from(off).unwrap();
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn standard() -> (MultibootBoot, Vec<u8>, Prepared) {
    let b = boot(vec![
        ("ext2fs", vec![0xA1; 0x2001]),
        ("exec", vec![0xB2; 0x10]),
    ]);
    let mut mem = ram(&b);
    let p = prepare(&b, mem.as_mut_slice()).unwrap();
    (b, mem, p)
}

// ---------------------------------------------------------------------------------------------------------------------
// The load, the entry image and the report.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_kernel_and_modules_are_loaded_and_the_entry_image_is_golden() {
    let (_, mem, p) = standard();
    // Kernel: 0x100000 + 96 + 0x234 + 0x100 = 0x100394; the modules follow at the next page, the info block after them.
    assert_eq!(p.report.kernel_low, 0x10_0000);
    assert_eq!(p.report.kernel_high, 0x10_0394);
    assert_eq!(
        p.report.modules,
        vec![
            ModuleReport {
                start: 0x10_1000,
                end: 0x10_3001,
                string_bytes: 6
            },
            ModuleReport {
                start: 0x10_4000,
                end: 0x10_4010,
                string_bytes: 4
            },
        ]
    );
    assert_eq!(p.report.info_addr, 0x10_5000);
    assert_eq!(
        p.entry,
        Entry32 {
            eip: 0x10_0060,
            esp: 0x40_0000,
            eax: 0x2BAD_B002,
            ebx: 0x10_5000,
            gdt_base: 0x7000,
        }
    );
    // The memory holds what the report says.
    assert_eq!(mem[0x10_0000 + 96], 0x40);
    assert_eq!(mem[0x10_1000], 0xA1);
    assert_eq!(mem[0x10_3000], 0xA1);
    assert_eq!(mem[0x10_4000], 0xB2);
    assert_eq!(&mem[0x7000..0x7020], &flat_gdt());
    assert_eq!(w32(&mem, 0x10_5000 + OFF_MODS_COUNT as u64), 2);
    assert_ne!(w32(&mem, 0x10_5000 + OFF_FLAGS as u64), 0);
    // The register image, by name: 32-bit entry, protected mode, no paging, no long mode.
    let regs = p.entry.registers();
    let get = |name: u32| regs.iter().find(|r| r.0 == name).map(|r| r.1.as_u64());
    assert_eq!(get(reg::RIP), Some(0x10_0060));
    assert_eq!(get(reg::RAX), Some(0x2BAD_B002));
    assert_eq!(get(reg::RBX), Some(0x10_5000));
    assert_eq!(get(reg::RSP), Some(0x40_0000));
    assert_eq!(get(reg::RFLAGS), Some(2));
    assert_eq!(get(reg::CR0), Some(1));
    assert_eq!(get(reg::CR3), Some(0));
    assert_eq!(get(reg::CR4), Some(0));
    assert_eq!(get(reg::EFER), Some(0));
    assert_eq!(regs.len(), 17);
}

// ---------------------------------------------------------------------------------------------------------------------
// The register writer.
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Recorder {
    calls: RefCell<Vec<(u32, usize)>>,
    fail: bool,
}

impl RegisterWriter for Recorder {
    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        self.calls.borrow_mut().push((vp, registers.len()));
        if self.fail {
            Err(HResult(-2_147_024_809))
        } else {
            Ok(())
        }
    }
}

#[test]
fn apply_writes_the_image_to_processor_zero_once_and_counts_it() {
    let (_, _, mut p) = standard();
    assert_eq!(p.report.registers_set, 0);
    let w = Recorder::default();
    p.apply(&w).unwrap();
    assert_eq!(*w.calls.borrow(), vec![(0, 17)]);
    assert_eq!(p.report.registers_set, 17);
}

#[test]
fn a_failed_register_write_is_reported_and_not_counted() {
    let (_, _, mut p) = standard();
    let w = Recorder {
        fail: true,
        ..Recorder::default()
    };
    assert_eq!(p.apply(&w), Err(HResult(-2_147_024_809)));
    assert_eq!(p.report.registers_set, 0);
}

#[test]
fn boot_into_joins_the_two_steps() {
    let b = boot(vec![("m", vec![5; 4])]);
    let mut mem = ram(&b);
    let w = Recorder::default();
    let done = boot_into(&b, mem.as_mut_slice(), &w).unwrap().unwrap();
    assert_eq!(done.report.registers_set, 17);
    let mut mem = ram(&b);
    let failing = Recorder {
        fail: true,
        ..Recorder::default()
    };
    let (prepared, hr) = boot_into(&b, mem.as_mut_slice(), &failing)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (prepared.report.registers_set, hr),
        (0, HResult(-2_147_024_809))
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading files under a cap.
// ---------------------------------------------------------------------------------------------------------------------

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

#[test]
fn read_capped_stops_one_byte_past_the_cap() {
    assert_eq!(read_capped(&b"abcd"[..], 4).unwrap(), b"abcd");
    assert_eq!(read_capped(&b"abcde"[..], 4), Err(ReadCapError::TooLarge));
    assert_eq!(read_capped(&b""[..], 4).unwrap(), b"");
    // An endless reader is stopped, not held.
    assert_eq!(
        read_capped(std::io::repeat(7), 1000),
        Err(ReadCapError::TooLarge)
    );
    assert_eq!(
        read_capped(Broken, 4),
        Err(ReadCapError::Io(std::io::ErrorKind::PermissionDenied))
    );
}

#[test]
fn a_missing_file_or_a_directory_is_refused_without_naming_it() {
    let missing = std::path::Path::new("definitely-missing-multiboot-input");
    let e = read_file_capped(missing, 10).unwrap_err();
    assert_eq!(e, ReadCapError::Io(std::io::ErrorKind::NotFound));
    assert!(!e.to_string().contains("missing"), "{e}");
    assert_eq!(
        read_file_capped(&std::env::temp_dir(), 10),
        Err(ReadCapError::Io(std::io::ErrorKind::InvalidInput))
    );
}

/// F15 residual: a link whose target is a share is refused as a network path **before** it is followed. The target does
/// not exist and cannot be reached, so a follow would end in `NotFound` or a wait, never in `NetworkPath`. Needs the right
/// to create a symbolic link; without it the test says so and returns (the read of the link itself is covered, with a
/// junction and with built reparse data, in `hypervkit-whv`).
#[cfg(windows)]
#[test]
fn a_link_to_a_share_is_refused_as_a_network_path_before_it_is_followed() {
    let dir = std::env::temp_dir().join(format!("hypervkit-mb-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("to-share");
    let made = std::os::windows::fs::symlink_file(r"\\hypervkit-no-such-host.invalid\s\k", &link);
    let got = made.is_ok().then(|| read_file_capped(&link, 10));
    let _ = std::fs::remove_dir_all(&dir);
    let Some(got) = got else {
        eprintln!("skipped: no right to create a symbolic link");
        return;
    };
    assert_eq!(got, Err(ReadCapError::NetworkPath));
}

// ---------------------------------------------------------------------------------------------------------------------
// The host memory adapter.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_host_memory_adapter_writes_zeroes_and_refuses_past_the_end() {
    let size = 1usize << 20;
    let mut host = hypervkit_whv::GuestMemory::new(size).expect("host memory");
    assert!(host.write(0x100, &vec![9u8; 0x20000]));
    let mut mem = SysMemory::new(&mut host, size as u64);
    assert_eq!(mem.size(), size as u64);
    assert!(mem.write(0x10, &[1, 2, 3]));
    // Zero across more than one chunk, then check both edges.
    assert!(mem.zero(0x100, 0x1_8001));
    assert!(!mem.write(size as u64 - 2, &[1, 2, 3]));
    assert!(!mem.zero(size as u64 - 1, 2));
    assert!(!mem.write(u64::MAX, &[1]));
    assert!(!mem.zero(u64::MAX, 2));
    assert!(mem.write(size as u64 - 2, &[7, 8]));
    let bytes = host.read(0, size).unwrap();
    assert_eq!(&bytes[0x10..0x13], &[1, 2, 3]);
    assert!(bytes[0x100..0x100 + 0x1_8001].iter().all(|b| *b == 0));
    assert_eq!(bytes[0x100 + 0x1_8001], 9);
    assert_eq!(&bytes[size - 2..], &[7, 8]);
}

// ---------------------------------------------------------------------------------------------------------------------
// The configuration and the boot hook, which refuse before any partition exists.
// ---------------------------------------------------------------------------------------------------------------------

fn config() -> VmConfig {
    VmConfig {
        multiboot: Some(boot(vec![("m", vec![1; 8])])),
        ..VmConfig::default()
    }
}

#[test]
fn the_default_configuration_has_no_multiboot_and_checks_clean() {
    let c = VmConfig::default();
    assert!(c.multiboot.is_none());
    assert_eq!(c.check_multiboot(), Ok(()));
    assert_eq!(c.check_legacy(), Ok(()));
    assert_eq!(config().check_multiboot(), Ok(()));
}

#[test]
fn multiboot_is_refused_with_what_a_multiboot_guest_cannot_use() {
    let refuse = |mutate: &dyn Fn(&mut VmConfig), word: &str| {
        let mut c = config();
        mutate(&mut c);
        let e = c.check_multiboot().expect_err(word);
        assert!(e.contains(word), "{e}");
    };
    refuse(&|c| c.console = true, "PCI");
    refuse(&|c| c.net = true, "PCI");
    refuse(&|c| c.balloon = true, "PCI");
    refuse(
        &|c| c.framebuffer = Some(crate::fb::FbConfig::new(640, 480).unwrap()),
        "framebuffer",
    );
    refuse(&|c| c.dialect = GuestDialect::Windows, "Windows");
    refuse(&|c| c.ic_engine = true, "Windows");
    refuse(&|c| c.shutdown = true, "integration");
    refuse(&|c| c.kvp = true, "integration");
    refuse(
        &|c| {
            c.probe
                .push(crate::assemble::ProbeSpec::new([1; 16], [2; 16], "p"));
        },
        "probe",
    );
    // An invalid request is refused by the configuration check too.
    let mut c = config();
    c.multiboot.as_mut().unwrap().cmdline = "a\0".to_owned();
    assert!(c.check_multiboot().unwrap_err().contains("command line"));
}

#[test]
fn a_linux_kernel_alongside_multiboot_is_refused_before_anything_is_built() {
    let c = config();
    let ram = c.multiboot.as_ref().unwrap().ram_bytes();
    let refused = |kernel: &[u8], initrd: &[u8], cmdline: &str, ram: u64| {
        match crate::assemble::Vm::boot_linux_with_config(kernel, initrd, cmdline, ram, 1, &c) {
            Err(VmError::Multiboot(why)) => why,
            Err(other) => panic!("not the multiboot refusal: {other}"),
            Ok(_) => panic!("a partition was built"),
        }
    };
    assert!(refused(&[1], &[], "", ram).contains("cannot be combined with a Linux kernel"));
    assert!(refused(&[], &[1], "", ram).contains("cannot be combined with a Linux kernel"));
    assert!(refused(&[], &[], "console=x", ram).contains("cannot be combined with a Linux kernel"));
    assert!(refused(&[], &[], "", ram + (1 << 20)).contains("ram_mib"));
}

#[test]
fn booting_multiboot_needs_the_field_and_a_valid_request() {
    let none = crate::assemble::Vm::boot_multiboot_with_config(1, &VmConfig::default());
    assert!(matches!(none, Err(VmError::Multiboot(w)) if w.contains("needs VmConfig::multiboot")));
    let mut c = config();
    c.console = true;
    let pci = crate::assemble::Vm::boot_multiboot_with_config(1, &c);
    assert!(matches!(pci, Err(VmError::Multiboot(w)) if w.contains("PCI")));
}

#[test]
fn without_multiboot_the_linux_path_is_not_the_multiboot_refusal() {
    // An empty kernel on the default configuration fails later (no hypervisor, or a boot plan), never in the new check.
    let e = crate::assemble::Vm::boot_linux_with_config(
        &[],
        &[],
        "",
        64 << 20,
        1,
        &VmConfig::default(),
    )
    .err()
    .expect("an empty kernel cannot boot");
    assert!(!matches!(e, VmError::Multiboot(_)), "{e}");
}

#[test]
fn the_ide_disk_factory_applies_the_disk_policy_and_names_no_path() {
    let missing = std::path::Path::new("definitely-missing-ide-image");
    let e = ide_factory_from_file(missing).expect_err("missing file");
    assert_eq!(
        e,
        crate::assemble::WindowsDiskError::Io(std::io::ErrorKind::NotFound)
    );
    assert!(!e.to_string().contains("missing"), "{e}");
    let e = ide_factory_from_file(&std::env::temp_dir()).expect_err("a directory");
    assert_eq!(e, crate::assemble::WindowsDiskError::NotAFile);
}

// ---- BEGIN round 4 survivors (docs/mutation-audit-round4-2026-12-20.md): multiboot_boot.rs ----

// multiboot_boot.rs:55 `LOW_END` 0x9_F000 -> 0x9_F001: the literal, through the layout the guest is given.
#[test]
fn the_low_available_region_ends_at_0x9f000() {
    let layout = boot(Vec::new()).layout();
    assert_eq!(layout[0].base, 0);
    assert_eq!(layout[0].len, 0x9_F000);
    assert_eq!(layout[1].base, 0x9_F000);
    assert_eq!(layout[1].len, 0x10_0000 - 0x9_F000);
}

// multiboot_boot.rs:528 `end > self.size` -> `>=` in `SysMemory::zero`: a zero that ends exactly at the end of memory.
#[test]
fn zeroing_up_to_exactly_the_end_of_memory_succeeds() {
    let size = 1usize << 20;
    let mut host = hypervkit_whv::GuestMemory::new(size).expect("host memory");
    assert!(host.write(size - 16, &[9u8; 16]));
    let mut mem = SysMemory::new(&mut host, size as u64);
    assert!(!mem.zero(size as u64 - 16, 17), "one byte past the end");
    assert!(mem.zero(size as u64 - 16, 16), "exactly to the end");
    assert!(mem.zero(size as u64, 0), "nothing at the end");
    let bytes = host.read(size - 16, 16).unwrap();
    assert!(bytes.iter().all(|b| *b == 0));
}

// multiboot_boot.rs:591 `meta.len() > cap` -> `!(...)`, and `>` -> `>=`: a real file under the per-test temp root.
#[test]
fn read_file_capped_reads_a_file_under_the_cap_and_refuses_one_over_it() {
    let dir = std::env::temp_dir().join(format!("hypervkit-mb-cap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("ten");
    std::fs::write(&file, [0x5Au8; 10]).unwrap();
    let under = read_file_capped(&file, 10);
    let over = read_file_capped(&file, 9);
    let roomy = read_file_capped(&file, 1 << 20);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(under.unwrap(), vec![0x5A; 10]);
    assert_eq!(over, Err(ReadCapError::TooLarge));
    assert_eq!(roomy.unwrap().len(), 10);
}
// ---- END round 4 survivors: multiboot_boot.rs ----

// ---- BEGIN multiboot SMP tables ----
fn smp_prepare(cpus: Option<u8>) -> (MultibootBoot, Vec<u8>, Prepared) {
    let b = boot(vec![
        ("ext2fs", vec![0xA1; 0x2001]),
        ("exec", vec![0xB2; 0x10]),
    ]);
    let mut mem = ram(&b);
    let p = prepare_with_smp(&b, mem.as_mut_slice(), cpus).unwrap();
    (b, mem, p)
}

fn find16(mem: &[u8], sig: &[u8], from: usize, to: usize) -> Option<usize> {
    (from..to).step_by(16).find(|&a| mem[a..].starts_with(sig))
}

fn sum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |a, x| a.wrapping_add(*x))
}

#[test]
fn without_the_smp_option_the_bios_area_is_untouched_and_the_report_is_unchanged() {
    let (_, mem, p) = smp_prepare(None);
    assert_eq!(p.report.smp_tables, None);
    assert!(mem[0xE_0000..0x10_0000].iter().all(|b| *b == 0xEE));
    assert!(!p.report.text().contains("smp"));
    // The default entry point is the same call.
    let (_, mem2, p2) = standard();
    assert_eq!(p2.report, p.report);
    assert_eq!(mem2, mem);
}

#[test]
fn the_tables_for_n_cpus_are_placed_in_the_bios_area_and_found_by_a_scan() {
    for cpus in [1u8, 2, 3, 4, 8, 64] {
        let (_, mem, p) = smp_prepare(Some(cpus));
        let r = p.report.smp_tables.expect("placed");
        assert_eq!((r.cpus, r.base), (cpus, 0xE_0000));
        assert_eq!((r.rsdp, r.fps, r.mpc), (0xE_0000, 0xF_0000, 0xF_0010));
        assert!(r.madt > r.rsdp && r.end <= 0x10_0000);
        // Floating pointer: scan 0xF0000.. for _MP_.
        let fps = find16(&mem, b"_MP_", 0xF_0000, 0x10_0000).expect("_MP_");
        assert_eq!(fps, 0xF_0000);
        assert_eq!(sum(&mem[fps..fps + 16]), 0);
        let mpc = w32(&mem, fps as u64 + 4) as usize;
        assert_eq!(&mem[mpc..mpc + 4], b"PCMP");
        let len = usize::from(u16::from_le_bytes([mem[mpc + 4], mem[mpc + 5]]));
        assert_eq!(sum(&mem[mpc..mpc + len]), 0);
        assert_eq!(w32(&mem, mpc as u64 + 36), 0xFEE0_0000);
        // Processor entries: type 0, 20 bytes, after the 44-byte header.
        let procs = (0..usize::from(cpus))
            .filter(|i| mem[mpc + 44 + i * 20] == 0)
            .count();
        assert_eq!(procs, usize::from(cpus));
        // RSDP: scan 0xE0000.. for "RSD PTR ".
        let rsdp = find16(&mem, b"RSD PTR ", 0xE_0000, 0x10_0000).expect("RSD PTR");
        assert_eq!(rsdp, 0xE_0000);
        assert_eq!(sum(&mem[rsdp..rsdp + 20]), 0);
        assert_eq!(sum(&mem[rsdp..rsdp + 36]), 0);
        let xsdt = usize::try_from(u64::from_le_bytes(
            mem[rsdp + 24..rsdp + 32].try_into().unwrap(),
        ))
        .unwrap();
        assert_eq!(&mem[xsdt..xsdt + 4], b"XSDT");
        let madt = usize::try_from(u64::from_le_bytes(
            mem[xsdt + 36..xsdt + 44].try_into().unwrap(),
        ))
        .unwrap();
        assert_eq!(u32::try_from(madt).unwrap(), r.madt);
        assert_eq!(&mem[madt..madt + 4], b"APIC");
        let mlen = w32(&mem, madt as u64 + 4) as usize;
        assert_eq!(sum(&mem[madt..madt + mlen]), 0);
        assert_eq!(w32(&mem, madt as u64 + 36), 0xFEE0_0000);
        let lapics = (44..mlen)
            .step_by(1)
            .scan(44usize, |at, _| {
                if *at >= mlen {
                    return None;
                }
                let (t, l) = (mem[madt + *at], usize::from(mem[madt + *at + 1]));
                *at += l;
                Some(t)
            })
            .filter(|t| *t == 0)
            .count();
        assert_eq!(lapics, usize::from(cpus));
        // The I/O APIC is the chipset's.
        let io = mem[madt + 44 + usize::from(cpus) * 8..][..12].to_vec();
        assert_eq!((io[0], io[1], io[2]), (1, 12, cpus));
        assert_eq!(
            u32::from_le_bytes(io[4..8].try_into().unwrap()),
            u32::try_from(crate::chipset_host::IOAPIC_BASE).unwrap()
        );
        assert_eq!(
            p.report.text().lines().last().unwrap(),
            format!("multiboot smp tables: {cpus} cpus at 0x000e0000")
        );
    }
}

#[test]
fn the_tables_overlap_nothing_the_loader_or_the_entry_placed() {
    let (_, _, p) = smp_prepare(Some(4));
    let r = p.report;
    let t = r.smp_tables.unwrap();
    let (lo, hi) = (u64::from(t.base), u64::from(t.end));
    let clear = |a: u64, b: u64| b <= lo || hi <= a;
    assert!(clear(r.kernel_low, r.kernel_high));
    for m in &r.modules {
        assert!(clear(u64::from(m.start), u64::from(m.end)));
    }
    assert!(clear(u64::from(r.info_addr), u64::from(r.info_end)));
    assert!(clear(u64::from(r.gdt_base), u64::from(r.gdt_base) + 32));
    // Nothing the tables replaced below the area changed either: the GDT is as the plain boot wrote it.
    let (_, plain, _) = standard();
    let (_, with, _) = smp_prepare(Some(4));
    assert_eq!(plain[..0xE_0000], with[..0xE_0000]);
    assert_eq!(plain[0x10_0000..], with[0x10_0000..]);
}

#[test]
fn the_bios_area_is_reserved_in_the_memory_map_the_guest_is_given() {
    let (b, mem, p) = smp_prepare(Some(2));
    let t = p.report.smp_tables.unwrap();
    let reserved = b.layout().into_iter().any(|r| {
        r.kind == RamKind::Reserved
            && r.base <= u64::from(t.base)
            && u64::from(t.end) <= r.base + r.len
    });
    assert!(reserved);
    // The information block's own memory map carries it as reserved (type 2) and never as available (type 1).
    let flags = w32(&mem, u64::from(p.report.info_addr));
    assert_ne!(flags & 0x40, 0, "mmap flag");
    let (len, addr) = (
        w32(&mem, u64::from(p.report.info_addr) + 44),
        u64::from(w32(&mem, u64::from(p.report.info_addr) + 48)),
    );
    let mut at = 0;
    while at < len {
        let e = addr + u64::from(at);
        let size = w32(&mem, e);
        let base = w32(&mem, e + 4);
        let blen = w32(&mem, e + 12);
        let kind = w32(&mem, e + 20);
        if kind == 1 {
            assert!(u64::from(base) + u64::from(blen) <= 0xE_0000 || base >= 0x10_0000);
        }
        at += size + 4;
    }
}

#[test]
fn the_smp_tables_are_refused_for_no_cpu_and_the_refusal_writes_nothing() {
    let b = boot(Vec::new());
    let mut mem = ram(&b);
    let e = prepare_with_smp(&b, mem.as_mut_slice(), Some(0)).unwrap_err();
    assert_eq!(e, MultibootBootError::SmpCpus(0));
    assert!(e.to_string().contains("at least 1 processor"));
    assert!(mem[0xE_0000..0x10_0000].iter().all(|b| *b == 0xEE));
}

#[test]
fn the_configuration_check_needs_multiboot_and_a_cpu() {
    let c = VmConfig {
        multiboot_smp_tables: true,
        ..VmConfig::default()
    };
    assert_eq!(
        c.check_multiboot_smp(4).unwrap_err(),
        "multiboot_smp_tables needs multiboot"
    );
    let c = VmConfig {
        multiboot_smp_tables: true,
        ..config()
    };
    assert_eq!(c.check_multiboot_smp(2), Ok(()));
    assert_eq!(c.check_multiboot_smp(1), Ok(()));
    assert!(c.check_multiboot_smp(0).unwrap_err().contains("at least 1"));
    // Unset: nothing is checked, with any count.
    assert_eq!(config().check_multiboot_smp(1), Ok(()));
    assert_eq!(VmConfig::default().check_multiboot_smp(0), Ok(()));
}

#[test]
fn a_kernel_linked_into_the_bios_area_is_refused_by_the_loader_before_the_tables_are_placed() {
    let b = MultibootBoot {
        kernel: kernel_at(0xE_8000, 0x100, 0).into(),
        ..boot(Vec::new())
    };
    let mut mem = ram(&b);
    assert!(matches!(
        prepare_with_smp(&b, mem.as_mut_slice(), Some(2)),
        Err(MultibootBootError::Load(_))
    ));
}

// ---- END multiboot SMP tables ----

#[test]
fn the_writable_disk_changes_the_file_and_the_cdrom_and_read_only_disk_do_not() {
    use super::{
        ide_cdrom_factory_from_file, ide_factory_from_file, ide_factory_from_file_writable,
    };
    use hypervkit_blk::BlockBackend;
    let path = std::env::temp_dir().join(format!("hvk-ide-write-{}.img", std::process::id()));
    std::fs::write(&path, [1u8; 1024]).unwrap();
    for factory in [
        ide_factory_from_file(&path).unwrap(),
        ide_cdrom_factory_from_file(&path).unwrap(),
    ] {
        let mut backend = factory.make();
        assert!(backend.read_only());
        assert!(backend.write(1, &[9; 512]).is_err());
    }
    assert_eq!(std::fs::read(&path).unwrap(), [1u8; 1024]);
    let (factory, mut flush) = ide_factory_from_file_writable(&path).unwrap();
    let mut backend = factory.make();
    assert!(!backend.read_only());
    backend.write(1, &[9; 512]).unwrap();
    assert!(
        backend.write(2, &[9; 512]).is_err(),
        "the file is never grown"
    );
    flush.flush().unwrap();
    drop((backend, factory, flush));
    let after = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(after.len(), 1024);
    assert_eq!((after[0], after[512]), (1, 9));
}
