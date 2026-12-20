//! In-memory tests of the Multiboot boot mode: a hand-built ELF kernel and modules loaded into a fake memory, the register
//! image, the report, the refusals and the default path. No partition is made: whether WHP accepts the register image is
//! **unverified**.

use super::*;
use crate::multiboot_entry::EntryError;
use crate::vm::{GuestDialect, VmConfig, VmError};
use hvworker_boot::bootinfo::{OFF_FLAGS, OFF_MODS_COUNT};
use hvworker_boot::loader::flat_gdt;
use hvworker_boot::multiboot::{HEADER_MAGIC, checksum_for};
use hvworker_sys::reg;
use std::cell::RefCell;

const MIB: u64 = 1 << 20;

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

#[test]
fn the_report_text_is_golden() {
    let (_, _, mut p) = standard();
    p.report.registers_set = 17;
    assert_eq!(
        p.report.text(),
        "multiboot boot (4 MiB):\n\
         \x20 kernel: 0x00100000..0x00100394 (916 bytes in memory, file 660 bytes)\n\
         \x20 modules: 2 (8209 bytes)\n\
         \x20   module 0: 0x00101000..0x00103001 (8193 bytes, string 6 bytes)\n\
         \x20   module 1: 0x00104000..0x00104010 (16 bytes, string 4 bytes)\n\
         \x20 info block: 0x00105000..0x001050e2 (226 bytes), command line 12 bytes\n\
         \x20 gdt: 0x00007000 (32 bytes)\n\
         \x20 entry: eip 0x00100060 esp 0x00400000 eax 0x2badb002 ebx 0x00105000\n\
         \x20 registers set on processor 0: 17\n"
    );
    // 88-byte structure, two 16-byte module entries, three 24-byte memory-map entries and 34 bytes of strings.
    assert_eq!(p.report.info_end - p.report.info_addr, 88 + 32 + 72 + 34);
}

#[test]
fn the_report_names_no_path_string_or_command_line() {
    let b = MultibootBoot {
        cmdline: "secret-cmdline".to_owned(),
        ..boot(vec![("secret-module-string", vec![1; 8])])
    };
    let mut mem = ram(&b);
    let p = prepare(&b, mem.as_mut_slice()).unwrap();
    let text = p.report.text();
    assert!(!text.contains("secret"), "{text}");
    let debug = format!("{b:?}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(debug.contains("kernel_bytes"), "{debug}");
}

#[test]
fn a_kernel_without_modules_is_loaded() {
    let b = boot(vec![]);
    let mut mem = ram(&b);
    let p = prepare(&b, mem.as_mut_slice()).unwrap();
    assert!(p.report.modules.is_empty());
    assert_eq!(p.report.module_bytes, 0);
    assert_eq!(p.report.info_addr, 0x10_1000);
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
// Refusals.
// ---------------------------------------------------------------------------------------------------------------------

fn refused(b: &MultibootBoot) -> MultibootBootError {
    let mut mem = ram(b);
    let before = mem.clone();
    let e = prepare(b, mem.as_mut_slice()).expect_err("must be refused");
    assert_eq!(mem, before, "a refused request wrote nothing: {e}");
    e
}

#[test]
fn a_kernel_without_a_multiboot_header_is_refused() {
    let mut k = kernel();
    k[84] ^= 0xFF;
    let b = MultibootBoot {
        kernel: k.into(),
        ..boot(vec![])
    };
    assert_eq!(
        refused(&b),
        MultibootBootError::NoHeader(MultibootError::NotFound)
    );
    let empty = MultibootBoot {
        kernel: Vec::new().into(),
        ..boot(vec![])
    };
    assert_eq!(refused(&empty), MultibootBootError::EmptyKernel);
}

#[test]
fn a_kernel_in_the_legacy_hole_or_over_the_gdt_is_refused() {
    // 0xA0000 is in the reserved hole between the two available regions.
    let b = MultibootBoot {
        kernel: kernel_at(0xA_0000, 0x100, 0).into(),
        ..boot(vec![])
    };
    assert_eq!(
        refused(&b),
        MultibootBootError::Load(LoadError::KernelOutsideRam)
    );
    // A kernel linked over the GDT: the load succeeds, the GDT is refused (memory is then dirty, so this one is not `refused`).
    let b = MultibootBoot {
        kernel: kernel_at(0x7000, 0x100, 0).into(),
        ..boot(vec![])
    };
    let mut mem = ram(&b);
    assert_eq!(
        prepare(&b, mem.as_mut_slice()).unwrap_err(),
        MultibootBootError::Entry(EntryError::GdtOverlapsKernel)
    );
}

#[test]
fn a_module_that_does_not_fit_is_refused_and_nothing_is_written() {
    let b = MultibootBoot {
        ram_mib: 2,
        ..boot(vec![("big", vec![1; usize::try_from(2 * MIB).unwrap()])])
    };
    assert_eq!(
        refused(&b),
        MultibootBootError::Load(LoadError::ModuleOutsideRam { index: 0 })
    );
}

#[test]
fn module_count_size_and_string_limits_are_checked() {
    let many = boot((0..=MAX_BOOT_MODULES).map(|_| ("m", vec![1u8])).collect());
    assert_eq!(
        refused(&many),
        MultibootBootError::TooManyModules {
            count: MAX_BOOT_MODULES + 1
        }
    );
    // Exactly the cap is accepted.
    let at_cap = boot((0..MAX_BOOT_MODULES).map(|_| ("m", vec![1u8; 8])).collect());
    assert!(at_cap.validate().is_ok());
    assert_eq!(
        refused(&boot(vec![("m", vec![])])),
        MultibootBootError::EmptyModule { index: 0 }
    );
    let long = "x".repeat(MAX_BOOT_MODULE_STRING + 1);
    assert_eq!(
        refused(&boot(vec![(long.as_str(), vec![1])])),
        MultibootBootError::ModuleString { index: 0 }
    );
    assert!(boot(vec![(&long[1..], vec![1])]).validate().is_ok());
    assert_eq!(
        refused(&boot(vec![("a\0b", vec![1])])),
        MultibootBootError::ModuleString { index: 0 }
    );
}

#[test]
fn the_file_caps_are_exact() {
    let b = boot(vec![("a", vec![1; 16]), ("b", vec![1; 16])]);
    let kernel_len = b.kernel.len() as u64;
    // A module of exactly the cap passes, one byte more does not; the total is held to the same cap.
    assert!(b.validate_with_caps(kernel_len, 32).is_ok());
    // 16 <= 31 each, so the per-module check passes and the total (32) is what fails.
    assert_eq!(
        b.validate_with_caps(kernel_len, 31),
        Err(MultibootBootError::ModulesTooLarge { cap: 31 })
    );
    assert_eq!(
        b.validate_with_caps(kernel_len, 15),
        Err(MultibootBootError::ModuleTooLarge { index: 0, cap: 15 })
    );
    assert!(b.validate_with_caps(kernel_len, 32).is_ok());
    assert_eq!(
        b.validate_with_caps(kernel_len - 1, 32),
        Err(MultibootBootError::KernelTooLarge {
            cap: kernel_len - 1
        })
    );
    // A single module of exactly the cap passes, one byte under the cap fails it.
    let one = boot(vec![("a", vec![1; 16])]);
    assert!(one.validate_with_caps(kernel_len, 16).is_ok());
    assert_eq!(
        one.validate_with_caps(kernel_len, 15),
        Err(MultibootBootError::ModuleTooLarge { index: 0, cap: 15 })
    );
    // The real caps are the loader's.
    assert_eq!(MAX_KERNEL_FILE_BYTES, 1 << 30);
    assert_eq!(MAX_MODULE_FILE_BYTES, 1 << 30);
}

#[test]
fn the_command_line_and_the_memory_size_are_checked() {
    let long = MultibootBoot {
        cmdline: "c".repeat(MAX_BOOT_CMDLINE + 1),
        ..boot(vec![])
    };
    assert_eq!(refused(&long), MultibootBootError::Cmdline);
    let at_cap = MultibootBoot {
        cmdline: "c".repeat(MAX_BOOT_CMDLINE),
        ..boot(vec![])
    };
    assert!(at_cap.validate().is_ok());
    let nul = MultibootBoot {
        cmdline: "a\0b".to_owned(),
        ..boot(vec![])
    };
    assert_eq!(refused(&nul), MultibootBootError::Cmdline);
    for mib in [0, 1, 4096] {
        let b = MultibootBoot {
            ram_mib: mib,
            ..boot(vec![])
        };
        assert_eq!(b.validate(), Err(MultibootBootError::RamMib(mib)));
    }
    // Memory that is not the configured size.
    let b = boot(vec![]);
    let mut small = vec![0u8; 3 << 20];
    assert_eq!(
        prepare(&b, small.as_mut_slice()).unwrap_err(),
        MultibootBootError::MemorySize {
            want: 4 << 20,
            have: 3 << 20
        }
    );
}

#[test]
fn error_texts_name_no_path() {
    for e in [
        MultibootBootError::EmptyKernel,
        MultibootBootError::TooManyModules { count: 17 },
        MultibootBootError::Cmdline,
        MultibootBootError::Load(LoadError::KernelOutsideRam),
    ] {
        let t = e.to_string();
        assert!(t.starts_with("multiboot"), "{t}");
    }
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

// ---------------------------------------------------------------------------------------------------------------------
// The host memory adapter.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_host_memory_adapter_writes_zeroes_and_refuses_past_the_end() {
    let size = 1usize << 20;
    let mut host = hvworker_sys::GuestMemory::new(size).expect("host memory");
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
                .push(crate::vm::ProbeSpec::new([1; 16], [2; 16], "p"));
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
        match crate::vm::Vm::boot_linux_with_config(kernel, initrd, cmdline, ram, 1, &c) {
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
    let none = crate::vm::Vm::boot_multiboot_with_config(1, &VmConfig::default());
    assert!(matches!(none, Err(VmError::Multiboot(w)) if w.contains("needs VmConfig::multiboot")));
    let mut c = config();
    c.console = true;
    let pci = crate::vm::Vm::boot_multiboot_with_config(1, &c);
    assert!(matches!(pci, Err(VmError::Multiboot(w)) if w.contains("PCI")));
}

#[test]
fn without_multiboot_the_linux_path_is_not_the_multiboot_refusal() {
    // An empty kernel on the default configuration fails later (no hypervisor, or a boot plan), never in the new check.
    let e = crate::vm::Vm::boot_linux_with_config(&[], &[], "", 64 << 20, 1, &VmConfig::default())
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
        crate::vm::WindowsDiskError::Io(std::io::ErrorKind::NotFound)
    );
    assert!(!e.to_string().contains("missing"), "{e}");
    let e = ide_factory_from_file(&std::env::temp_dir()).expect_err("a directory");
    assert_eq!(e, crate::vm::WindowsDiskError::NotAFile);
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
    let mut host = hvworker_sys::GuestMemory::new(size).expect("host memory");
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
    let dir = std::env::temp_dir().join(format!("hvworker-mb-cap-{}", std::process::id()));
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
