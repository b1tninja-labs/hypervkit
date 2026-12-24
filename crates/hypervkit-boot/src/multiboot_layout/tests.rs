//! In-memory tests of the Multiboot layout: a hand-built ELF kernel and modules loaded into a fake memory, the report and
//! the refusals.

use super::*;
use crate::multiboot::{HEADER_MAGIC, checksum_for};

mod gdt;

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

fn standard() -> (MultibootBoot, Vec<u8>, Loaded) {
    let b = boot(vec![
        ("ext2fs", vec![0xA1; 0x2001]),
        ("exec", vec![0xB2; 0x10]),
    ]);
    let mut mem = ram(&b);
    let p = prepare(&b, mem.as_mut_slice()).unwrap();
    (b, mem, p)
}

// ---------------------------------------------------------------------------------------------------------------------
// The report.
// ---------------------------------------------------------------------------------------------------------------------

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
         \x20 info block: 0x00105000..0x001050e0 (224 bytes), command line 12 bytes\n\
         \x20 gdt: 0x00007000 (32 bytes)\n\
         \x20 entry: eip 0x00100060 esp 0x00400000 eax 0x2badb002 ebx 0x00105000\n\
         \x20 registers set on processor 0: 17\n"
    );
    // 88-byte structure, two 16-byte module entries, three 24-byte memory-map entries and 32 bytes of strings.
    assert_eq!(p.report.info_end - p.report.info_addr, 88 + 32 + 72 + 32);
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
// The processor-discovery tables' overlap check.
// ---------------------------------------------------------------------------------------------------------------------

const TWO: Smp = Smp {
    cpus: 2,
    ioapic_base: 0xFEC0_0000,
};

#[test]
fn the_overlap_check_names_what_it_would_overlap() {
    let b = boot(Vec::new());
    let layout = b.layout();
    let mut mem = ram(&b);
    let mut placement = loader::load(
        &LoadRequest {
            kernel: &b.kernel,
            cmdline: "",
            modules: &[],
            layout: &layout,
        },
        mem.as_mut_slice(),
    )
    .unwrap();
    placement.kernel_low = 0xE_0000;
    placement.kernel_high = 0xE_0010;
    placement.modules = vec![];
    placement.bootinfo_addr = 0x20_0000;
    placement.bootinfo_end = 0x20_0100;
    let e = place_smp_tables(&placement, &layout, TWO, mem.as_mut_slice()).unwrap_err();
    assert_eq!(e, MultibootBootError::SmpOverlap("kernel"));
    let mut pl = placement.clone();
    pl.kernel_low = 0x10_0000;
    pl.kernel_high = 0x10_0010;
    pl.modules = vec![(0xF_FFF0, 0x10_0010)];
    assert_eq!(
        place_smp_tables(&pl, &layout, TWO, mem.as_mut_slice()).unwrap_err(),
        MultibootBootError::SmpOverlap("modules")
    );
    pl.modules = vec![];
    pl.bootinfo_addr = 0xE_F000;
    pl.bootinfo_end = 0xE_F010;
    assert_eq!(
        place_smp_tables(&pl, &layout, TWO, mem.as_mut_slice()).unwrap_err(),
        MultibootBootError::SmpOverlap("information block")
    );
    // A memory map without the reserved hole refuses too.
    pl.bootinfo_addr = 0x20_0000;
    pl.bootinfo_end = 0x20_0100;
    let all_free = vec![RamRegion {
        base: 0,
        len: b.ram_bytes(),
        kind: RamKind::Available,
    }];
    assert_eq!(
        place_smp_tables(&pl, &all_free, TWO, mem.as_mut_slice()).unwrap_err(),
        MultibootBootError::SmpOverlap("memory map")
    );
}
