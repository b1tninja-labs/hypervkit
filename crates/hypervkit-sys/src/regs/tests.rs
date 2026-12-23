use super::*;
use std::collections::HashSet;

/// `(name, value, header line)` copied from `WinHvPlatformDefs.h` (Windows SDK 10.0.26100.0).
const HEADER: [(RegisterName, u32, u32); 34] = [
    (RegisterName::Rax, 0x0000_0000, 35),
    (RegisterName::Rcx, 0x0000_0001, 36),
    (RegisterName::Rdx, 0x0000_0002, 37),
    (RegisterName::Rbx, 0x0000_0003, 38),
    (RegisterName::Rsp, 0x0000_0004, 39),
    (RegisterName::Rbp, 0x0000_0005, 40),
    (RegisterName::Rsi, 0x0000_0006, 41),
    (RegisterName::Rdi, 0x0000_0007, 42),
    (RegisterName::R8, 0x0000_0008, 43),
    (RegisterName::R9, 0x0000_0009, 44),
    (RegisterName::R10, 0x0000_000A, 45),
    (RegisterName::R11, 0x0000_000B, 46),
    (RegisterName::R12, 0x0000_000C, 47),
    (RegisterName::R13, 0x0000_000D, 48),
    (RegisterName::R14, 0x0000_000E, 49),
    (RegisterName::R15, 0x0000_000F, 50),
    (RegisterName::Rip, 0x0000_0010, 51),
    (RegisterName::Rflags, 0x0000_0011, 52),
    (RegisterName::Es, 0x0000_0012, 55),
    (RegisterName::Cs, 0x0000_0013, 56),
    (RegisterName::Ss, 0x0000_0014, 57),
    (RegisterName::Ds, 0x0000_0015, 58),
    (RegisterName::Fs, 0x0000_0016, 59),
    (RegisterName::Gs, 0x0000_0017, 60),
    (RegisterName::Ldtr, 0x0000_0018, 61),
    (RegisterName::Tr, 0x0000_0019, 62),
    (RegisterName::Idtr, 0x0000_001A, 65),
    (RegisterName::Gdtr, 0x0000_001B, 66),
    (RegisterName::Cr0, 0x0000_001C, 69),
    (RegisterName::Cr2, 0x0000_001D, 70),
    (RegisterName::Cr3, 0x0000_001E, 71),
    (RegisterName::Cr4, 0x0000_001F, 72),
    (RegisterName::Cr8, 0x0000_0020, 73),
    (RegisterName::Efer, 0x0000_2001, 122),
];

#[test]
fn enum_values_match_the_header() {
    for (name, value, line) in HEADER {
        assert_eq!(name.value(), value, "{name:?} (header line {line})");
        assert_eq!(RegisterName::from_value(value), Some(name));
    }
}

#[test]
fn all_lists_every_name_once() {
    let listed: Vec<_> = HEADER.iter().map(|h| h.0).collect();
    assert_eq!(RegisterName::ALL.as_slice(), listed.as_slice());
    let values: HashSet<u32> = RegisterName::ALL.iter().map(|n| n.value()).collect();
    assert_eq!(values.len(), RegisterName::ALL.len());
}

#[test]
fn unlisted_values_have_no_name() {
    assert_eq!(RegisterName::from_value(0x21), None); // Dr0, not listed
    assert_eq!(RegisterName::from_value(0x1000), None); // Xmm0
}

#[test]
fn reg_constants_agree_with_the_enum() {
    let pairs = [
        (reg::RAX, RegisterName::Rax),
        (reg::RCX, RegisterName::Rcx),
        (reg::RDX, RegisterName::Rdx),
        (reg::RBX, RegisterName::Rbx),
        (reg::RSP, RegisterName::Rsp),
        (reg::RBP, RegisterName::Rbp),
        (reg::RSI, RegisterName::Rsi),
        (reg::RDI, RegisterName::Rdi),
        (reg::RIP, RegisterName::Rip),
        (reg::RFLAGS, RegisterName::Rflags),
        (reg::ES, RegisterName::Es),
        (reg::CS, RegisterName::Cs),
        (reg::SS, RegisterName::Ss),
        (reg::DS, RegisterName::Ds),
        (reg::FS, RegisterName::Fs),
        (reg::GS, RegisterName::Gs),
        (reg::LDTR, RegisterName::Ldtr),
        (reg::TR, RegisterName::Tr),
        (reg::IDTR, RegisterName::Idtr),
        (reg::GDTR, RegisterName::Gdtr),
        (reg::CR0, RegisterName::Cr0),
        (reg::CR2, RegisterName::Cr2),
        (reg::CR3, RegisterName::Cr3),
        (reg::CR4, RegisterName::Cr4),
        (reg::CR8, RegisterName::Cr8),
        (reg::EFER, RegisterName::Efer),
    ];
    for (raw, name) in pairs {
        assert_eq!(raw, name.value(), "{name:?}");
    }
}

fn entry() -> Entry32 {
    Entry32 {
        eip: 0x0010_0000,
        esp: 0x0009_0000,
        eax: 0x2BAD_B002,
        ebx: 0x0000_9500,
        gdt_base: 0x0000_7000,
    }
}

fn find(regs: &[(u32, RegisterValue)], name: u32) -> RegisterValue {
    let hits: Vec<_> = regs.iter().filter(|r| r.0 == name).collect();
    assert_eq!(hits.len(), 1, "register {name:#x} must appear exactly once");
    hits[0].1
}

#[test]
fn entry_sets_arguments_and_mode() {
    let r = entry().registers();
    assert_eq!(r.len(), 17);
    assert_eq!(find(&r, reg::RAX).as_u64(), 0x2BAD_B002);
    assert_eq!(find(&r, reg::RBX).as_u64(), 0x9500);
    assert_eq!(find(&r, reg::RSP).as_u64(), 0x9_0000);
    assert_eq!(find(&r, reg::RIP).as_u64(), 0x10_0000);
    assert_eq!(find(&r, reg::RFLAGS).as_u64(), 2);
    assert_eq!(find(&r, reg::EFER).as_u64(), 0);
    assert_eq!(find(&r, reg::CR0).as_u64() & 1, 1, "PE set");
    assert_eq!(find(&r, reg::CR0).as_u64() & (1 << 31), 0, "paging off");
    assert_eq!(find(&r, reg::CR3).as_u64(), 0);
    assert_eq!(find(&r, reg::CR4).as_u64(), 0);
}

#[test]
fn entry_segments_are_flat_four_gib() {
    let r = entry().registers();
    let code = find(&r, reg::CS).0;
    assert_eq!(code, RegisterValue::segment(0, u32::MAX, 0x10, 0xC09B).0);
    for n in [reg::SS, reg::DS, reg::ES, reg::FS, reg::GS] {
        assert_eq!(
            find(&r, n).0,
            RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0,
            "{n:#x}"
        );
    }
    assert_eq!(find(&r, reg::GDTR).0, RegisterValue::table(0x7000, 31).0);
    assert_eq!(find(&r, reg::IDTR).0, RegisterValue::table(0, 0).0);
}

#[test]
fn entry_names_are_distinct_and_known() {
    let r = entry().registers();
    let names: HashSet<u32> = r.iter().map(|x| x.0).collect();
    assert_eq!(names.len(), r.len());
    assert!(names.iter().all(|n| RegisterName::from_value(*n).is_some()));
}

#[test]
fn entry_truncates_nothing_at_the_top_of_32_bits() {
    let e = Entry32 {
        eip: u32::MAX,
        esp: u32::MAX,
        eax: u32::MAX,
        ebx: u32::MAX,
        gdt_base: u32::MAX,
    };
    let r = e.registers();
    assert_eq!(find(&r, reg::RIP).as_u64(), 0xFFFF_FFFF);
    assert_eq!(find(&r, reg::GDTR).0[8..16], 0xFFFF_FFFFu64.to_le_bytes());
}

#[test]
fn golden_register_image() {
    let r = entry().registers();
    let want: Vec<(u32, [u8; 16])> = vec![
        (reg::RAX, RegisterValue::from_u64(0x2BAD_B002).0),
        (reg::RBX, RegisterValue::from_u64(0x9500).0),
        (reg::RSP, RegisterValue::from_u64(0x9_0000).0),
        (reg::RIP, RegisterValue::from_u64(0x10_0000).0),
        (reg::RFLAGS, RegisterValue::from_u64(2).0),
        (reg::CS, RegisterValue::segment(0, u32::MAX, 0x10, 0xC09B).0),
        (reg::SS, RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0),
        (reg::DS, RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0),
        (reg::ES, RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0),
        (reg::FS, RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0),
        (reg::GS, RegisterValue::segment(0, u32::MAX, 0x18, 0xC093).0),
        (reg::GDTR, RegisterValue::table(0x7000, 31).0),
        (reg::IDTR, RegisterValue::table(0, 0).0),
        (reg::CR0, RegisterValue::from_u64(1).0),
        (reg::CR3, RegisterValue::from_u64(0).0),
        (reg::CR4, RegisterValue::from_u64(0).0),
        (reg::EFER, RegisterValue::from_u64(0).0),
    ];
    let got: Vec<(u32, [u8; 16])> = r.iter().map(|(n, v)| (*n, v.0)).collect();
    assert_eq!(got, want);
    // The table limit and the CR0 literal are pinned independently of the constants.
    assert_eq!(GDT_LIMIT, 31);
    assert_eq!(CR0_PROTECTED, 1);
}

#[test]
fn selectors_fit_the_gdt_limit_and_describe_the_segments() {
    use hypervkit_boot::loader::flat_gdt;
    let gdt = flat_gdt();
    assert_eq!(usize::from(GDT_LIMIT) + 1, gdt.len());
    for (selector, attributes) in [
        (CODE_SELECTOR, CODE32_ATTRIBUTES),
        (DATA_SELECTOR, DATA32_ATTRIBUTES),
    ] {
        assert_eq!(selector & 7, 0, "TI and RPL clear");
        let index = usize::from(selector >> 3);
        let start = index * 8;
        assert!(
            start + 7 <= usize::from(GDT_LIMIT),
            "descriptor {index} ends past the limit"
        );
        let d = &gdt[start..start + 8];
        let limit = u32::from(d[0]) | u32::from(d[1]) << 8 | u32::from(d[6] & 0xF) << 16;
        let base =
            u32::from(d[2]) | u32::from(d[3]) << 8 | u32::from(d[4]) << 16 | u32::from(d[7]) << 24;
        assert_eq!((base, limit), (0, 0xF_FFFF));
        // Attribute word of `WHV_X64_SEGMENT_REGISTER`: access byte in the low half, flags nibble at bits 12 to 15.
        let access = u16::from(d[5]);
        let flags = u16::from(d[6] >> 4) << 12;
        assert_eq!(access | flags, attributes, "selector {selector:#x}");
    }
}

#[test]
fn the_constants_agree_with_the_boot_crate() {
    use hypervkit_boot::loader as b;
    assert_eq!(CODE_SELECTOR, b::CODE_SELECTOR);
    assert_eq!(DATA_SELECTOR, b::DATA_SELECTOR);
    assert_eq!(CODE32_ATTRIBUTES, b::CODE_ATTRIBUTES);
    assert_eq!(DATA32_ATTRIBUTES, b::DATA_ATTRIBUTES);
    assert_eq!(FLAT_LIMIT, b::FLAT_LIMIT);
    assert_eq!(CR0_PROTECTED, u64::from(b::ENTRY_CR0));
    assert_eq!(usize::from(GDT_LIMIT) + 1, b::flat_gdt().len());
}
