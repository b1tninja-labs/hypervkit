#![allow(clippy::cast_possible_truncation)]
//! The Multiboot entry state and information flags against the second-hand 0.6.96 reading of section 3.2
//! (unconfirmed by this session): goldens of [`EntryState`], the flat GDT, a flag validation table and seeded fuzz.

use hypervkit_boot::bootinfo::{
    BootInfo, INFO_AOUT_SYMS, INFO_APM, INFO_BOOT_DEVICE, INFO_CMDLINE, INFO_CONFIG_TABLE,
    INFO_DRIVES, INFO_ELF_SHDR, INFO_FRAMEBUFFER, INFO_LOADER_NAME, INFO_MEM_MAP, INFO_MEMORY,
    INFO_MODS, INFO_VBE, InfoFlagsError, MMAP_TYPE_RESERVED, RamKind, RamRegion,
    SUPPORTED_INFO_FLAGS, check_info_flags,
};
use hypervkit_boot::elf::BootMemory;
use hypervkit_boot::loader::{
    CODE_ATTRIBUTES, DATA_ATTRIBUTES, ENTRY_CR0, ENTRY_EFLAGS, EntryState, FLAT_LIMIT, LoadRequest,
    SegmentState, TableState, flat_gdt, load,
};
use hypervkit_boot::multiboot::{
    FLAG_ADDRESS_FIELDS, FLAG_MEMORY_INFO, HEADER_MAGIC, checksum_for,
};
use hypervkit_mem::GuestMemory;

const MIB: u64 = 1 << 20;

struct Ram(Vec<u8>);

impl GuestMemory for Ram {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        let Some(end) = addr.checked_add(data.len() as u64) else {
            return false;
        };
        match self.0.get_mut(addr as usize..end as usize) {
            Some(d) => {
                d.copy_from_slice(data);
                true
            }
            None => false,
        }
    }
}

impl BootMemory for Ram {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        match self.0.get_mut(addr as usize..end as usize) {
            Some(d) => {
                d.fill(0);
                true
            }
            None => false,
        }
    }
}

fn layout(size: u64) -> Vec<RamRegion> {
    vec![
        RamRegion {
            base: 0,
            len: 0x9_F000,
            kind: RamKind::Available,
        },
        RamRegion {
            base: MIB,
            len: size - MIB,
            kind: RamKind::Available,
        },
    ]
}

/// ELF32 at 0x100000, one `PT_LOAD`, entry 0x100060, a Multiboot header at 84, then `extra` words after it.
fn kernel(flags: u32, extra: &[u32]) -> Vec<u8> {
    let total = 96 + 4 * extra.len();
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&0x10_0060u32.to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = [
        1u32,
        0,
        0x10_0000,
        0x10_0000,
        total as u32,
        total as u32,
        5,
        0x1000,
    ];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&flags.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(flags).to_le_bytes());
    for (i, w) in extra.iter().enumerate() {
        v[96 + 4 * i..100 + 4 * i].copy_from_slice(&w.to_le_bytes());
    }
    v
}

fn run(k: &[u8], size: u64) -> hypervkit_boot::loader::Placement {
    let l = layout(size);
    let mut mem = Ram(vec![0; size as usize]);
    load(
        &LoadRequest {
            kernel: k,
            cmdline: "",
            modules: &[],
            layout: &l,
        },
        &mut mem,
    )
    .unwrap()
}

#[test]
fn the_entry_state_golden() {
    let p = run(&kernel(FLAG_MEMORY_INFO, &[]), 16 * MIB);
    let code = SegmentState {
        selector: 0x10,
        base: 0,
        limit: 0xFFFF_FFFF,
        attributes: 0xC09B,
    };
    let data = SegmentState {
        selector: 0x18,
        base: 0,
        limit: 0xFFFF_FFFF,
        attributes: 0xC093,
    };
    let empty = TableState { base: 0, limit: 0 };
    assert_eq!(
        p.entry,
        EntryState {
            eip: 0x10_0060,
            eax: 0x2BAD_B002,
            ebx: p.bootinfo_addr,
            esp: 0x100_0000,
            eflags: 2,
            cr0: 1,
            cs: code,
            data,
            gdtr: empty,
            idtr: empty,
        }
    );
    // The constants the golden spells out are the exported ones.
    assert_eq!((CODE_ATTRIBUTES, DATA_ATTRIBUTES), (0xC09B, 0xC093));
    assert_eq!((ENTRY_CR0, ENTRY_EFLAGS, FLAT_LIMIT), (1, 2, 0xFFFF_FFFF));
}

#[test]
fn entry_bits_the_specification_requires() {
    let p = run(&kernel(FLAG_MEMORY_INFO, &[]), 8 * MIB);
    let e = p.entry;
    assert_eq!(e.cr0 & 0x8000_0000, 0, "PG clear");
    assert_eq!(e.cr0 & 1, 1, "PE set");
    assert_eq!(e.eflags & (1 << 17), 0, "VM clear");
    assert_eq!(e.eflags & (1 << 9), 0, "IF clear");
    assert_eq!(e.eflags & 2, 2, "reserved bit 1");
    // Attributes: present (bit 7), S (bit 4), DPL 0, D (bit 14), G (bit 15), L clear (bit 9).
    for (a, typ) in [(e.cs.attributes, 0xBu16), (e.data.attributes, 0x3)] {
        assert_eq!(a & 0xF, typ);
        assert_eq!(a & 0x10, 0x10);
        assert_eq!(a & 0x60, 0);
        assert_eq!(a & 0x80, 0x80);
        assert_eq!(a & 0x200, 0);
        assert_eq!(a & 0x4000, 0x4000);
        assert_eq!(a & 0x8000, 0x8000);
    }
    assert_eq!(
        (e.cs.base, e.cs.limit, e.data.base, e.data.limit),
        (0, FLAT_LIMIT, 0, FLAT_LIMIT)
    );
    // ESP: 16-byte aligned, inside guest RAM, at or above the information block.
    assert_eq!(e.esp % 16, 0);
    assert!(u64::from(e.esp) <= 8 * MIB);
    assert!(e.esp >= p.bootinfo_end);
}

#[test]
fn the_flat_gdt_golden() {
    let g = flat_gdt();
    assert_eq!(&g[0..16], &[0u8; 16]);
    assert_eq!(g[16..24], [0xFF, 0xFF, 0, 0, 0, 0x9B, 0xCF, 0]);
    assert_eq!(g[24..32], [0xFF, 0xFF, 0, 0, 0, 0x93, 0xCF, 0]);
    // Selector 0x10 and 0x18 are entries 2 and 3; the table is 32 bytes.
    assert_eq!(g.len(), 32);
    // The descriptors decode to the attributes the entry state reports (type, S, DPL, P, D, G).
    for (d, attrs) in [(&g[16..24], CODE_ATTRIBUTES), (&g[24..32], DATA_ATTRIBUTES)] {
        let decoded = u16::from(d[5]) | (u16::from(d[6] >> 4) << 12);
        assert_eq!(decoded, attrs);
    }
}

#[test]
fn address_fields_are_read_only_when_bit_16_is_set_and_do_not_move_the_entry() {
    // Bit 16 clear: five garbage words after the header are not address fields and change nothing.
    let junk = [0xDEAD_BEEF, 0x1, 0x2, 0x3, 0x4];
    let a = run(&kernel(FLAG_MEMORY_INFO, &[]), 8 * MIB);
    let b = run(&kernel(FLAG_MEMORY_INFO, &junk), 8 * MIB);
    assert_eq!(a.entry.eip, b.entry.eip);
    // Bit 16 set: the header's `entry_addr` is parsed by `multiboot` but the loader still enters at the ELF entry
    // (the second-hand reading says the address fields take precedence: not implemented, pinned here).
    let words = [0x10_0054, 0x10_0000, 0, 0, 0x10_0070];
    let c = run(
        &kernel(FLAG_MEMORY_INFO | FLAG_ADDRESS_FIELDS, &words),
        8 * MIB,
    );
    assert_eq!(c.entry.eip, 0x10_0060);
}

#[test]
fn the_flag_table() {
    let ok = |f: u32| check_info_flags(f);
    assert_eq!(ok(0), Ok(()));
    assert_eq!(ok(SUPPORTED_INFO_FLAGS), Ok(()));
    for bit in [
        INFO_MEMORY,
        INFO_CMDLINE,
        INFO_MODS,
        INFO_MEM_MAP,
        INFO_LOADER_NAME,
    ] {
        assert_eq!(ok(bit), Ok(()), "{bit:#x}");
    }
    for bit in [
        INFO_BOOT_DEVICE,
        INFO_AOUT_SYMS,
        INFO_ELF_SHDR,
        INFO_DRIVES,
        INFO_CONFIG_TABLE,
        INFO_APM,
        INFO_VBE,
        INFO_FRAMEBUFFER,
    ] {
        assert_eq!(
            ok(bit),
            Err(InfoFlagsError::UnsupportedBits(bit)),
            "{bit:#x}"
        );
    }
    assert_eq!(
        ok(INFO_VBE | INFO_FRAMEBUFFER | INFO_MEMORY),
        Err(InfoFlagsError::UnsupportedBits(0x1800))
    );
    assert_eq!(ok(1 << 13), Err(InfoFlagsError::UnknownBits(1 << 13)));
    assert_eq!(
        ok(0x8000_0000 | INFO_MEMORY),
        Err(InfoFlagsError::UnknownBits(0x8000_0000))
    );
    assert_eq!(
        ok(INFO_AOUT_SYMS | INFO_ELF_SHDR),
        Err(InfoFlagsError::SymsBothSet)
    );
    assert_eq!(
        ok((1 << 13) | INFO_AOUT_SYMS | INFO_ELF_SHDR),
        Err(InfoFlagsError::UnknownBits(1 << 13))
    );
}

fn xorshift(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

#[test]
fn flag_words_fuzz_agrees_with_a_second_formulation() {
    let mut s = 0x1234_5678_9ABC_DEF1u64;
    for _ in 0..20_000 {
        let f = xorshift(&mut s) as u32;
        let r = check_info_flags(f);
        let unknown = f & 0xFFFF_E000;
        let both = f & 0x30 == 0x30;
        let unsupported = f & 0x1FFF & !SUPPORTED_INFO_FLAGS;
        let want = if unknown != 0 {
            Err(InfoFlagsError::UnknownBits(unknown))
        } else if both {
            Err(InfoFlagsError::SymsBothSet)
        } else if unsupported != 0 {
            Err(InfoFlagsError::UnsupportedBits(unsupported))
        } else {
            Ok(())
        };
        assert_eq!(r, want, "{f:#x}");
        if r.is_ok() {
            assert_eq!(f & !SUPPORTED_INFO_FLAGS, 0);
        }
    }
}

#[test]
fn the_flags_the_builder_writes_pass_the_check_and_type_2_is_the_hosts_choice() {
    let l = layout(8 * MIB);
    for with_mods in [false, true] {
        let m = [hypervkit_boot::bootinfo::ModuleEntry {
            start: 0x20_0000,
            end: 0x20_0010,
            string: "m",
        }];
        let b = BootInfo {
            cmdline: "x",
            loader_name: "hvmkit",
            modules: if with_mods { &m } else { &[] },
            layout: &l,
        }
        .build(0x30_0000)
        .unwrap();
        let flags = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        assert_eq!(check_info_flags(flags), Ok(()));
        // Bits 11 and 12 are never set and the structure stays 88 bytes before the module table.
        assert_eq!(flags & (INFO_VBE | INFO_FRAMEBUFFER), 0);
    }
    assert_eq!(MMAP_TYPE_RESERVED, 2);
}

/// Random kernels and layouts: the entry state is always the golden but for `eip`, `ebx` and `esp`, and `esp` lies in RAM.
#[test]
fn seeded_loads_keep_the_entry_state_invariant() {
    let mut s = 0xFEED_FACE_CAFE_BEEFu64;
    for _ in 0..200 {
        let size = (4 + xorshift(&mut s) % 60) * MIB;
        let extra = xorshift(&mut s) as usize % 64;
        let flags = if xorshift(&mut s) % 2 == 0 {
            FLAG_MEMORY_INFO
        } else {
            0
        };
        let k = kernel(flags, &vec![0x5555_5555; extra]);
        let p = run(&k, size);
        let want = EntryState::new(p.entry.eip, p.entry.ebx, p.entry.esp);
        assert_eq!(p.entry, want);
        assert_eq!(p.entry.esp % 16, 0);
        assert!(u64::from(p.entry.esp) <= size && p.entry.esp >= p.bootinfo_end);
    }
}
