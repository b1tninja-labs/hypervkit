//! Tests that kill the survivors of `docs/mutation-audit-round6-2026-12-20.md` for the Multiboot SMP table placement
//! (`vm::multiboot_boot`): the plan carries no ISA override, the report's end is the end of the last block written, and a
//! guest memory that refuses the write is reported rather than ignored. Public API only; no partition is made.
#![allow(clippy::missing_panics_doc)]

use hypervkit_boot::elf::BootMemory;
use hypervkit_boot::multiboot::{HEADER_MAGIC, checksum_for};
use hypervkit_boot::smp_tables;
use hypervkit_mem::GuestMemory;
use hypervkit_monitor::assemble::multiboot_boot::{
    MultibootBoot, MultibootBootError, SMP_TABLES_BASE, SMP_TABLES_LIMIT, prepare_with_smp,
    smp_plan,
};

/// An ELF32 kernel at `paddr` with a Multiboot header at file offset 84 (the shape the in-crate tests use).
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
    let total32 = u32::try_from(total).unwrap();
    let ph = [1u32, 0, paddr, paddr, total32, total32 + bss, 5, 0x1000];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&3u32.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(3).to_le_bytes());
    v
}

fn boot() -> MultibootBoot {
    MultibootBoot {
        kernel: kernel_at(0x10_0000, 0x234, 0x100).into(),
        modules: Vec::new(),
        cmdline: "console=com0".to_owned(),
        ram_mib: 4,
    }
}

/// Guest memory that refuses every write that touches `[lo, hi)`.
struct Refusing {
    bytes: Vec<u8>,
    lo: u64,
    hi: u64,
}

impl GuestMemory for Refusing {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        if addr < self.hi && self.lo < addr + data.len() as u64 {
            return false;
        }
        self.bytes.as_mut_slice().write(addr, data)
    }
}

impl BootMemory for Refusing {
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        self.bytes.as_mut_slice().zero(addr, len)
    }
}

#[test]
fn the_smp_plan_has_no_isa_override_and_places_acpi_then_the_mp_pair() {
    assert_eq!(SMP_TABLES_BASE, 0xE_0000);
    assert_eq!(SMP_TABLES_LIMIT, 0x10_0000);
    for cpus in [2u8, 4, 64] {
        let (params, layout) = smp_plan(cpus).unwrap();
        assert!(params.overrides.is_empty(), "{cpus} cpus");
        assert_eq!(params.vcpus, u16::from(cpus));
        let mp = layout.mp.unwrap();
        assert_eq!(mp.fps, 0xF_0000);
        assert_eq!(mp.mpc, 0xF_0010);
        assert_eq!(layout.acpi.unwrap().rsdp, 0xE_0000);
        // with no override the MADT carries no interrupt source override entry
        let with_default = smp_tables::SmpParams::new(u16::from(cpus));
        let a = smp_tables::sizes(&params).unwrap().madt;
        let b = smp_tables::sizes(&with_default).unwrap().madt;
        assert!(a < b, "{cpus} cpus: {a} vs {b}");
    }
}

#[test]
fn the_report_end_is_the_end_of_the_highest_block_written() {
    for cpus in [2u8, 4, 32] {
        let b = boot();
        let mut mem = vec![0xEEu8; usize::try_from(b.ram_bytes()).unwrap()];
        let p = prepare_with_smp(&b, mem.as_mut_slice(), Some(cpus)).unwrap();
        let t = p.report.smp_tables.unwrap();
        let (params, layout) = smp_plan(cpus).unwrap();
        let blocks = smp_tables::build(&params, &layout).unwrap();
        let end = blocks
            .iter()
            .map(|(a, d)| a + d.len() as u64)
            .max()
            .unwrap();
        let lowest_end = blocks
            .iter()
            .map(|(a, d)| a + d.len() as u64)
            .min()
            .unwrap();
        assert!(
            lowest_end < end,
            "the blocks must end at different places for this test to mean anything"
        );
        assert_eq!(u64::from(t.end), end, "{cpus} cpus");
        // and the last byte below `end` is the table's, the first at `end` is untouched
        let at = usize::try_from(end).unwrap();
        assert_eq!(mem[at], 0xEE);
        for (a, d) in &blocks {
            let a = usize::try_from(*a).unwrap();
            assert_eq!(&mem[a..a + d.len()], d.as_slice());
        }
    }
}

#[test]
fn a_memory_that_refuses_the_table_write_is_reported_as_refused() {
    let b = boot();
    let mut mem = Refusing {
        bytes: vec![0u8; usize::try_from(b.ram_bytes()).unwrap()],
        lo: u64::from(SMP_TABLES_BASE),
        hi: u64::from(SMP_TABLES_LIMIT),
    };
    assert_eq!(
        prepare_with_smp(&b, &mut mem, Some(2)).unwrap_err(),
        MultibootBootError::SmpMemoryRefused
    );
    // without the option the same memory boots (nothing is written into the area)
    let mut mem = Refusing {
        bytes: vec![0u8; usize::try_from(b.ram_bytes()).unwrap()],
        lo: u64::from(SMP_TABLES_BASE),
        hi: u64::from(SMP_TABLES_LIMIT),
    };
    assert!(prepare_with_smp(&b, &mut mem, None).is_ok());
}
