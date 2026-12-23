//! Pins for the loader finding of `docs/mutation-audit-round4-2026-12-20.md`. Public API only.
//!
//! `loader.rs:371` `u64::from(u32::MAX) + 1` -> `+ 0` in the `run_end` clamp (audit base `60b6a15`) is **equivalent**: a
//! run end of exactly 4 GiB differs from 4 GiB - 1 only for a module or block that ends at exactly 4 GiB, and that end
//! does not fit a `u32` either way, so `ModuleOutsideRam` and `BootInfoOutsideRam` come out the same; the stack top is
//! clamped to `0xFFFF_FFF0` by its own `min`. This file pins the behaviour around it, which no mutant of the clamp can
//! change, so that a rewrite of the clamp that did change it would be seen.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use hypervkit_boot::bootinfo::{RamKind, RamRegion};
use hypervkit_boot::elf::BootMemory;
use hypervkit_boot::loader::{self, LoadRequest};
use hypervkit_boot::multiboot::{HEADER_MAGIC, checksum_for};
use hypervkit_mem::GuestMemory;

const MIB: u64 = 1 << 20;

struct Sparse(u64);

impl GuestMemory for Sparse {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        addr.checked_add(data.len() as u64)
            .is_some_and(|e| e <= self.0)
    }
}

impl BootMemory for Sparse {
    fn size(&self) -> u64 {
        self.0
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        addr.checked_add(len).is_some_and(|e| e <= self.0)
    }
}

fn kernel(paddr: u32, filesz: u32, memsz: u32) -> Vec<u8> {
    let mut v = vec![0u8; 96 + filesz as usize];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&paddr.to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = [1u32, 96, paddr, paddr, filesz, memsz, 5, 1];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&3u32.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(3).to_le_bytes());
    v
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

// loader.rs:371 (equivalent, see the module note): the stack top of a run that extends past 4 GiB is the last 16-byte
// boundary below 4 GiB, whatever the memory above, and the information block is placed after the kernel as usual.
#[test]
fn the_stack_top_of_a_run_past_4_gib_is_0xfffffff0() {
    for size in [(1u64 << 32) + 0x1000, 6 << 30] {
        let regions = layout(size);
        let k = kernel(0x10_0000, 0x1000, 0x1000);
        let placement = loader::load(
            &LoadRequest {
                kernel: &k,
                cmdline: "",
                modules: &[],
                layout: &regions,
            },
            &mut Sparse(size),
        )
        .unwrap();
        assert_eq!(placement.entry.esp, 0xFFFF_FFF0, "size {size:#x}");
        assert_eq!(placement.bootinfo_addr, 0x10_1000);
    }
}
