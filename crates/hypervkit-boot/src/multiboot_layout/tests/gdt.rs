//! Where the flat GDT may go.

use super::super::*;
use crate::bootinfo::RamRegion;
use hypervkit_mem::GuestMemory;

const MIB: u64 = 1 << 20;

fn layout() -> Vec<RamRegion> {
    vec![
        RamRegion {
            base: 0,
            len: 0x9_F000,
            kind: RamKind::Available,
        },
        RamRegion {
            base: 0x9_F000,
            len: 0x6_1000,
            kind: RamKind::Reserved,
        },
        RamRegion {
            base: MIB,
            len: 15 * MIB,
            kind: RamKind::Available,
        },
    ]
}

fn placement() -> Placement {
    Placement {
        entry: EntryState::new(0x10_0000, 0x40_0000, 0xFF_FFF0),
        kernel_low: MIB + 0x1000,
        kernel_high: MIB + 0x2000,
        modules: vec![(0x10_3000, 0x10_4000)],
        bootinfo_addr: 0x10_5000,
        bootinfo_end: 0x10_5800,
    }
}

fn ram() -> Vec<u8> {
    vec![0xAA; 16 << 20]
}

fn place(mem: &mut Vec<u8>, base: u32) -> Result<(), EntryError> {
    place_gdt(mem.as_mut_slice(), &placement(), &layout(), base)
}

#[test]
fn the_default_base_writes_the_flat_gdt_and_only_it() {
    let mut mem = ram();
    place(&mut mem, DEFAULT_GDT_BASE).unwrap();
    let b = DEFAULT_GDT_BASE as usize;
    assert_eq!(mem[b..b + 32], flat_gdt());
    assert!(mem[..b].iter().all(|x| *x == 0xAA));
    assert!(mem[b + 32..].iter().all(|x| *x == 0xAA));
}

fn refused(mem: &mut Vec<u8>, base: u32, want: EntryError) {
    let before = mem.clone();
    assert_eq!(place(mem, base), Err(want), "{base:#x}");
    assert_eq!(*mem, before, "nothing written for {base:#x}");
}

#[test]
fn overlaps_are_refused_at_every_edge() {
    let mut mem = ram();
    // Kernel [0x101000, 0x102000): the last 8-aligned base that overlaps is end - 8, the first free one is end.
    refused(&mut mem, 0x10_1000, EntryError::GdtOverlapsKernel);
    refused(&mut mem, 0x10_1FF8, EntryError::GdtOverlapsKernel);
    refused(&mut mem, 0x10_1000 - 24, EntryError::GdtOverlapsKernel);
    refused(
        &mut mem,
        0x10_3000,
        EntryError::GdtOverlapsModule { index: 0 },
    );
    refused(
        &mut mem,
        0x10_3FF8,
        EntryError::GdtOverlapsModule { index: 0 },
    );
    refused(&mut mem, 0x10_5000, EntryError::GdtOverlapsBootInfo);
    refused(&mut mem, 0x10_57F8, EntryError::GdtOverlapsBootInfo);
    // Exactly adjacent on either side is fine.
    place(&mut mem, 0x10_2000).unwrap();
    place(&mut mem, 0x10_1000 - 32).unwrap();
    place(&mut mem, 0x10_5800).unwrap();
}

#[test]
fn hostile_bases_are_refused_without_a_write() {
    let mut mem = ram();
    for base in [
        u32::MAX - 7,
        0xFFFF_FFE0,
        0xFFFF_FFE8,
        0x8000_0000,
        0x9_F000,
        0x9_EFF8,
        0x100_0000,
        0x100_0000 - 24,
    ] {
        refused(&mut mem, base, EntryError::GdtOutsideRam);
    }
    for base in [1u32, 0x7001, 0x7004, u32::MAX] {
        refused(&mut mem, base, EntryError::GdtUnaligned);
    }
}

#[test]
fn memory_smaller_than_the_layout_is_refused() {
    let mut small = vec![0u8; 0x7010];
    let r = place_gdt(
        small.as_mut_slice(),
        &placement(),
        &layout(),
        DEFAULT_GDT_BASE,
    );
    assert_eq!(r, Err(EntryError::GdtOutsideRam));
    assert!(small.iter().all(|x| *x == 0));
}

#[test]
fn a_memory_that_refuses_the_write_is_reported() {
    struct Refuse;
    impl GuestMemory for Refuse {
        fn read(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn write(&mut self, _: u64, _: &[u8]) -> bool {
            false
        }
    }

    impl BootMemory for Refuse {
        fn size(&self) -> u64 {
            16 * MIB
        }
        fn zero(&mut self, _: u64, _: u64) -> bool {
            false
        }
    }
    let r = place_gdt(&mut Refuse, &placement(), &layout(), DEFAULT_GDT_BASE);
    assert_eq!(r, Err(EntryError::MemoryRefused));
}
