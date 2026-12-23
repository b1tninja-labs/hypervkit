//! Tests that kill the surviving mutants of `docs/mutation-audit-2026-12-19.md` for `hypervkit-pci`.
//!
//! `function.rs:610` (`body.len() > 252 -> >= 252`) is equivalent: a body of 252 bytes is refused by `build` with the
//! same `CapabilityListFull`, because the capability area ends far below 252 bytes.

use hypervkit_pci::{BarSpec, Function, MsixConfig, PciError};

const BAR: u64 = 0x1000;

fn build(cfg: MsixConfig) -> Result<Function, PciError> {
    Function::builder(0x1af4, 0x1041)
        .bar(0, BarSpec::mem32(BAR, false))
        .bar(1, BarSpec::mem32(BAR, false))
        .msix(cfg)
        .build()
}

// function.rs:668 `u64::from(off) + bytes <= spec.size -> < spec.size` (table, then the PBA, ending at the BAR end)
#[test]
fn msix_structures_ending_exactly_at_the_bar_end_are_accepted() {
    // 4 vectors: a 64-byte table and an 8-byte PBA.
    let table_at_end = MsixConfig {
        table_size: 4,
        table_bir: 0,
        table_offset: 0x1000 - 64,
        pba_bir: 1,
        pba_offset: 0,
    };
    assert!(build(table_at_end).is_ok());
    let pba_at_end = MsixConfig {
        table_size: 4,
        table_bir: 0,
        table_offset: 0,
        pba_bir: 1,
        pba_offset: 0x1000 - 8,
    };
    assert!(build(pba_at_end).is_ok());
    let table_past_end = MsixConfig {
        table_offset: 0x1000 - 56,
        ..table_at_end
    };
    assert_eq!(build(table_past_end).err(), Some(PciError::BadMsix));
    let pba_past_end = MsixConfig {
        pba_offset: 0x1000,
        ..pba_at_end
    };
    assert_eq!(build(pba_past_end).err(), Some(PciError::BadMsix));
}

// function.rs:679 `table_offset < pba_offset + pba_bytes -> <=` (table directly after the PBA in one BAR)
#[test]
fn msix_table_directly_after_the_pba_in_one_bar_is_accepted() {
    let adjacent = MsixConfig {
        table_size: 4,
        table_bir: 0,
        table_offset: 8,
        pba_bir: 0,
        pba_offset: 0,
    };
    assert!(build(adjacent).is_ok());
    let overlapping = MsixConfig {
        table_offset: 0,
        ..adjacent
    };
    assert_eq!(build(overlapping).err(), Some(PciError::BadMsix));
    // The PBA directly after the table is the mirror case.
    let pba_after = MsixConfig {
        table_offset: 0,
        pba_offset: 64,
        ..adjacent
    };
    assert!(build(pba_after).is_ok());
    let pba_inside = MsixConfig {
        pba_offset: 56,
        ..pba_after
    };
    assert_eq!(build(pba_inside).err(), Some(PciError::BadMsix));
}
