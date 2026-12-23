//! Tests that kill the survivors of `docs/mutation-audit-round6-2026-12-20.md` for `hypervkit_boot::smp_tables`: the
//! parameter limits (APIC base alignment, ISA override count, IRQ and pin bounds) and the end of the BIOS area. Public API
//! only. Every limit here is the module's own, not a platform fact: the MP layout is **unconfirmed (from memory)**.
#![allow(clippy::missing_panics_doc)]

use hypervkit_boot::smp_tables::{
    self, AcpiAt, Area, BIOS_AREA_END, IsaOverride, Layout, MAX_ISA_OVERRIDES, MpAt, SmpError,
    SmpParams,
};

fn ov(irq: u8, pin: u32) -> IsaOverride {
    IsaOverride { irq, pin, flags: 0 }
}

#[test]
fn the_bios_area_end_and_the_override_cap_are_pinned() {
    assert_eq!(BIOS_AREA_END, 0x10_0000);
    assert_eq!(MAX_ISA_OVERRIDES, 16);
}

#[test]
fn every_low_bit_of_either_apic_base_is_refused() {
    for bit in 0..12 {
        let mut p = SmpParams::new(2);
        p.local_apic_base = 0xFEE0_0000 | (1 << bit);
        assert_eq!(
            smp_tables::sizes(&p),
            Err(SmpError::BadApicBase),
            "lapic bit {bit}"
        );
        let mut p = SmpParams::new(2);
        p.ioapic_base = 0xFEC0_0000 | (1 << bit);
        assert_eq!(
            smp_tables::sizes(&p),
            Err(SmpError::BadApicBase),
            "ioapic bit {bit}"
        );
    }
    let mut p = SmpParams::new(2);
    p.local_apic_base = 0xFEE0_1000;
    p.ioapic_base = 0xFEC0_2000;
    assert!(smp_tables::sizes(&p).is_ok());
}

#[test]
fn sixteen_distinct_overrides_are_accepted() {
    let mut p = SmpParams::new(2);
    p.overrides = (0..16u8).map(|i| ov(i, u32::from(i) + 16)).collect();
    assert_eq!(p.overrides.len(), MAX_ISA_OVERRIDES);
    assert!(smp_tables::sizes(&p).is_ok());
    // a 17th cannot be distinct, so the count and the duplicate rule agree
    p.overrides.push(ov(3, 40));
    assert_eq!(smp_tables::sizes(&p), Err(SmpError::BadOverride));
}

#[test]
fn irq_15_and_pin_255_are_the_last_accepted_values() {
    let mut p = SmpParams::new(2);
    p.overrides = vec![ov(15, 255)];
    assert!(smp_tables::sizes(&p).is_ok());
    p.overrides = vec![ov(16, 3)];
    assert_eq!(smp_tables::sizes(&p), Err(SmpError::BadOverride));
    p.overrides = vec![ov(3, 256)];
    assert_eq!(smp_tables::sizes(&p), Err(SmpError::BadOverride));
}

fn bios_layout() -> Layout {
    Layout {
        area: Area::Bios,
        mp: Some(MpAt {
            fps: 0xF_0000,
            mpc: 0xF_0010,
        }),
        acpi: Some(AcpiAt {
            rsdp: 0xE_0000,
            rsdt: Some(0xE_0030),
            xsdt: 0xE_0060,
            madt: 0xE_0090,
        }),
    }
}

fn block(placed: &[(u64, Vec<u8>)], at: u64) -> &[u8] {
    &placed.iter().find(|(a, _)| *a == at).unwrap().1
}

#[test]
fn every_system_description_table_carries_the_oem_table_id_and_revision() {
    let placed = smp_tables::build(&SmpParams::new(2), &bios_layout()).unwrap();
    for (name, at) in [("RSDT", 0xE_0030), ("XSDT", 0xE_0060), ("MADT", 0xE_0090)] {
        let t = block(&placed, at);
        assert_eq!(&t[16..24], b"HVWSMP  ", "{name} OEM table id");
        assert_eq!(&t[24..28], &1u32.to_le_bytes(), "{name} OEM revision");
        assert_eq!(&t[28..32], b"HVWR", "{name} creator id");
        assert_eq!(&t[32..36], &1u32.to_le_bytes(), "{name} creator revision");
    }
}

#[test]
fn an_isa_override_reaches_the_madt_with_its_irq_pin_and_flags() {
    let mut p = SmpParams::new(2);
    p.overrides = vec![
        IsaOverride {
            irq: 5,
            pin: 9,
            flags: 0xD,
        },
        IsaOverride {
            irq: 11,
            pin: 200,
            flags: 0x5,
        },
    ];
    let placed = smp_tables::build(&p, &bios_layout()).unwrap();
    let t = block(&placed, 0xE_0090);
    // walk the interrupt controller structures after the 44-byte fixed part
    let mut at = 44;
    let mut isos = Vec::new();
    while at < t.len() {
        let len = usize::from(t[at + 1]);
        if t[at] == 2 {
            isos.push(t[at..at + len].to_vec());
        }
        at += len;
    }
    assert_eq!(isos.len(), 2);
    assert_eq!(isos[0][2], 0, "bus");
    assert_eq!(isos[0][3], 5, "irq");
    assert_eq!(&isos[0][4..8], &9u32.to_le_bytes());
    assert_eq!(&isos[0][8..10], &0xDu16.to_le_bytes());
    assert_eq!(isos[1][3], 11);
    assert_eq!(&isos[1][4..8], &200u32.to_le_bytes());
    assert_eq!(&isos[1][8..10], &5u16.to_le_bytes());
}

fn ebda(base: u64, len: u64) -> Layout {
    Layout {
        area: Area::Ebda { base, len },
        mp: Some(MpAt {
            fps: base,
            mpc: base + 16,
        }),
        acpi: None,
    }
}

#[test]
fn an_ebda_needs_a_length_an_aligned_base_and_a_base_at_or_above_512_kib() {
    let p = SmpParams::new(2);
    // each fault alone is refused
    assert_eq!(
        smp_tables::build(&p, &ebda(0x9_0000, 0)),
        Err(SmpError::BadArea)
    );
    assert_eq!(
        smp_tables::build(&p, &ebda(0x9_0008, 0x400)),
        Err(SmpError::BadArea)
    );
    assert_eq!(
        smp_tables::build(&p, &ebda(0x7_FFF0, 0x400)),
        Err(SmpError::BadArea)
    );
    assert_eq!(
        smp_tables::build(&p, &ebda(0x9_FC00, 0x401)),
        Err(SmpError::BadArea)
    );
    // an aligned, non-empty one inside 0x80000 to 0xA0000 is not
    assert!(smp_tables::build(&p, &ebda(0x8_0000, 0x400)).is_ok());
    assert!(smp_tables::build(&p, &ebda(0x9_FC00, 0x400)).is_ok());
}

#[test]
fn a_structure_may_end_exactly_at_the_end_of_the_area() {
    let p = SmpParams::new(2);
    let mpc = smp_tables::sizes(&p).unwrap().mpc as u64;
    let base = 0x9_0000;
    assert!(smp_tables::build(&p, &ebda(base, 16 + mpc)).is_ok());
    assert_eq!(
        smp_tables::build(&p, &ebda(base, 16 + mpc - 1)),
        Err(SmpError::OutOfArea("MP configuration table"))
    );
}
