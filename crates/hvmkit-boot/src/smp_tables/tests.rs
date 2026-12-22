use super::*;

fn sums_to_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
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

fn find(placed: &[(u64, Vec<u8>)], at: u64) -> &[u8] {
    &placed.iter().find(|(a, _)| *a == at).unwrap().1
}

/// Walks the MP entries and returns (processors, buses, ioapics, io interrupts, local interrupts, bsp count).
fn walk_mp(t: &[u8]) -> [usize; 6] {
    let count = usize::from(u16_at(t, 34));
    let mut at = MPC_HEADER_LEN;
    let mut n = [0usize; 6];
    for _ in 0..count {
        match t[at] {
            0 => {
                n[0] += 1;
                if t[at + 3] & 2 != 0 {
                    n[5] += 1;
                }
                at += MP_CPU_ENTRY_LEN;
            }
            1 => {
                n[1] += 1;
                at += MP_SMALL_ENTRY_LEN;
            }
            2 => {
                n[2] += 1;
                at += MP_SMALL_ENTRY_LEN;
            }
            3 => {
                n[3] += 1;
                at += MP_SMALL_ENTRY_LEN;
            }
            4 => {
                n[4] += 1;
                at += MP_SMALL_ENTRY_LEN;
            }
            other => panic!("entry type {other}"),
        }
    }
    assert_eq!(at, t.len(), "entries must fill the table exactly");
    n
}

fn check_all(params: &SmpParams) {
    let layout = bios_layout();
    let placed = build(params, &layout).unwrap();
    let sz = sizes(params).unwrap();
    let n = usize::from(params.vcpus);

    let fps = find(&placed, 0xF_0000);
    assert_eq!(fps.len(), 16);
    assert_eq!(&fps[0..4], b"_MP_");
    assert_eq!(u32_at(fps, 4), 0xF_0010);
    assert_eq!(fps[8], 1);
    assert!(sums_to_zero(fps));

    let mpc = find(&placed, 0xF_0010);
    assert_eq!(&mpc[0..4], b"PCMP");
    assert_eq!(mpc.len(), sz.mpc);
    assert_eq!(usize::from(u16_at(mpc, 4)), mpc.len());
    assert!(sums_to_zero(mpc));
    assert_eq!(u32_at(mpc, 36), params.local_apic_base);
    let w = walk_mp(mpc);
    assert_eq!(w[0], n);
    assert_eq!(w[5], 1, "exactly one BSP");
    assert_eq!(
        mpc[MPC_HEADER_LEN + 3] & 2,
        2,
        "the first processor is the BSP"
    );
    assert_eq!(w[1], 1);
    assert_eq!(w[2], 1);
    assert_eq!(w[4], 2);

    let rsdp = find(&placed, 0xE_0000);
    assert_eq!(&rsdp[0..8], b"RSD PTR ");
    assert_eq!(rsdp[15], 2);
    assert!(sums_to_zero(&rsdp[..20]));
    assert!(sums_to_zero(rsdp));
    assert_eq!(u32_at(rsdp, 20), 36);
    assert_eq!(u32_at(rsdp, 16), 0xE_0030);
    assert_eq!(u64_at(rsdp, 24), 0xE_0060);

    for (at, sig, len) in [(0xE_0030, b"RSDT", 40usize), (0xE_0060, b"XSDT", 44)] {
        let t = find(&placed, at);
        assert_eq!(&t[0..4], sig);
        assert_eq!(t.len(), len);
        assert_eq!(u32_at(t, 4) as usize, len);
        assert!(sums_to_zero(t));
    }
    assert_eq!(u32_at(find(&placed, 0xE_0030), 36), 0xE_0090);
    assert_eq!(u64_at(find(&placed, 0xE_0060), 36), 0xE_0090);

    let madt = find(&placed, 0xE_0090);
    assert_eq!(&madt[0..4], b"APIC");
    assert_eq!(madt.len(), sz.madt);
    assert_eq!(u32_at(madt, 4) as usize, madt.len());
    assert!(sums_to_zero(madt));
    assert_eq!(u32_at(madt, 36), params.local_apic_base);
    // Structures: n local APICs, one I/O APIC, the overrides; every length field walks to the end.
    let mut at = 44;
    let mut kinds = [0usize; 3];
    while at < madt.len() {
        let (ty, len) = (madt[at], usize::from(madt[at + 1]));
        kinds[usize::from(ty)] += 1;
        at += len;
    }
    assert_eq!(at, madt.len());
    assert_eq!(kinds, [n, 1, params.overrides.len()]);
}

#[test]
fn every_vcpu_count_gives_consistent_lengths_and_checksums() {
    for n in 1..=MAX_VCPUS {
        check_all(&SmpParams::new(n));
    }
}

#[test]
fn offsets_and_signatures_of_a_two_vcpu_set() {
    let params = SmpParams::new(2);
    let placed = build(&params, &bios_layout()).unwrap();
    let mpc = find(&placed, 0xF_0010);
    assert_eq!(&mpc[8..16], b"HVMKIT  ");
    assert_eq!(mpc[6], 4);
    assert_eq!(u16_at(mpc, 34), 2 + 1 + 1 + 15 + 1 + 2); // cpus, bus, ioapic, IRQ 0,1,3..15, ExtINT, two local
    // Processor entries at 44 and 64.
    assert_eq!(&mpc[44..48], &[0, 0, 0x14, 0b11]);
    assert_eq!(&mpc[64..68], &[0, 1, 0x14, 0b01]);
    // Bus entry at 84: type 1, id 0, "ISA   ".
    assert_eq!(&mpc[84..92], &[1, 0, b'I', b'S', b'A', b' ', b' ', b' ']);
    // I/O APIC entry at 92: type 2, id 2, version, enabled, base.
    assert_eq!(&mpc[92..96], &[2, 2, 0x11, 1]);
    assert_eq!(u32_at(mpc, 96), 0xFEC0_0000);
    // I/O interrupt entries from 100: IRQ 0 -> input 2, IRQ 1 -> input 1, IRQ 2 is dropped, IRQ 3 -> 3.
    assert_eq!(&mpc[100..108], &[3, 0, 0, 0, 0, 0, 2, 2]);
    assert_eq!(&mpc[108..116], &[3, 0, 0, 0, 0, 1, 2, 1]);
    assert_eq!(&mpc[116..124], &[3, 0, 0, 0, 0, 3, 2, 3]);
    // ExtINT to input 0 then the two local entries at the end.
    let end = mpc.len();
    assert_eq!(&mpc[end - 24..end - 16], &[3, 3, 0, 0, 0, 0, 2, 0]);
    assert_eq!(&mpc[end - 16..end - 8], &[4, 3, 0, 0, 0, 0, 0xFF, 0]);
    assert_eq!(&mpc[end - 8..end], &[4, 1, 0, 0, 0, 0, 0xFF, 1]);

    let madt = find(&placed, 0xE_0090);
    assert_eq!(madt[8], 7);
    assert_eq!(u32_at(madt, 40), 1);
    assert_eq!(&madt[44..52], &[0, 8, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&madt[52..60], &[0, 8, 1, 1, 1, 0, 0, 0]);
    assert_eq!(&madt[60..64], &[1, 12, 2, 0]);
    assert_eq!(u32_at(madt, 64), 0xFEC0_0000);
    assert_eq!(u32_at(madt, 68), 0);
    assert_eq!(&madt[72..76], &[2, 10, 0, 0]);
    assert_eq!(u32_at(madt, 76), 2);
    assert_eq!(u16_at(madt, 80), 0);
}

#[test]
fn overrides_without_irq0_keep_the_extint_out_and_identity_routes() {
    let mut p = SmpParams::new(1);
    p.overrides.clear();
    let placed = build(&p, &bios_layout()).unwrap();
    let mpc = find(&placed, 0xF_0010);
    // IRQ 0 sits on input 0, so no ExtINT entry; all 16 IRQs routed; entries: 1 + 1 + 1 + 16 + 2.
    assert_eq!(u16_at(mpc, 34), 21);
    p.overrides = vec![IsaOverride {
        irq: 9,
        pin: 9,
        flags: 0b1111,
    }];
    let placed = build(&p, &bios_layout()).unwrap();
    let mpc = find(&placed, 0xF_0010);
    let w = walk_mp(mpc);
    assert_eq!(w[3], 16);
    // IRQ 9 entry carries level + active low.
    let entry = (0..usize::from(u16_at(mpc, 34)))
        .scan(MPC_HEADER_LEN, |at, _| {
            let e = &mpc[*at..];
            let ty = e[0];
            *at += if ty == 0 { 20 } else { 8 };
            Some(e[..8].to_vec())
        })
        .find(|e| e[0] == 3 && e[5] == 9)
        .unwrap();
    assert_eq!(u16::from_le_bytes([entry[2], entry[3]]), 0b1111);
}

#[test]
fn parameters_are_overridable() {
    let mut p = SmpParams::new(3);
    p.first_apic_id = 4;
    p.ioapic_id = 9;
    p.local_apic_base = 0xFEE0_1000;
    p.ioapic_base = 0xFEC1_0000;
    let placed = build(&p, &bios_layout()).unwrap();
    let mpc = find(&placed, 0xF_0010);
    assert_eq!(mpc[45], 4);
    assert_eq!(mpc[65], 5);
    assert_eq!(mpc[85], 6);
    assert_eq!(u32_at(mpc, 36), 0xFEE0_1000);
    let madt = find(&placed, 0xE_0090);
    assert_eq!(madt[47], 4);
    assert_eq!(madt[63], 6);
    assert_eq!(madt[70], 9);
}

#[test]
fn parameters_are_refused() {
    let layout = bios_layout();
    let bad = |f: &dyn Fn(&mut SmpParams)| {
        let mut p = SmpParams::new(2);
        f(&mut p);
        build(&p, &layout).unwrap_err()
    };
    assert_eq!(bad(&|p| p.vcpus = 0), SmpError::BadVcpuCount(0));
    assert_eq!(bad(&|p| p.vcpus = 256), SmpError::BadVcpuCount(256));
    assert_eq!(bad(&|p| p.first_apic_id = 254), SmpError::ApicIdRange);
    assert_eq!(bad(&|p| p.ioapic_id = 255), SmpError::BadIoApicId);
    assert_eq!(
        bad(&|p| p.local_apic_base = 0xFEE0_0010),
        SmpError::BadApicBase
    );
    assert_eq!(bad(&|p| p.ioapic_base = 0), SmpError::BadApicBase);
    assert_eq!(
        bad(&|p| p.ioapic_base = p.local_apic_base),
        SmpError::BadApicBase
    );
    assert_eq!(bad(&|p| p.overrides[0].irq = 16), SmpError::BadOverride);
    assert_eq!(bad(&|p| p.overrides[0].pin = 256), SmpError::BadOverride);
    assert_eq!(
        bad(&|p| p.overrides.push(p.overrides[0])),
        SmpError::BadOverride
    );
    assert_eq!(
        bad(&|p| p.overrides[0].flags = 0b10),
        SmpError::BadOverrideFlags
    );
    assert_eq!(
        bad(&|p| p.overrides[0].flags = 0b1000),
        SmpError::BadOverrideFlags
    );
    assert_eq!(
        bad(&|p| p.overrides[0].flags = 0x10),
        SmpError::BadOverrideFlags
    );
    // The largest legal id set still passes.
    let mut p = SmpParams::new(255);
    assert_eq!(p.ioapic_id, 254);
    assert!(build(&p, &bios_layout()).is_ok());
    p.first_apic_id = 1;
    assert_eq!(
        build(&p, &bios_layout()).unwrap_err(),
        SmpError::ApicIdRange
    );
}

#[test]
fn layouts_are_refused() {
    let p = SmpParams::new(4);
    let ok = bios_layout();
    let with = |f: &dyn Fn(&mut Layout)| {
        let mut l = ok;
        f(&mut l);
        build(&p, &l).unwrap_err()
    };
    assert_eq!(
        with(&|l| {
            l.mp = None;
            l.acpi = None;
        }),
        SmpError::NothingToBuild
    );
    assert_eq!(
        with(&|l| l.mp.as_mut().unwrap().fps = 0xF_0001),
        SmpError::Misaligned("MP floating pointer")
    );
    assert_eq!(
        with(&|l| l.acpi.as_mut().unwrap().madt = 0xE_0094),
        SmpError::Misaligned("MADT")
    );
    // Below, above and straddling the area.
    assert_eq!(
        with(&|l| l.acpi.as_mut().unwrap().madt = 0xD_FFF0),
        SmpError::OutOfArea("MADT")
    );
    assert_eq!(
        with(&|l| l.acpi.as_mut().unwrap().madt = 0xF_FFF0),
        SmpError::OutOfArea("MADT")
    );
    assert_eq!(
        with(&|l| l.mp.as_mut().unwrap().mpc = 0x10_0000),
        SmpError::OutOfArea("MP configuration table")
    );
    assert_eq!(
        with(&|l| l.mp.as_mut().unwrap().mpc = u64::MAX - 15),
        SmpError::OutOfArea("MP configuration table")
    );
    // The floating pointer below 0xF0000 is in the area but not where an OS looks.
    assert_eq!(
        with(&|l| l.mp.as_mut().unwrap().fps = 0xE_8000),
        SmpError::OutsideScanRange("MP floating pointer")
    );
    // Overlap.
    assert_eq!(
        with(&|l| l.acpi.as_mut().unwrap().xsdt = 0xE_0040),
        SmpError::Overlap("RSDT", "XSDT")
    );
    assert_eq!(
        with(&|l| l.mp.as_mut().unwrap().mpc = 0xF_0000),
        SmpError::Overlap("MP floating pointer", "MP configuration table")
    );
    // RSDT disagreement.
    assert_eq!(
        with(&|l| l.acpi.as_mut().unwrap().rsdt = None),
        SmpError::RsdtMismatch
    );
    let mut q = SmpParams::new(4);
    q.include_rsdt = false;
    assert_eq!(build(&q, &ok).unwrap_err(), SmpError::RsdtMismatch);
}

#[test]
fn an_exactly_adjacent_pair_is_allowed() {
    // The floating pointer is 16 bytes and the configuration table starts right after it.
    let p = SmpParams::new(1);
    assert!(build(&p, &bios_layout()).is_ok());
}

#[test]
fn the_tables_may_be_placed_in_an_ebda_and_only_one_family_at_a_time() {
    let p = SmpParams::new(2);
    let l = Layout {
        area: Area::Ebda {
            base: 0x9_F000,
            len: 0x1000,
        },
        mp: Some(MpAt {
            fps: 0x9_F000,
            mpc: 0x9_F010,
        }),
        acpi: Some(AcpiAt {
            rsdp: 0x9_F200,
            rsdt: Some(0x9_F240),
            xsdt: 0x9_F280,
            madt: 0x9_F2C0,
        }),
    };
    let placed = build(&p, &l).unwrap();
    assert_eq!(placed.len(), 6);
    // The RSDP beyond the first KiB is refused; so is the whole thing in a malformed EBDA.
    let mut far = l;
    far.acpi.as_mut().unwrap().rsdp = 0x9_F400;
    assert_eq!(
        build(&p, &far).unwrap_err(),
        SmpError::OutsideScanRange("RSDP")
    );
    let mut bad = l;
    bad.area = Area::Ebda {
        base: 0x9_F008,
        len: 0x1000,
    };
    assert_eq!(build(&p, &bad).unwrap_err(), SmpError::BadArea);
    bad.area = Area::Ebda {
        base: 0x9_F000,
        len: 0x2000,
    };
    assert_eq!(build(&p, &bad).unwrap_err(), SmpError::BadArea);
    // MP only, ACPI only.
    let mut mp_only = l;
    mp_only.acpi = None;
    assert_eq!(build(&p, &mp_only).unwrap().len(), 2);
    let mut acpi_only = l;
    acpi_only.mp = None;
    assert_eq!(build(&p, &acpi_only).unwrap().len(), 4);
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn a_seeded_fuzz_of_parameter_and_layout_sets_agrees_with_an_oracle() {
    let mut rng = Lcg(0x5EED_0000_0000_0020);
    let (mut ok, mut refused) = (0u32, 0u32);
    for _ in 0..20_000 {
        let mut p = SmpParams::new(rng.below(300) as u16);
        p.first_apic_id = if rng.below(4) == 0 {
            rng.below(256) as u8
        } else {
            0
        };
        p.include_rsdt = rng.below(2) == 0;
        let params_ok =
            (1..=255).contains(&p.vcpus) && u16::from(p.first_apic_id) + p.vcpus - 1 <= 254;
        // Addresses: mostly aligned and near the area, sometimes wild.
        let addr = |rng: &mut Lcg| -> u64 {
            match rng.below(6) {
                0 => rng.next() << 20,
                1 => 0xD_0000 + rng.below(0x4_0000),
                _ => (0xE_0000 + rng.below(0x2_0000)) & !15,
            }
        };
        let mp = (rng.below(5) != 0).then(|| MpAt {
            fps: addr(&mut rng),
            mpc: addr(&mut rng),
        });
        let acpi = (rng.below(5) != 0).then(|| AcpiAt {
            rsdp: addr(&mut rng),
            rsdt: p.include_rsdt.then(|| addr(&mut rng)),
            xsdt: addr(&mut rng),
            madt: addr(&mut rng),
        });
        let layout = Layout {
            area: Area::Bios,
            mp,
            acpi,
        };
        let result = build(&p, &layout);
        if !params_ok {
            assert!(result.is_err());
            refused += 1;
            continue;
        }
        let sz = sizes(&p).unwrap();
        // Oracle.
        let mut pieces: Vec<(u64, usize, bool, bool)> = Vec::new(); // at, len, is-fps, is-rsdp
        if let Some(m) = &layout.mp {
            pieces.push((m.fps, sz.fps, true, false));
            pieces.push((m.mpc, sz.mpc, false, false));
        }
        if let Some(a) = &layout.acpi {
            pieces.push((a.rsdp, sz.rsdp, false, true));
            if let Some(r) = a.rsdt {
                pieces.push((r, sz.rsdt, false, false));
            }
            pieces.push((a.xsdt, sz.xsdt, false, false));
            pieces.push((a.madt, sz.madt, false, false));
        }
        let mut expect_ok = !pieces.is_empty();
        for &(at, len, fps, _) in &pieces {
            let end = at.checked_add(len as u64);
            expect_ok &= at % 16 == 0 && at >= 0xE_0000 && end.is_some_and(|e| e <= 0x10_0000);
            expect_ok &= !fps || at >= 0xF_0000;
        }
        for (i, a) in pieces.iter().enumerate() {
            for b in &pieces[i + 1..] {
                expect_ok &=
                    !(a.0 < b.0.saturating_add(b.1 as u64) && b.0 < a.0.saturating_add(a.1 as u64));
            }
        }
        match result {
            Ok(placed) => {
                assert!(expect_ok, "accepted {layout:?}");
                ok += 1;
                for (at, bytes) in &placed {
                    assert!(*at >= 0xE_0000 && at + bytes.len() as u64 <= 0x10_0000);
                    assert_eq!(at % 16, 0);
                }
                for (i, a) in placed.iter().enumerate() {
                    for b in &placed[i + 1..] {
                        assert!(a.0 + a.1.len() as u64 <= b.0 || b.0 + b.1.len() as u64 <= a.0);
                    }
                }
            }
            Err(e) => {
                assert!(!expect_ok, "refused {layout:?} with {e}");
                refused += 1;
            }
        }
    }
    assert!(
        ok > 500 && refused > 500,
        "fuzz must reach both outcomes: {ok} ok, {refused} refused"
    );
}

#[test]
fn errors_display() {
    assert!(SmpError::Overlap("A", "B").to_string().contains("overlaps"));
    assert!(SmpError::BadVcpuCount(0).to_string().contains('0'));
}
