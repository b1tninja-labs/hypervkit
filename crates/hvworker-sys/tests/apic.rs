#![allow(clippy::doc_markdown)]
//! Reads, without running guest code, what WHP gives each of two virtual processors as APIC id and topology CPUID leaves
//! (`docs/apic-id-notes.md`, section 8 step 1). One partition, two processors, no memory mapped.
//!
//! `#[ignore]`: creates a hypervisor partition. The owner approved partition test runs on 2026-12-19.
//! With `HVWORKER_APIC_OVERRIDE=1` the per-VP topology overrides are set first (`docs/apic-id-notes.md`, section 10).
//! Run on purpose: `cargo test -p hvworker-sys --test apic -- --ignored --nocapture`.

use hvworker_sys::{Partition, hypervisor_present};

const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
const INITIAL_APIC_ID: u32 = 0x0000_200C;
const APIC_ID: u32 = 0x0000_3002;

#[test]
#[ignore = "creates a hypervisor partition and two virtual processors on the host; run on purpose"]
fn two_processors_report_their_apic_ids_and_topology_leaves() {
    assert_eq!(hypervisor_present(), Ok(true));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(2).expect("processor count");
    partition
        .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
        .expect("xapic");
    if std::env::var("HVWORKER_APIC_OVERRIDE").is_ok_and(|v| v == "1") {
        // HVWORKER_APIC_ONLY=<hex leaf> keeps only the entries of that leaf (to find which one the platform refuses).
        let only = std::env::var("HVWORKER_APIC_ONLY")
            .ok()
            .and_then(|v| u32::from_str_radix(&v, 16).ok());
        let entries: Vec<_> = hvworker_hv::cpuid::topology_overrides(2)
            .iter()
            .filter(|e| only.is_none_or(|leaf| e.function == leaf))
            .map(|e| {
                let mut e = *e;
                // HVWORKER_APIC_FLAGS=<decimal> replaces the flags of every entry (experiment).
                if let Some(f) = std::env::var("HVWORKER_APIC_FLAGS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                {
                    e.flags = f;
                }
                e
            })
            .collect::<Vec<_>>()
            .iter()
            .map(hvworker_hv::cpuid::CpuidResult2::to_bytes)
            .collect();
        eprintln!("applying {} CpuidResultList2 entries", entries.len());
        partition
            .set_cpuid_results2(&entries)
            .expect("cpuid list 2");
    }
    partition.setup().expect("setup");
    for vp in 0..2 {
        partition.create_vp(vp).expect("create vp");
    }
    let leaves: &[(u32, &[u32])] = &[
        (0x0, &[0]),
        (0x1, &[0]),
        (0x4, &[0, 1, 2, 3]),
        (0xB, &[0, 1, 2, 3]),
        (0x1F, &[0, 1, 2, 3]),
        (0x8000_0001, &[0]),
        (0x8000_0008, &[0]),
        (0x8000_001E, &[0]),
    ];
    for vp in 0..2u32 {
        let initial = partition.get_register_u64(vp, INITIAL_APIC_ID);
        let apic = partition.get_register_u64(vp, APIC_ID);
        eprintln!("vp {vp}: InitialApicId(0x200C) = {initial:x?}, ApicId(0x3002) = {apic:x?}");
        for (leaf, subs) in leaves {
            for sub in *subs {
                match partition.cpuid_output(vp, *leaf, *sub) {
                    Ok(o) => eprintln!(
                        "vp {vp} cpuid {leaf:#010x}.{sub}: eax={:08x} ebx={:08x} ecx={:08x} edx={:08x}",
                        o.eax, o.ebx, o.ecx, o.edx
                    ),
                    Err(e) => eprintln!("vp {vp} cpuid {leaf:#010x}.{sub}: error {e:?}"),
                }
            }
        }
    }
    for vp in 0..2 {
        partition.delete_vp(vp).expect("delete vp");
    }
}
