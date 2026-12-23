//! `WHvTranslateGva` against hand-built identity page tables. No guest code runs.
//!
//! `#[ignore]`: creates a hypervisor partition (1 vCPU, 16 MiB). Run on purpose:
//! `cargo test -p hypervkit-whv --test translate_gva -- --ignored --nocapture`.

use hypervkit_whv::{
    GuestMemory, Partition, RegisterValue, TranslateFlags, TranslateResult, hypervisor_present, reg,
};

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn identity_mapped_long_mode_tables_translate_gva_to_the_same_gpa() {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut memory = GuestMemory::new(16 << 20).expect("host memory");
    // PML4 at 0x1000 -> PDPT at 0x2000 -> PD at 0x3000: eight 2 MiB pages identity-map 0..16 MiB; the ninth maps
    // GPA 16 MiB, which is not mapped into the partition.
    let entry = |v: u64| v.to_le_bytes();
    assert!(memory.write(0x1000, &entry(0x2000 | 0x3)));
    assert!(memory.write(0x2000, &entry(0x3000 | 0x3)));
    for i in 0..9u64 {
        assert!(memory.write(
            0x3000 + usize::try_from(i).expect("small") * 8,
            &entry((i << 21) | 0x83)
        ));
    }
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    partition
        .set_registers(
            0,
            &[
                (reg::CR3, RegisterValue::from_u64(0x1000)),
                (reg::CR4, RegisterValue::from_u64(0x20)),
                (reg::CR0, RegisterValue::from_u64(0x8000_0033)),
                (reg::EFER, RegisterValue::from_u64(0x500)),
                (reg::CS, RegisterValue::segment(0, 0xffff_ffff, 8, 0xa09b)),
            ],
        )
        .expect("registers");
    let ok = partition
        .translate_gva(0, 0x12_3456, TranslateFlags::VALIDATE_READ)
        .expect("translate");
    eprintln!("0x123456 -> {ok:?}");
    let absent = partition
        .translate_gva(0, 0x4000_0000, TranslateFlags::VALIDATE_READ)
        .expect("translate absent");
    eprintln!("0x40000000 -> {absent:?}");
    let unmapped = partition
        .translate_gva(0, 0x100_0000, TranslateFlags::VALIDATE_READ)
        .expect("translate unmapped");
    eprintln!("0x1000000 -> {unmapped:?}");
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    assert_eq!(ok.result, TranslateResult::Success);
    assert_eq!(ok.gpa, 0x12_3456);
    assert_eq!(absent.result, TranslateResult::PageNotPresent);
}
