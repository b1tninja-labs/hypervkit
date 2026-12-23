//! Dirty-page bitmap query on a tracked mapping. No guest code runs, so the bitmap should be clean.
//!
//! `#[ignore]`: creates a hypervisor partition (no vCPU, 16 MiB). Run on purpose:
//! `cargo test -p hypervkit-whv --test dirty_bitmap -- --ignored --nocapture`.

use hypervkit_whv::{
    Capabilities, GuestMemory, MAP_EXECUTE, MAP_READ, MAP_TRACK_DIRTY_PAGES, MAP_WRITE, Partition,
    dirty_bitmap_words, hypervisor_present,
};

#[test]
#[ignore = "creates a hypervisor partition on the host; run on purpose"]
fn a_tracked_mapping_reports_a_bitmap_of_one_bit_per_page() {
    assert_eq!(hypervisor_present(), Ok(true));
    let tracking =
        Capabilities::features().map(hypervkit_whv::CapabilityFeatures::dirty_page_tracking);
    eprintln!("dirty page tracking capability: {tracking:?}");
    let mut memory = GuestMemory::new(16 << 20).expect("host memory");
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition.setup().expect("setup");
    let flags = MAP_READ | MAP_WRITE | MAP_EXECUTE | MAP_TRACK_DIRTY_PAGES;
    let mapped = partition.map_gpa_with_flags(&mut memory, 0, flags);
    eprintln!("map with tracking: {mapped:?}");
    let bitmap = mapped.and_then(|()| partition.query_dirty_bitmap(0, 16 << 20));
    eprintln!(
        "bitmap: {:?}",
        bitmap
            .as_ref()
            .map(|b| (b.len(), b.iter().map(|w| w.count_ones()).sum::<u32>()))
    );
    drop(partition);
    drop(memory);
    let bitmap = bitmap.expect("bitmap");
    assert_eq!(Some(bitmap.len()), dirty_bitmap_words(16 << 20));
}
