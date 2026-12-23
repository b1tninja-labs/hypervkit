//! Creates, sets up and deletes ONE empty partition: no guest memory, no virtual processor, no guest code.
//!
//! `#[ignore]` so that a routine `cargo test` never creates a partition on the host. The owner approved this run in
//! chat on 2026-12-17; run it on purpose with `cargo test -p hypervkit-whv --test partition -- --ignored --nocapture`.

use hypervkit_whv::{HResult, Partition, hypervisor_present};

#[test]
#[ignore = "creates a hypervisor partition on the host; run on purpose"]
fn an_empty_partition_can_be_created_set_up_and_deleted() {
    assert_eq!(
        hypervisor_present(),
        Ok(true),
        "no hypervisor, nothing to test"
    );
    let partition: Result<Partition, HResult> = Partition::create();
    eprintln!("create: {:?}", partition.as_ref().map(|_| ()));
    let partition = partition.expect("WHvCreatePartition");
    let property = partition.set_processor_count(1);
    eprintln!("set processor count 1: {property:?}");
    let setup = property.and_then(|()| partition.setup());
    eprintln!("setup: {setup:?}");
    drop(partition);
    eprintln!("deleted");
    setup.expect("WHvSetupPartition");
}
