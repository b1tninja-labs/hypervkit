//! XSAVE state round trip on one empty virtual processor. No guest code runs.
//!
//! `#[ignore]`: creates a hypervisor partition (1 vCPU, 16 MiB). Run on purpose:
//! `cargo test -p hypervkit-whv --test xsave_state -- --ignored --nocapture`.

use hypervkit_whv::{Capabilities, Partition, XSAVE_MIN_SIZE, hypervisor_present};

#[test]
fn the_capability_queries_answer_without_a_partition() {
    eprintln!("features = {:?}", Capabilities::features());
    eprintln!(
        "extended_vm_exits = {:?}",
        Capabilities::extended_vm_exits()
    );
    eprintln!(
        "scheduler_features = {:?}",
        Capabilities::scheduler_features()
    );
    eprintln!("processor_vendor = {:?}", Capabilities::processor_vendor());
    eprintln!(
        "processor_features = {:?}",
        Capabilities::processor_features()
    );
    eprintln!(
        "processor_features_banks = {:?}",
        Capabilities::processor_features_banks()
    );
    eprintln!("cl_flush_size = {:?}", Capabilities::cl_flush_size());
    eprintln!("xsave_features = {:?}", Capabilities::xsave_features());
    eprintln!(
        "processor_clock_frequency = {:?}",
        Capabilities::processor_clock_frequency()
    );
    eprintln!(
        "interrupt_clock_frequency = {:?}",
        Capabilities::interrupt_clock_frequency()
    );
    eprintln!("frequency_cap = {:?}", Capabilities::frequency_cap());
    eprintln!(
        "physical_address_width = {:?}",
        Capabilities::physical_address_width()
    );
}

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn the_xsave_area_read_back_can_be_written_back() {
    assert_eq!(hypervisor_present(), Ok(true));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition.setup().expect("setup");
    partition.create_vp(0).expect("create vp");
    let state = partition.xsave_state(0).expect("get xsave");
    eprintln!("xsave area: {} bytes", state.len());
    assert!(state.len() >= XSAVE_MIN_SIZE);
    let set = partition.set_xsave_state(0, &state);
    eprintln!("set xsave: {set:?}");
    let again = partition.xsave_state(0).expect("get xsave again");
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    set.expect("set xsave");
    assert_eq!(again.len(), state.len());
}
