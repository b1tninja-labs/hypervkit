//! Runs five bytes of our own code in one guest on one empty partition: `mov al,0x42; out 0x80,al; hlt`.
//!
//! `#[ignore]`: creates a hypervisor partition and a virtual processor. The owner approved this step in chat on
//! 2026-12-17. Run on purpose: `cargo test -p hypervkit-whv --test vp -- --ignored --nocapture`.

use hypervkit_whv::{
    EXIT_IO_PORT, GuestMemory, Partition, RegisterValue, Run, hypervisor_present, reg,
};
use std::time::Duration;

#[test]
#[ignore = "creates a hypervisor partition and a virtual processor on the host; run on purpose"]
fn five_bytes_of_real_mode_code_exit_on_an_io_port_write() {
    assert_eq!(hypervisor_present(), Ok(true));
    let mut memory = GuestMemory::new(0x1000).expect("host memory");
    assert!(memory.write(0, &[0xB0, 0x42, 0xE6, 0x80, 0xF4]));
    let partition = Partition::create().expect("create");
    partition.set_processor_count(1).expect("processor count");
    partition.setup().expect("setup");
    partition.map_gpa(&mut memory, 0).expect("map gpa");
    partition.create_vp(0).expect("create vp");
    partition
        .set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(0)),
                (reg::RIP, RegisterValue::from_u64(0)),
                (reg::RFLAGS, RegisterValue::from_u64(2)),
                (reg::CS, RegisterValue::segment(0, 0xffff, 0, 0x9b)),
            ],
        )
        .expect("registers");
    let outcome = partition.run_bounded(0, Duration::from_secs(3));
    eprintln!("run: {outcome:?}");
    partition.delete_vp(0).expect("delete vp");
    drop(partition);
    drop(memory);
    match outcome.expect("run") {
        Run::Exited(exit) => {
            eprintln!("exit: {exit:?}");
            assert_eq!(exit.reason, EXIT_IO_PORT, "an I/O port exit");
            assert_eq!(exit.port, 0x80);
            assert_eq!(exit.rax & 0xff, 0x42);
        }
        Run::TimedOut(reason) => panic!("timed out, reason {reason}"),
    }
}
