//! Boots the host's WSL2 kernel with `hvworker-vm` and checks the `VMBus` integration-component exchanges, as the
//! prototype `hvworker-sys/tests/linux.rs` does with its own copies of the same logic.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hvworker-vm --test linux -- --ignored --nocapture`.
//!
//! The kernel is read from `C:\Program Files\WSL\tools` and never copied anywhere. The initramfs is built in memory. No
//! disk, no network.

use hvworker_vm::{Ending, RunReport, Vm, initrd::sleeper_initrd};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

/// Boots the host kernel on `cpus` processors for up to a minute and prints the report.
fn boot_and_run(cpus: u8) -> RunReport {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = sleeper_initrd();
    let mut vm = Vm::boot_linux(&kernel, &initrd, COMMAND_LINE, RAM, cpus).expect("boot");
    drop(kernel);
    drop(initrd);

    let report = vm.run(Duration::from_secs(60));
    drop(vm);
    report.print();
    report
}

/// The assertions both tests share: the run did not end badly and the guest answered both integration components.
fn assert_ic_exchanged(report: &RunReport) {
    assert!(
        !matches!(report.ending, Ending::Failed(_) | Ending::Unhandled(_)),
        "the run ended badly: {}",
        report.ending
    );
    assert_eq!(
        report.hypercalls(0x5d),
        4,
        "the guest should signal the host once per reply with HvSignalEvent"
    );
    assert!(
        report.ic.timesync_ok,
        "the guest never answered the time-sync message with status 0"
    );
    assert_eq!(
        report.ic.heartbeat_reply,
        Some(2),
        "the guest should answer the heartbeat with the sequence number plus one (see the vmbus lines above)"
    );
}

#[test]
#[ignore = "boots the host's WSL2 kernel in a hypervisor partition for up to a minute; run on purpose"]
fn the_host_kernel_boots_and_answers_the_integration_components() {
    let report = boot_and_run(1);
    assert_ic_exchanged(&report);
    assert_eq!(report.vp_exits.len(), 1);
}

#[test]
#[ignore = "boots the host's WSL2 kernel on two processors in a hypervisor partition for up to a minute; run on purpose"]
fn two_processors_boot_and_exchange_ic() {
    let report = boot_and_run(2);
    assert!(
        report.serial_text().contains("Brought up 1 node, 2 CPUs"),
        "the guest did not bring up its second processor (see the serial output above)"
    );
    assert_eq!(report.vp_exits.len(), 2);
    assert!(
        report.vp_exits[1] > 0,
        "the application processor never exited: {:?}",
        report.vp_exits
    );
    assert_ic_exchanged(&report);
}
