//! Boots the host's WSL2 kernel with `hvworker-vm` and checks the `VMBus` integration-component exchanges, as the
//! prototype `hvworker-sys/tests/linux.rs` does with its own copies of the same logic.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hvworker-vm --test linux -- --ignored --nocapture`.
//!
//! The kernel is read from `C:\Program Files\WSL\tools` and never copied anywhere. The initramfs is built in memory. No
//! disk, no network.

use hvworker_vm::{Ending, Vm, initrd::sleeper_initrd};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

#[test]
#[ignore = "boots the host's WSL2 kernel in a hypervisor partition for up to a minute; run on purpose"]
fn the_host_kernel_boots_and_answers_the_integration_components() {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = sleeper_initrd();
    let mut vm = Vm::boot_linux(&kernel, &initrd, COMMAND_LINE, RAM, 1).expect("boot");
    drop(kernel);
    drop(initrd);

    let report = vm.run(Duration::from_secs(60));
    drop(vm);
    report.print();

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
