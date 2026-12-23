//! Experiment E1 of `docs/kvp-investigation.md`: does a userspace daemon that registers through `/dev/vmbus/hv_kvp` make
//! the Linux `hv_kvp` driver read the host's negotiation request?
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to 30 seconds. Run on purpose, with the
//! owner's word (PLAN.md D3), one partition at a time:
//! `cargo test -p hypervkit-monitor --test kvp_linux -- --ignored --nocapture`.
//!
//! The kernel is read from `C:\Program Files\WSL\tools` and never copied anywhere. The initramfs is built in memory. No
//! disk, no network.

use hypervkit_initrd::{kvp_daemon_initrd, kvp_daemon_initrd_for};
use hypervkit_monitor::{Ending, RunReport, Vm, VmConfig};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

/// Boots with KVP on and the probe set, running `initrd`, for at most `deadline`.
fn boot(initrd: &[u8], deadline: Duration) -> RunReport {
    let config = VmConfig {
        kvp: true,
        kvp_probe: true,
        ..VmConfig::default()
    };
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let mut vm =
        Vm::boot_linux_with_config(&kernel, initrd, COMMAND_LINE, RAM, 1, &config).expect("boot");
    drop(kernel);
    let report = vm.run(deadline);
    drop(vm);
    report.print();
    assert!(
        !matches!(report.ending, Ending::Failed(_)),
        "the run failed: {}",
        report.ending
    );
    report
}

#[test]
#[ignore = "boots the host's WSL2 kernel with the KVP integration component and a registering daemon in a hypervisor partition for up to 30 seconds; run on purpose"]
fn kvp_negotiates_once_a_daemon_registers() {
    let report = boot(&kvp_daemon_initrd(), Duration::from_secs(30));
    let serial = report.serial_text();
    // Only what the run showed (docs/kvp-investigation.md, "E1 outcome"). The expected console line `hv_utils: KVP:
    // userspace daemon registered` did not appear; the registration is shown by the daemon's own lines instead.
    for needle in [
        "kvpd: open /dev/vmbus/hv_kvp -> ",
        "kvpd: write registration -> 7432",
        "hv_utils: KVP IC version 4.0",
    ] {
        assert!(
            serial.contains(needle),
            "{needle:?} is not in the console output (see the serial output above)"
        );
    }
    assert!(
        report.ic.kvp_negotiated,
        "the host never saw the KVP negotiation answered (see the vmbus lines above)"
    );
    let channel = report
        .channels
        .iter()
        .find(|c| c.relid == 4)
        .expect("the guest never opened the KVP channel");
    assert!(channel.stage >= 4, "{channel:?}");
}

#[test]
#[ignore = "boots the host's WSL2 kernel with the KVP integration component and a silent daemon in a hypervisor partition for up to 45 seconds; run on purpose"]
fn kvp_request_a_silent_daemon_leaves_unanswered_is_failed_by_the_driver() {
    let report = boot(&kvp_daemon_initrd_for(40), Duration::from_secs(45));
    assert!(report.ic.kvp_negotiated);
    // Printed, not asserted, until a run has shown it (docs/kvp-investigation.md, E2).
    println!("kvp_reply = {:?}", report.ic.kvp_reply);
}
