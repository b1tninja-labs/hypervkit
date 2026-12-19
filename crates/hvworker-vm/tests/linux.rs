//! Boots the host's WSL2 kernel with `hvworker-vm` and checks the `VMBus` integration-component exchanges, as the
//! prototype `hvworker-sys/tests/linux.rs` does with its own copies of the same logic.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hvworker-vm --test linux -- --ignored --nocapture`.
//!
//! The kernel is read from `C:\Program Files\WSL\tools` and never copied anywhere. The initramfs is built in memory. No
//! disk, no network.

use hvworker_vm::{
    Ending, RunReport, Vm, VmConfig,
    initrd::{hvc_writer_initrd, sleeper_initrd},
};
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

/// What the guest's init writes to `/dev/hvc0` in [`pci_console_binds_and_carries_data`].
const HVC_MESSAGE: &[u8] = b"hello from the guest over virtio-console\n";

/// What the host sends once the guest has written. The init never reads, but `hvc0` is open and the tty echoes input
/// (`ECHO`, with `\n` turned into `\r\n`), so the echo comes back through the transmit queue: it proves the receive
/// queue and the interrupt that announces its used buffer.
const HVC_REPLY: &[u8] = b"ping\n";

/// Boots with a PCI host bridge and one virtio console and an init that writes [`HVC_MESSAGE`] to `/dev/hvc0`.
fn boot_with_console(cpus: u8) -> RunReport {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = hvc_writer_initrd(HVC_MESSAGE);
    let config = VmConfig {
        console: true,
        console_input: Vec::new(),
        console_reply: HVC_REPLY.to_vec(),
    };
    let mut vm = Vm::boot_linux_with_config(&kernel, &initrd, COMMAND_LINE, RAM, cpus, &config)
        .expect("boot");
    drop(kernel);
    drop(initrd);
    let report = vm.run(Duration::from_secs(60));
    drop(vm);
    report.print();
    report
}

#[test]
#[ignore = "boots the host's WSL2 kernel with a PCI virtio console in a hypervisor partition for up to a minute; run on purpose"]
fn pci_console_binds_and_carries_data() {
    let report = boot_with_console(1);
    assert!(
        !matches!(report.ending, Ending::Failed(_)),
        "the run failed: {}",
        report.ending
    );
    let serial = report.serial_text();
    // What the guest kernel prints about the device: enumeration, the BAR it assigned, the driver enabling it. The
    // virtio_console driver itself prints nothing at probe, so its binding is shown by the bytes below.
    for needle in [
        "pci 0000:00:03.0: [1af4:1043] type 00 class 0x078000",
        "pci 0000:00:03.0: BAR 0: assigned [mem 0x4000000000-0x4000007fff 64bit]",
        "virtio-pci 0000:00:03.0: enabling device",
    ] {
        assert!(serial.contains(needle), "the serial log lacks {needle:?}");
    }
    assert!(
        report.console_driver_ok,
        "the guest driver never set DRIVER_OK on the console (see the serial and pci lines above)"
    );
    assert_eq!(
        report.console_status.map(|s| s & 0xf),
        Some(0xf),
        "ACKNOWLEDGE, DRIVER, DRIVER_OK and FEATURES_OK should all be set"
    );
    let text = report.console_text();
    // The tty turns the message's newline into CR LF on the way out (`ONLCR`).
    let expected = String::from_utf8_lossy(HVC_MESSAGE).replace('\n', "\r\n");
    assert!(
        text.starts_with(&expected),
        "the init's bytes did not arrive through the console: {text:?}"
    );
    assert!(
        text.contains("ping"),
        "the host's reply was not echoed back (receive path or MSI-X): {text:?}"
    );
    assert!(
        report.msi_delivered >= 2,
        "msi delivered: {}",
        report.msi_delivered
    );
    assert_eq!(report.msi_dropped, 0);
}
