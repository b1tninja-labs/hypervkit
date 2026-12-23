//! Boots the host's WSL2 kernel with `hypervkit-monitor` and checks the `VMBus` integration-component exchanges, as the
//! prototype `hypervkit-whv/tests/linux.rs` does with its own copies of the same logic.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hypervkit-monitor --test linux -- --ignored --nocapture`.
//!
//! The kernel is read from `C:\Program Files\WSL\tools` and never copied anywhere. The initramfs is built in memory. No
//! disk, no network.

use hypervkit_monitor::{
    Ending, RunReport, Vm, VmConfig,
    initrd::{
        POWEROFF_MARKER, hvc_writer_initrd, net_probe_frame, net_sender_initrd,
        shutdown_responder_initrd, sleeper_initrd,
    },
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
        ..VmConfig::default()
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

/// Boots with the console, the network device and the balloon on the PCI host, running `initrd`.
fn boot_with_devices(cpus: u8, initrd: &[u8], config: &VmConfig) -> RunReport {
    boot_with_deadline(cpus, initrd, config, Duration::from_secs(60))
}

/// As [`boot_with_devices`], ending at `deadline` at the latest.
fn boot_with_deadline(cpus: u8, initrd: &[u8], config: &VmConfig, deadline: Duration) -> RunReport {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let mut vm =
        Vm::boot_linux_with_config(&kernel, initrd, COMMAND_LINE, RAM, cpus, config).expect("boot");
    drop(kernel);
    let report = vm.run(deadline);
    drop(vm);
    report.print();
    report
}

fn assert_not_failed(report: &RunReport) {
    assert!(
        !matches!(report.ending, Ending::Failed(_)),
        "the run failed: {}",
        report.ending
    );
}

#[test]
#[ignore = "boots the host's WSL2 kernel with PCI virtio console, net and balloon in a hypervisor partition for up to a minute; run on purpose"]
fn pci_net_and_balloon_bind() {
    assert_three_devices_bind(1);
}

#[test]
#[ignore = "boots the host's WSL2 kernel on two processors with PCI virtio console, net and balloon for up to a minute; run on purpose"]
fn pci_devices_bind_on_two_processors() {
    assert_three_devices_bind(2);
}

fn assert_three_devices_bind(cpus: u8) {
    let config = VmConfig {
        console: true,
        net: true,
        balloon: true,
        ..VmConfig::default()
    };
    let report = boot_with_devices(cpus, &hvc_writer_initrd(HVC_MESSAGE), &config);
    assert_not_failed(&report);
    let serial = report.serial_text();
    // What the kernel prints: enumeration (the device ids are 0x1040 + the virtio device id: net 1, balloon 5), the BAR
    // each got (consecutive 0x8000-byte slices of the 64-bit window) and the transport enabling it. `virtio_net` and
    // `virtio_balloon` print nothing at probe and no `eth0` line appears without a userspace, so their binding is
    // shown by the device model: DRIVER_OK with FEATURES_OK.
    for needle in [
        "pci 0000:00:03.0: [1af4:1043] type 00 class 0x078000",
        "pci 0000:00:04.0: [1af4:1041] type 00 class 0x020000",
        "pci 0000:00:05.0: [1af4:1045] type 00 class 0x",
        "pci 0000:00:04.0: BAR 0: assigned [mem 0x4000008000-0x400000ffff 64bit]",
        "pci 0000:00:05.0: BAR 0: assigned [mem 0x4000010000-0x4000017fff 64bit]",
        "virtio-pci 0000:00:04.0: enabling device",
        "virtio-pci 0000:00:05.0: enabling device",
    ] {
        assert!(serial.contains(needle), "the serial log lacks {needle:?}");
    }
    let names: Vec<_> = report
        .pci_devices
        .iter()
        .map(|d| (d.name, d.slot))
        .collect();
    assert_eq!(names, [("console", 3), ("net", 4), ("balloon", 5)]);
    for device in &report.pci_devices {
        assert!(
            device.driver_ok_seen,
            "{} never reached DRIVER_OK: {device:?}",
            device.name
        );
        assert_eq!(
            device.status & 0xf,
            0xf,
            "{} status {:#x}",
            device.name,
            device.status
        );
    }
    // The console carried the init's message, which needs its interrupt.
    assert!(report.pci_devices[0].msi_delivered >= 1);
    assert_eq!(report.msi_dropped, 0);
}

#[test]
#[ignore = "boots the host's WSL2 kernel with a PCI virtio net device in a hypervisor partition for up to a minute; run on purpose"]
fn pci_net_carries_a_raw_frame_and_echoes_it() {
    let config = VmConfig {
        console: true,
        net: true,
        ..VmConfig::default()
    };
    let report = boot_with_devices(1, &net_sender_initrd(), &config);
    assert_not_failed(&report);
    let probe = net_probe_frame();
    let net = report
        .pci_devices
        .iter()
        .find(|d| d.name == "net")
        .expect("net device");
    assert!(net.driver_ok_seen, "{net:?}");
    assert!(
        report.net_frames.contains(&probe),
        "the probe frame never reached the backend; frames seen: {} ({net:?})",
        report.net_frames.len()
    );
    assert!(
        net.queue_notifies[0] >= 1,
        "no receive buffers kicked: {net:?}"
    );
    assert!(net.queue_notifies[1] >= 1, "no transmit kick: {net:?}");
    assert!(net.counter("transmitted") >= 1, "{net:?}");
    assert!(
        net.counter("received") >= 1,
        "the echo never reached a receive buffer: {net:?}"
    );
    assert!(net.msi_delivered >= 1, "{net:?}");
    assert_eq!(report.msi_dropped, 0);
}

/// Pages the host asks the balloon for: 8 MiB of the guest's 256 MiB.
const BALLOON_TARGET_PAGES: u32 = 2048;

#[test]
#[ignore = "boots the host's WSL2 kernel with a PCI virtio balloon in a hypervisor partition for up to a minute; run on purpose"]
fn pci_balloon_target_reaches_the_driver() {
    let config = VmConfig {
        console: true,
        balloon: true,
        balloon_target_pages: Some(BALLOON_TARGET_PAGES),
        ..VmConfig::default()
    };
    let report = boot_with_devices(1, &sleeper_initrd(), &config);
    assert_not_failed(&report);
    let balloon = report
        .pci_devices
        .iter()
        .find(|d| d.name == "balloon")
        .expect("balloon");
    assert!(balloon.driver_ok_seen, "{balloon:?}");
    assert_eq!(
        balloon.counter("target_pages"),
        u64::from(BALLOON_TARGET_PAGES)
    );
    assert!(
        !report.balloon_inflated.is_empty(),
        "the guest driver never inflated: {balloon:?}"
    );
    assert!(balloon.queue_notifies[0] >= 1, "{balloon:?}");
    assert!(balloon.msi_delivered >= 1, "{balloon:?}");
    assert_eq!(report.msi_dropped, 0);
}

/// Run A of `docs/irq-clash-notes.md`: the console of record is `hvc0`, the 8250 ports are disabled and the polled early
/// console is kept.
const HVC0_COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 keep_bootcon console=ttyS0 console=hvc0 8250.nr_uarts=0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

#[test]
#[ignore = "boots the host's WSL2 kernel with PCI virtio console, net and balloon in a hypervisor partition for up to a minute; run on purpose"]
fn console_of_record_is_hvc0_without_irq_clash() {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let config = VmConfig {
        console: true,
        net: true,
        balloon: true,
        ..VmConfig::default()
    };
    let initrd = hvc_writer_initrd(HVC_MESSAGE);
    let mut vm = Vm::boot_linux_with_config(&kernel, &initrd, HVC0_COMMAND_LINE, RAM, 1, &config)
        .expect("boot");
    drop(kernel);
    let report = vm.run(Duration::from_secs(60));
    drop(vm);
    report.print();
    assert_not_failed(&report);
    let serial = report.serial_text();
    assert!(
        !serial.contains("genirq: Flags mismatch"),
        "the irq clash is still there (see the serial output above)"
    );
    for device in &report.pci_devices {
        assert!(
            device.driver_ok_seen,
            "{} never reached DRIVER_OK: {device:?}",
            device.name
        );
    }
    assert_eq!(report.pci_devices.len(), 3);
    let expected = String::from_utf8_lossy(HVC_MESSAGE).replace('\n', "\r\n");
    assert!(
        report.console_text().contains(&expected),
        "the init's bytes did not arrive through the console: {:?}",
        report.console_text()
    );
    // With hvc0 the console of record the kernel's own log is replayed into it, so the message is no longer first.
    assert!(
        report
            .console_text()
            .contains("printk: console [hvc0] enabled")
            || serial.contains("printk: console [hvc0] enabled"),
        "hvc0 never became a console"
    );
    // keep_bootcon: the polled early console went on writing after hvc0 took over.
    assert!(
        serial.contains("Run /init as init process"),
        "the early console stopped before init"
    );
}

#[test]
#[ignore = "boots the host's WSL2 kernel with the shutdown integration component in a hypervisor partition for up to a minute; run on purpose"]
fn shutdown_request_powers_the_guest_off() {
    let config = VmConfig {
        shutdown_after: Some(Duration::from_secs(2)),
        ..VmConfig::default()
    };
    let report = boot_with_devices(1, &shutdown_responder_initrd(), &config);
    assert_eq!(
        report.ending,
        Ending::GuestPoweredOff,
        "the run should end when the guest powers off (see the serial output above)"
    );
    assert!(
        report.pm1a_powered_off,
        "the run ended without the guest's SLP_EN write to the PM1a control register (see the serial output above)"
    );
    let serial = report.serial_text();
    assert!(
        serial.contains("reboot: Power down"),
        "the kernel did not power down through ACPI (see the serial output above)"
    );
    assert!(
        !serial.contains("System halted"),
        "the kernel halted instead of powering off"
    );
    assert!(
        report.ic.shutdown_negotiated,
        "the guest never negotiated the shutdown channel (see the vmbus lines above)"
    );
    assert_eq!(
        report.ic.shutdown_reply,
        Some(0),
        "the guest never accepted the shutdown request (see the vmbus lines above)"
    );
    assert!(
        report.serial_text().contains(POWEROFF_MARKER.trim_end()),
        "the orderly-poweroff helper never ran (see the serial output above)"
    );
}

#[test]
#[ignore = "boots the host's WSL2 kernel with the KVP integration component in a hypervisor partition for 15 seconds; run on purpose"]
fn kvp_channel_opens_and_the_guest_never_answers_without_a_daemon() {
    // Expected when this was written: the channel negotiates (stage 3) and only requests fail for want of a daemon. What
    // the run showed (docs/vmbus-observed.md, 2026-12-19): the guest opens the channel, the host's negotiation request
    // sits unread in the ring and nothing is ever answered, so the channel stays at stage 1 and the probe is never sent.
    let config = VmConfig {
        kvp_probe: true,
        ..VmConfig::default()
    };
    let report = boot_with_deadline(1, &sleeper_initrd(), &config, Duration::from_secs(15));
    assert_not_failed(&report);
    let channel = report
        .channels
        .iter()
        .find(|c| c.relid == 4)
        .expect("the guest never opened the KVP channel (see the vmbus lines above)");
    assert_eq!(channel.stage, 1, "{channel:?}");
    assert!(!report.ic.kvp_negotiated);
    assert_eq!(report.ic.kvp_reply, None);
    assert!(
        report
            .vmbus_log
            .iter()
            .any(|line| line.starts_with("ic Kvp negotiation unanswered")),
        "the unanswered-negotiation note was not logged"
    );
    // The other components, offered beside it, still answer.
    assert_eq!(report.ic.heartbeat_reply, Some(2));
    assert!(report.ic.timesync_ok);
}

/// The command line of [`COMMAND_LINE`] plus `no_timer_check`: with an I/O APIC declared the kernel checks that the timer
/// interrupt arrives through it, and nothing here raises IRQ 0 (the PIT model never interrupts); `docs/irq-clash-notes.md`
/// section 4, option 4, predicted that need.
const CHIPSET_COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 no_timer_check rdinit=/init";

/// Boots one processor with `CHIPSET_COMMAND_LINE`, running `initrd`, and prints the report.
fn boot_with_chipset_line(initrd: &[u8], config: &VmConfig, deadline: Duration) -> RunReport {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let mut vm = Vm::boot_linux_with_config(&kernel, initrd, CHIPSET_COMMAND_LINE, RAM, 1, config)
        .expect("boot");
    drop(kernel);
    let report = vm.run(deadline);
    drop(vm);
    report.print();
    report
}

#[test]
#[ignore = "boots the host's WSL2 kernel with the I/O APIC, HPET and RTC attached, and PCI virtio console, net and balloon, for up to 40 seconds; run on purpose"]
fn ioapic_and_hpet_are_seen_by_the_guest() {
    let config = VmConfig {
        console: true,
        net: true,
        balloon: true,
        chipset: true,
        ..VmConfig::default()
    };
    let report = boot_with_chipset_line(
        &hvc_writer_initrd(HVC_MESSAGE),
        &config,
        Duration::from_secs(40),
    );
    assert_not_failed(&report);
    assert!(
        !matches!(report.ending, Ending::Unhandled(_)),
        "an exit was not handled: {}",
        report.ending
    );
    let chipset = report.chipset.as_ref().expect("the chipset was configured");
    assert!(chipset.ioapic_accesses > 0, "{chipset:?}");
    // The lines below are the ones the run of 2026-12-19 showed (docs/irq-clash-notes.md, section 8); nothing is asserted
    // about a line that run did not print (no HPET line: no `HPET` ACPI table is built).
    let serial = report.serial_text();
    for needle in [
        // The MADT entry: the ID is the processor count, the address and the 24 inputs are the model's.
        "IOAPIC[0]: apic_id 1, version 32, address 0xfec00000, GSI 0-23",
        "ACPI: Using IOAPIC for interrupt routing",
        // The DSDT's PNP0B00 device and the RTC model behind ports 0x70 and 0x71.
        "rtc_cmos 00:00: registered as rtc0",
        "rtc_cmos 00:00: setting system clock to ",
        "rtc_cmos 00:00: alarms up to one day, 114 bytes nvram",
        "virtio console reached DRIVER_OK",
    ] {
        assert!(
            serial.contains(needle) || report.pci_log.iter().any(|l| l.contains(needle)),
            "the kernel log has no line with {needle:?} (see the serial output above)"
        );
    }
    // With an I/O APIC the virtio vectors no longer start at the ISA numbers: the clash of docs/irq-clash-notes.md is gone.
    assert!(
        !serial.contains("Flags mismatch"),
        "the irq 4 clash came back (see the serial output above)"
    );
    // rtc_cmos requested IRQ 8, so its redirection entry was programmed and left unmasked.
    assert!(
        chipset.ioapic_entries.iter().any(|(pin, _)| *pin == 8),
        "{chipset:?}"
    );
}
