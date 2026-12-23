//! Boots the host's `WSL2` kernel with a `VMBus` probe channel offered with the candidate synthetic SCSI class GUID, and
//! prints what the guest writes to it (stage S0 of `docs/vmbus-storage-plan.md`).
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hypervkit-monitor --test probe_linux -- --ignored --nocapture`.
//!
//! The class GUID `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` was typed from `docs/vmbus-storage-plan.md` section 2 (bytes
//! found in the kernel image, role inferred and not observed). If the guest never opens the channel, this test still
//! passes: that is the result, and it says the GUID is not the class. The test asserts only what the run observed
//! (that it did not end badly) and never the content of a packet.

use hypervkit_monitor::initrd::sleeper_initrd;
use hypervkit_monitor::{Ending, ProbeSpec, Vm, VmConfig, probe_report_text};
use hypervkit_vmbus::probe::ProbeEvent;
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

/// `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` as the mixed-endian bytes of an offer. Typed from memory of the plan's
/// section 2, not read from the kernel again here.
const SCSI_CLASS_CANDIDATE: [u8; 16] = [
    0xd9, 0x63, 0x61, 0xba, 0xa1, 0x04, 0x29, 0x4d, 0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1, 0xdc, 0x7f,
];

/// `f8615163-df3e-46c5-913f-f2d2f965ed0e` as the mixed-endian bytes of an offer. Typed from memory of the plan's
/// section 2; its role as the synthetic network class is inferred.
const NET_CLASS_CANDIDATE: [u8; 16] = [
    0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65, 0xed, 0x0e,
];

/// The shutdown class `0e0b6031-5213-4934-818b-38d90ced39db`, which a real guest bound in `docs/vmbus-observed.md`. Offered
/// here as a bare probe (no integration component answers on it) to see that the probe plumbing records a real guest's open.
const SHUTDOWN_CLASS_CONTROL: [u8; 16] = [
    0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39, 0xdb,
];

/// Boots the kernel with one probe channel of `class` and prints the report. Asserts only that the run did not end badly.
fn run_probe(class: [u8; 16], name: &str) -> (usize, usize) {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = sleeper_initrd();
    let config = VmConfig {
        probe: vec![ProbeSpec::new(class, [0x5c; 16], name)],
        ..VmConfig::default()
    };
    let mut vm =
        Vm::boot_linux_with_config(&kernel, &initrd, COMMAND_LINE, RAM, 1, &config).expect("boot");
    drop(kernel);
    drop(initrd);
    let report = vm.run(Duration::from_secs(60));
    drop(vm);
    report.print();
    println!("{}", probe_report_text(&report));
    println!(
        "probe records: {}, dropped by the caps: {}",
        report.probe_log.len(),
        report.probe_dropped
    );
    assert!(
        !matches!(report.ending, Ending::Failed(_) | Ending::Unhandled(_)),
        "the run ended badly: {}",
        report.ending
    );
    let opens = report
        .probe_log
        .iter()
        .filter(|r| matches!(r.event, ProbeEvent::Opened { .. }))
        .count();
    let packets = report
        .probe_log
        .iter()
        .filter(|r| matches!(r.event, ProbeEvent::Packet(_)))
        .count();
    (opens, packets)
}

#[test]
#[ignore = "boots the host's WSL2 kernel with a VMBus probe channel in a hypervisor partition for up to a minute; run on purpose"]
fn probe_channel_records_the_scsi_class_probe() {
    // Observed 2026-12-19 (docs/vmbus-observed.md): the guest opens the channel and sends one packet.
    let (opens, packets) = run_probe(SCSI_CLASS_CANDIDATE, "scsi-class-candidate");
    assert_eq!(opens, 1);
    assert_eq!(packets, 1);
}

#[test]
#[ignore = "boots the host's WSL2 kernel with a VMBus probe channel in a hypervisor partition for up to a minute; run on purpose"]
fn probe_channel_records_the_network_class_probe() {
    // Observed 2026-12-19: the guest opens the channel and sends one packet.
    let (opens, packets) = run_probe(NET_CLASS_CANDIDATE, "net-class-candidate");
    assert_eq!(opens, 1);
    assert_eq!(packets, 1);
}

#[test]
#[ignore = "boots the host's WSL2 kernel with a VMBus probe channel in a hypervisor partition for up to a minute; run on purpose"]
fn probe_channel_records_the_shutdown_class_control() {
    // Observed 2026-12-19: the guest opens the channel and writes nothing (it waits for the host to negotiate).
    let (opens, packets) = run_probe(SHUTDOWN_CLASS_CONTROL, "shutdown-class-control");
    assert_eq!(opens, 1);
    assert_eq!(packets, 0);
}

/// The mixed-endian offer bytes of a textual GUID: the first three fields little-endian, the last two as written.
fn guid_bytes(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    assert_eq!(hex.len(), 32, "not a GUID: {text}");
    let mut plain = [0u8; 16];
    for (i, byte) in plain.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    let mut out = plain;
    out[0..4].copy_from_slice(&[plain[3], plain[2], plain[1], plain[0]]);
    out[4..6].copy_from_slice(&[plain[5], plain[4]]);
    out[6..8].copy_from_slice(&[plain[7], plain[6]]);
    out
}

#[test]
fn the_class_constants_are_the_guids_they_are_named_for() {
    assert_eq!(
        SCSI_CLASS_CANDIDATE,
        guid_bytes("ba6163d9-04a1-4d29-b605-72e2ffb1dc7f")
    );
    assert_eq!(
        NET_CLASS_CANDIDATE,
        guid_bytes("f8615163-df3e-46c5-913f-f2d2f965ed0e")
    );
    assert_eq!(
        SHUTDOWN_CLASS_CONTROL,
        guid_bytes("0e0b6031-5213-4934-818b-38d90ced39db")
    );
}
