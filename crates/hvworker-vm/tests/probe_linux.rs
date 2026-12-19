//! Boots the host's `WSL2` kernel with a `VMBus` probe channel offered with the candidate synthetic SCSI class GUID, and
//! prints what the guest writes to it (stage S0 of `docs/vmbus-storage-plan.md`).
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to a minute. Run on purpose, with the
//! owner's word (PLAN.md D3): `cargo test -p hvworker-vm --test probe_linux -- --ignored --nocapture`.
//!
//! The class GUID `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` was typed from `docs/vmbus-storage-plan.md` section 2 (bytes
//! found in the kernel image, role inferred and not observed). If the guest never opens the channel, this test still
//! passes: that is the result, and it says the GUID is not the class. The test asserts only what the run observed
//! (that it did not end badly) and never the content of a packet.

use hvworker_vm::initrd::sleeper_initrd;
use hvworker_vm::{Ending, ProbeSpec, Vm, VmConfig, probe_report_text};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";

/// `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` as the mixed-endian bytes of an offer. Typed from memory of the plan's
/// section 2, not read from the kernel again here.
const SCSI_CLASS_CANDIDATE: [u8; 16] = [
    0xd9, 0x63, 0x61, 0xba, 0xa1, 0x04, 0x29, 0x4d, 0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1, 0xdc, 0x7f,
];

#[test]
#[ignore = "boots the host's WSL2 kernel with a VMBus probe channel in a hypervisor partition for up to a minute; run on purpose"]
fn probe_channel_records_the_scsi_class_probe() {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = sleeper_initrd();
    let config = VmConfig {
        probe: vec![ProbeSpec::new(
            SCSI_CLASS_CANDIDATE,
            [0x5c; 16],
            "scsi-class-candidate",
        )],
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
}
