//! Stage 1 of `docs/vmbus-storage-plan.md`: boots the host's `WSL2` kernel with the synthetic SCSI class offered and a
//! [`StorvscResponder`] behind it that answers only the init handshake (no disk, no LUN), and records what the guest does.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to 45 seconds. Run on purpose, with the
//! owner's word (PLAN.md D3), one partition at a time:
//! `cargo test -p hvworker-vm --test storvsc_linux -- --ignored --nocapture`.
//!
//! The test asserts only what the run showed: all four handshake requests were answered and written to the ring, the
//! guest did not print a probe failure with error -110, and the run did not end badly. What the guest did after
//! `END_INITIALIZATION` is printed (the guest lines mentioning scsi, storvsc, `sd`, `hv_` and the probe log) and is
//! recorded in `docs/vmbus-storage-plan.md`, "Stage 1 result"; it is not asserted, and no disk exists.

use hvworker_vm::initrd::sleeper_initrd;
use hvworker_vm::storvsc::{StorvscResponder, StorvscStats};
use hvworker_vm::{Ending, Vm, VmConfig, probe_report_text};
use hvworker_vmbus::probe::ProbeEvent;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
const DEADLINE: Duration = Duration::from_secs(45);

#[test]
#[ignore = "boots the host's WSL2 kernel with a synthetic SCSI responder in a hypervisor partition for up to 45 seconds; run on purpose"]
fn the_guest_completes_the_storvsc_handshake_against_a_responder_with_no_disk() {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = sleeper_initrd();
    let shared = Arc::new(Mutex::new(StorvscStats::default()));
    let spec = hvworker_vm::ProbeSpec::new(
        hvworker_vm::storvsc::SCSI_CLASS,
        [0x5c; 16],
        "storvsc-handshake-only",
    )
    .with_responder(StorvscResponder::factory_with_shared_stats(Arc::clone(
        &shared,
    )));
    let config = VmConfig {
        probe: vec![spec],
        ..VmConfig::default()
    };
    let mut vm =
        Vm::boot_linux_with_config(&kernel, &initrd, COMMAND_LINE, RAM, 1, &config).expect("boot");
    drop(kernel);
    drop(initrd);
    let report = vm.run(DEADLINE);
    drop(vm);
    report.print();
    println!("{}", probe_report_text(&report));
    let stats = *shared.lock().unwrap();
    println!("storvsc stats: {stats:?}");

    let serial = report.serial_text();
    println!("--- guest lines about storage ---");
    for line in serial.lines() {
        let l = line.to_ascii_lowercase();
        if l.contains("scsi")
            || l.contains("storvsc")
            || l.contains("vmbus")
            || l.contains("probe of")
            || l.contains("-110")
            || l.contains("sd ")
        {
            println!("{line}");
        }
    }

    assert!(
        !matches!(report.ending, Ending::Failed(_) | Ending::Unhandled(_)),
        "the run ended badly: {}",
        report.ending
    );
    let written = report
        .probe_log
        .iter()
        .filter(|r| matches!(&r.event, ProbeEvent::Reply { written: true, .. }))
        .count();
    assert!(
        written >= 4,
        "fewer than four replies reached the ring: {written}"
    );
    assert_eq!(
        (
            stats.begin_init,
            stats.query_version,
            stats.query_properties,
            stats.end_init
        ),
        (1, 1, 1, 1),
        "{stats:?}"
    );
    assert_eq!(stats.dropped_length, 0);
    // Not asserted: `dropped_kind`. Observed 2026-12-19: right after END_INITIALIZATION the guest sends one type-9
    // (GPA direct) packet, txid 0xc1, whose payload at data offset 5 is an EXECUTE_SRB with an INQUIRY CDB (0x12) for
    // target 0 lun 0. The responder counts it in `dropped_kind` and sends nothing; the guest then writes no more
    // packets within the run.
    let failed = serial
        .lines()
        .filter(|l| l.contains("probe of") && l.contains("failed with error -110"))
        .collect::<Vec<_>>();
    assert!(
        failed.is_empty(),
        "the guest still failed a probe with -110: {failed:?}"
    );
}
