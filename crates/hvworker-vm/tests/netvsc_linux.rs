//! Netvsc stages 1 and 2 (`docs/vmbus-storage-plan.md`, "Netvsc stage 1 result" and "Netvsc stage 2 result"): boots the
//! host's `WSL2` kernel with the synthetic network class offered and a [`NetvscResponder`] behind it that answers the NVSP
//! handshake and the RNDIS control requests of the guest's probe. There is no frame path; whether the guest registered a
//! net device is read from its console lines, not assumed.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to 45 seconds. Run on purpose, with the
//! owner's word (PLAN.md D3), one partition at a time:
//! `cargo test -p hvworker-vm --test netvsc_linux -- --ignored --nocapture`.
//!
//! The test asserts only that the run did not end badly and that the INIT was answered and written to the ring. What the
//! guest did afterwards is printed (guest lines mentioning netvsc, hv_, vmbus, rndis, gpadl, eth, and the probe log) and is
//! recorded in the plan, not asserted.

use hvworker_vm::initrd::{net_sender_initrd, sleeper_initrd};
use hvworker_vm::netvsc::{NETWORK_CLASS, NetvscResponder, NetvscStats};
use hvworker_vm::{Ending, ProbeSpec, Vm, VmConfig, probe_report_text};
use hvworker_vmbus::probe::ProbeEvent;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const RAM: u64 = 256 << 20;
const COMMAND_LINE: &str = "earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init";
const DEADLINE: Duration = Duration::from_secs(45);

#[test]
#[ignore = "boots the host's WSL2 kernel with a synthetic network responder in a hypervisor partition for up to 45 seconds; run on purpose"]
fn the_guest_gets_nvsp_and_rndis_control_answers_from_a_responder() {
    run_guest(net_sender_initrd(), "netvsc-rndis-control");
}

/// The same with an initrd that only sleeps: the kernel's own `hv_netvsc` probe is the only thing that talks to the
/// responder (no `ip link set up`, no frames).
#[test]
#[ignore = "boots the host's WSL2 kernel with a synthetic network responder in a hypervisor partition for up to 45 seconds; run on purpose"]
fn the_guest_probe_alone_with_a_sleeper_initrd_is_answered() {
    run_guest(sleeper_initrd(), "netvsc-rndis-sleeper");
}

fn run_guest(initrd: Vec<u8>, name: &str) {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let shared = Arc::new(Mutex::new(NetvscStats::default()));
    let spec = ProbeSpec::new(NETWORK_CLASS, [0x6e; 16], name).with_responder(
        NetvscResponder::factory_with_shared_stats(Arc::clone(&shared)),
    );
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
    println!("netvsc stats: {stats:?}");

    let serial = report.serial_text();
    println!("--- guest lines about the network ---");
    for line in serial.lines() {
        let l = line.to_ascii_lowercase();
        if l.contains("netvsc")
            || l.contains("hv_")
            || l.contains("vmbus")
            || l.contains("rndis")
            || l.contains("gpadl")
            || l.contains("probe of")
            || l.contains("eth")
            || l.contains("netvsp")
            || l.contains("net ")
            || l.contains("link")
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
    assert!(written >= 1, "no reply reached the ring: {written}");
    assert!(stats.init_accepted >= 1, "{stats:?}");
    assert_eq!(stats.accounted(), stats.packets, "{stats:?}");
}
