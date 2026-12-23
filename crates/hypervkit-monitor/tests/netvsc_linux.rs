//! Netvsc stages 1 and 2 (`docs/vmbus-storage-plan.md`, "Netvsc stage 1 result" and "Netvsc stage 2 result"): boots the
//! host's `WSL2` kernel with the synthetic network class offered and a [`NetVspResponder`] behind it that answers the NVSP
//! handshake and the RNDIS control requests of the guest's probe. There is no frame path; whether the guest registered a
//! net device is read from its console lines, not assumed.
//!
//! `#[ignore]`: creates a hypervisor partition and runs a real kernel for up to 45 seconds. Run on purpose, with the
//! owner's word (PLAN.md D3), one partition at a time:
//! `cargo test -p hypervkit-monitor --test netvsc_linux -- --ignored --nocapture`.
//!
//! The test asserts only that the run did not end badly and that the INIT was answered and written to the ring. What the
//! guest did afterwards is printed (guest lines mentioning netvsc, hv_, vmbus, rndis, gpadl, eth, and the probe log) and is
//! recorded in the plan, not asserted.

use hypervkit_monitor::initrd::{net_sender_initrd, sleeper_initrd};
use hypervkit_monitor::netvsp::{NetVspLink, NetVspResponder, NetVspStats};
use hypervkit_monitor::{Ending, ProbeSpec, Vm, VmConfig, probe_report_text};
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_vmbus::probe::ProbeEvent;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// Stage 3, the frame path, against the real guest: the sink must see the frames the guest's init sends, and two
/// frames (an ARP request and one of the sender's own ethertype) are injected once the guest has sent its first. What
/// the guest did with them is read from its completion status and its console, not assumed: no NIC is claimed unless
/// the console names a registered net device.
#[test]
#[ignore = "boots the host's WSL2 kernel with a synthetic network responder in a hypervisor partition for up to 45 seconds; run on purpose"]
fn the_guests_frames_reach_the_sink_and_an_injected_frame_is_completed() {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let initrd = net_sender_initrd();
    let shared = Arc::new(Mutex::new(NetVspStats::default()));
    let link = NetVspLink::new();
    let spec = ProbeSpec::new(NETWORK_CLASS, [0x6e; 16], "netvsc-frames").with_responder(
        NetVspResponder::factory_with_link(link.clone(), Arc::clone(&shared)),
    );
    let config = VmConfig {
        probe: vec![spec],
        ..VmConfig::default()
    };
    let mut vm =
        Vm::boot_linux_with_config(&kernel, &initrd, COMMAND_LINE, RAM, 1, &config).expect("boot");
    drop(kernel);
    drop(initrd);
    // A thread that waits for the guest's first frame, then injects. It only holds the shared handles.
    let helper_link = link.clone();
    let injector = std::thread::spawn(move || {
        let start = Instant::now();
        while helper_link.sink().snapshot().frames == 0 {
            if start.elapsed() > Duration::from_secs(40) {
                return Vec::new();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_secs(2));
        // ARP who-has 10.0.0.2 tell 10.0.0.1, broadcast.
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&[0x02, 0x48, 0x57, 0, 0, 0x77]);
        arp.extend_from_slice(&0x0806u16.to_be_bytes());
        arp.extend_from_slice(&[
            0, 1, 8, 0, 6, 4, 0, 1, 0x02, 0x48, 0x57, 0, 0, 0x77, 10, 0, 0, 1,
        ]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&[10, 0, 0, 2]);
        arp.resize(60, 0);
        let first = helper_link.inject_frame(&arp);
        std::thread::sleep(Duration::from_secs(3));
        let own = hypervkit_monitor::initrd::net_probe_frame();
        let second = helper_link.inject_frame(&own);
        vec![first, second]
    });
    let report = vm.run(DEADLINE);
    drop(vm);
    let injected = injector.join().expect("injector");
    report.print();
    println!("{}", probe_report_text(&report));
    let stats = *shared.lock().unwrap();
    println!("netvsc stats: {stats:?}");
    println!("injected: {injected:?}");
    let sink = link.sink().snapshot();
    let mut kinds: BTreeMap<(u16, usize), u64> = BTreeMap::new();
    for f in &sink.recent {
        *kinds.entry((f.ethertype, f.len)).or_default() += 1;
    }
    println!(
        "sink: {} frames, {} bytes; last {} by (ethertype, length): {:x?}",
        sink.frames,
        sink.bytes,
        sink.recent.len(),
        kinds
    );
    for f in &sink.recent {
        println!(
            "  dst {:02x?} src {:02x?} ethertype {:#06x} len {}",
            f.dst, f.src, f.ethertype, f.len
        );
    }
    let serial = report.serial_text();
    println!("--- guest lines about the network ---");
    for line in serial.lines() {
        let l = line.to_ascii_lowercase();
        if l.contains("netvsc")
            || l.contains("hv_")
            || l.contains("rndis")
            || l.contains("eth0")
            || l.contains("link is")
            || l.contains("netdev")
        {
            println!("{line}");
        }
    }

    assert!(
        !matches!(report.ending, Ending::Failed(_) | Ending::Unhandled(_)),
        "the run ended badly: {}",
        report.ending
    );
    assert!(sink.frames >= 1, "the sink saw no frame: {stats:?}");
    assert_eq!(sink.frames, stats.data_frames, "{stats:?}");
    assert_eq!(stats.accounted(), stats.packets, "{stats:?}");
    assert_eq!(stats.data_malformed, 0, "{stats:?}");
    assert_eq!(stats.inject_refused_full + stats.inject_refused_size, 0);
}

fn run_guest(initrd: Vec<u8>, name: &str) {
    let kernel = std::fs::read(KERNEL).expect("kernel");
    let shared = Arc::new(Mutex::new(NetVspStats::default()));
    let spec = ProbeSpec::new(NETWORK_CLASS, [0x6e; 16], name).with_responder(
        NetVspResponder::factory_with_shared_stats(Arc::clone(&shared)),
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
