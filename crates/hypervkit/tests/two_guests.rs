//! Two partitions in one process (owner-approved experiment, 2026-12-19; `docs/two-guests-2026-12-19.md`). Ignored: every
//! test starts hypervisor partitions. Run one at a time with
//! `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter two_guests`.
//!
//! Each guest is made, booted and run on its own thread (so each has its own monitor thread and its own vCPU thread), and
//! both are alive at the same moment: a barrier holds each until the other has booted or failed to.
//!
//! **Result on 2026-12-19:** the second partition's `WHvMapGpaRange` is refused (`0xC0370008`) while another partition of the
//! process holds a mapping, so the two-guest tests below fail at the second boot; the two `two_bare_partitions_*` tests
//! show the pattern without a guest. See `docs/two-guests-2026-12-19.md`.

#![cfg(feature = "test-net")]

use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use hypervkit::cli::DEFAULT_CMDLINE;
use hypervkit::netsim::{self, DEFAULT_POOL, NetSim, PeerOption};
use hypervkit_initrd::net::{
    NET_PROBE_ARP_REPLY, NET_PROBE_DHCP_OFFER, NET_PROBE_DONE, NET_PROBE_ECHO_REPLY,
    NET_PROBE_START, net_probe_initrd,
};
use hypervkit_initrd::sleeper_initrd;
use hypervkit_monitor::{Ending, NetBackendFactory, PciExtras, Vm, VmConfig};
use hypervkit_netport::{SwitchBackend, SwitchPort};

const KERNEL: &str = r"C:\Program Files\WSL\tools\kernel";
const MEM_BYTES: u64 = 256 * 1024 * 1024;
const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x03];
const PEER_IP: [u8; 4] = [10, 0, 2, 2];

/// What one guest thread brings back.
struct Outcome {
    name: &'static str,
    /// Boot failure text (`Display` and `Debug`), if the partition could not be made.
    boot_error: Option<String>,
    boot: Duration,
    ending: Option<Ending>,
    run: Duration,
    exits: u32,
    serial: String,
}

impl Outcome {
    fn print(&self) {
        eprintln!(
            "guest {}: boot {:.2?} run {:.2?} exits {} ending {:?} boot_error {:?}",
            self.name, self.boot, self.run, self.exits, self.ending, self.boot_error
        );
        for line in self.serial.lines().filter(|l| l.contains("net-probe:")) {
            eprintln!("guest {} console: {}", self.name, line.trim_end());
        }
    }

    fn saw(&self, prefix: &str) -> bool {
        self.serial.lines().any(|l| l.contains(prefix))
    }
}

/// Boots and runs one guest on the calling thread. `barrier` is waited on after the boot attempt, success or not.
fn guest(
    name: &'static str,
    initrd: &[u8],
    config: &VmConfig,
    deadline: Duration,
    stagger: Duration,
    barrier: Option<&Barrier>,
) -> Outcome {
    std::thread::sleep(stagger);
    let kernel = std::fs::read(Path::new(KERNEL)).expect("read the WSL kernel");
    let started = Instant::now();
    let booted = Vm::boot_linux_with_config(&kernel, initrd, DEFAULT_CMDLINE, MEM_BYTES, 1, config);
    let boot = started.elapsed();
    if let Some(barrier) = barrier {
        barrier.wait();
    }
    match booted {
        Err(error) => Outcome {
            name,
            boot_error: Some(format!("{error} / {error:?}")),
            boot,
            ending: None,
            run: Duration::ZERO,
            exits: 0,
            serial: String::new(),
        },
        Ok(mut vm) => {
            let report = vm.run(deadline);
            Outcome {
                name,
                boot_error: None,
                boot,
                ending: Some(report.ending),
                run: report.elapsed,
                exits: report.exits,
                serial: String::from_utf8_lossy(&report.serial).into_owned(),
            }
        }
    }
}

/// Runs two guests at once, each on its own thread.
fn pair(
    initrd: &[u8],
    config_a: VmConfig,
    config_b: VmConfig,
    deadline: Duration,
) -> (Outcome, Outcome) {
    // `HVMKIT_TWO_GUESTS_STAGGER_MS` starts guest B that many milliseconds after guest A and drops the barrier, so that A
    // is already running when B is made. Unset or 0: both boot at once and wait for each other before running.
    let stagger = Duration::from_millis(
        std::env::var("HVMKIT_TWO_GUESTS_STAGGER_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    );
    let barrier = (stagger.is_zero()).then(|| Arc::new(Barrier::new(2)));
    let spawn = |name: &'static str, config: VmConfig, stagger: Duration| {
        let barrier = barrier.clone();
        let initrd = initrd.to_vec();
        std::thread::Builder::new()
            .name(format!("guest-{name}"))
            .spawn(move || {
                guest(
                    name,
                    &initrd,
                    &config,
                    deadline,
                    stagger,
                    barrier.as_deref(),
                )
            })
            .expect("spawn a guest thread")
    };
    let a = spawn("A", config_a, Duration::ZERO);
    let b = spawn("B", config_b, stagger);
    (
        a.join().expect("guest A thread"),
        b.join().expect("guest B thread"),
    )
}

fn net_config(sim: &NetSim, port: &SwitchPort, mac: [u8; 6]) -> VmConfig {
    let port = port.clone();
    VmConfig {
        net: true,
        net_backend: Some(NetBackendFactory::new(move || {
            Box::new(SwitchBackend::new(port.clone()))
        })),
        net_pump: Some(sim.pump.clone()),
        extras: PciExtras {
            net_mac: Some(mac),
            ..PciExtras::default()
        },
        ..VmConfig::default()
    }
}

fn ledger(sim: &NetSim, port_a: &SwitchPort, port_b: &SwitchPort) {
    let totals = sim.handle.counters();
    eprintln!("switch totals: {totals:?}");
    eprintln!(
        "port A id {:?}: {:?}",
        port_a.id(),
        port_a.switch_counters()
    );
    eprintln!("port A wiring: {:?}", port_a.stats());
    eprintln!(
        "port B id {:?}: {:?}",
        port_b.id(),
        port_b.switch_counters()
    );
    eprintln!("port B wiring: {:?}", port_b.stats());
    eprintln!(
        "table entries {} ports {} lookup A {:?} B {:?} peer {:?} tick regressions {} jumps {}",
        sim.handle.table_len(),
        sim.handle.port_count(),
        sim.handle.lookup(MAC_A, 0),
        sim.handle.lookup(MAC_B, 0),
        sim.handle.lookup(netsim::PEER_MAC, 0),
        sim.handle.tick_regressions(),
        sim.handle.tick_jumps()
    );
    eprint!("{}", sim.summary(true));
}

#[test]
#[ignore = "boots the host's WSL2 kernel twice at once, in two hypervisor partitions of one process (2 x 256 MiB, 1 vCPU each, 60 s at most); owner approved 2026-12-19; run on purpose"]
fn two_guests_two_partitions_in_one_process_both_power_off() {
    let config = VmConfig {
        shutdown_after: Some(Duration::from_secs(10)),
        ..VmConfig::default()
    };
    let (a, b) = pair(
        &sleeper_initrd(),
        config.clone(),
        config,
        Duration::from_secs(60),
    );
    a.print();
    b.print();
    for o in [&a, &b] {
        assert!(o.boot_error.is_none(), "{}: {:?}", o.name, o.boot_error);
        assert_eq!(o.ending, Some(Ending::GuestPoweredOff), "guest {}", o.name);
    }
}

/// Both guests on one switch, with the peer when `peer` is set.
fn on_one_switch(peer: bool) -> (NetSim, SwitchPort, SwitchPort, Outcome, Outcome) {
    let option = PeerOption {
        ip: PEER_IP,
        dhcp: Some(DEFAULT_POOL),
    };
    let sim = netsim::build(peer.then_some(&option)).expect("build the switch");
    let port_a = sim.guest_port.clone();
    let port_b = sim.handle.attach().expect("a second guest port");
    let (a, b) = pair(
        &net_probe_initrd(),
        net_config(&sim, &port_a, MAC_A),
        net_config(&sim, &port_b, MAC_B),
        Duration::from_secs(45),
    );
    (sim, port_a, port_b, a, b)
}

#[test]
#[ignore = "boots the host's WSL2 kernel twice at once, in two hypervisor partitions of one process, both with virtio-net on one in-process switch with the peer (2 x 256 MiB, 1 vCPU each, 45 s at most); owner approved 2026-12-19; run on purpose"]
fn two_guests_on_one_switch_both_get_arp_dhcp_and_echo_from_the_peer() {
    let (sim, port_a, port_b, a, b) = on_one_switch(true);
    a.print();
    b.print();
    ledger(&sim, &port_a, &port_b);
    for o in [&a, &b] {
        assert!(o.boot_error.is_none(), "{}: {:?}", o.name, o.boot_error);
        assert!(o.saw(NET_PROBE_START), "guest {}: init never ran", o.name);
        assert!(o.saw(NET_PROBE_ARP_REPLY), "guest {}: no ARP reply", o.name);
        assert!(
            o.saw(NET_PROBE_DHCP_OFFER),
            "guest {}: no DHCP offer",
            o.name
        );
        assert!(o.saw(NET_PROBE_ECHO_REPLY), "guest {}: no echo", o.name);
        assert!(o.saw(NET_PROBE_DONE), "guest {}: not done", o.name);
    }
}

#[test]
#[ignore = "boots the host's WSL2 kernel twice at once, in two hypervisor partitions of one process, both with virtio-net on one in-process switch with no peer (2 x 256 MiB, 1 vCPU each, 45 s at most); owner approved 2026-12-19; run on purpose"]
fn two_guests_on_one_switch_without_a_peer_see_each_others_broadcasts() {
    let (sim, port_a, port_b, a, b) = on_one_switch(false);
    a.print();
    b.print();
    ledger(&sim, &port_a, &port_b);
    for o in [&a, &b] {
        assert!(o.boot_error.is_none(), "{}: {:?}", o.name, o.boot_error);
        assert!(o.saw(NET_PROBE_START), "guest {}: init never ran", o.name);
    }
    // Each guest's broadcast ARP request is flooded to the other port.
    assert!(port_a.stats().rx_frames > 0 || port_b.stats().rx_frames > 0);
}

#[test]
#[ignore = "creates two bare hypervisor partitions at once in one process, no virtual processor, no guest code (256 MiB and 1 MiB of memory); owner approved 2026-12-19; run on purpose"]
fn two_bare_partitions_which_mapping_does_the_second_one_refuse() {
    use hypervkit_whv::{GuestMemory, Partition};
    // Memory first: it is dropped after the partitions that map it.
    let mut mem_a = GuestMemory::new(256 * 1024 * 1024).expect("memory A");
    let mut mem_b_small = GuestMemory::new(4096).expect("memory B small");
    let mut mem_b_big = GuestMemory::new(256 * 1024 * 1024).expect("memory B big");
    let mut mem_b_mid = GuestMemory::new(1024 * 1024).expect("memory B mid");
    let make = |name: &str| {
        let p = Partition::create();
        eprintln!("{name} create: {:?}", p.as_ref().map(|_| ()));
        let p = p.expect("create");
        eprintln!("{name} cpus: {:?}", p.set_processor_count(1));
        eprintln!("{name} setup: {:?}", p.setup());
        p
    };
    let a = make("A");
    eprintln!("A map 256 MiB at 0: {:?}", a.map_gpa(&mut mem_a, 0));
    let b = make("B");
    eprintln!("B map 4 KiB at 0: {:?}", b.map_gpa(&mut mem_b_small, 0));
    eprintln!(
        "B map 1 MiB at 0x1000000: {:?}",
        b.map_gpa(&mut mem_b_mid, 0x100_0000)
    );
    eprintln!(
        "B map 256 MiB at 0x4000_0000: {:?}",
        b.map_gpa(&mut mem_b_big, 0x4000_0000)
    );
    eprintln!(
        "B map 256 MiB at 0 (second try, after the others): {:?}",
        b.map_gpa(&mut mem_b_big, 0)
    );
    drop(b);
    drop(a);
}

#[test]
#[ignore = "creates two bare hypervisor partitions at once in one process, no virtual processor, no guest code (4 KiB of memory each); owner approved 2026-12-19; run on purpose"]
fn two_bare_partitions_does_the_order_of_the_mappings_matter() {
    use hypervkit_whv::{GuestMemory, Partition};
    let mut mem_a = GuestMemory::new(4096).expect("memory A");
    let mut mem_b = GuestMemory::new(4096).expect("memory B");
    let make = |name: &str| {
        let p = Partition::create().expect("create");
        eprintln!("{name} cpus: {:?}", p.set_processor_count(1));
        eprintln!("{name} setup: {:?}", p.setup());
        p
    };
    let a = make("A");
    let b = make("B");
    eprintln!(
        "B map 4 KiB at 0 (A has mapped nothing): {:?}",
        b.map_gpa(&mut mem_b, 0)
    );
    eprintln!("A map 4 KiB at 0 (after B): {:?}", a.map_gpa(&mut mem_a, 0));
    drop(b);
    // One partition left in the process: the mapping that was refused may be accepted now.
    let c = make("C");
    let mut mem_c = GuestMemory::new(4096).expect("memory C");
    eprintln!(
        "C map 4 KiB at 0 (A alive, B gone): {:?}",
        c.map_gpa(&mut mem_c, 0)
    );
    drop(c);
    drop(a);
}
