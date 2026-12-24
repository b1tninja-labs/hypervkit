//! Every combination of the optional devices the command line accepts, built without starting a partition.
//!
//! The devices are the virtio console (`--console`), the network device on the echo peer (`--net`) or on the in-process
//! switch (`--net-switch`, with `--net-peer`), the balloon, the GPU and the boot framebuffer (efifb, with snapshots). The
//! serial port is always there. Nine switches are enumerated (every subset, 512 command lines), each parsed by the real
//! argument parser; the ones it accepts are laid out the way the monitor lays them out (`PciHost::with_extras`, the
//! `ram_limit` of the configuration, the boot plan with the framebuffer reservation) and checked against the invariants
//! in the functions below; the ones it refuses must be refused for the reason the rules give.
//!
//! No partition is created and no guest runs: a PCI host is a value, a boot plan is bytes.

use std::collections::BTreeSet;
use std::sync::Arc;

use hypervkit::cli::{self, Command, RunOptions};
#[cfg(feature = "test-net")]
use hypervkit::netsim;
use hypervkit_boot::boot::{self, BootPlan};
use hypervkit_monitor::assemble::{LOWEST_CHIPSET_MMIO, ram_limit};
use hypervkit_monitor::bus::{IoAccess, PortBus};
use hypervkit_monitor::pci_host::{
    FIRST_DEVICE_SLOT, HOST_BRIDGE_SLOT, MEM32_BASE, MEM32_LEN, MEM64_BASE, MEM64_LEN, PciDevices,
    PciHost,
};
use hypervkit_monitor::{PciExtras, SystemClock};
#[cfg(feature = "test-net")]
use hypervkit_netport::SwitchBackend;

/// One optional switch of the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Atom {
    Console,
    Net,
    NetSwitch,
    NetPeer,
    Balloon,
    Gpu,
    Framebuffer,
    Snapshot,
    StdinConsole,
}

use Atom::{Balloon, Console, Framebuffer, Gpu, Net, NetPeer, NetSwitch, Snapshot, StdinConsole};

/// All nine, in the bit order of the subset number.
const ATOMS: [Atom; 9] = [
    Console,
    Net,
    NetSwitch,
    NetPeer,
    Balloon,
    Gpu,
    Framebuffer,
    Snapshot,
    StdinConsole,
];

impl Atom {
    fn args(self) -> &'static [&'static str] {
        match self {
            Console => &["--console"],
            Net => &["--net"],
            NetSwitch => &["--net-switch"],
            NetPeer => &["--net-peer", "10.0.2.2"],
            Balloon => &["--balloon"],
            Gpu => &["--gpu", "1024x768"],
            Framebuffer => &["--framebuffer", "800x600"],
            Snapshot => &["--fb-snapshot", "frame.ppm"],
            StdinConsole => &["--stdin-console"],
        }
    }
}

/// The atoms of subset number `n` (bit `i` set: `ATOMS[i]` is on).
fn subset(n: u32) -> Vec<Atom> {
    ATOMS
        .iter()
        .enumerate()
        .filter(|(i, _)| n >> i & 1 == 1)
        .map(|(_, a)| *a)
        .collect()
}

fn command_line(atoms: &[Atom], extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = ["run", "--kernel", "kernel"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for atom in atoms {
        args.extend(atom.args().iter().map(|s| (*s).to_owned()));
    }
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    args
}

fn run_options(args: &[String]) -> Result<RunOptions, String> {
    match cli::parse(args) {
        Ok(Command::Run(options)) => Ok(options),
        Ok(other) => panic!("{args:?} parsed as {other:?}, not a run"),
        Err(e) => Err(e.0),
    }
}

/// The rules of the command line, written down independently of the parser: the reason text each refusal carries (a
/// substring of its message), for a subset that breaks the rule.
fn broken_rules(on: &[Atom]) -> Vec<&'static str> {
    let has = |a: Atom| on.contains(&a);
    let mut broken = Vec::new();
    if has(Net) && has(NetSwitch) {
        broken.push("--net-switch and --net are alternatives");
    }
    if has(NetPeer) && !has(NetSwitch) {
        broken.push("--net-peer needs --net-switch");
    }
    if has(Snapshot) && !(has(Framebuffer) || has(Gpu)) {
        broken.push("--fb-snapshot needs --framebuffer or --gpu");
    }
    if has(StdinConsole) && !has(Console) {
        broken.push("--stdin-console needs --console");
    }
    broken
}

/// The PCI devices a set of switches puts on the bus, in slot order.
fn expected_devices(on: &[Atom]) -> Vec<&'static str> {
    let has = |a: Atom| on.contains(&a);
    let mut names = Vec::new();
    if has(Console) {
        names.push("console");
    }
    if has(Net) || has(NetSwitch) {
        names.push("net");
    }
    if has(Balloon) {
        names.push("balloon");
    }
    if has(Gpu) {
        names.push("gpu");
    }
    names
}

fn virtio_device_id(name: &str) -> u32 {
    match name {
        "console" => 0x1043,
        "net" => 0x1041,
        "balloon" => 0x1045,
        "gpu" => 0x1050,
        other => panic!("unknown device {other}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The matrix: which subsets the parser accepts and refuses.
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_parser_accepts_exactly_the_subsets_the_rules_allow_and_names_the_rule_it_refuses_on() {
    let (mut accepted, mut refused) = (0, 0);
    for n in 0..1u32 << ATOMS.len() {
        let on = subset(n);
        let args = command_line(&on, &[]);
        let broken = broken_rules(&on);
        match run_options(&args) {
            Ok(options) => {
                assert!(
                    broken.is_empty(),
                    "{args:?} was accepted but breaks {broken:?}"
                );
                accepted += 1;
                // What the options say matches what was asked for.
                assert_eq!(options.console, on.contains(&Console), "{args:?}");
                assert_eq!(options.net, on.contains(&Net), "{args:?}");
                assert_eq!(options.net_switch, on.contains(&NetSwitch), "{args:?}");
                assert_eq!(
                    options.net_peer.is_some(),
                    on.contains(&NetPeer),
                    "{args:?}"
                );
                assert_eq!(options.balloon, on.contains(&Balloon), "{args:?}");
                assert_eq!(options.gpu.is_some(), on.contains(&Gpu), "{args:?}");
                assert_eq!(
                    options.framebuffer.is_some(),
                    on.contains(&Framebuffer),
                    "{args:?}"
                );
                assert_eq!(
                    options.fb_snapshot.is_some(),
                    on.contains(&Snapshot),
                    "{args:?}"
                );
                assert_eq!(
                    options.stdin_console,
                    on.contains(&StdinConsole),
                    "{args:?}"
                );
            }
            Err(message) => {
                refused += 1;
                assert!(
                    !broken.is_empty(),
                    "{args:?} was refused ({message}) but breaks no rule"
                );
                assert!(
                    broken.iter().any(|rule| message.contains(rule)),
                    "{args:?} was refused with {message:?}, which names none of {broken:?}"
                );
            }
        }
    }
    // 4 network settings (none, --net, --net-switch, --net-switch with a peer) x 3 (--console, --stdin-console)
    // x 7 (graphics, snapshot) x 2 (balloon) = 168 accepted of 512.
    assert_eq!((accepted, refused), (168, 344));
}

#[test]
fn each_refusal_rule_is_also_refused_on_its_own() {
    // The cross-product above shows each rule is enforced; these are the minimal command lines, one rule each.
    let cases: [(&[&str], &str); 12] = [
        (
            &["--net", "--net-switch"],
            "--net-switch and --net are alternatives",
        ),
        (&["--net-peer", "10.0.2.2"], "--net-peer needs --net-switch"),
        (
            &["--net-switch", "--net-dhcp", "off"],
            "--net-dhcp needs --net-peer",
        ),
        (
            &["--net-switch", "--net-peer", "10.0.2.20"],
            "", // accepted: the peer sits outside the default pool .15 to .18
        ),
        (
            &["--net-switch", "--net-peer", "10.0.2.16"],
            "is inside the DHCP pool",
        ),
        (
            &["--fb-snapshot", "f.ppm"],
            "--fb-snapshot needs --framebuffer or --gpu",
        ),
        (&["--stdin-console"], "--stdin-console needs --console"),
        (
            &["--balloon-target-pages", "10"],
            "--balloon-target-pages needs --balloon",
        ),
        (
            &["--console-of-record", "hvc0"],
            "--console-of-record hvc0 needs --console",
        ),
        (&["--timestamps"], "--timestamps needs --follow"),
        (&["--gpu", "63x64"], "--gpu"),
        (&["--framebuffer", "10x10"], "--framebuffer"),
    ];
    for (extra, reason) in cases {
        let args = command_line(&[], extra);
        let result = run_options(&args);
        if reason.is_empty() {
            assert!(result.is_ok(), "{args:?}: {result:?}");
        } else {
            let message = result.expect_err(&format!("{args:?} must be refused"));
            assert!(
                message.contains(reason),
                "{args:?}: {message:?} lacks {reason:?}"
            );
        }
    }
    // A flag given twice and a flag the parser does not know.
    for args in [
        command_line(&[Console], &["--console"]),
        command_line(&[Gpu], &["--gpu", "640x480"]),
        command_line(&[Framebuffer], &["--framebuffer", "640x480"]),
    ] {
        assert!(
            run_options(&args).unwrap_err().contains("given twice"),
            "{args:?}"
        );
    }
    assert!(
        run_options(&command_line(&[], &["--vga"]))
            .unwrap_err()
            .contains("unknown option")
    );
}

#[test]
fn the_default_run_turns_on_the_serial_port_and_nothing_else() {
    // With no optional flag: the serial port (always present, not a flag) is the guest's console; every other device is
    // off, no PCI device is declared, there is no framebuffer, no GPU, no integration channel beyond the always-on
    // heartbeat and time sync, no probe, and memory is 256 MiB on one processor for 60 s on the default command line
    // (serial console, no tty0).
    let options = run_options(&command_line(&[], &[])).unwrap();
    assert!(!options.console && !options.stdin_console);
    assert!(!options.net && !options.net_switch && options.net_peer.is_none());
    assert!(!options.balloon && options.balloon_target_pages.is_none());
    assert!(options.gpu.is_none());
    assert!(options.framebuffer.is_none() && options.fb_snapshot.is_none());
    assert!(options.fb_every_secs.is_none());
    assert!(!options.shutdown && options.shutdown_after_secs.is_none() && !options.kvp);
    assert_eq!(options.probes, []);
    assert!(!options.follow && !options.timestamps && !options.verbose);
    assert_eq!(options.console_of_record, None);
    assert_eq!(options.cmdline, cli::DEFAULT_CMDLINE);
    assert!(
        options.cmdline.contains("console=ttyS0"),
        "the serial port is the console"
    );
    assert!(!options.cmdline.contains("console=tty0"));
    assert_eq!(
        (options.cpus, options.mem_mib),
        (cli::DEFAULT_CPUS, cli::DEFAULT_MEM_MIB)
    );
    assert_eq!(options.timeout_secs, cli::DEFAULT_TIMEOUT_SECS);
    // And the configuration the monitor is built from has no PCI device at all.
    let config = cli::device_config(&options);
    assert!(!config.console && !config.net && !config.balloon);
    assert!(config.extras == PciExtras::default() && config.framebuffer.is_none());
    assert!(!config.pci_devices().any() && !config.extras.any());
}

// ---------------------------------------------------------------------------------------------------------------------
// The default run has an empty PCI bus.
// ---------------------------------------------------------------------------------------------------------------------

fn bus_read(bus: &mut PortBus, slot: u32, reg: u32) -> u32 {
    bus.write_sized(0xCF8, 4, 0x8000_0000 | slot << 11 | reg);
    bus.read(
        0xCFC,
        IoAccess {
            write: false,
            size: 4,
        },
    )
}

#[test]
fn the_default_run_has_no_pci_devices_and_the_empty_bus_shows_only_the_host_bridge() {
    let options = run_options(&command_line(&[], &[])).unwrap();
    let config = cli::device_config(&options);
    // The monitor builds a PciHost only for a PCI device, and with none it installs the empty bus (`Monitor::set_pci`).
    assert!(!config.pci_devices().any() && !config.extras.any());
    let mut bus = PortBus::new(Arc::new(SystemClock::new()));
    bus.set_empty_pci();
    assert!(bus.empty_pci().is_some());
    let found: Vec<u32> = (0..32)
        .filter(|slot| bus_read(&mut bus, *slot, 0) != 0xffff_ffff)
        .collect();
    assert_eq!(
        found,
        [u32::from(HOST_BRIDGE_SLOT)],
        "only the host bridge answers"
    );
    assert_eq!(bus_read(&mut bus, 0, 0), 0x0008_1b36);
    // A PCI host built from nothing is the same bridge and no device or report.
    let mut host =
        PciHost::with_extras(&PciDevices::default(), &PciExtras::default(), None).unwrap();
    assert_eq!(host.device_reports(), []);
    assert_eq!(scan(&mut host), [(0, 0x0008_1b36)]);
    // Without a PCI device RAM may go up to the I/O APIC page.
    assert_eq!(ram_limit(&config), LOWEST_CHIPSET_MMIO);
    assert_eq!(cli::ram_limit_mib(&options), LOWEST_CHIPSET_MMIO >> 20);
}

// ---------------------------------------------------------------------------------------------------------------------
// PCI configuration access through the real ports (mechanism #1), as a guest does it.
// ---------------------------------------------------------------------------------------------------------------------

const IN32: IoAccess = IoAccess {
    write: false,
    size: 4,
};
const OUT32: IoAccess = IoAccess {
    write: true,
    size: 4,
};
const OUT16: IoAccess = IoAccess {
    write: true,
    size: 2,
};

fn cfg_read(host: &mut PciHost, slot: u64, reg: u64) -> u32 {
    host.port_io(0xCF8, OUT32, 0x8000_0000 | slot << 11 | (reg & 0xfc));
    u32::try_from(host.port_io(0xCFC, IN32, 0) & 0xffff_ffff).unwrap()
}

fn cfg_write(host: &mut PciHost, slot: u64, reg: u64, value: u32) {
    host.port_io(0xCF8, OUT32, 0x8000_0000 | slot << 11 | (reg & 0xfc));
    host.port_io(0xCFC, OUT32, u64::from(value));
}

/// `(slot, vendor/device dword)` of every function that answers on bus 0.
fn scan(host: &mut PciHost) -> Vec<(u64, u64)> {
    (0..32u64)
        .filter_map(|slot| {
            let id = u64::from(cfg_read(host, slot, 0));
            (id != 0xffff_ffff).then_some((slot, id))
        })
        .collect()
}

/// The MSI-X capability of `slot`: (table size, table offset, table BAR, PBA offset, PBA BAR).
fn msix_capability(host: &mut PciHost, slot: u64) -> (u64, u64, u64, u64, u64) {
    let status = cfg_read(host, slot, 0x04) >> 16;
    assert_ne!(status & 0x10, 0, "slot {slot}: no capability list");
    let mut pointer = u64::from(cfg_read(host, slot, 0x34) & 0xfc);
    for _ in 0..48 {
        assert_ne!(pointer, 0, "slot {slot}: no MSI-X capability in the list");
        let head = cfg_read(host, slot, pointer);
        if head & 0xff == 0x11 {
            let control = u64::from(head >> 16);
            let table = u64::from(cfg_read(host, slot, pointer + 4));
            let pba = u64::from(cfg_read(host, slot, pointer + 8));
            return (
                (control & 0x7ff) + 1,
                table & !7,
                table & 7,
                pba & !7,
                pba & 7,
            );
        }
        pointer = u64::from((head >> 8) & 0xfc);
    }
    panic!("slot {slot}: the capability list does not end");
}

/// BAR 0's size by the standard probe (write all ones, read back), which must be a 64-bit memory BAR.
fn bar0_size(host: &mut PciHost, slot: u64) -> u64 {
    cfg_write(host, slot, 0x10, 0xffff_ffff);
    cfg_write(host, slot, 0x14, 0xffff_ffff);
    let low = u64::from(cfg_read(host, slot, 0x10));
    let high = u64::from(cfg_read(host, slot, 0x14));
    assert_eq!(low & 1, 0, "slot {slot}: BAR 0 is memory");
    assert_eq!(low >> 1 & 3, 2, "slot {slot}: BAR 0 is 64-bit");
    let mask = (high << 32 | low) & !0xf;
    (!mask).wrapping_add(1)
}

fn place_bar0(host: &mut PciHost, slot: u64, base: u64) {
    cfg_write(host, slot, 0x10, u32::try_from(base & 0xffff_ffff).unwrap());
    cfg_write(host, slot, 0x14, u32::try_from(base >> 32).unwrap());
    host.port_io(0xCF8, OUT32, 0x8000_0000 | slot << 11 | 0x04);
    host.port_io(0xCFC, OUT16, 0x2);
}

// ---------------------------------------------------------------------------------------------------------------------
// The accepted combinations, laid out.
// ---------------------------------------------------------------------------------------------------------------------

/// A minimal 64-bit-capable bzImage header: preferred address 16 MiB, init size 4 MiB.
fn kernel() -> Vec<u8> {
    let mut k = vec![0x5Au8; 0x1000];
    k[0x201] = 0x6a;
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] |= 1;
    k[0x258..0x260].copy_from_slice(&0x100_0000u64.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&0x40_0000u32.to_le_bytes());
    k
}

/// The e820 map of a boot plan: (address, size, type) of each entry, from the zero page.
fn e820(plan: &BootPlan) -> Vec<(u64, u64, u32)> {
    let zero = &plan
        .segments
        .iter()
        .find(|s| s.gpa == 0x7000)
        .expect("a zero page")
        .bytes;
    let word64 = |at: usize| u64::from_le_bytes(zero[at..at + 8].try_into().unwrap());
    let word32 = |at: usize| u32::from_le_bytes(zero[at..at + 4].try_into().unwrap());
    (0..usize::from(zero[0x1e8]))
        .map(|i| {
            let at = 0x2d0 + 20 * i;
            (word64(at), word64(at + 8), word32(at + 16))
        })
        .collect()
}

fn overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}

/// What one accepted combination was built into, for the checks that compare combinations.
struct Built {
    slots: Vec<(&'static str, u8)>,
    limit_mib: u64,
}

/// Builds the PCI host and the boot plan of `on` at its largest allowed memory and checks every invariant.
#[allow(clippy::too_many_lines)] // one combination, every invariant; splitting it would scatter the shared setup
fn build_and_check(on: &[Atom]) -> Built {
    let label = format!("{on:?}");
    let base_args = command_line(on, &[]);
    let options = run_options(&base_args).unwrap();

    // The memory check the command line makes: the largest allowed, and one more is refused naming the limit.
    let limit_mib = cli::ram_limit_mib(&options);
    let any_pci = !expected_devices(on).is_empty();
    assert_eq!(
        limit_mib,
        if any_pci {
            MEM32_BASE >> 20
        } else {
            LOWEST_CHIPSET_MMIO >> 20
        },
        "{label}: the limit is the PCI window with a PCI device, else the I/O APIC page"
    );
    let largest = command_line(on, &["--mem-mib", &limit_mib.to_string()]);
    let options = run_options(&largest).unwrap_or_else(|e| panic!("{label}: {limit_mib} MiB: {e}"));
    assert_eq!(cli::mem_bytes(&options), limit_mib << 20);
    let too_much = command_line(on, &["--mem-mib", &(limit_mib + 1).to_string()]);
    let refusal = run_options(&too_much).expect_err("one MiB past the limit is refused");
    assert!(
        refusal.contains(&format!("device windows at {limit_mib} MiB")),
        "{label}: {refusal}"
    );

    // The configuration the monitor gets, and the PCI host it builds from it.
    let config = cli::device_config(&options);
    let devices = config.pci_devices();
    let extras = config.extras;
    assert_eq!(config.net, options.net || options.net_switch, "{label}");
    assert_eq!(
        ram_limit(&config) >> 20,
        limit_mib,
        "{label}: the monitor and the command line agree"
    );
    assert_eq!(devices.any() || extras.any(), any_pci, "{label}");
    #[cfg(feature = "test-net")]
    let sim = options
        .net_switch
        .then(|| netsim::build(options.net_peer.as_ref()).expect("the switch builds"));
    #[cfg(feature = "test-net")]
    let backend = sim.as_ref().map(|s| {
        Box::new(SwitchBackend::new(s.guest_port.clone()))
            as hypervkit_monitor::pci_host::BoxedNetBackend
    });
    #[cfg(not(feature = "test-net"))]
    let backend = None;
    let mut host = PciHost::with_extras(&devices, &extras, backend)
        .unwrap_or_else(|e| panic!("{label}: the PCI host is refused: {e}"));

    // The device reports list exactly the enabled devices, in the order console, net, balloon, gpu, in consecutive slots
    // from the first device slot; every slot number is unique.
    let reports = host.device_reports();
    let expected = expected_devices(on);
    let names: Vec<&str> = reports.iter().map(|r| r.name).collect();
    assert_eq!(
        names, expected,
        "{label}: the reports list the enabled devices"
    );
    let slots: Vec<u8> = reports.iter().map(|r| r.slot).collect();
    let consecutive: Vec<u8> = (0..slots.len())
        .map(|i| FIRST_DEVICE_SLOT + u8::try_from(i).unwrap())
        .collect();
    assert_eq!(
        slots, consecutive,
        "{label}: consecutive slots from {FIRST_DEVICE_SLOT}"
    );
    assert_eq!(
        slots.iter().collect::<BTreeSet<_>>().len(),
        slots.len(),
        "{label}: unique slots"
    );
    assert!(
        !slots.contains(&HOST_BRIDGE_SLOT),
        "{label}: the bridge keeps slot 0"
    );
    // Stable: a second build gives the same slots (the backend does not move a device); the caller checks that a slot
    // depends only on the device's rank among those enabled.
    let again: Vec<_> = PciHost::with_extras(&devices, &extras, None)
        .unwrap()
        .device_reports()
        .iter()
        .map(|r| (r.name, r.slot))
        .collect();
    assert_eq!(
        again,
        reports.iter().map(|r| (r.name, r.slot)).collect::<Vec<_>>(),
        "{label}: stable slots"
    );

    // The bus answers at exactly those slots, with the virtio vendor and the device's id.
    let found = scan(&mut host);
    assert_eq!(
        found.len(),
        reports.len() + 1,
        "{label}: the bridge and the devices"
    );
    assert_eq!(found[0], (0, 0x0008_1b36), "{label}");
    for (report, (slot, id)) in reports.iter().zip(&found[1..]) {
        assert_eq!(u64::from(report.slot), *slot, "{label}");
        assert_eq!(
            *id,
            u64::from(virtio_device_id(report.name)) << 16 | 0x1af4,
            "{label}: {}",
            report.name
        );
    }

    // Per device: the BAR size, the MSI-X table and PBA inside it, and the vector count against the queue count.
    let mut memory = hypervkit_whv::GuestMemory::new(1 << 20).expect("a megabyte of host memory");
    let mut placed: Vec<(u64, u64, u64)> = Vec::new(); // (base, size, queues)
    let mut stride = 0;
    for report in &reports {
        stride = stride.max(2 * bar0_size(&mut host, u64::from(report.slot)));
    }
    for (index, report) in reports.iter().enumerate() {
        let slot = u64::from(report.slot);
        let size = bar0_size(&mut host, slot);
        assert!(
            size.is_power_of_two() && size >= 0x4000,
            "{label}: {} BAR {size:#x}",
            report.name
        );
        let (vectors, table, table_bar, pba, pba_bar) = msix_capability(&mut host, slot);
        let queues = u64::try_from(report.queue_notifies.len()).unwrap();
        assert!(
            (2..=2048).contains(&vectors),
            "{label}: {} has {vectors} vectors",
            report.name
        );
        assert_eq!(
            vectors,
            queues + 1,
            "{label}: {}: one vector per queue and one for the configuration",
            report.name
        );
        assert_eq!(
            (table_bar, pba_bar),
            (0, 0),
            "{label}: the table and PBA live in BAR 0"
        );
        let table_end = table + 16 * vectors;
        let pba_end = pba + 8 * vectors.div_ceil(64);
        assert!(
            table_end <= size && pba_end <= size,
            "{label}: {}: table and PBA inside the BAR",
            report.name
        );
        assert!(
            table_end <= pba || pba_end <= table,
            "{label}: {}: table and PBA do not overlap",
            report.name
        );
        assert_eq!((table % 8, pba % 8), (0, 0));

        // Programmed the way a guest would (spaced out, so that a read just outside must find nothing), the BAR sits in
        // the 64-bit window and decodes its whole size and not a byte more.
        let base = MEM64_BASE + u64::try_from(index).unwrap() * stride;
        place_bar0(&mut host, slot, base);
        assert!(
            base >= MEM64_BASE && base + size <= MEM64_BASE + MEM64_LEN,
            "{label}: inside the 64-bit window"
        );
        assert_eq!(
            host.mmio_read(base + 0x12, 2, &mut memory),
            Some(queues),
            "{label}: {} reports its queue count at its own base",
            report.name
        );
        assert!(
            host.mmio_read(base + size - 1, 1, &mut memory).is_some(),
            "{label}: last byte"
        );
        assert!(
            host.mmio_read(base + size, 1, &mut memory).is_none(),
            "{label}: one past the BAR"
        );
        assert!(
            host.mmio_read(base - 1, 1, &mut memory).is_none(),
            "{label}: one before the BAR"
        );
        placed.push((base, size, queues));
    }
    // No two BARs overlap, and none is in the 32-bit window.
    for (i, a) in placed.iter().enumerate() {
        for b in &placed[i + 1..] {
            assert!(!overlap((a.0, a.1), (b.0, b.1)), "{label}: BARs overlap");
        }
        assert!(!overlap((a.0, a.1), (MEM32_BASE, MEM32_LEN)), "{label}");
    }

    // The boot plan at the largest memory, with the framebuffer when there is one.
    let ram = cli::mem_bytes(&options);
    let bridge = any_pci.then(PciHost::bridge);
    let plan = boot::plan_with_framebuffer(
        &kernel(),
        &[1, 2, 3],
        &options.cmdline,
        ram,
        options.cpus,
        bridge,
        None,
        None,
        options.framebuffer,
    )
    .unwrap_or_else(|e| panic!("{label}: the boot plan at {limit_mib} MiB: {e:?}"));
    let map = e820(&plan);
    let ram_entries: Vec<_> = map.iter().filter(|e| e.2 == 1).collect();
    assert!(!ram_entries.is_empty(), "{label}");
    // Guest RAM stays below the lowest device window, and nothing in the map overlaps the PCI windows.
    let top = ram_entries.iter().map(|e| e.0 + e.1).max().unwrap();
    let lowest_window = if any_pci {
        MEM32_BASE
    } else {
        LOWEST_CHIPSET_MMIO
    };
    assert!(
        top <= lowest_window,
        "{label}: RAM ends at {top:#x}, windows start at {lowest_window:#x}"
    );
    assert!(top <= ram, "{label}");
    for entry in &map {
        let range = (entry.0, entry.1);
        assert!(
            !overlap(range, (MEM32_BASE, MEM32_LEN)) || !any_pci,
            "{label}: {entry:x?} is in the 32-bit window"
        );
        assert!(
            !overlap(range, (MEM64_BASE, MEM64_LEN)),
            "{label}: {entry:x?} is in the 64-bit window"
        );
        assert!(
            !overlap(range, (LOWEST_CHIPSET_MMIO, 0x30_0000)),
            "{label}: {entry:x?} is on the chipset pages"
        );
    }
    // The e820 entries are sorted and disjoint.
    for pair in map.windows(2) {
        assert!(
            pair[0].0 + pair[0].1 <= pair[1].0,
            "{label}: e820 not sorted and disjoint: {pair:x?}"
        );
    }
    // The framebuffer: reserved at the very top of RAM, the RAM entry ends where it starts, nothing is loaded in it, and
    // it does not reach the PCI window.
    if let Some(fb) = options.framebuffer {
        let base = ram - fb.reserved();
        assert_eq!(fb.base_in(ram), Some(base), "{label}");
        let reserved: Vec<_> = map
            .iter()
            .filter(|e| e.2 == 2 && e.0 >= 0x10_0000)
            .collect();
        assert_eq!(reserved.len(), 1, "{label}: one reserved entry above 1 MiB");
        assert_eq!(
            (reserved[0].0, reserved[0].1),
            (base, fb.reserved()),
            "{label}"
        );
        assert_eq!(top, base, "{label}: RAM ends where the framebuffer starts");
        assert!(
            base + fb.reserved() <= lowest_window,
            "{label}: the framebuffer is below the windows"
        );
        for seg in &plan.segments {
            assert!(
                seg.gpa + seg.bytes.len() as u64 <= base,
                "{label}: {:#x} reaches the framebuffer",
                seg.gpa
            );
        }
    } else {
        assert!(
            map.iter().all(|e| e.2 != 2 || e.0 < 0x10_0000),
            "{label}: no reserved entry above 1 MiB without a framebuffer"
        );
        assert_eq!(top, ram, "{label}: all of RAM is in the map");
    }
    // An ACPI bridge is declared exactly when there is a PCI device (the default run's tables are unchanged).
    let no_bridge = boot::plan_with_framebuffer(
        &kernel(),
        &[1, 2, 3],
        &options.cmdline,
        ram,
        options.cpus,
        None,
        None,
        None,
        options.framebuffer,
    )
    .unwrap();
    assert_eq!(
        no_bridge == plan,
        !any_pci,
        "{label}: the bridge changes the plan only with a PCI device"
    );

    Built {
        slots: reports.iter().map(|r| (r.name, r.slot)).collect(),
        limit_mib,
    }
}

#[test]
fn every_accepted_combination_lays_out_without_overlap_at_its_largest_memory() {
    let mut built = 0;
    let mut with_pci = 0;
    for n in 0..1u32 << ATOMS.len() {
        let on = subset(n);
        if !broken_rules(&on).is_empty() {
            continue;
        }
        let result = build_and_check(&on);
        built += 1;
        with_pci += usize::from(!result.slots.is_empty());
        // A slot depends only on the device's rank among the enabled ones: console, net, balloon, gpu.
        for (rank, (name, slot)) in result.slots.iter().enumerate() {
            assert_eq!(
                *slot,
                FIRST_DEVICE_SLOT + u8::try_from(rank).unwrap(),
                "{on:?}: {name}"
            );
            assert_eq!(*name, expected_devices(&on)[rank]);
        }
        assert!(
            [3072, 4076].contains(&result.limit_mib),
            "{on:?}: {}",
            result.limit_mib
        );
    }
    assert_eq!(built, 168);
    // The combinations with no PCI device are the ones with no console, net, balloon or GPU: nothing, the framebuffer,
    // and the framebuffer with a snapshot.
    assert_eq!(built - with_pci, 3);
}

// ---------------------------------------------------------------------------------------------------------------------
// --help names every flag.
// ---------------------------------------------------------------------------------------------------------------------

/// Every `"--flag"` string literal of the parser (the part of `cli.rs` before its unit tests): exact literals only, so
/// the flags in messages and the help text are not counted.
fn parser_flags() -> BTreeSet<String> {
    let source = include_str!("../src/cli.rs");
    let code = source.split("#[cfg(test)]").next().unwrap();
    let mut flags = BTreeSet::new();
    let mut rest = code;
    while let Some(at) = rest.find("\"--") {
        let tail = &rest[at + 1..];
        let end = tail
            .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
            .unwrap_or(tail.len());
        if tail[end..].starts_with('"') {
            flags.insert(tail[..end].to_owned());
        }
        rest = &rest[at + 3..];
    }
    flags
}

/// Every flag the parser accepts, written out. The next test proves the list is
/// complete against the parser's own source, so a flag added there without a line here fails.
const FLAGS: &[&str] = &[
    "--kernel",
    "--initrd",
    "--cmdline",
    "--cpus",
    "--mem-mib",
    "--console",
    "--follow",
    "--verbose",
    "--timestamps",
    "--stdin-console",
    "--serial-stdin",
    "--terminal-control",
    "--timeout-secs",
    "--cmdline-append",
    "--console-of-record",
    "--net",
    "--balloon",
    "--balloon-target-pages",
    "--shutdown",
    "--shutdown-after",
    "--kvp",
    "--kvp-daemon-seconds",
    "--probe",
    "--framebuffer",
    "--gpu",
    "--net-switch",
    "--net-peer",
    "--net-dhcp",
    "--unknown-msr",
    "--fb-snapshot",
    "--fb-every-secs",
    "--guest-dialect",
    "--ic-engine",
    "--ic-host-shaped",
    "--windows-disk",
    "--linux-disk",
    "--netvsc-trailing-pad",
    "--windows-frequency-msrs",
    "--windows-reference-tsc",
    "--tsc-hz",
    "--multiboot-kernel",
    "--multiboot-module",
    "--multiboot-cmdline",
    "--multiboot-smp-tables",
    "--legacy-irq",
    "--ide-disk",
    "--ide-compat",
    "--ide-write",
    "--ide-cdrom",
    "--net-mirror",
    "--net-mirror-name",
    "--net-mirror-port",
    "--net-nat",
    "--net-nat-allow-private",
    "--net-nat-dns",
    "--legacy-nic",
    "--dump-guest",
];

#[test]
fn the_flag_table_is_the_parsers_flag_set() {
    let in_parser = parser_flags();
    let mut in_table: BTreeSet<String> = FLAGS.iter().map(|f| (*f).to_owned()).collect();
    assert_eq!(in_table.len(), FLAGS.len(), "no flag twice in the table");
    // `--help` is handled by `parse` itself and is the one flag with no value that must stand alone.
    in_table.insert("--help".to_owned());
    assert_eq!(
        in_parser, in_table,
        "the parser's flags and this test's table differ"
    );
    // Each flag in the table is recognised by the parser: a bare flag is never "unknown option".
    for flag in FLAGS {
        let message = cli::parse(&["run", flag])
            .expect_err("without --kernel every run is refused")
            .0;
        assert!(!message.contains("unknown option"), "{flag}: {message}");
    }
    assert!(
        cli::parse(&["run", "--no-such-flag"])
            .unwrap_err()
            .0
            .contains("unknown option")
    );
}

#[test]
fn the_help_text_describes_every_flag_the_parser_accepts() {
    let help = cli::help_text();
    let lines: Vec<&str> = help.lines().collect();
    for flag in parser_flags() {
        if flag == "--help" {
            // Listed in USAGE rather than among the run options.
            assert!(help.contains("hypervkit --help"), "usage lacks --help");
            continue;
        }
        // Each run option has its own entry: a line that begins with the flag, indented.
        assert!(
            lines.iter().any(|l| {
                l.strip_prefix("    ")
                    .is_some_and(|t| t.starts_with(&format!("{flag} ")) || t == flag)
            }),
            "--help has no entry for {flag}"
        );
    }
    for subcommand in ["hypervkit run --kernel", "hypervkit info"] {
        assert!(help.contains(subcommand), "usage lacks {subcommand}");
    }
}
