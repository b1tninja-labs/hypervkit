//! What [`Monitor::handle_exit`] costs for each kind of exit the refactor reroutes (step 19 of
//! `docs/refactor-plan-2026-12-23.md`), against a [`Hypervisor`] that only records. No partition is made.
//!
//! `cargo test` runs one short pass that checks every case still reaches the path it names. The measurement runs when
//! `HYPERVKIT_EXIT_COST` is set, in a release build; `scripts\measure-exit-cost.ps1` does that several times over.

use super::{EXIT_APIC_EOI, Hypervisor, Mem, Monitor, Step, VmConfig, WindowsDisk};
use crate::chipset_host::{ChipsetHost, HPET_BASE, IOAPIC_BASE, IdeBackend};
use crate::clock::ManualClock;
use crate::legacy_pci::{E1000_MEM_BASE, LegacyNicKind, LegacyPci, NE2K_IO_BASE};
use crate::pci_host::{MEM64_BASE, PciDevices, PciHost};
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Open};
use hypervkit_vmbus_protocol::ring::{Ring, split_gpadl};
use hypervkit_whv::{
    EXIT_HYPERCALL, EXIT_INTERRUPT_WINDOW, EXIT_IO_PORT, EXIT_MEMORY_ACCESS, ExitContext,
    GuestMemory, HResult, InterruptControl, RegisterValue, Run,
};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const RAM: usize = 1 << 20;
/// The guest page the HvPostMessage inputs are written to.
const INPUT_GPA: u64 = 0x1000;

/// Counts what the monitor asks of it. The register file reads back as zero.
#[derive(Default)]
struct Recorder {
    writes: AtomicU64,
    posts: AtomicU64,
    signals: AtomicU64,
    interrupts: AtomicU64,
}

impl Hypervisor for Recorder {
    fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
        Err(HResult(-1))
    }
    fn cancel(&self, _vp: u32) {}
    fn set_registers(&self, _vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        black_box(registers);
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn post_synic_message(&self, _vp: u32, _sint: u32, message: &[u8]) -> Result<(), HResult> {
        black_box(message);
        self.posts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn signal_synic_event(&self, _vp: u32, _sint: u8, _flag: u16) -> Result<bool, HResult> {
        self.signals.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }
    fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Ok(names.iter().map(|_| RegisterValue::from_u64(0)).collect())
    }
    fn request_interrupt(&self, _control: InterruptControl) -> Result<(), HResult> {
        self.interrupts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// A ring packet the guest writes before each signal, and the ring it reads the answer from.
struct Traffic {
    send: Ring,
    receive: Ring,
    payload: Vec<u8>,
}

/// One kind of exit: a monitor set up for it, and the exit itself.
struct Case {
    name: &'static str,
    monitor: Monitor,
    hv: Recorder,
    exit: ExitContext,
    traffic: Option<Traffic>,
    /// What each exit must ask of the hypervisor: (register writes, posts, signals).
    expect: (u64, u64, u64),
}

impl Case {
    fn new(name: &'static str, monitor: Monitor, exit: ExitContext) -> Self {
        Self {
            name,
            monitor,
            hv: Recorder::default(),
            exit,
            traffic: None,
            expect: (1, 0, 0),
        }
    }

    fn expecting(mut self, writes: u64, posts: u64, signals: u64) -> Self {
        self.expect = (writes, posts, signals);
        self
    }

    fn handle(&mut self) {
        let step = self.monitor.handle_exit(&self.hv, 0, black_box(&self.exit));
        assert!(step == Step::Continue, "{}: {step:?}", self.name);
    }

    /// The time `count` exits took. A case with ring traffic times each exit alone, so that what the guest does between
    /// two of them is left out; the others time the whole batch.
    fn run(&mut self, count: u64) -> Duration {
        if self.traffic.is_none() {
            let start = Instant::now();
            for _ in 0..count {
                self.handle();
            }
            return start.elapsed();
        }
        let mut total = Duration::ZERO;
        for n in 0..count {
            if let Some(t) = &self.traffic {
                let mut memory = Mem(&mut self.monitor.memory);
                assert!(t.send.write_packet(&mut memory, 6, n + 1, 1, &t.payload));
            }
            let start = Instant::now();
            self.handle();
            total += start.elapsed();
            if let Some(t) = &self.traffic {
                black_box(t.receive.read(&mut Mem(&mut self.monitor.memory)));
            }
        }
        total
    }

    /// Runs `count` exits and checks that each asked the hypervisor for what the case says.
    fn check(&mut self, count: u64) {
        let seen =
            |hv: &Recorder| [&hv.writes, &hv.posts, &hv.signals].map(|c| c.load(Ordering::Relaxed));
        let before = seen(&self.hv);
        self.run(count);
        let after = seen(&self.hv);
        let got: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        let (writes, posts, signals) = self.expect;
        assert_eq!(
            got,
            [writes * count, posts * count, signals * count],
            "{}: (register writes, posts, signals)",
            self.name
        );
    }
}

// ---- exits ---------------------------------------------------------------------------------------------------------

/// An exit of `reason` with a three-byte instruction.
fn bare(reason: u32) -> ExitContext {
    let mut words = [0u64; 28];
    words[0] = u64::from(reason);
    words[1] = 3 << 16;
    words[4] = 0x100;
    let mut bytes = [0u8; 224];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    ExitContext::from_bytes(&bytes)
}

/// A port access of `size` bytes.
fn port(port: u16, size: u64, write: bool) -> ExitContext {
    let mut e = bare(EXIT_IO_PORT);
    e.union_words[2] = (u64::from(write) | size << 1) << 32;
    e.port = port;
    e
}

/// An `outsd` (no `rep`) from `Ds:rsi` to `port`, in 32-bit protected mode with paging off.
fn outsd(port: u16, rsi: u64) -> ExitContext {
    let mut b = [0u8; 96];
    b[0] = 1;
    b[4] = 0x6f;
    let info: u32 = 1 | 4 << 1 | 1 << 4;
    b[20..24].copy_from_slice(&info.to_le_bytes());
    b[24..26].copy_from_slice(&port.to_le_bytes());
    b[48..56].copy_from_slice(&rsi.to_le_bytes());
    b[72..76].copy_from_slice(&u32::MAX.to_le_bytes());
    b[78..80].copy_from_slice(&0xc093u16.to_le_bytes());
    b[88..92].copy_from_slice(&u32::MAX.to_le_bytes());
    b[94..96].copy_from_slice(&0xc093u16.to_le_bytes());
    let mut bytes = [0u8; 224];
    bytes[0..4].copy_from_slice(&EXIT_IO_PORT.to_le_bytes());
    bytes[8..10].copy_from_slice(&4u16.to_le_bytes());
    bytes[10] = 2;
    bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[28..30].copy_from_slice(&0x10u16.to_le_bytes());
    bytes[30..32].copy_from_slice(&0xc09bu16.to_le_bytes());
    bytes[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    bytes[48..48 + 96].copy_from_slice(&b);
    ExitContext::from_bytes(&bytes)
}

/// A 64-bit memory access at `gpa` by the instruction `code`.
fn mmio(gpa: u64, code: &[u8], write: bool) -> ExitContext {
    let mut raw = [0u8; 224];
    let mut put = |at: usize, value: u64, len: usize| {
        raw[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
    };
    put(0, u64::from(EXIT_MEMORY_ACCESS), 4);
    put(8, 0x14, 2);
    put(24, 0xffff_ffff | (8 << 32) | (1 << 13 << 48), 8);
    put(32, 0x7fff_0000_1000, 8);
    put(48, code.len() as u64, 1);
    put(68, u64::from(write), 4);
    put(72, gpa, 8);
    raw[52..52 + code.len()].copy_from_slice(code);
    ExitContext::from_bytes(&raw)
}

/// `mov eax, [rax]`.
fn load(gpa: u64) -> ExitContext {
    mmio(gpa, &[0x8b, 0x00], false)
}

/// `mov [rax], ecx`.
fn store(gpa: u64) -> ExitContext {
    mmio(gpa, &[0x89, 0x08], true)
}

/// HvPostMessage (slow form) of what [`input_page`] put at [`INPUT_GPA`].
fn post() -> ExitContext {
    let mut e = bare(EXIT_HYPERCALL);
    e.union_words[2] = 0x5c;
    e.union_words[3] = INPUT_GPA;
    e.instruction_length = 3;
    e
}

/// HvSignalEvent, fast form.
fn signal() -> ExitContext {
    let mut e = bare(EXIT_HYPERCALL);
    e.union_words[2] = 0x5d | 1 << 16;
    e.union_words[3] = 1;
    e.instruction_length = 3;
    e
}

// ---- monitors ------------------------------------------------------------------------------------------------------

fn monitor() -> Monitor {
    let memory = GuestMemory::new(RAM).expect("guest memory");
    Monitor::new(memory, Arc::new(ManualClock::new()), 1)
}

fn with_chipset() -> Monitor {
    let mut m = monitor();
    m.chipset = Some(ChipsetHost::new(
        Arc::new(ManualClock::new()),
        1_800_000_000,
    ));
    m
}

fn with_empty_pci() -> Monitor {
    let mut m = monitor();
    m.set_pci(None);
    m
}

/// The chipset with the legacy devices: the PIC pair, the PIT, COM1 and an IDE disk.
fn with_legacy_chipset() -> Monitor {
    let mut m = monitor();
    let disk = hypervkit_blk::ReadOnlyMemBackend::from_bytes(vec![0; 1 << 16]);
    m.chipset = Some(
        ChipsetHost::new(Arc::new(ManualClock::new()), 1_800_000_000)
            .with_legacy(Some(IdeBackend::new(disk)), &[]),
    );
    m
}

/// A virtio balloon at slot 3, its memory BAR at `MEM64_BASE`, its first queue enabled and the driver ready.
fn with_virtio() -> Monitor {
    let mut m = monitor();
    let mut host = PciHost::with_devices(&PciDevices {
        balloon: true,
        ..PciDevices::default()
    })
    .expect("a balloon");
    let mut config = |reg: u64, value: u32| {
        let io = crate::bus::IoAccess {
            write: true,
            size: 4,
        };
        host.port_io(0xCF8, io, 0x8000_0000 | 3 << 11 | reg);
        host.port_io(0xCFC, io, u64::from(value));
    };
    config(0x10, 0);
    config(0x14, u32::try_from(MEM64_BASE >> 32).expect("32 bits"));
    config(0x04, 0x2);
    let mut w = |offset: u64, size: usize, value: u64| {
        assert!(host.mmio_write(MEM64_BASE + offset, size, value, &mut m.memory));
    };
    for status in [0, 1, 3] {
        w(0x14, 1, status);
    }
    w(0x08, 4, 1);
    w(0x0c, 4, 1);
    w(0x14, 1, 0xb);
    w(0x16, 2, 0);
    w(0x20, 8, 0x2000);
    w(0x28, 8, 0x3000);
    w(0x30, 8, 0x4000);
    w(0x1c, 2, 1);
    w(0x14, 1, 0xf);
    m.set_pci(Some(host));
    m
}

fn with_legacy_nic(kind: LegacyNicKind) -> Monitor {
    let mut m = with_chipset();
    let card = LegacyPci::new(kind, crate::legacy_pci::CARD_MAC).expect("a card");
    m.bus.set_legacy_pci(card);
    m
}

/// The HvPostMessage input for `payload`.
fn input_page(m: &mut Monitor, payload: &[u8]) {
    let mut input = Vec::new();
    input.extend_from_slice(&4u32.to_le_bytes());
    input.extend_from_slice(&[0; 4]);
    input.extend_from_slice(&1u32.to_le_bytes());
    input.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("a short payload")
            .to_le_bytes(),
    );
    input.extend_from_slice(payload);
    let at = usize::try_from(INPUT_GPA).expect("a low address");
    assert!(m.memory.write(at, &input));
}

fn guest_posts(m: &mut Monitor, payload: &[u8]) {
    input_page(m, payload);
    let step = m.handle_exit(&Recorder::default(), 0, &post());
    assert!(step == Step::Continue, "{step:?}");
}

/// The order `windows_disk`, `windows_netvsc` and `windows_display` offer their channels in.
const STORAGE: usize = 0;
const NET: usize = 1;
const VIDEO: usize = 2;

/// A Windows-dialect monitor offering storage, network and display, all five channels opened by the guest, and the
/// rings of each.
fn with_vmbus() -> (Monitor, Vec<(Ring, Ring)>) {
    let mut m = monitor();
    m.configure_services(&VmConfig {
        dialect: super::GuestDialect::Windows,
        windows_disk: Some(WindowsDisk::from_image(vec![0; 1 << 16]).expect("a disk")),
        windows_netvsc: true,
        windows_display: true,
        ..VmConfig::default()
    });
    guest_posts(
        &mut m,
        &InitiateContact {
            version: 5 << 16 | 3,
            ..InitiateContact::default()
        }
        .to_message(),
    );
    guest_posts(&mut m, &message::request_offers());
    let mut rings = Vec::new();
    for (at, id) in m.probes.clone().into_iter().enumerate() {
        let at = u32::try_from(at).expect("five channels");
        let gpadl = 0xf1 + at;
        let first = 0x40 + 8 * u64::from(at);
        let pfns: Vec<u64> = (first..first + 8).collect();
        for payload in message::gpadl_messages(id.0, gpadl, &pfns).expect("a short list") {
            guest_posts(&mut m, &payload);
        }
        guest_posts(
            &mut m,
            &Open {
                relid: id.0,
                open_id: 0x66,
                ring_gpadl: gpadl,
                target_vcpu: 0,
                downstream_offset: 4,
                user_data: Vec::new(),
            }
            .to_message(),
        );
        rings.push(split_gpadl(&pfns, 4).expect("two rings"));
    }
    assert_eq!(rings.len(), 5, "storage, network, video, pointer, keys");
    (m, rings)
}

fn traffic_case(name: &'static str, device: usize, payload: Vec<u8>) -> Case {
    let (m, mut rings) = with_vmbus();
    let (send, receive) = rings.swap_remove(device);
    let mut case = Case::new(name, m, signal()).expecting(1, 0, 1);
    case.traffic = Some(Traffic {
        send,
        receive,
        payload,
    });
    case
}

fn words(len: usize, set: &[u32]) -> Vec<u8> {
    let mut p: Vec<u8> = set.iter().flat_map(|w| w.to_le_bytes()).collect();
    p.resize(len, 0);
    p
}

fn port_cases() -> Vec<Case> {
    let mut string = with_empty_pci();
    assert!(string.memory.write(0x2000, &0x8000_0000u32.to_le_bytes()));
    vec![
        // Port I/O.
        Case::new("port: unclaimed out 0x80", monitor(), port(0x80, 1, true)),
        Case::new("port: COM1 status in", monitor(), port(0x3fd, 1, false)),
        Case::new(
            "port: COM1 status in (chipset)",
            with_chipset(),
            port(0x3fd, 1, false),
        ),
        Case::new(
            "port: chipset RTC index out",
            with_chipset(),
            port(0x70, 1, true),
        ),
        Case::new(
            "port: PCI config (empty bus)",
            with_empty_pci(),
            port(0xcf8, 4, true),
        ),
        Case::new(
            "port: PCI config (virtio host)",
            with_virtio(),
            port(0xcf8, 4, true),
        ),
        Case::new("port: outsd to PCI config", string, outsd(0xcf8, 0x2000)),
        Case::new(
            "port: legacy NIC NE2000",
            with_legacy_nic(LegacyNicKind::Ne2000),
            port(NE2K_IO_BASE, 1, false),
        ),
        Case::new(
            "port: PIC mask in (legacy chipset)",
            with_legacy_chipset(),
            port(0x21, 1, false),
        ),
        Case::new(
            "port: PIT counter in (legacy chipset)",
            with_legacy_chipset(),
            port(0x40, 1, false),
        ),
        Case::new(
            "port: IDE status in (legacy chipset)",
            with_legacy_chipset(),
            port(0x1f7, 1, false),
        ),
    ]
}

fn device_cases() -> Vec<Case> {
    let mut eoi = bare(EXIT_APIC_EOI);
    eoi.union_words[0] = 0x60;
    vec![
        // Memory-mapped I/O.
        Case::new(
            "mmio: I/O APIC load",
            with_chipset(),
            load(IOAPIC_BASE + 0x10),
        ),
        Case::new("mmio: I/O APIC store", with_chipset(), store(IOAPIC_BASE)),
        Case::new("mmio: HPET load", with_chipset(), load(HPET_BASE + 0xf0)),
        Case::new("mmio: virtio common load", with_virtio(), load(MEM64_BASE)),
        Case::new(
            "mmio: virtio common store",
            with_virtio(),
            store(MEM64_BASE),
        ),
        Case::new(
            "mmio: virtio empty notify",
            with_virtio(),
            mmio(MEM64_BASE + 0x3000, &[0x66, 0x89, 0x08], true),
        ),
        Case::new(
            "mmio: legacy NIC e1000 load",
            with_legacy_nic(LegacyNicKind::E1000),
            load(E1000_MEM_BASE + 8),
        ),
        Case::new(
            "mmio: legacy NIC e1000 store",
            with_legacy_nic(LegacyNicKind::E1000),
            store(E1000_MEM_BASE + 0xd8),
        ),
        // Interrupt controller.
        Case::new("apic: EOI", with_chipset(), eoi).expecting(0, 0, 0),
        Case::new(
            "apic: interrupt window",
            with_chipset(),
            bare(EXIT_INTERRUPT_WINDOW),
        )
        .expecting(0, 0, 0),
    ]
}

fn vmbus_cases() -> Vec<Case> {
    let mut offers = with_vmbus().0;
    input_page(&mut offers, &message::request_offers());
    let mut ignored = with_vmbus().0;
    input_page(&mut ignored, &words(16, &[0x7fff]));
    vec![
        // VMBus.
        Case::new("vmbus: post ignored message", ignored, post()),
        Case::new("vmbus: post REQUEST_OFFERS", offers, post()).expecting(1, 10, 0),
        Case::new("vmbus: signal with no channel", monitor(), signal()),
        Case::new(
            "vmbus: signal with 5 idle channels",
            with_vmbus().0,
            signal(),
        ),
        traffic_case(
            "vmbus: signal with storage packet",
            STORAGE,
            words(48, &[7]),
        ),
        traffic_case(
            "vmbus: signal with network packet",
            NET,
            words(40, &[1, 0x6_0001, 0x6_0001]),
        ),
        traffic_case(
            "vmbus: signal with display packet",
            VIDEO,
            words(16, &[1, 12, 0x5_0003]),
        ),
    ]
}

fn cases() -> Vec<Case> {
    [port_cases(), device_cases(), vmbus_cases()]
        .into_iter()
        .flatten()
        .collect()
}

// ---- the measurement -----------------------------------------------------------------------------------------------

/// Exits run before anything is timed, so that the capped logs and records are full and their cost has settled.
const WARM_UP: u64 = 10_000;
/// How long one sample of one case should take.
const SAMPLE: Duration = Duration::from_millis(4);
/// Samples of each case. The cases take turns, so a slow spell of the host falls on all of them.
const ROUNDS: usize = 31;

fn measure() {
    assert!(
        black_box(!cfg!(debug_assertions)),
        "measure a release build: cargo test --release"
    );
    let mut cases = cases();
    let batches: Vec<u64> = cases
        .iter_mut()
        .map(|case| {
            case.check(WARM_UP);
            let took = case.run(1_000).as_nanos().max(1);
            u64::try_from(SAMPLE.as_nanos() * 1_000 / took)
                .unwrap_or(1_000)
                .clamp(100, 200_000)
        })
        .collect();
    let mut samples = vec![Vec::with_capacity(ROUNDS); cases.len()];
    for _ in 0..ROUNDS {
        for ((case, &batch), out) in cases.iter_mut().zip(&batches).zip(&mut samples) {
            let exits = u32::try_from(batch).expect("clamped");
            out.push(case.run(batch).as_secs_f64() * 1e9 / f64::from(exits));
        }
    }
    println!("EXITCOST,case,median,p10,p90,min,max,batch,rounds");
    for ((case, batch), mut s) in cases.iter().zip(batches).zip(samples) {
        s.sort_by(f64::total_cmp);
        let at = |percent: usize| s[(s.len() - 1) * percent / 100];
        println!(
            "EXITCOST,{},{:.1},{:.1},{:.1},{:.1},{:.1},{batch},{ROUNDS}",
            case.name,
            at(50),
            at(10),
            at(90),
            at(0),
            at(100),
        );
    }
}

#[test]
fn every_exit_cost_case_reaches_its_path() {
    // Two dozen monitors built in one function: more than a test thread's stack in a debug build.
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(run)
        .expect("a thread")
        .join()
        .expect("the cases");
}

fn run() {
    if std::env::var_os("HYPERVKIT_EXIT_COST").is_some() {
        measure();
        return;
    }
    for mut case in cases() {
        case.check(3);
    }
}
