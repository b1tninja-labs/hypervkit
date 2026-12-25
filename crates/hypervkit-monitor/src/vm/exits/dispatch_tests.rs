//! [`Monitor::handle_exit`] end to end: what it does around the arm that answers an exit (the exit-path post, the pumps, the
//! power-off test, the three deliveries after every exit) and the PCI counters and range checks it relies on. Driven with
//! fake exit contexts and a recording [`Hypervisor`]; no partition is created. Each test names the survivors of
//! `docs/mutation-audit-round4-2026-12-20.md` (rows 1 to 12) that it pins.

use super::super::{Ending, Hypervisor, Monitor, NetPump, Step};
use crate::bus::IoAccess;
use crate::chipset_host::{ChipsetHost, HPET_BASE, IOAPIC_BASE};
use crate::clock::ManualClock;
use crate::devices::Pm1a;
use crate::pci_host::{MEM64_BASE, PciDevices, PciHost};
use hypervkit_vmbus_protocol::{HvMessage, message};
use hypervkit_whv::{
    EXIT_HALT, EXIT_IO_PORT, EXIT_MEMORY_ACCESS, ExitContext, GuestMemory, HResult,
    InterruptControl, RegisterValue, Run,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RAM: usize = 1 << 20;
const ATTR_LONG: u64 = 1 << 13;
/// Where the balloon's MSI-X vector 0 points: the local APIC window, destination 3, vector `MSI_VECTOR`.
const MSI_ADDRESS: u64 = 0xFEE0_0000 | 3 << 12;
const MSI_VECTOR: u32 = 0x55;
/// The I/O APIC pin and vector the HPET test programs.
const HPET_VECTOR: u32 = 0x41;

/// A hypervisor that records what the monitor asks of it. The register file reads back as zero.
struct Rig {
    posts: Mutex<Vec<(u32, u32, Vec<u8>)>>,
    interrupts: Mutex<Vec<InterruptControl>>,
    /// Every `request_interrupt` fails with this when set.
    refuse_interrupts: bool,
    /// Every `set_registers` call.
    writes: Mutex<Vec<Vec<(u32, u64)>>>,
}

impl Rig {
    fn new() -> Self {
        Self {
            posts: Mutex::new(Vec::new()),
            interrupts: Mutex::new(Vec::new()),
            refuse_interrupts: false,
            writes: Mutex::new(Vec::new()),
        }
    }

    fn refusing() -> Self {
        Self {
            refuse_interrupts: true,
            ..Self::new()
        }
    }

    fn post_count(&self) -> usize {
        self.posts.lock().unwrap().len()
    }

    fn interrupt_vectors(&self) -> Vec<u32> {
        self.interrupts
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.vector)
            .collect()
    }
}

impl Hypervisor for Rig {
    fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
        Err(HResult(-1))
    }
    fn cancel(&self, _vp: u32) {}
    fn set_registers(&self, _vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        self.writes
            .lock()
            .unwrap()
            .push(registers.iter().map(|r| (r.0, r.1.as_u64())).collect());
        Ok(())
    }
    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        self.posts
            .lock()
            .unwrap()
            .push((vp, sint, message.to_vec()));
        Ok(())
    }
    fn signal_synic_event(&self, _vp: u32, _sint: u8, _flag: u16) -> Result<bool, HResult> {
        Ok(true)
    }
    fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Ok(names.iter().map(|_| RegisterValue::from_u64(0)).collect())
    }
    fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        if self.refuse_interrupts {
            return Err(HResult(-9));
        }
        self.interrupts.lock().unwrap().push(control);
        Ok(())
    }
}

fn monitor(cpus: u32) -> (Monitor, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    let memory = GuestMemory::new(RAM).expect("guest memory");
    (Monitor::new(memory, clock.clone(), cpus), clock)
}

fn chipset_monitor(cpus: u32) -> (Monitor, Arc<ManualClock>) {
    let (mut m, clock) = monitor(cpus);
    m.chipset = Some(Box::new(ChipsetHost::new(clock.clone(), 1_800_000_000)));
    (m, clock)
}

/// A bare exit of `reason` at `rip`, one instruction byte long.
fn bare(reason: u32, rip: u64) -> ExitContext {
    let mut words = [0u64; 28];
    words[0] = u64::from(reason);
    words[1] = 1 << 16;
    words[4] = rip;
    let mut bytes = [0u8; 224];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    ExitContext::from_bytes(&bytes)
}

/// `out dx, al`-shaped port write of `size` bytes (1, 2 or 4) of `value` to `port`.
fn out_port(port: u16, size: u64, value: u64) -> ExitContext {
    let mut e = bare(EXIT_IO_PORT, 0x100);
    e.union_words[2] = (1 | size << 1) << 32;
    e.port = port;
    e.union_words[4] = value;
    e
}

/// A 64-bit `mov eax, [rax]` (a load) from guest-physical `gpa`: a memory-access exit.
fn mmio_load(gpa: u64) -> ExitContext {
    let bytes = [0x8b, 0x00];
    let mut raw = [0u8; 224];
    let mut put = |at: usize, value: u64, len: usize| {
        raw[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
    };
    put(0, u64::from(EXIT_MEMORY_ACCESS), 4);
    put(8, 0x14, 2); // ExecutionState: protected mode, long mode active
    put(24, 0xffff_ffff | (8 << 32) | (ATTR_LONG << 48), 8); // Cs: limit, selector, attributes
    put(32, 0x7fff_0000_1000, 8); // Rip
    put(48, 2, 1); // InstructionByteCount
    put(68, 0, 4); // AccessInfo: a read
    put(72, gpa, 8);
    raw[52..54].copy_from_slice(&bytes);
    ExitContext::from_bytes(&raw)
}

/// An `outsd` (no `rep`) from `Ds:rsi` to `port`, in 32-bit protected mode with paging off: a string port exit.
fn outsd(port: u16, rsi: u64) -> ExitContext {
    let mut b = [0u8; 96];
    b[0] = 1;
    b[4] = 0x6f; // outsd
    let info: u32 = 1 | 4 << 1 | 1 << 4; // write, width 4, string
    b[20..24].copy_from_slice(&info.to_le_bytes());
    b[24..26].copy_from_slice(&port.to_le_bytes());
    b[48..56].copy_from_slice(&rsi.to_le_bytes());
    b[72..76].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    b[78..80].copy_from_slice(&0xc093u16.to_le_bytes());
    b[88..92].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    b[94..96].copy_from_slice(&0xc093u16.to_le_bytes());
    let mut bytes = [0u8; 224];
    bytes[0..4].copy_from_slice(&EXIT_IO_PORT.to_le_bytes());
    bytes[8..10].copy_from_slice(&4u16.to_le_bytes());
    bytes[10] = 2; // instruction length
    bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[28..30].copy_from_slice(&0x10u16.to_le_bytes());
    bytes[30..32].copy_from_slice(&0xc09bu16.to_le_bytes());
    bytes[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    bytes[48..48 + 96].copy_from_slice(&b);
    ExitContext::from_bytes(&bytes)
}

fn unhandled(step: &Step) -> &str {
    match step {
        Step::End(Ending::Unhandled(text)) => text,
        other => panic!("expected the run to end Unhandled, got {other:?}"),
    }
}

fn channel_message(kind: u32) -> Vec<u8> {
    HvMessage::channel(message::channel_message(kind, &[0; 8]))
        .unwrap()
        .to_bytes()
        .to_vec()
}

// ---- PCI rigs ----------------------------------------------------------------------------------------------------

fn cfg_access(host: &mut PciHost, slot: u64, reg: u64, write: bool, value: u32) -> u32 {
    let io = |write| IoAccess { write, size: 4 };
    host.port_io(0xCF8, io(true), 0x8000_0000 | slot << 11 | (reg & 0xfc));
    let out = host.port_io(0xCFC, io(write), u64::from(value));
    u32::try_from(out & 0xffff_ffff).unwrap()
}

/// Puts the device at `slot` at `MEM64_BASE` and turns its memory decode on.
fn place(host: &mut PciHost, slot: u64) {
    cfg_access(host, slot, 0x10, true, 0);
    cfg_access(
        host,
        slot,
        0x14,
        true,
        u32::try_from(MEM64_BASE >> 32).unwrap(),
    );
    cfg_access(host, slot, 0x04, true, 0x2);
}

/// The driver's bring-up of the device in `MEM64_BASE`: VERSION_1 only, the first `queues` queues enabled at the given
/// (desc, avail, used) addresses, DRIVER_OK.
fn bring_up(host: &mut PciHost, mem: &mut GuestMemory, rings: &[(u64, u64, u64)]) {
    let mut w = |offset: u64, size: usize, value: u64| {
        assert!(host.mmio_write(MEM64_BASE + offset, size, value, mem));
    };
    w(0x14, 1, 0);
    w(0x14, 1, 1);
    w(0x14, 1, 3);
    w(0x08, 4, 0);
    w(0x0c, 4, 0);
    w(0x08, 4, 1);
    w(0x0c, 4, 1);
    w(0x14, 1, 0xb);
    for (q, (desc, avail, used)) in rings.iter().enumerate() {
        w(0x16, 2, q as u64);
        w(0x20, 8, *desc);
        w(0x28, 8, *avail);
        w(0x30, 8, *used);
        w(0x1c, 2, 1);
    }
    w(0x14, 1, 0xf);
}

/// A balloon at slot 3 whose configuration-change interrupt is mapped to MSI-X vector 0 (`MSI_ADDRESS`, `MSI_VECTOR`),
/// unmasked and enabled, with the driver at DRIVER_OK. Each [`PciHost::set_balloon_target`] with a new value then raises
/// one message at the next [`Monitor::deliver_msi`].
fn balloon_with_msi(mem: &mut GuestMemory) -> PciHost {
    let mut host = PciHost::with_devices(&PciDevices {
        balloon: true,
        ..PciDevices::default()
    })
    .unwrap();
    place(&mut host, 3);
    // The MSI-X capability: walk the list, set Enable (bit 15 of message control).
    let mut pointer = u64::from(cfg_access(&mut host, 3, 0x34, false, 0) & 0xfc);
    let mut found = false;
    for _ in 0..48 {
        let head = cfg_access(&mut host, 3, pointer, false, 0);
        if head & 0xff == 0x11 {
            cfg_access(&mut host, 3, pointer, true, head | 1 << 31);
            found = true;
            break;
        }
        pointer = u64::from((head >> 8) & 0xfc);
    }
    assert!(found, "the balloon has an MSI-X capability");
    bring_up(&mut host, mem, &[]);
    let table = MEM64_BASE + 0x4000;
    assert!(host.mmio_write(table, 4, MSI_ADDRESS & 0xffff_ffff, mem));
    assert!(host.mmio_write(table + 4, 4, MSI_ADDRESS >> 32, mem));
    assert!(host.mmio_write(table + 8, 4, u64::from(MSI_VECTOR), mem));
    assert!(host.mmio_write(table + 12, 4, 0, mem));
    assert!(
        host.mmio_write(MEM64_BASE + 0x10, 2, 0, mem),
        "config vector 0"
    );
    host
}

/// The next balloon target: always a different one, so each call raises a configuration change.
fn raise_msi(m: &mut Monitor, target: u32) {
    assert!(m.pci.as_mut().unwrap().set_balloon_target(target));
}

fn msi_notes(m: &Monitor) -> Vec<String> {
    m.pci
        .as_ref()
        .unwrap()
        .log()
        .iter()
        .filter(|line| line.starts_with("msi "))
        .cloned()
        .collect()
}

fn monitor_with_balloon_msi() -> (Monitor, Arc<ManualClock>) {
    let (mut m, clock) = monitor(1);
    let host = balloon_with_msi(&mut m.memory);
    m.set_pci(Some(host));
    (m, clock)
}

// ---- rows 1 to 4: the exit path ----------------------------------------------------------------------------------

/// Row 1.
#[test]
fn handle_exit_posts_one_queued_message_before_answering() {
    let (mut m, _) = monitor(1);
    let hv = Rig::new();
    assert_eq!(
        m.handle_exit(&hv, 0, &bare(EXIT_HALT, 0x10)),
        Step::End(Ending::Halt { rip: 0x10 })
    );
    assert_eq!(hv.post_count(), 0, "an empty outbox posts nothing");
    m.outboxes[0].push_back(channel_message(20));
    m.outboxes[0].push_back(channel_message(21));
    // Two messages are queued; the exit path posts the front one only, and it does so even when the exit ends the run.
    assert_eq!(
        m.handle_exit(&hv, 0, &bare(EXIT_HALT, 0x10)),
        Step::End(Ending::Halt { rip: 0x10 })
    );
    assert_eq!(hv.post_count(), 1);
    assert_eq!(hv.posts.lock().unwrap()[0].0, 0);
    assert_eq!(m.outboxes[0].len(), 1, "the second waits for the next exit");
    // An exit that is answered posts too, before its own answer.
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    assert_eq!(hv.post_count(), 2);
    assert!(m.outboxes[0].is_empty());
}

/// A monitor with a chipset, a balloon (index 0) and a console holding two bytes of host input and one receive buffer at
/// guest-physical `RX_BUFFER`.
const RX_BUFFER: u64 = 0x8000;

fn monitor_with_net_pump_and_console_input() -> (Monitor, Arc<Mutex<Vec<u64>>>) {
    let (mut m, _) = chipset_monitor(1);
    let mut host = PciHost::with_devices(&PciDevices {
        console: true,
        console_input: b"hi".to_vec(),
        ..PciDevices::default()
    })
    .unwrap();
    place(&mut host, 3);
    // Queue 0 (receive): one device-writable descriptor of 64 bytes, available.
    let (desc, avail, used) = (0x1000u64, 0x3000u64, 0x4000u64);
    let mut d = Vec::new();
    d.extend_from_slice(&RX_BUFFER.to_le_bytes());
    d.extend_from_slice(&64u32.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    assert!(m.memory.write(usize::try_from(desc).unwrap(), &d));
    assert!(
        m.memory
            .write(usize::try_from(avail + 2).unwrap(), &1u16.to_le_bytes())
    );
    bring_up(
        &mut host,
        &mut m.memory,
        &[(desc, avail, used), (0x10000, 0x12000, 0x13000)],
    );
    assert_eq!(host.pending_input(), 2, "the host input is still held");
    m.set_pci(Some(host));
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let seen = ticks.clone();
    m.net_pump = Some(NetPump::new(move |ms| seen.lock().unwrap().push(ms)));
    (m, ticks)
}

/// Rows 2 and 3: the guard around the pumps and each pump on its own.
#[test]
fn a_memory_access_exit_moves_net_frames_and_console_input_and_a_port_exit_does_not() {
    let hv = Rig::new();
    let (mut m, ticks) = monitor_with_net_pump_and_console_input();
    // An I/O-port exit touches neither pump.
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    assert_eq!(
        m.net_pump_calls, 0,
        "a port exit does not call the net pump"
    );
    assert!(ticks.lock().unwrap().is_empty());
    assert_eq!(
        m.pci.as_ref().unwrap().pending_input(),
        2,
        "nor serve the console"
    );
    assert_eq!(
        m.memory
            .read(usize::try_from(RX_BUFFER).unwrap(), 2)
            .unwrap(),
        [0, 0]
    );
    // A memory-access exit (here a read of the I/O APIC, answered by the chipset) calls both.
    let read = mmio_load(IOAPIC_BASE + 0x10);
    assert_eq!(m.handle_exit(&hv, 0, &read), Step::Continue);
    assert_eq!(m.net_pump_calls, 1, "the net pump ran once");
    assert_eq!(ticks.lock().unwrap().len(), 1);
    assert_eq!(
        m.pci.as_ref().unwrap().pending_input(),
        0,
        "the console served its held input"
    );
    assert_eq!(
        m.memory
            .read(usize::try_from(RX_BUFFER).unwrap(), 2)
            .unwrap(),
        b"hi",
        "into the guest's receive buffer"
    );
    // Once more: the net pump runs again, with nothing left for the console.
    assert_eq!(m.handle_exit(&hv, 0, &read), Step::Continue);
    assert_eq!(m.net_pump_calls, 2);
}

/// The poll interval runs from the last call of the pump, not from the last exit: a guest busy on port I/O (NE2000 remote
/// DMA, a polled status register) exits more often than that and would otherwise never have the switch polled.
#[test]
fn port_exits_closer_together_than_the_net_poll_do_not_postpone_the_net_pump() {
    let hv = Rig::new();
    let (mut m, clock) = chipset_monitor(1);
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let seen = ticks.clone();
    m.net_pump = Some(NetPump::new(move |ms| seen.lock().unwrap().push(ms)));
    // One port exit every 10 ms for 200 ms.
    for _ in 0..20 {
        clock.advance(Duration::from_millis(10));
        assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    }
    assert_eq!(*ticks.lock().unwrap(), [50, 100, 150, 200]);
    // Exits do not move the next poll either, so an idle stretch after one waits only for what is left.
    clock.advance(Duration::from_millis(30));
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    assert_eq!(m.wait_for_due(), Some(Duration::from_millis(20)));
}

/// Row 4.
#[test]
fn power_off_ends_the_run_only_on_the_io_port_exit_that_wrote_it() {
    let hv = Rig::new();
    let (mut m, _) = chipset_monitor(1);
    m.bus.set_pm1a(Pm1a::new(0x600, 0x604, 5));
    let read = mmio_load(IOAPIC_BASE + 0x10);
    assert_eq!(m.handle_exit(&hv, 0, &read), Step::Continue);
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    // SLP_EN with SLP_TYP 5 (the S5 type this bus was built with), a 16-bit write to the control register.
    let off = out_port(0x604, 2, 1 << 13 | 5 << 10);
    assert_eq!(
        m.handle_exit(&hv, 0, &off),
        Step::End(Ending::GuestPoweredOff)
    );
    assert!(m.bus.pm1a_powered_off());
    // With the flag set, a memory exit still continues; the next port exit reports it.
    assert_eq!(m.handle_exit(&hv, 0, &read), Step::Continue);
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)),
        Step::End(Ending::GuestPoweredOff)
    );
}

// ---- rows 5 to 8: what follows every exit -------------------------------------------------------------------------

/// Row 5: one pending MSI, one due HPET timer and a stale servicing time; one exit.
#[test]
fn every_exit_delivers_pending_msi_chipset_lines_and_housekeeping() {
    let hv = Rig::new();
    let (mut m, clock) = chipset_monitor(1);
    let host = balloon_with_msi(&mut m.memory);
    m.set_pci(Some(host));
    // I/O APIC pin 8: vector 0x41, fixed, edge, destination 0, unmasked; HPET timer 0 on pin 8, 100 us ahead.
    assert!(m.mmio_store(IOAPIC_BASE, 4, 0x11 + 16));
    assert!(m.mmio_store(IOAPIC_BASE + 0x10, 4, 0));
    assert!(m.mmio_store(IOAPIC_BASE, 4, 0x10 + 16));
    assert!(m.mmio_store(IOAPIC_BASE + 0x10, 4, u64::from(HPET_VECTOR)));
    assert!(m.mmio_store(HPET_BASE + 0x100, 8, (1 << 2) | (8 << 9)));
    assert!(m.mmio_store(HPET_BASE + 0x10, 8, 1));
    assert!(m.mmio_store(HPET_BASE + 0x108, 8, 1000));
    raise_msi(&mut m, 7);
    clock.advance(Duration::from_micros(250));
    assert_eq!(m.last_service, Duration::ZERO);
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    let mut vectors = hv.interrupt_vectors();
    vectors.sort_unstable();
    assert_eq!(vectors, [HPET_VECTOR, MSI_VECTOR], "one request per source");
    assert_eq!(
        m.last_service,
        Duration::from_micros(250),
        "housekeeping ran"
    );
    // The sources are spent: the next exit asks for nothing more.
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    assert_eq!(hv.interrupt_vectors().len(), 2);
}

/// Row 6.
#[test]
fn delivered_msis_are_counted_per_device() {
    let hv = Rig::new();
    let (mut m, _) = monitor_with_balloon_msi();
    for target in [1, 2, 3] {
        raise_msi(&mut m, target);
        assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    }
    let pci = m.pci.as_ref().unwrap();
    assert_eq!(pci.delivered, 3);
    assert_eq!(pci.dropped, 0);
    assert_eq!(pci.device_reports()[0].msi_delivered, 3);
    assert_eq!(hv.interrupts.lock().unwrap()[0].destination, 3);
    assert_eq!(m.report(Ending::Deadline, Duration::ZERO).msi_delivered, 3);
}

/// Row 7.
#[test]
fn only_the_first_twenty_msi_deliveries_are_noted() {
    let hv = Rig::new();
    let (mut m, _) = monitor_with_balloon_msi();
    for n in 0..25 {
        raise_msi(&mut m, 100 + n);
        assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    }
    assert_eq!(m.pci.as_ref().unwrap().delivered, 25);
    let notes = msi_notes(&m);
    assert_eq!(notes.len(), 20, "{notes:?}");
    assert!(
        notes[19].contains("vector 0x55"),
        "the 20th delivery is noted"
    );
}

/// Row 8.
#[test]
fn a_refused_msi_is_counted_as_dropped_and_noted() {
    let hv = Rig::refusing();
    let (mut m, _) = monitor_with_balloon_msi();
    raise_msi(&mut m, 5);
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    let pci = m.pci.as_ref().unwrap();
    assert_eq!(pci.dropped, 1);
    assert_eq!(pci.delivered, 0);
    let failed: Vec<_> = pci
        .log()
        .iter()
        .filter(|line| line.starts_with("request_interrupt ") && line.contains("failed"))
        .collect();
    assert_eq!(failed.len(), 1, "{:?}", pci.log());
    assert_eq!(m.report(Ending::Deadline, Duration::ZERO).msi_dropped, 1);
}

/// Row 8, the other drop site: a message whose address is outside the local APIC window does not decode as an x86 MSI.
/// It is counted as dropped and noted, the platform is not asked, and the next good message is still delivered.
#[test]
fn an_undecodable_msi_is_counted_as_dropped_and_noted_without_asking_the_platform() {
    let hv = Rig::new();
    let (mut m, _) = monitor_with_balloon_msi();
    let table = MEM64_BASE + 0x4000;
    // Point vector 0 at ordinary memory instead of the APIC window.
    assert!(
        m.pci
            .as_mut()
            .unwrap()
            .mmio_write(table, 4, 0x0010_0000, &mut m.memory)
    );
    raise_msi(&mut m, 5);
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    let pci = m.pci.as_ref().unwrap();
    assert_eq!((pci.dropped, pci.delivered), (1, 0));
    assert!(hv.interrupt_vectors().is_empty(), "no request was made");
    let notes: Vec<_> = pci
        .log()
        .iter()
        .filter(|line| line.contains("does not decode; dropped"))
        .collect();
    assert_eq!(notes.len(), 1, "{:?}", pci.log());
    assert_eq!(m.report(Ending::Deadline, Duration::ZERO).msi_dropped, 1);
    // Restore the address: the next message is delivered and the drop count stays.
    let pci = m.pci.as_mut().unwrap();
    assert!(pci.mmio_write(table, 4, MSI_ADDRESS & 0xffff_ffff, &mut m.memory));
    raise_msi(&mut m, 6);
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    let pci = m.pci.as_ref().unwrap();
    assert_eq!((pci.dropped, pci.delivered), (1, 1));
    assert_eq!(hv.interrupt_vectors(), [MSI_VECTOR]);
}

// ---- rows 9 and 10: claims and counts ----------------------------------------------------------------------------

/// Row 9.
#[test]
fn an_mmio_access_in_the_chipset_window_without_a_chipset_is_not_claimed() {
    let hv = Rig::new();
    let (mut m, _) = monitor(1);
    assert!(m.chipset.is_none() && m.pci.is_none());
    let step = m.handle_exit(&hv, 0, &mmio_load(IOAPIC_BASE + 0x10));
    let text = unhandled(&step);
    assert!(
        text.starts_with("memory access at 0xfec00010 with no PCI host"),
        "{text}"
    );
    // With a chipset the same address is served.
    let (mut with, _) = chipset_monitor(1);
    assert_eq!(
        with.handle_exit(&hv, 0, &mmio_load(IOAPIC_BASE + 0x10)),
        Step::Continue
    );
}

/// Row 10: the PCI configuration ports are counted on the plain path and on the string path.
#[test]
fn port_counts_include_pci_config_ports_and_string_accesses() {
    let hv = Rig::new();
    let (mut m, _) = monitor(1);
    let host = PciHost::with_devices(&PciDevices {
        balloon: true,
        ..PciDevices::default()
    })
    .unwrap();
    m.set_pci(Some(host));
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0xCF8, 4, 0x8000_0000)),
        Step::Continue
    );
    assert_eq!(m.bus.counts().get(&0xCF8), Some(&1), "a plain access");
    assert!(m.memory.write(0x2000, &0x8000_0004u32.to_le_bytes()));
    assert_eq!(m.handle_exit(&hv, 0, &outsd(0xCF8, 0x2000)), Step::Continue);
    assert_eq!(m.bus.counts().get(&0xCF8), Some(&2), "and a string access");
    assert_eq!(
        m.report(Ending::Deadline, Duration::ZERO)
            .port_counts
            .get(&0xCF8),
        Some(&2)
    );
}

// ---- rows 11 and 12: the processor range --------------------------------------------------------------------------

/// Rows 11 and 12.
#[test]
fn a_target_equal_to_the_cpu_count_is_out_of_range() {
    let (mut m, _) = monitor(2);
    assert_eq!(m.in_range(1, "contact target vcpu"), 1);
    assert!(m.vmbus_log.is_empty(), "an in-range target logs nothing");
    assert_eq!(m.in_range(2, "contact target vcpu"), 0);
    assert_eq!(m.vmbus_log.len(), 1);
    assert_eq!(
        m.vmbus_log[0],
        "contact target vcpu 2 is not a processor of this VM (2); using vp 0"
    );
    assert_eq!(m.in_range(0, "contact target vcpu"), 0);
    assert_eq!(m.vmbus_log.len(), 1);
    assert_eq!(m.clamp_vp(1), 1);
    assert_eq!(m.clamp_vp(2), 0);
    assert_eq!(m.clamp_vp(u32::MAX), 0);
}

// ---- guest reset: the legacy PC's 8042 command 0xFE and port 0x92 bit 0 ---------------------------------------------

fn legacy_pc_monitor() -> Monitor {
    let (mut m, clock) = monitor(1);
    m.chipset = Some(Box::new(
        ChipsetHost::new(clock, 1_800_000_000)
            .with_legacy(None, &[])
            .with_legacy_pc(64 << 20),
    ));
    m
}

#[test]
fn the_8042_reset_command_ends_the_run_at_the_exit_that_wrote_it() {
    let hv = Rig::new();
    let mut m = legacy_pc_monitor();
    assert_eq!(m.handle_exit(&hv, 0, &out_port(0x80, 1, 0)), Step::Continue);
    // Another 8042 command is not a reset.
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x64, 1, 0xDD)),
        Step::Continue
    );
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x64, 1, 0xFE)),
        Step::End(Ending::GuestReset)
    );
}

#[test]
fn port_92_bit_0_ends_the_run_and_the_a20_bit_alone_does_not() {
    let hv = Rig::new();
    let mut m = legacy_pc_monitor();
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x92, 1, 0x02)),
        Step::Continue
    );
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x92, 1, 0x03)),
        Step::End(Ending::GuestReset)
    );
}

#[test]
fn without_the_legacy_pc_devices_a_reset_write_does_not_end_the_run() {
    let hv = Rig::new();
    for with_chipset in [false, true] {
        let mut m = if with_chipset {
            chipset_monitor(1).0
        } else {
            monitor(1).0
        };
        assert_eq!(
            m.handle_exit(&hv, 0, &out_port(0x64, 1, 0xFE)),
            Step::Continue
        );
        assert_eq!(
            m.handle_exit(&hv, 0, &out_port(0x92, 1, 0x01)),
            Step::Continue
        );
    }
}

#[test]
fn a_reset_ends_only_on_a_port_exit_and_power_off_wins_when_both_are_set() {
    let hv = Rig::new();
    let mut m = legacy_pc_monitor();
    m.bus.set_pm1a(Pm1a::new(0x600, 0x604, 5));
    assert_eq!(
        m.handle_exit(&hv, 0, &out_port(0x64, 1, 0xFE)),
        Step::End(Ending::GuestReset)
    );
    // A memory exit with the request already recorded continues; the next port exit reports it again.
    assert_eq!(
        m.handle_exit(&hv, 0, &mmio_load(IOAPIC_BASE + 0x10)),
        Step::Continue
    );
    let off = out_port(0x604, 2, 1 << 13 | 5 << 10);
    assert_eq!(
        m.handle_exit(&hv, 0, &off),
        Step::End(Ending::GuestPoweredOff)
    );
}

#[test]
fn the_reset_ending_prints_and_differs_from_a_power_off() {
    assert_eq!(Ending::GuestReset.to_string(), "guest reset");
    assert_ne!(Ending::GuestReset, Ending::GuestPoweredOff);
}
