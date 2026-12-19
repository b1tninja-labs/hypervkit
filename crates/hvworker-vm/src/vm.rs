//! The runner: owns a partition, its memory, the devices and the VMBus host, and runs its processors, one host thread each.
//!
//! # Threads and the shared state
//!
//! [`Vm::run`] starts one thread per virtual processor. Each loops on `Partition::run_once` and, on an exit, sends the
//! exit to the *monitor* (the thread that called [`Vm::run`]) and waits for its answer. The monitor alone owns everything
//! the exits touch: the port devices, the hypercall handler, the VMBus host, the integration-component channels, the
//! per-processor outboxes and guest memory. It is a single owner behind a request channel rather than a `Mutex`, because
//! `hvworker_sys::GuestMemory` is not `Send` and this crate contains no `unsafe` to make it so. The effect is the one a
//! mutex that is never held across `run_once` gives: a processor inside `run_once` holds nothing, and exits are handled
//! one at a time, in the order they arrive.

use crate::bus::{IoAccess, PortBus};
use crate::clock::{Clock, SystemClock};
use crate::hypercall::{Effect, HypercallHandler};
use crate::pci_host::PciHost;
use crate::services::{HEARTBEAT_CLASS, IcChannel, IcKind, IcResults, TIMESYNC_CLASS};
use hvworker_boot::boot::{self, BOOT_CS, BOOT_DS, BootError};
use hvworker_sys::mmio::{self, MmioKind};
use hvworker_sys::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_IO_PORT, EXIT_MEMORY_ACCESS, ExitContext, GuestMemory, HResult,
    InterruptControl, Partition, RegisterValue, Run, hypervisor_present, reg,
};
use hvworker_vmbus::message::Offer;
use hvworker_vmbus::{Host, HvMessage, PageMemory};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// `WHvPartitionPropertyCodeExtendedVmExits`.
const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
/// `WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks`.
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
/// `WHvPartitionPropertyCodeLocalApicEmulationMode`; 1 is xApic.
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
/// The extended exits the prototype requested: the hypercall exit (bit 5) and the unknown-SynIC-connection exit
/// (bit 10), as `docs/linux-guest-plan.md` step 4 and `ROADMAP.md` row `feas.synic` record them.
const EXITS: u64 = (1 << 5) | (1 << 10);
/// The synthetic feature mask the prototype settled on: present, Hv1, run time, reference counter, SynIC, timers,
/// interrupt control, hypercall MSRs, VP index.
const SYNTHETIC_MASK: u64 = 0x0040_05ff;
/// The SINT the host's messages and event flags go to.
const SINT: u32 = 2;
/// The most virtual processors a [`Vm`] runs. Each has a host thread and an outbox; the limit is a sanity bound, not a
/// measured one: only 1 and 2 have been run (`docs/smp-plan.md`).
pub const MAX_CPUS: u8 = 8;
/// How often the run loop cancels the processor so that it can poll the rings and the deadline.
const TICK: Duration = Duration::from_millis(50);

/// Why a partition could not be built or started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmError {
    /// The hypervisor is not present (or the platform could not say).
    NoHypervisor,
    /// The boot plan could not be made.
    Boot(BootError),
    /// The processor count is 0 or more than [`MAX_CPUS`].
    InvalidProcessorCount(u8),
    /// The amount of guest memory does not fit this host's address space, or the host could not allocate it.
    Memory(u64),
    /// A segment of the boot plan did not fit the guest memory.
    Segment(u64),
    /// The PCI host (the console and its bus) could not be built.
    Pci(String),
    /// A platform call failed; the name is the call.
    Platform(&'static str, HResult),
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHypervisor => write!(f, "the hypervisor is not present"),
            Self::Boot(error) => write!(f, "boot plan: {error:?}"),
            Self::InvalidProcessorCount(n) => {
                write!(f, "{n} processors requested; 1 to {MAX_CPUS} are supported")
            }
            Self::Memory(bytes) => write!(f, "could not allocate {bytes} bytes of guest memory"),
            Self::Segment(gpa) => write!(f, "boot segment at {gpa:#x} does not fit the memory"),
            Self::Pci(why) => write!(f, "pci host: {why}"),
            Self::Platform(call, HResult(code)) => write!(f, "{call} failed: {code:#x}"),
        }
    }
}

impl std::error::Error for VmError {}

/// How a [`Vm::run`] ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The deadline passed.
    Deadline,
    /// The guest executed `hlt` with interrupts it cannot take.
    Halt {
        /// The instruction pointer at the halt.
        rip: u64,
    },
    /// The run call, or an answer to an exit, failed.
    Failed(String),
    /// An exit this monitor does not handle; the exit is printed.
    Unhandled(String),
}

impl fmt::Display for Ending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline => write!(f, "deadline"),
            Self::Halt { rip } => write!(f, "halt at rip {rip:#x}"),
            Self::Failed(why) => write!(f, "run failed: {why}"),
            Self::Unhandled(exit) => write!(f, "unhandled exit {exit}"),
        }
    }
}

/// One opened channel in a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSummary {
    /// Relative id.
    pub relid: u32,
    /// Stage of its exchange (see [`IcChannel::stage`]).
    pub stage: u8,
    /// Time since it opened.
    pub age: Duration,
}

/// What a run saw. Counts are cumulative over the life of the [`Vm`].
#[derive(Clone, Debug)]
pub struct RunReport {
    /// How the last run ended.
    pub ending: Ending,
    /// Exits handled, over all processors (the sum of [`RunReport::vp_exits`]).
    pub exits: u32,
    /// Exits handled per virtual processor, indexed by processor number.
    pub vp_exits: Vec<u32>,
    /// Cancellation ticks, over all processors (a processor was interrupted by the 50 ms canceller).
    pub ticks: u32,
    /// Wall-clock time of the last run.
    pub elapsed: Duration,
    /// I/O port accesses by port.
    pub port_counts: BTreeMap<u16, u32>,
    /// Hypercalls by call code.
    pub hypercall_counts: BTreeMap<u16, u32>,
    /// The first hypercalls, one line each.
    pub hypercall_log: Vec<String>,
    /// The VMBus and IC exchange, one line per event.
    pub vmbus_log: Vec<String>,
    /// Everything the guest wrote to the serial port.
    pub serial: Vec<u8>,
    /// The opened channels.
    pub channels: Vec<ChannelSummary>,
    /// What the IC exchanges showed.
    pub ic: IcResults,
    /// Everything the guest wrote to the virtio console (empty when the VM has none).
    pub console_output: Vec<u8>,
    /// The virtio console's device status register at the end of the run; `None` when the VM has no PCI console.
    pub console_status: Option<u32>,
    /// Whether the guest driver set DRIVER_OK on the console at any time.
    pub console_driver_ok: bool,
    /// MSI-X messages injected into the guest, and interrupts dropped (undecodable message, INTx).
    pub msi_delivered: u32,
    /// Interrupts the monitor could not deliver.
    pub msi_dropped: u32,
    /// The PCI and console events, one line each.
    pub pci_log: Vec<String>,
}

impl RunReport {
    /// The serial output as text (invalid UTF-8 is replaced).
    #[must_use]
    pub fn serial_text(&self) -> String {
        String::from_utf8_lossy(&self.serial).into_owned()
    }

    /// Hypercalls with this call code.
    #[must_use]
    pub fn hypercalls(&self, code: u16) -> u32 {
        self.hypercall_counts.get(&code).copied().unwrap_or(0)
    }

    /// The console output as text (invalid UTF-8 is replaced).
    #[must_use]
    pub fn console_text(&self) -> String {
        String::from_utf8_lossy(&self.console_output).into_owned()
    }

    /// Prints the report to standard error in the prototype's layout.
    pub fn print(&self) {
        eprintln!(
            "ended: {} after {} exits, {:?}",
            self.ending, self.exits, self.elapsed
        );
        eprintln!("exits per vp: {:?}", self.vp_exits);
        eprintln!("channels: {:?} ticks {}", self.channels, self.ticks);
        eprintln!("io ports (port: count): {:x?}", self.port_counts);
        eprintln!(
            "hypercall codes (code: count): {:x?}",
            self.hypercall_counts
        );
        for line in &self.vmbus_log {
            eprintln!("vmbus: {line}");
        }
        for line in &self.hypercall_log {
            eprintln!("hypercall: {line}");
        }
        for line in &self.pci_log {
            eprintln!("pci: {line}");
        }
        if let Some(status) = self.console_status {
            eprintln!(
                "console: status {status:#x} driver_ok_seen {} msi {} dropped {} output {:?}",
                self.console_driver_ok,
                self.msi_delivered,
                self.msi_dropped,
                self.console_text()
            );
        }
        eprintln!("----- serial output ({} bytes) -----", self.serial.len());
        eprintln!("{}", self.serial_text());
        eprintln!("----- end -----");
    }
}

/// Guest memory as the VMBus ring code sees it.
struct Mem<'a>(&'a mut GuestMemory);

impl PageMemory for Mem<'_> {
    fn read(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        self.0.read(usize::try_from(gpa).ok()?, len)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        usize::try_from(gpa).is_ok_and(|at| self.0.write(at, bytes))
    }
}

/// The 16-byte `WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS` buffer: bank count 1, then bank 0.
fn features_buffer(bits: u64) -> [u8; 16] {
    let mut buffer = [0u8; 16];
    buffer[..4].copy_from_slice(&1u32.to_le_bytes());
    buffer[8..].copy_from_slice(&bits.to_le_bytes());
    buffer
}

/// The channel message type at the front of a posted slot (payload starts at +16).
fn slot_kind(slot: &[u8]) -> u32 {
    slot.get(16..20)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

/// The services the VM offers: heartbeat as relid 1 and time sync as relid 2.
fn default_services() -> Vec<(IcKind, Offer)> {
    vec![
        (
            IcKind::Heartbeat,
            Offer::new(HEARTBEAT_CLASS, [0x11; 16], 1),
        ),
        (IcKind::TimeSync, Offer::new(TIMESYNC_CLASS, [0x22; 16], 2)),
    ]
}

/// What the monitor needs from the hypervisor. [`Partition`] is the real one; the tests use a scripted fake, which is
/// how the threading and the routing are tested without a partition.
trait Hypervisor: Sync {
    /// Runs processor `vp` until it exits or is cancelled.
    fn run_once(&self, vp: u32) -> Result<Run, HResult>;
    /// Cancels the run of processor `vp`.
    fn cancel(&self, vp: u32);
    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult>;
    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult>;
    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult>;
    /// Reads registers of processor `vp`. The scripted test hypervisor has none.
    fn get_registers(&self, _vp: u32, _names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Err(HResult(-1))
    }
    /// Asks the platform to deliver an interrupt. The scripted test hypervisor has none.
    fn request_interrupt(&self, _control: InterruptControl) -> Result<(), HResult> {
        Err(HResult(-1))
    }
}

impl Hypervisor for Partition {
    fn run_once(&self, vp: u32) -> Result<Run, HResult> {
        Partition::run_once(self, vp)
    }

    fn cancel(&self, vp: u32) {
        self.canceller().cancel(vp);
    }

    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        Partition::set_registers(self, vp, registers)
    }

    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        Partition::post_synic_message(self, vp, sint, message)
    }

    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
        Partition::signal_synic_event(self, vp, sint, flag)
    }

    fn get_registers(&self, vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        Partition::get_registers(self, vp, names)
    }

    fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        Partition::request_interrupt(self, control)
    }
}

/// What the monitor decided about an exit.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    End(Ending),
}

/// Everything the exits touch. Owned by the thread that runs [`run_vps`]; the processor threads never see it.
struct Monitor {
    memory: GuestMemory,
    clock: Arc<dyn Clock>,
    cpus: u32,
    bus: PortBus,
    hypercalls: HypercallHandler,
    host: Host,
    services: Vec<(IcKind, Offer)>,
    channels: Vec<IcChannel>,
    /// The processor each opened channel's event flag goes to: the OPEN message's target vCPU.
    channel_vp: BTreeMap<u32, u32>,
    /// The processor the host's messages go to: the INITIATE_CONTACT message's target vCPU (0 until the guest names one).
    contact_vp: u32,
    /// Host messages waiting for the `SynIC` slot of each processor, indexed by processor.
    outboxes: Vec<VecDeque<Vec<u8>>>,
    results: IcResults,
    vmbus_log: Vec<String>,
    vp_exits: Vec<u32>,
    ticks: u32,
    /// The PCI bus and its console, when the VM was configured with one.
    pci: Option<PciHost>,
}

impl Monitor {
    fn new(memory: GuestMemory, clock: Arc<dyn Clock>, cpus: u32) -> Self {
        let services = default_services();
        let host = Host::new(services.iter().map(|(_, offer)| offer.clone()).collect());
        let count = usize::try_from(cpus).unwrap_or(1);
        Self {
            memory,
            bus: PortBus::new(clock.clone()),
            clock,
            cpus,
            hypercalls: HypercallHandler::new(),
            host,
            services,
            channels: Vec::new(),
            channel_vp: BTreeMap::new(),
            contact_vp: 0,
            outboxes: vec![VecDeque::new(); count],
            results: IcResults::default(),
            vmbus_log: Vec::new(),
            vp_exits: vec![0; count],
            ticks: 0,
            pci: None,
        }
    }

    fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
        let now = self.clock.now();
        RunReport {
            ending,
            exits: self.vp_exits.iter().sum(),
            vp_exits: self.vp_exits.clone(),
            ticks: self.ticks,
            elapsed,
            port_counts: self.bus.counts().clone(),
            hypercall_counts: self.hypercalls.counts().clone(),
            hypercall_log: self.hypercalls.log().to_vec(),
            vmbus_log: self.vmbus_log.clone(),
            serial: self.bus.uart().output().to_vec(),
            channels: self
                .channels
                .iter()
                .map(|c| ChannelSummary {
                    relid: c.relid,
                    stage: c.stage,
                    age: c.age(now),
                })
                .collect(),
            ic: self.results,
            console_output: self
                .pci
                .as_ref()
                .map(|p| p.output().to_vec())
                .unwrap_or_default(),
            console_status: self.pci.as_ref().map(PciHost::status),
            console_driver_ok: self.pci.as_ref().is_some_and(PciHost::driver_ok_seen),
            msi_delivered: self.pci.as_ref().map_or(0, |p| p.delivered),
            msi_dropped: self.pci.as_ref().map_or(0, |p| p.dropped),
            pci_log: self
                .pci
                .as_ref()
                .map(|p| p.log().to_vec())
                .unwrap_or_default(),
        }
    }

    /// A processor's run was cancelled by the canceller: service the channels and post what is queued.
    fn tick(&mut self, hv: &impl Hypervisor) {
        self.ticks += 1;
        if let Some(pci) = self.pci.as_mut() {
            pci.pump(&mut self.memory);
        }
        self.deliver_msi(hv);
        self.housekeep(hv);
    }

    /// What the prototype did before every run: step the channel exchanges and, once a channel is open, offer each
    /// processor the message at the front of its outbox.
    fn housekeep(&mut self, hv: &impl Hypervisor) {
        self.service_channels(hv);
        if !self.channels.is_empty() {
            for vp in 0..self.cpus {
                self.post_next(hv, vp, "(tick)");
            }
        }
    }

    /// Handles an exit of processor `vp`: answers it (the registers are set before this returns) or says why the run ends.
    fn handle_exit(&mut self, hv: &impl Hypervisor, vp: u32, exit: &ExitContext) -> Step {
        if let Some(count) = usize::try_from(vp)
            .ok()
            .and_then(|at| self.vp_exits.get_mut(at))
        {
            *count += 1;
        }
        self.post_next(hv, vp, "");
        let answered = match exit.reason {
            EXIT_IO_PORT => self.io_exit(hv, vp, exit),
            EXIT_MEMORY_ACCESS => match self.memory_exit(hv, vp, exit) {
                Ok(done) => done,
                Err(why) => {
                    return Step::End(Ending::Unhandled(format!("{why}: {exit:x?}")));
                }
            },
            EXIT_HYPERCALL => self.hypercall_exit(hv, vp, exit),
            EXIT_HALT => return Step::End(Ending::Halt { rip: exit.rip }),
            _ => return Step::End(Ending::Unhandled(format!("{exit:x?}"))),
        };
        if let Err(error) = answered {
            return Step::End(Ending::Failed(format!(
                "answering exit at {:#x}: {error:?}",
                exit.rip
            )));
        }
        self.deliver_msi(hv);
        self.housekeep(hv);
        Step::Continue
    }

    /// Injects the MSI-X messages the console has raised (or that the guest's unmasking released). A message that does
    /// not decode as an x86 MSI, or that the platform refuses, is logged and dropped.
    fn deliver_msi(&mut self, hv: &impl Hypervisor) {
        let Some(pci) = self.pci.as_mut() else {
            return;
        };
        for message in pci.take_messages() {
            let Some(control) = InterruptControl::from_msi(message.address, message.data) else {
                pci.dropped += 1;
                pci.note(format!(
                    "msi {:#x}/{:#x} does not decode; dropped",
                    message.address, message.data
                ));
                continue;
            };
            match hv.request_interrupt(control) {
                Ok(()) => {
                    pci.delivered += 1;
                    if pci.delivered <= 20 {
                        pci.note(format!(
                            "msi {:#x}/{:#x} -> vector {:#x} destination {}",
                            message.address, message.data, control.vector, control.destination
                        ));
                    }
                }
                Err(error) => {
                    pci.dropped += 1;
                    pci.note(format!("request_interrupt {control:?} failed: {error:?}"));
                }
            }
        }
    }

    /// A memory-access exit: a load or store to a BAR of the console. `Ok` carries the result of answering the exit;
    /// `Err` says why the access cannot be served (no PCI host, no instruction bytes, an instruction the decoder does
    /// not handle, an address no BAR decodes), which ends the run.
    fn memory_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
    ) -> Result<Result<(), HResult>, String> {
        let access = exit
            .memory_access()
            .ok_or_else(|| "memory exit without detail".to_string())?;
        let pci = self
            .pci
            .as_mut()
            .ok_or_else(|| format!("memory access at {:#x} with no PCI host", access.gpa))?;
        let bytes = access.instruction();
        if bytes.is_empty() {
            return Err(format!(
                "memory access at {:#x} came with no instruction bytes",
                access.gpa
            ));
        }
        let names: Vec<u32> = (0..16).collect();
        let registers = hv
            .get_registers(vp, &names)
            .map_err(|e| format!("reading registers for the decoder: {e:?}"))?;
        let mut file = [0u64; 16];
        for (slot, value) in file.iter_mut().zip(&registers) {
            *slot = value.as_u64();
        }
        let op = mmio::decode(bytes, &file).map_err(|e| {
            format!(
                "instruction {bytes:02x?} at {:#x} not decoded ({e:?}), access at {:#x}",
                exit.rip, access.gpa
            )
        })?;
        let next = exit.rip + u64::from(op.length);
        match op.kind {
            MmioKind::Read { dest_reg, size, .. } => {
                let Some(loaded) = pci.mmio_read(access.gpa, usize::from(size), &mut self.memory)
                else {
                    return Err(format!("no BAR decodes the read at {:#x}", access.gpa));
                };
                let old = file[usize::from(dest_reg & 15)];
                let new = op.kind.apply_read(old, loaded);
                Ok(hv.set_registers(
                    vp,
                    &[
                        (u32::from(dest_reg & 15), RegisterValue::from_u64(new)),
                        (reg::RIP, RegisterValue::from_u64(next)),
                    ],
                ))
            }
            MmioKind::Write { value, size } => {
                if !pci.mmio_write(access.gpa, usize::from(size), value, &mut self.memory) {
                    return Err(format!("no BAR decodes the write at {:#x}", access.gpa));
                }
                Ok(hv.set_registers(vp, &[(reg::RIP, RegisterValue::from_u64(next))]))
            }
        }
    }

    /// Posts the message at the front of processor `vp`'s outbox to its SINT 2, if there is one. A refused post (the guest
    /// still holds the previous message in the slot) keeps it queued. `suffix` is added to the log line of a success.
    fn post_next(&mut self, hv: &impl Hypervisor, vp: u32, suffix: &str) -> bool {
        let Some(outbox) = usize::try_from(vp)
            .ok()
            .and_then(|at| self.outboxes.get_mut(at))
        else {
            return false;
        };
        let Some(message) = outbox.front() else {
            return false;
        };
        match hv.post_synic_message(vp, SINT, message) {
            Ok(()) => {
                let mut line = format!("host channel message {}", slot_kind(message));
                if !suffix.is_empty() {
                    line.push(' ');
                    line.push_str(suffix);
                }
                if vp != 0 {
                    let _ = write!(line, " to vp {vp}");
                }
                self.vmbus_log.push(line);
                outbox.pop_front();
                true
            }
            Err(error) => {
                // The prototype logged refusals only in the exit paths; a tick that fails every 50 ms would flood the log.
                if suffix.is_empty() && self.vmbus_log.len() < 60 {
                    self.vmbus_log
                        .push(format!("post to vp {vp} failed: {error:?}"));
                }
                false
            }
        }
    }

    fn service_channels(&mut self, hv: &impl Hypervisor) {
        let now = self.clock.now();
        let mut memory = Mem(&mut self.memory);
        for channel in &mut self.channels {
            let vp = self.channel_vp.get(&channel.relid).copied().unwrap_or(0);
            let mut signal = |relid: u32| {
                let result = hv.signal_synic_event(vp, 2, u16::try_from(relid).unwrap_or(u16::MAX));
                if vp == 0 {
                    format!("signal event flag {relid}: {result:?}")
                } else {
                    format!("signal event flag {relid} on vp {vp}: {result:?}")
                }
            };
            channel.service(
                &mut memory,
                now,
                &mut self.results,
                &mut self.vmbus_log,
                &mut signal,
            );
        }
    }

    fn io_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
    ) -> Result<(), HResult> {
        let access = IoAccess::decode(exit.union_words[2]);
        let rax = match self.pci.as_mut() {
            Some(pci) if PciHost::claims_port(exit.port) => {
                self.bus.count(exit.port);
                pci.port_io(exit.port, access, exit.union_words[4])
            }
            _ => self.bus.handle(exit.port, access, exit.union_words[4]),
        };
        hv.set_registers(
            vp,
            &[
                (reg::RAX, RegisterValue::from_u64(rax)),
                (reg::RIP, RegisterValue::from_u64(next_rip(exit))),
            ],
        )
    }

    fn hypercall_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
    ) -> Result<(), HResult> {
        let (control, input) = (exit.union_words[2], exit.union_words[3]);
        let outcome =
            self.hypercalls
                .handle(control, input, &Mem(&mut self.memory), &mut self.host);
        if let Effect::PostMessage {
            size,
            kind,
            target_vcpu,
            replies,
            ..
        } = outcome.effect
        {
            self.vmbus_log
                .push(format!("guest channel message {kind:?} ({size} bytes)"));
            if let Some(target) = target_vcpu {
                self.contact_vp = self.in_range(target, "contact target vcpu");
                self.vmbus_log.push(format!(
                    "connection target vcpu {target}: host messages go to vp {}",
                    self.contact_vp
                ));
            }
            self.queue(&replies);
            self.discover_channels();
        }
        hv.set_registers(
            vp,
            &[
                (reg::RAX, RegisterValue::from_u64(outcome.status)),
                (reg::RIP, RegisterValue::from_u64(next_rip(exit))),
            ],
        )?;
        for target in 0..self.cpus {
            while self.post_next(hv, target, "") {}
        }
        Ok(())
    }

    /// `target` if it names a processor of this VM; otherwise processor 0, with a line in the log.
    fn in_range(&mut self, target: u32, what: &str) -> u32 {
        if target < self.cpus {
            target
        } else {
            self.vmbus_log.push(format!(
                "{what} {target} is not a processor of this VM ({}); using vp 0",
                self.cpus
            ));
            0
        }
    }

    /// Queues host messages for the processor that took the connection (INITIATE_CONTACT's target vCPU).
    fn queue(&mut self, replies: &[HvMessage]) {
        let at = usize::try_from(self.contact_vp).unwrap_or(0);
        if let Some(outbox) = self.outboxes.get_mut(at) {
            outbox.extend(replies.iter().map(|m| m.to_bytes().to_vec()));
        }
    }

    /// Starts an exchange on every channel the guest has opened since the last call, and notes the processor named by
    /// its OPEN message for the channel's event flag.
    fn discover_channels(&mut self) {
        let opened: Vec<(u32, u32)> = self
            .host
            .channels()
            .iter()
            .map(|c| (c.open.relid, c.open.target_vcpu))
            .collect();
        for (relid, target) in opened {
            if self.channels.iter().any(|c| c.relid == relid) {
                continue;
            }
            let Some(kind) = self
                .services
                .iter()
                .find_map(|(kind, offer)| (offer.relid == relid).then_some(*kind))
            else {
                self.vmbus_log
                    .push(format!("channel {relid} opened; no service for it"));
                continue;
            };
            if let Some((send, recv)) = self.host.rings(relid) {
                let vp = self.in_range(target, "channel target vcpu");
                self.channel_vp.insert(relid, vp);
                self.vmbus_log
                    .push(format!("channel {relid} opened; event flags go to vp {vp}"));
                self.channels
                    .push(IcChannel::new(relid, kind, send, recv, self.clock.now()));
            }
        }
    }
}

fn next_rip(exit: &ExitContext) -> u64 {
    exit.rip + u64::from(exit.instruction_length)
}

/// A processor thread's message to the monitor.
enum Request {
    /// The processor exited; the monitor answers with a [`Reply`].
    Exit(u32, ExitContext),
    /// The processor's run was cancelled and the deadline has not passed; the monitor answers with a [`Reply`].
    Tick(u32),
    /// The processor stops for this reason and needs no answer.
    Finished(Ending),
}

/// The monitor's answer to a processor thread.
enum Reply {
    Go,
    Stop,
}

/// One processor's thread: run, hand every exit to the monitor, wait for its answer. Holds no lock while in `run_once`.
fn vp_loop(
    hv: &impl Hypervisor,
    vp: u32,
    requests: &mpsc::Sender<Request>,
    replies: &mpsc::Receiver<Reply>,
    stop: &AtomicBool,
    started: Instant,
    deadline: Duration,
) {
    let ask = |request: Request| {
        requests.send(request).is_ok() && matches!(replies.recv(), Ok(Reply::Go))
    };
    while !stop.load(Ordering::Acquire) {
        let carry_on = match hv.run_once(vp) {
            Ok(Run::Exited(exit)) => ask(Request::Exit(vp, exit)),
            Ok(Run::TimedOut(_)) => {
                if started.elapsed() >= deadline {
                    let _ = requests.send(Request::Finished(Ending::Deadline));
                    return;
                }
                ask(Request::Tick(vp))
            }
            Err(error) => {
                let _ = requests.send(Request::Finished(Ending::Failed(format!("{error:?}"))));
                return;
            }
        };
        if !carry_on {
            return;
        }
    }
}

/// Runs `cpus` processors, one thread each, with this thread as the monitor, until one of them ends the run or `deadline`
/// passes. A canceller thread interrupts every processor every 50 ms (a tick).
fn run_vps(
    hv: &impl Hypervisor,
    monitor: &mut Monitor,
    started: Instant,
    deadline: Duration,
) -> Ending {
    let stop = AtomicBool::new(false);
    let cpus = monitor.cpus;
    let (requests, inbox) = mpsc::channel::<Request>();
    let mut answers = Vec::new();
    let mut ending: Option<Ending> = None;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while started.elapsed() < deadline && !stop.load(Ordering::Acquire) {
                std::thread::sleep(TICK);
                for vp in 0..cpus {
                    hv.cancel(vp);
                }
            }
            for vp in 0..cpus {
                hv.cancel(vp);
            }
        });
        for vp in 0..cpus {
            let (answer, replies) = mpsc::channel();
            answers.push(answer);
            let requests = requests.clone();
            let stop = &stop;
            scope.spawn(move || vp_loop(hv, vp, &requests, &replies, stop, started, deadline));
        }
        drop(requests);
        let finish = |reason: Ending, ending: &mut Option<Ending>| {
            // A real reason outranks the deadline, whichever processor reported first.
            if ending.is_none() || (*ending == Some(Ending::Deadline) && reason != Ending::Deadline)
            {
                *ending = Some(reason);
            }
            stop.store(true, Ordering::Release);
            for vp in 0..cpus {
                hv.cancel(vp);
            }
        };
        for request in inbox {
            let (from, outcome) = match request {
                Request::Finished(reason) => {
                    finish(reason, &mut ending);
                    continue;
                }
                Request::Exit(from, _) | Request::Tick(from) if stop.load(Ordering::Acquire) => {
                    send_reply(&answers, from, Reply::Stop);
                    continue;
                }
                Request::Exit(from, exit) => (from, monitor.handle_exit(hv, from, &exit)),
                Request::Tick(from) => {
                    monitor.tick(hv);
                    (from, Step::Continue)
                }
            };
            match outcome {
                Step::Continue => send_reply(&answers, from, Reply::Go),
                Step::End(reason) => {
                    finish(reason, &mut ending);
                    send_reply(&answers, from, Reply::Stop);
                }
            }
        }
        stop.store(true, Ordering::Release);
    });
    ending.unwrap_or(Ending::Deadline)
}

fn send_reply(answers: &[mpsc::Sender<Reply>], vp: u32, reply: Reply) {
    if let Some(answer) = usize::try_from(vp).ok().and_then(|at| answers.get(at)) {
        let _ = answer.send(reply);
    }
}

/// The devices a [`Vm`] is built with, beyond the always-present serial port, PIT, CMOS and `VMBus` services.
#[derive(Clone, Debug, Default)]
pub struct VmConfig {
    /// Declare a PCI host bridge and put one virtio console (modern virtio-pci, MSI-X) on it.
    pub console: bool,
    /// Bytes the console hands the guest as input, from the first receive buffer it supplies.
    pub console_input: Vec<u8>,
    /// Bytes the console hands the guest only after the guest has written something to it: a port nobody has opened
    /// discards its input, so a host that wants a reply read (or echoed) sends it once the guest is demonstrably there.
    pub console_reply: Vec<u8>,
}

/// A partition, its virtual processors and everything the monitor keeps for them.
pub struct Vm {
    // The partition is declared first so that it is dropped, and its mapping with it, before the memory it maps (the
    // memory is inside the monitor).
    partition: Partition,
    monitor: Monitor,
}

impl Vm {
    /// Boots a Linux bzImage: builds the boot plan, allocates `ram` bytes of guest memory at guest-physical 0, creates
    /// the partition with a local APIC, the synthetic interface and hypercall and unknown-SynIC exits, creates `cpus`
    /// virtual processors and sets the 64-bit entry registers of processor 0. Nothing runs until [`Vm::run`]. The
    /// application processors are started by the guest through the hypervisor's local APIC emulation (INIT and SIPI),
    /// as the first two-processor run showed (`docs/smp-plan.md`).
    ///
    /// `cpus` is 1 to [`MAX_CPUS`] (8).
    ///
    /// # Errors
    ///
    /// [`VmError`] for a missing hypervisor, a processor count outside 1 to 8, a kernel the loader rejects, memory that
    /// cannot be allocated or a failed platform call.
    pub fn boot_linux(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
    ) -> Result<Self, VmError> {
        Self::boot_linux_with_clock(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            Arc::new(SystemClock::new()),
        )
    }

    /// As [`Vm::boot_linux`], with the host-time source given.
    ///
    /// # Errors
    ///
    /// As [`Vm::boot_linux`].
    pub fn boot_linux_with_clock(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, VmError> {
        Self::boot_linux_configured(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            clock,
            &VmConfig::default(),
        )
    }

    /// As [`Vm::boot_linux`], with the devices of `config`: with `console` the ACPI tables declare a PCI host bridge
    /// ([`PciHost::bridge`]) and one virtio console is on bus 0 slot [`crate::pci_host::CONSOLE_SLOT`].
    ///
    /// # Errors
    ///
    /// As [`Vm::boot_linux`], and [`VmError::Pci`] if the console cannot be built.
    pub fn boot_linux_with_config(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        config: &VmConfig,
    ) -> Result<Self, VmError> {
        Self::boot_linux_configured(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            Arc::new(SystemClock::new()),
            config,
        )
    }

    fn boot_linux_configured(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        clock: Arc<dyn Clock>,
        config: &VmConfig,
    ) -> Result<Self, VmError> {
        if cpus == 0 || cpus > MAX_CPUS {
            return Err(VmError::InvalidProcessorCount(cpus));
        }
        if hypervisor_present() != Ok(true) {
            return Err(VmError::NoHypervisor);
        }
        let pci = if config.console {
            Some(
                PciHost::new(&config.console_input, &config.console_reply)
                    .map_err(|e| VmError::Pci(e.to_string()))?,
            )
        } else {
            None
        };
        let plan = boot::plan_with_pci(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            pci.as_ref().map(|_| PciHost::bridge()),
        )
        .map_err(VmError::Boot)?;
        let size = usize::try_from(ram).map_err(|_| VmError::Memory(ram))?;
        let mut memory = GuestMemory::new(size).ok_or(VmError::Memory(ram))?;
        for segment in &plan.segments {
            let at = usize::try_from(segment.gpa).map_err(|_| VmError::Segment(segment.gpa))?;
            if !memory.write(at, &segment.bytes) {
                return Err(VmError::Segment(segment.gpa));
            }
        }

        let platform = |call: &'static str| move |hr: HResult| VmError::Platform(call, hr);
        let partition = Partition::create().map_err(platform("WHvCreatePartition"))?;
        partition
            .set_processor_count(u32::from(cpus))
            .map_err(platform("ProcessorCount"))?;
        partition
            .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
            .map_err(platform("LocalApicEmulationMode"))?;
        partition
            .set_property_raw(SYNTHETIC_FEATURES_BANKS, &features_buffer(SYNTHETIC_MASK))
            .map_err(platform("SyntheticProcessorFeaturesBanks"))?;
        partition
            .set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes())
            .map_err(platform("ExtendedVmExits"))?;
        partition.setup().map_err(platform("WHvSetupPartition"))?;
        partition
            .map_gpa(&mut memory, 0)
            .map_err(platform("WHvMapGpaRange"))?;
        for vp in 0..u32::from(cpus) {
            partition
                .create_vp(vp)
                .map_err(platform("WHvCreateVirtualProcessor"))?;
        }
        let e = plan.entry;
        let flat =
            |selector, attributes| RegisterValue::segment(0, 0xffff_ffff, selector, attributes);
        partition
            .set_registers(
                0,
                &[
                    (reg::CR0, RegisterValue::from_u64(e.cr0)),
                    (reg::CR3, RegisterValue::from_u64(e.cr3)),
                    (reg::CR4, RegisterValue::from_u64(e.cr4)),
                    (reg::EFER, RegisterValue::from_u64(e.efer)),
                    (reg::GDTR, RegisterValue::table(e.gdt_base, e.gdt_limit)),
                    (reg::CS, flat(BOOT_CS, 0xA09B)),
                    (reg::DS, flat(BOOT_DS, 0xC093)),
                    (reg::ES, flat(BOOT_DS, 0xC093)),
                    (reg::SS, flat(BOOT_DS, 0xC093)),
                    (reg::RSI, RegisterValue::from_u64(e.rsi)),
                    (reg::RFLAGS, RegisterValue::from_u64(2)),
                    (reg::RIP, RegisterValue::from_u64(e.rip)),
                ],
            )
            .map_err(platform("WHvSetVirtualProcessorRegisters"))?;

        let mut monitor = Monitor::new(memory, clock, u32::from(cpus));
        monitor.pci = pci;
        Ok(Self { partition, monitor })
    }

    /// What the VM has seen so far, ending as `ending`.
    #[must_use]
    pub fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
        self.monitor.report(ending, elapsed)
    }

    /// Queues host input for the console. Does nothing without one; returns how many bytes were accepted.
    pub fn push_console_input(&mut self, bytes: &[u8]) -> usize {
        self.monitor
            .pci
            .as_mut()
            .map_or(0, |pci| pci.push_input(bytes))
    }

    /// Runs the processors until the guest halts, an exit cannot be handled, a call fails or `deadline` has passed.
    ///
    /// One host thread runs each processor; this thread handles their exits one at a time. A canceller thread interrupts
    /// every processor every 50 ms (a "tick"); on each tick, and after each exit, the monitor services the opened channels,
    /// posts at most one queued message per processor and the deadline is checked. A halt, an unhandled exit or a failure
    /// on any processor ends the run for all of them.
    pub fn run(&mut self, deadline: Duration) -> RunReport {
        let started = Instant::now();
        let ending = run_vps(&self.partition, &mut self.monitor, started, deadline);
        self.report(ending, started.elapsed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_feature_buffer_is_a_bank_count_then_bank_zero() {
        let buffer = features_buffer(0x0040_05ff);
        assert_eq!(buffer[..4], 1u32.to_le_bytes());
        assert_eq!(buffer[4..8], [0; 4]);
        assert_eq!(buffer[8..], 0x0040_05ffu64.to_le_bytes());
    }

    #[test]
    fn a_slot_names_its_channel_message_type() {
        let slot = HvMessage::channel(hvworker_vmbus::message::request_offers())
            .unwrap()
            .to_bytes();
        assert_eq!(slot_kind(&slot), 3);
        assert_eq!(slot_kind(&[]), 0);
    }

    #[test]
    fn the_default_services_are_heartbeat_then_timesync() {
        let services = default_services();
        let relids: Vec<(IcKind, u32)> = services.iter().map(|(k, o)| (*k, o.relid)).collect();
        assert_eq!(relids, [(IcKind::Heartbeat, 1), (IcKind::TimeSync, 2)]);
        assert_eq!(
            IcKind::from_class(&services[0].1.class),
            Some(IcKind::Heartbeat)
        );
    }

    #[test]
    fn a_processor_count_outside_one_to_eight_is_refused_before_anything_is_created() {
        for cpus in [0, MAX_CPUS + 1, 200] {
            let error = Vm::boot_linux_with_clock(
                &[],
                &[],
                "",
                1 << 20,
                cpus,
                Arc::new(SystemClock::new()),
            )
            .err()
            .unwrap();
            assert_eq!(error, VmError::InvalidProcessorCount(cpus));
            assert!(error.to_string().contains("1 to 8"), "{error}");
        }
    }

    #[test]
    fn endings_and_errors_print_readably() {
        assert_eq!(Ending::Deadline.to_string(), "deadline");
        assert_eq!(
            Ending::Halt { rip: 0x1000 }.to_string(),
            "halt at rip 0x1000"
        );
        assert_eq!(
            VmError::Platform("WHvSetupPartition", HResult(-1)).to_string(),
            "WHvSetupPartition failed: 0xffffffff"
        );
    }

    #[test]
    fn a_report_helper_reads_counts() {
        let mut counts = BTreeMap::new();
        counts.insert(0x5d, 4);
        let report = RunReport {
            ending: Ending::Deadline,
            exits: 0,
            vp_exits: vec![0, 0],
            ticks: 0,
            elapsed: Duration::ZERO,
            port_counts: BTreeMap::new(),
            hypercall_counts: counts,
            hypercall_log: Vec::new(),
            vmbus_log: Vec::new(),
            serial: b"login:".to_vec(),
            channels: Vec::new(),
            ic: IcResults::default(),
            console_output: Vec::new(),
            console_status: None,
            console_driver_ok: false,
            msi_delivered: 0,
            msi_dropped: 0,
            pci_log: Vec::new(),
        };
        assert_eq!(report.hypercalls(0x5d), 4);
        assert_eq!(report.hypercalls(0x5c), 0);
        assert_eq!(report.serial_text(), "login:");
    }
}

#[cfg(test)]
mod monitor_tests;
