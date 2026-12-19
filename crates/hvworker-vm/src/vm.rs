//! The runner: owns a partition, its memory, the devices and the VMBus host, and runs one processor.

use crate::bus::{IoAccess, PortBus};
use crate::clock::{Clock, SystemClock};
use crate::hypercall::{Effect, HypercallHandler};
use crate::services::{HEARTBEAT_CLASS, IcChannel, IcKind, IcResults, TIMESYNC_CLASS};
use hvworker_boot::boot::{self, BOOT_CS, BOOT_DS, BootError};
use hvworker_sys::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_IO_PORT, ExitContext, GuestMemory, HResult, Partition,
    RegisterValue, Run, hypervisor_present, reg,
};
use hvworker_vmbus::message::Offer;
use hvworker_vmbus::{Host, HvMessage, PageMemory};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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
/// How often the run loop cancels the processor so that it can poll the rings and the deadline.
const TICK: Duration = Duration::from_millis(50);

/// Why a partition could not be built or started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmError {
    /// The hypervisor is not present (or the platform could not say).
    NoHypervisor,
    /// The boot plan could not be made.
    Boot(BootError),
    /// Only one processor is supported: the other processors are not created or run.
    UnsupportedProcessorCount(u8),
    /// The amount of guest memory does not fit this host's address space, or the host could not allocate it.
    Memory(u64),
    /// A segment of the boot plan did not fit the guest memory.
    Segment(u64),
    /// A platform call failed; the name is the call.
    Platform(&'static str, HResult),
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHypervisor => write!(f, "the hypervisor is not present"),
            Self::Boot(error) => write!(f, "boot plan: {error:?}"),
            Self::UnsupportedProcessorCount(n) => {
                write!(f, "{n} processors requested; only 1 is supported")
            }
            Self::Memory(bytes) => write!(f, "could not allocate {bytes} bytes of guest memory"),
            Self::Segment(gpa) => write!(f, "boot segment at {gpa:#x} does not fit the memory"),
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
    /// Exits handled.
    pub exits: u32,
    /// Cancellation ticks (the processor was interrupted by the 50 ms canceller).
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

    /// Prints the report to standard error in the prototype's layout.
    pub fn print(&self) {
        eprintln!(
            "ended: {} after {} exits, {:?}",
            self.ending, self.exits, self.elapsed
        );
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

/// A partition, one virtual processor and everything the monitor keeps for it.
pub struct Vm {
    // The partition is declared first so that it is dropped, and its mapping with it, before the memory it maps.
    partition: Partition,
    memory: GuestMemory,
    clock: Rc<dyn Clock>,
    bus: PortBus,
    hypercalls: HypercallHandler,
    host: Host,
    services: Vec<(IcKind, Offer)>,
    channels: Vec<IcChannel>,
    outbox: VecDeque<Vec<u8>>,
    results: IcResults,
    vmbus_log: Vec<String>,
    exits: u32,
    ticks: u32,
}

impl Vm {
    /// Boots a Linux bzImage: builds the boot plan, allocates `ram` bytes of guest memory at guest-physical 0, creates
    /// the partition with a local APIC, the synthetic interface and hypercall and unknown-SynIC exits, and sets the
    /// 64-bit entry registers. Nothing runs until [`Vm::run`].
    ///
    /// Only `cpus == 1` is supported.
    ///
    /// # Errors
    ///
    /// [`VmError`] for a missing hypervisor, an unsupported processor count, a kernel the loader rejects, memory that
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
            Rc::new(SystemClock::new()),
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
        clock: Rc<dyn Clock>,
    ) -> Result<Self, VmError> {
        if cpus != 1 {
            return Err(VmError::UnsupportedProcessorCount(cpus));
        }
        if hypervisor_present() != Ok(true) {
            return Err(VmError::NoHypervisor);
        }
        let plan = boot::plan(kernel, initrd, cmdline, ram, cpus).map_err(VmError::Boot)?;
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
        partition
            .create_vp(0)
            .map_err(platform("WHvCreateVirtualProcessor"))?;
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

        let services = default_services();
        let host = Host::new(services.iter().map(|(_, offer)| offer.clone()).collect());
        Ok(Self {
            partition,
            memory,
            bus: PortBus::new(clock.clone()),
            clock,
            hypercalls: HypercallHandler::new(),
            host,
            services,
            channels: Vec::new(),
            outbox: VecDeque::new(),
            results: IcResults::default(),
            vmbus_log: Vec::new(),
            exits: 0,
            ticks: 0,
        })
    }

    /// What the VM has seen so far, ending as `ending`.
    #[must_use]
    pub fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
        let now = self.clock.now();
        RunReport {
            ending,
            exits: self.exits,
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
        }
    }

    /// Runs the processor until the guest halts, an exit cannot be handled, a call fails or `deadline` has passed.
    ///
    /// A second thread cancels the run every 50 ms (a "tick"); on each tick, and after each exit, the loop services the
    /// opened channels, posts at most one queued message to the guest and checks the deadline.
    pub fn run(&mut self, deadline: Duration) -> RunReport {
        let started = std::time::Instant::now();
        let canceller = self.partition.canceller();
        let finished = AtomicBool::new(false);
        let ending = std::thread::scope(|scope| {
            scope.spawn(|| {
                while started.elapsed() < deadline && !finished.load(Ordering::Acquire) {
                    std::thread::sleep(TICK);
                    canceller.cancel(0);
                }
                canceller.cancel(0);
            });
            let ending = self.run_loop(started, deadline);
            finished.store(true, Ordering::Release);
            ending
        });
        self.report(ending, started.elapsed())
    }

    fn run_loop(&mut self, started: std::time::Instant, deadline: Duration) -> Ending {
        loop {
            self.service_channels();
            if !self.channels.is_empty() {
                self.post_next("(tick)");
            }
            let exit = match self.partition.run_once(0) {
                Ok(Run::Exited(exit)) => exit,
                Ok(Run::TimedOut(_)) => {
                    if started.elapsed() >= deadline {
                        return Ending::Deadline;
                    }
                    self.ticks += 1;
                    continue;
                }
                Err(error) => return Ending::Failed(format!("{error:?}")),
            };
            self.exits += 1;
            self.post_next("");
            let answered = match exit.reason {
                EXIT_IO_PORT => self.io_exit(&exit),
                EXIT_HYPERCALL => self.hypercall_exit(&exit),
                EXIT_HALT => return Ending::Halt { rip: exit.rip },
                _ => return Ending::Unhandled(format!("{exit:x?}")),
            };
            if let Err(error) = answered {
                return Ending::Failed(format!("answering exit at {:#x}: {error:?}", exit.rip));
            }
        }
    }

    /// Posts the message at the front of the outbox to SINT 2, if there is one. A refused post (the guest still holds the
    /// previous message in the slot) keeps it queued. `suffix` is added to the log line of a success.
    fn post_next(&mut self, suffix: &str) -> bool {
        let Some(message) = self.outbox.front() else {
            return false;
        };
        match self.partition.post_synic_message(0, SINT, message) {
            Ok(()) => {
                let line = if suffix.is_empty() {
                    format!("host channel message {}", slot_kind(message))
                } else {
                    format!("host channel message {} {suffix}", slot_kind(message))
                };
                self.vmbus_log.push(line);
                self.outbox.pop_front();
                true
            }
            Err(error) => {
                // The prototype logged refusals only in the exit paths; a tick that fails every 50 ms would flood the log.
                if suffix.is_empty() && self.vmbus_log.len() < 60 {
                    self.vmbus_log.push(format!("post failed: {error:?}"));
                }
                false
            }
        }
    }

    fn service_channels(&mut self) {
        let now = self.clock.now();
        let partition = &self.partition;
        let mut memory = Mem(&mut self.memory);
        let mut signal = |relid: u32| {
            let result =
                partition.signal_synic_event(0, 2, u16::try_from(relid).unwrap_or(u16::MAX));
            format!("signal event flag {relid}: {result:?}")
        };
        for channel in &mut self.channels {
            channel.service(
                &mut memory,
                now,
                &mut self.results,
                &mut self.vmbus_log,
                &mut signal,
            );
        }
    }

    fn io_exit(&mut self, exit: &ExitContext) -> Result<(), HResult> {
        let access = IoAccess::decode(exit.union_words[2]);
        let rax = self.bus.handle(exit.port, access, exit.union_words[4]);
        self.partition.set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(rax)),
                (reg::RIP, RegisterValue::from_u64(next_rip(exit))),
            ],
        )
    }

    fn hypercall_exit(&mut self, exit: &ExitContext) -> Result<(), HResult> {
        let (control, input) = (exit.union_words[2], exit.union_words[3]);
        let outcome =
            self.hypercalls
                .handle(control, input, &Mem(&mut self.memory), &mut self.host);
        if let Effect::PostMessage {
            size,
            kind,
            replies,
            ..
        } = outcome.effect
        {
            self.vmbus_log
                .push(format!("guest channel message {kind:?} ({size} bytes)"));
            self.queue(&replies);
            self.discover_channels();
        }
        self.partition.set_registers(
            0,
            &[
                (reg::RAX, RegisterValue::from_u64(outcome.status)),
                (reg::RIP, RegisterValue::from_u64(next_rip(exit))),
            ],
        )?;
        while self.outbox.front().is_some() {
            if !self.post_next("") {
                break;
            }
        }
        Ok(())
    }

    fn queue(&mut self, replies: &[HvMessage]) {
        self.outbox
            .extend(replies.iter().map(|m| m.to_bytes().to_vec()));
    }

    /// Starts an exchange on every channel the guest has opened since the last call.
    fn discover_channels(&mut self) {
        let relids: Vec<u32> = self.host.channels().iter().map(|c| c.open.relid).collect();
        for relid in relids {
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
                self.channels
                    .push(IcChannel::new(relid, kind, send, recv, self.clock.now()));
            }
        }
    }
}

fn next_rip(exit: &ExitContext) -> u64 {
    exit.rip + u64::from(exit.instruction_length)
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
    fn more_than_one_processor_is_refused_before_anything_is_created() {
        let error =
            Vm::boot_linux_with_clock(&[], &[], "", 1 << 20, 2, Rc::new(SystemClock::new()))
                .err()
                .unwrap();
        assert_eq!(error, VmError::UnsupportedProcessorCount(2));
        assert!(error.to_string().contains("only 1"));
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
            ticks: 0,
            elapsed: Duration::ZERO,
            port_counts: BTreeMap::new(),
            hypercall_counts: counts,
            hypercall_log: Vec::new(),
            vmbus_log: Vec::new(),
            serial: b"login:".to_vec(),
            channels: Vec::new(),
            ic: IcResults::default(),
        };
        assert_eq!(report.hypercalls(0x5d), 4);
        assert_eq!(report.hypercalls(0x5c), 0);
        assert_eq!(report.serial_text(), "login:");
    }
}
