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
use crate::chipset_host::{ChipsetHost, ChipsetReport};
use crate::clock::{Clock, SystemClock};
use crate::devices::SleepRegs;
use crate::hypercall::{Effect, HypercallHandler};
use crate::msr::{MsrHandler, MsrOutcome, MsrReport, UnknownMsrPolicy};
use crate::pci_host::{BoxedNetBackend, PciDeviceReport, PciDevices, PciExtras, PciHost};
use crate::services::{
    HEARTBEAT_CLASS, IcChannel, IcKind, IcResults, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS,
};
use hvworker_boot::boot::{self, BOOT_CS, BOOT_DS, BootError};
use hvworker_sys::mmio::{self, MmioKind};
use hvworker_sys::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_IO_PORT, EXIT_MEMORY_ACCESS, EXIT_MSR_ACCESS, ExitContext,
    GuestMemory, HResult, InterruptControl, Partition, REG_PENDING_EVENT, RegisterValue, Run,
    hypervisor_present, reg,
};
use hvworker_vmbus::message::Offer;
use hvworker_vmbus::probe::{
    ChannelId, MAX_PROBE_BYTES, MAX_PROBE_EVENTS, MAX_PROBE_PACKETS, ProbeEvent, ProbeRecord,
    ProbeResponder, ProbeStats,
};
use hvworker_vmbus::{Host, HvMessage, PageMemory};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// `WHvPartitionPropertyCodeExtendedVmExits`.
const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
/// `WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks`.
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
/// `WHvPartitionPropertyCodeLocalApicEmulationMode`; 1 is xApic.
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
/// The extended exits the prototype requested: the hypercall exit (bit 5) and the unknown-SynIC-connection exit
/// (bit 10), as `docs/linux-guest-plan.md` step 4 and `ROADMAP.md` row `feas.synic` record them. Bit 1 (`X64MsrExit`) lets the
/// MSR action list of `crate::msr` return an access as an exit; no MSR outside that list exits.
const EXITS: u64 = (1 << 1) | (1 << 5) | (1 << 10);
/// The synthetic feature mask the prototype settled on: present, Hv1, run time, reference counter, SynIC, timers,
/// interrupt control, hypercall MSRs, VP index.
const SYNTHETIC_MASK: u64 = 0x0040_05ff;
/// The SINT the host's messages and event flags go to.
const SINT: u32 = 2;
/// `WHvRunVpExitReasonX64ApicEoi` (`WinHvPlatformDefs.h:2817`): the guest acknowledged a level-triggered interrupt. The exit
/// context is the vector (`WHV_X64_APIC_EOI_CONTEXT`, :3268). Never observed here: see [`crate::chipset_host`].
const EXIT_APIC_EOI: u32 = 0x0000_0009;
/// The most virtual processors a [`Vm`] runs. Each has a host thread and an outbox; the limit is a sanity bound, not a
/// measured one: only 1 and 2 have been run (`docs/smp-plan.md`).
pub const MAX_CPUS: u8 = 8;
/// How long after the last servicing pass the monitor looks again while a host message is still queued for a processor
/// (`Monitor::outboxes`). The one case that needs it: a post is refused while the guest holds the previous message in the
/// `SynIC` slot, and the guest's end-of-message write that frees the slot is handled by the hypervisor and produces no exit,
/// so nothing else would say that a retry can succeed.
const OUTBOX_RETRY: Duration = Duration::from_millis(10);
/// The console lines with which the guest kernel announces the end of `reboot(2)` with `LINUX_REBOOT_CMD_POWER_OFF`.
/// A kernel with no power-off handler turns a power-off into a halt, so the first line is what the prototype's guest
/// printed.
const POWER_OFF_LINES: [&str; 2] = ["reboot: System halted", "reboot: Power down"];
/// Most host messages queued for one processor's `SynIC` slot. The guest decides whether it frees the slot, so without a bound
/// a guest that never does (and keeps asking for offers) grows the queue for ever; the newest message past the bound is
/// dropped and counted in [`RunReport::outbox_dropped`]. The host's choice, not an observed value.
pub const MAX_OUTBOX: usize = 256;
/// Most lines of [`RunReport::vmbus_log`], the last of them the note that the log is full; later lines are counted in
/// [`RunReport::vmbus_log_dropped`]. The host's choice.
pub const MAX_VMBUS_LOG_LINES: usize = 2000;
/// Most refused-post lines written to the log; every refusal is counted in [`RunReport::post_refusals`]. The host's choice.
const MAX_REFUSAL_LINES: u64 = 8;
/// The ACPI PM1a event block (status, enable) port, chosen outside every port the bus and the PCI host use (0x40 to 0x43, 0x61,
/// 0x70 and 0x71, 0x3F8 to 0x3FF, 0xCF8 to 0xCFF).
pub const PM1A_EVT_PORT: u16 = 0x600;
/// The ACPI PM1a control block port.
pub const PM1A_CNT_PORT: u16 = 0x604;
/// The hardware-reduced sleep control register port.
pub const SLEEP_CONTROL_PORT: u16 = 0x608;
/// The hardware-reduced sleep status register port.
pub const SLEEP_STATUS_PORT: u16 = 0x609;
/// The `SLP_TYPa` of the guest's `\_S5_` object.
pub const S5_SLP_TYP: u8 = 5;
/// The interrupt the FADT names as the SCI (never raised).
const SCI_INT: u16 = 9;
/// How long (wall clock) the console-text fallback waits after the kernel's power-off line before ending the run itself. The
/// kernel prints `reboot: Power down` and then writes the ACPI sleep register within a few milliseconds; the port write is the
/// primary signal and the text only decides when no write comes.
const POWER_OFF_GRACE: Duration = Duration::from_millis(300);
/// How long after the last servicing pass the monitor looks again while an IC channel waits for the guest's reply. The one
/// case that needs it: a guest that writes its reply to the ring without raising the host's signal (a guest that skips the
/// signal when it believes the ring was not empty, or one that signals through the monitor page, which has not been
/// observed); with a signal the reply arrives as an exit. Once every channel has answered nothing polls.
const REPLY_POLL: Duration = Duration::from_millis(50);
/// How long after the last servicing pass the monitor looks again while a network pump hook is installed
/// ([`VmConfig::net_pump`]): a frame that another port of the switch (a peer, a second guest) queues for the guest raises no
/// exit. The host's choice, the same as [`REPLY_POLL`].
const NET_POLL: Duration = Duration::from_millis(50);

/// The lowest address of the I/O APIC page (`0xFEC0_0000`; the HPET at `0xFED0_0000` and the local APIC page at
/// `0xFEE0_0000` are above it): guest memory may not reach it.
pub const LOWEST_CHIPSET_MMIO: u64 = 0xFEC0_0000;

/// The most guest memory `config` allows: up to the 32-bit PCI window at [`crate::pci_host::MEM32_BASE`] (`0xC000_0000`)
/// when the configuration has a PCI device (one of [`PciDevices`] or one of [`PciExtras`], such as a GPU), else up to [`LOWEST_CHIPSET_MMIO`]. The boot plan alone accepts up to
/// 4 GiB, which would put RAM under those windows (the e820 map would claim memory the monitor answers as MMIO).
#[must_use]
pub fn ram_limit(config: &VmConfig) -> u64 {
    if config.pci_devices().any() || config.extras.any() {
        crate::pci_host::MEM32_BASE
    } else {
        LOWEST_CHIPSET_MMIO
    }
}

fn check_ram(ram: u64, config: &VmConfig) -> Result<(), VmError> {
    let limit = ram_limit(config);
    if ram > limit {
        return Err(VmError::RamOverlapsMmio { ram, limit });
    }
    Ok(())
}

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
    /// The guest memory would reach `limit`, the lowest address of a device window the monitor emulates (see
    /// [`ram_limit`]); RAM and MMIO may not overlap.
    RamOverlapsMmio {
        /// The amount of memory asked for.
        ram: u64,
        /// The most that is allowed with this configuration.
        limit: u64,
    },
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
            Self::RamOverlapsMmio { ram, limit } => write!(
                f,
                "{ram:#x} bytes of guest memory would overlap the device windows from {limit:#x}"
            ),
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
    /// The guest accepted the host's shutdown request and powered off. The primary signal is the guest's ACPI
    /// sleep-control write (port 0x608, `SLP_EN` with the S5 type); the fallback is the console text `reboot: Power down`
    /// or `reboot: System halted` (from the kernel's `kernel_power_off` and `kernel_halt`), needed because a halted
    /// processor with interrupts off produces no exit under the hypervisor's local APIC emulation (`docs/vmbus-observed.md`).
    GuestPoweredOff,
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
            Self::GuestPoweredOff => write!(f, "guest powered off"),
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

/// Why the monitor woke without an exit, counted over the life of the [`Vm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeCounts {
    /// A host timer was due: an IC channel's negotiation delay ran out.
    pub timer: u32,
    /// A queued host message (10 ms) or an unanswered IC request (50 ms) had waited that long with no exit.
    pub poll: u32,
    /// Something host-side produced work for a device (console input) and said so through the monitor's waker.
    pub input: u32,
    /// A processor's run ended without an exit, for a reason this monitor did not give.
    pub cancelled: u32,
}

impl WakeCounts {
    /// All wake-ups.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.timer + self.poll + self.input + self.cancelled
    }
}

/// Why the monitor woke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WakeReason {
    Timer,
    Poll,
    Input,
    Cancelled,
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
    /// Servicing passes the monitor made without an exit to cause them (the sum of [`RunReport::wake_counts`]).
    pub wakeups: u32,
    /// Those passes by reason.
    pub wake_counts: WakeCounts,
    /// Times the monitor cancelled the processors: once per run that ended, to stop the others. Nothing else cancels.
    pub cancels: u32,
    /// Wall-clock time of the last run.
    pub elapsed: Duration,
    /// I/O port accesses by port.
    pub port_counts: BTreeMap<u16, u32>,
    /// Hypercalls by call code.
    pub hypercall_counts: BTreeMap<u16, u32>,
    /// The first hypercalls, one line each.
    pub hypercall_log: Vec<String>,
    /// The VMBus and IC exchange, one line per event, at most [`MAX_VMBUS_LOG_LINES`].
    pub vmbus_log: Vec<String>,
    /// Lines [`RunReport::vmbus_log`] did not keep for want of room.
    pub vmbus_log_dropped: u64,
    /// Posts to a processor's `SynIC` slot the platform refused (the guest still held the previous message), over all
    /// retries. Only the first few are logged.
    pub post_refusals: u64,
    /// Host messages dropped because a processor's outbox already held [`MAX_OUTBOX`] (the guest never freed its slot).
    pub outbox_dropped: u64,
    /// Whether the guest wrote `SLP_EN` with the S5 sleep type to the ACPI PM1a control register: the primary power-off signal.
    /// False when the run ended by the console-text fallback or not at all.
    pub pm1a_powered_off: bool,
    /// The first [`crate::devices::Uart16550::MAX_OUTPUT`] bytes the guest wrote to the serial port.
    pub serial: Vec<u8>,
    /// Serial bytes past that, counted and not kept.
    pub serial_dropped: u64,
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
    /// What each PCI device did, in slot order: name, slot, final status, DRIVER_OK seen, queue notifications, MSI-X
    /// messages delivered, counters. Empty when the VM has no PCI host.
    pub pci_devices: Vec<PciDeviceReport>,
    /// Page frame numbers the balloon driver inflated and had not deflated at the end (empty without a balloon).
    pub balloon_inflated: Vec<u32>,
    /// The Ethernet frames the guest sent through the network device (empty without one).
    pub net_frames: Vec<Vec<u8>>,
    /// What the I/O APIC, HPET and RTC did; None unless [`VmConfig::chipset`] was set.
    pub chipset: Option<ChipsetReport>,
    /// What the VMBus probe channels of [`VmConfig::probe`] saw and sent, oldest first over all of them (empty without
    /// one). Capped at [`MAX_PROBE_PACKETS`] packets, [`MAX_PROBE_EVENTS`] other records and [`MAX_PROBE_BYTES`] bytes
    /// for the whole run; what did not fit is counted in [`RunReport::probe_dropped`]. The guest chose every byte:
    /// nothing here is interpreted.
    pub probe_log: Vec<ProbeRecord>,
    /// Records kept out of [`RunReport::probe_log`]: those the run-wide caps refused plus those each probe's own caps
    /// refused before the monitor took them.
    pub probe_dropped: u64,
    /// The counters of all the probe channels added together (zero without one): memory operations refused (by
    /// reason), replies deferred or dropped, polls limited by the memory budget. See [`ProbeStats`].
    pub probe_stats: ProbeStats,
    /// The MSR accesses the monitor answered (`crate::msr::RULES`), per entry, and the exits it could not answer.
    pub msr: MsrReport,
    /// Times the monitor called the [`VmConfig::net_pump`] hook, over the life of the [`Vm`] (0 without one).
    pub net_pump_calls: u64,
}

/// The text of a report's probe log: each record's [`Display`](fmt::Display) form (a header line and a hexdump), then
/// a line counting the records the caps dropped, if any. Empty when no probe was configured. For a command-line
/// program to print.
#[must_use]
pub fn probe_report_text(report: &RunReport) -> String {
    let mut text = String::new();
    for record in &report.probe_log {
        let _ = write!(text, "{record}");
    }
    if report.probe_dropped > 0 {
        let _ = writeln!(
            text,
            "probe: {} records past the caps were not kept",
            report.probe_dropped
        );
    }
    let s = &report.probe_stats;
    if s.memory_failures
        + s.replies_dropped
        + s.replies_deferred
        + s.backpressure_polls
        + s.budget_limited_polls
        > 0
    {
        let r = &s.memory_failure_reasons;
        let _ = writeln!(
            text,
            "probe: memory operations refused {} (too large {}, out of range {}, not backed {}, too many per call {}, poll budget {}); polls stopped by the memory budget {}; replies dropped {}, deferred for a full ring {}, polls held by a full ring {}",
            s.memory_failures,
            r.too_large,
            r.out_of_range,
            r.unbacked,
            r.too_many_ops,
            r.poll_budget,
            s.budget_limited_polls,
            s.replies_dropped,
            s.replies_deferred,
            s.backpressure_polls
        );
    }
    text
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

    /// Prints the report to standard error in the prototype's layout, the probe records included (once).
    pub fn print(&self) {
        eprint!("{}", self.diagnostics());
    }

    /// The text [`RunReport::print`] writes.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one line of text per counter of the report
    pub fn diagnostics(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "ended: {} after {} exits, {:?}",
            self.ending, self.exits, self.elapsed
        );
        let _ = writeln!(out, "exits per vp: {:?}", self.vp_exits);
        let _ = writeln!(
            out,
            "channels: {:?} wakeups {} {:?} cancels {}",
            self.channels, self.wakeups, self.wake_counts, self.cancels
        );
        let _ = writeln!(
            out,
            "io ports (port: count): {}",
            crate::report::port_counts_text(&self.port_counts)
        );
        let _ = writeln!(
            out,
            "hypercall codes (code: count): {:x?}",
            self.hypercall_counts
        );
        for line in &self.vmbus_log {
            let _ = writeln!(out, "vmbus: {line}");
        }
        if self.vmbus_log_dropped + self.post_refusals + self.outbox_dropped + self.serial_dropped
            > 0
        {
            let _ = writeln!(
                out,
                "limits: vmbus log lines dropped {}, refused posts {}, outbox messages dropped {}, serial bytes dropped {}",
                self.vmbus_log_dropped,
                self.post_refusals,
                self.outbox_dropped,
                self.serial_dropped
            );
        }
        for line in &self.hypercall_log {
            let _ = writeln!(out, "hypercall: {line}");
        }
        for line in &self.pci_log {
            let _ = writeln!(out, "pci: {line}");
        }
        if let Some(status) = self.console_status {
            let _ = writeln!(
                out,
                "console: status {status:#x} driver_ok_seen {} msi {} dropped {} output {:?}",
                self.console_driver_ok,
                self.msi_delivered,
                self.msi_dropped,
                self.console_text()
            );
        }
        for device in &self.pci_devices {
            let _ = writeln!(
                out,
                "pci device {} slot {}: status {:#x} driver_ok_seen {} notifies {:?} msi {} {:?}",
                device.name,
                device.slot,
                device.status,
                device.driver_ok_seen,
                device.queue_notifies,
                device.msi_delivered,
                device.counters
            );
        }
        if let Some(chipset) = &self.chipset {
            let _ = writeln!(
                out,
                "chipset: ioapic {} hpet {} rtc {} refused {} deliveries {} (level {}) hpet fires {} messages {} dropped {} failures {} eois {} hpet counter {}",
                chipset.ioapic_accesses,
                chipset.hpet_accesses,
                chipset.rtc_accesses,
                chipset.refused,
                chipset.ioapic_deliveries,
                chipset.level_deliveries,
                chipset.hpet_fires,
                chipset.hpet_messages,
                chipset.dropped,
                chipset.request_failures,
                chipset.eois,
                chipset.hpet_counter
            );
            let _ = writeln!(
                out,
                "chipset i/o apic entries (pin, raw, unmasked): {:x?}",
                chipset.ioapic_entries
            );
            for line in &chipset.log {
                let _ = writeln!(out, "chipset: {line}");
            }
        }
        let probe = probe_report_text(self);
        if !probe.is_empty() {
            let _ = writeln!(
                out,
                "----- vmbus probe ({} records) -----",
                self.probe_log.len()
            );
            let _ = write!(out, "{probe}");
        }
        let _ = writeln!(out, "pm1a power-off write seen: {}", self.pm1a_powered_off);
        let _ = writeln!(
            out,
            "----- serial output ({} bytes) -----",
            self.serial.len()
        );
        let _ = writeln!(out, "{}", self.serial_text());
        let _ = writeln!(out, "----- end -----");
        out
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
/// The power-management registers every guest of a [`Vm`] is told about.
fn power_management() -> hvworker_boot::acpi::PowerManagement {
    hvworker_boot::acpi::PowerManagement {
        pm1a_evt_blk: PM1A_EVT_PORT,
        pm1a_cnt_blk: PM1A_CNT_PORT,
        sci_int: SCI_INT,
        slp_typ_s5: S5_SLP_TYP,
        hw_reduced: true,
        sleep_control: SLEEP_CONTROL_PORT,
        sleep_status: SLEEP_STATUS_PORT,
    }
}

/// The MADT's description of the chipset: one I/O APIC whose ID is the processor count (so that it differs from every local
/// APIC ID), at [`crate::chipset_host::IOAPIC_BASE`], GSI base 0, and no interrupt source override.
fn chipset_tables(cpus: u8) -> hvworker_boot::acpi::Chipset {
    hvworker_boot::acpi::Chipset {
        ioapic: hvworker_boot::acpi::IoApicEntry {
            id: cpus,
            address: u32::try_from(crate::chipset_host::IOAPIC_BASE).unwrap_or(0xFEC0_0000),
            gsi_base: 0,
        },
        overrides: Vec::new(),
        rtc_irq: Some(crate::chipset_host::RTC_PIN),
    }
}

/// The host's calendar time as Unix seconds, the RTC's starting point.
fn wall_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0))
}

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

/// The instance GUID bytes of the heartbeat offer.
pub const HEARTBEAT_INSTANCE: [u8; 16] = [0x11; 16];
/// The instance GUID bytes of the time-sync offer.
pub const TIMESYNC_INSTANCE: [u8; 16] = [0x22; 16];
/// The instance GUID bytes of the shutdown offer, present when [`VmConfig::shutdown`] or [`VmConfig::shutdown_after`] is set.
pub const SHUTDOWN_INSTANCE: [u8; 16] = [0x33; 16];
/// The instance GUID bytes of the KVP offer, present when [`VmConfig::kvp`] or [`VmConfig::kvp_probe`] is set.
pub const KVP_INSTANCE: [u8; 16] = [0x44; 16];

/// The services the VM offers: heartbeat as relid 1 and time sync as relid 2.
fn default_services() -> Vec<(IcKind, Offer)> {
    vec![
        (
            IcKind::Heartbeat,
            Offer::new(HEARTBEAT_CLASS, HEARTBEAT_INSTANCE, 1),
        ),
        (
            IcKind::TimeSync,
            Offer::new(TIMESYNC_CLASS, TIMESYNC_INSTANCE, 2),
        ),
    ]
}

/// The services a [`VmConfig`] asks for: the defaults, then shutdown as relid 3 and KVP as relid 4 when configured.
fn configured_services(config: &VmConfig) -> Vec<(IcKind, Offer)> {
    let mut services = default_services();
    if config.shutdown || config.shutdown_after.is_some() {
        services.push((
            IcKind::Shutdown,
            Offer::new(SHUTDOWN_CLASS, SHUTDOWN_INSTANCE, 3),
        ));
    }
    if config.kvp || config.kvp_probe {
        services.push((IcKind::Kvp, Offer::new(KVP_CLASS, KVP_INSTANCE, 4)));
    }
    services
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
    /// Host messages dropped because an outbox held [`MAX_OUTBOX`].
    outbox_dropped: u64,
    /// Posts the platform refused, over all retries.
    post_refusals: u64,
    results: IcResults,
    vmbus_log: VmbusLog,
    /// Channels whose open was logged as having no service, so that it is said once per relid.
    unserved_noted: std::collections::BTreeSet<u32>,
    vp_exits: Vec<u32>,
    wake_counts: WakeCounts,
    cancels: u32,
    /// Clock time of the last servicing pass, from an exit or a wake-up; the retry and poll intervals run from it.
    last_service: Duration,
    /// The PCI bus and its console, when the VM was configured with one.
    pci: Option<PciHost>,
    /// The I/O APIC, HPET and RTC, when [`VmConfig::chipset`] asked for them.
    chipset: Option<ChipsetHost>,
    /// The MSRs the monitor answers itself (`crate::msr`).
    msrs: MsrHandler,
    /// Where processor threads and wakers send; the monitor holds the sender so that it can hand out [`Waker`]s.
    requests: mpsc::Sender<Request>,
    inbox: mpsc::Receiver<Request>,
    /// Bytes [`ConsoleInput`] handles queued and the monitor has not yet given the console.
    input_queue: Arc<Mutex<Vec<u8>>>,
    /// A balloon target [`BalloonControl`] handles queued and the monitor has not yet given the balloon.
    balloon_queue: Arc<Mutex<Option<u32>>>,
    /// Set by [`ShutdownControl::request`]; the monitor hands it to the shutdown channel and clears it.
    shutdown_flag: Arc<AtomicBool>,
    /// Seconds after a shutdown channel opens that its request is sent without a handle ([`VmConfig::shutdown_after`]).
    shutdown_after: Option<Duration>,
    /// Probe the KVP channel with an enumerate request once negotiated ([`VmConfig::kvp_probe`]).
    kvp_probe: bool,
    /// When the console-text fallback first saw the kernel's power-off line.
    power_line_seen: Option<Instant>,
    /// How many serial bytes ([`Uart16550::total_written`]) have been scanned for a power-off line.
    power_scanned: u64,
    /// Whether a power-off line has appeared on the serial port.
    power_line_found: bool,
    /// Bytes examined by the power-off scan, over the run (for the tests: the scan looks at each new byte once).
    #[cfg_attr(not(test), allow(dead_code))]
    power_scan_work: u64,
    /// Live output to a sink ([`VmConfig::follow`]).
    follow: Option<crate::follow::FollowPump>,
    /// The probe channels offered ([`VmConfig::probe`]), by channel.
    probes: Vec<ChannelId>,
    /// Probe channels the guest has opened.
    probes_open: std::collections::BTreeSet<u32>,
    /// What the probes recorded, held for the report under the caps of [`RunReport::probe_log`].
    probe_log: ProbeLog,
    /// The host-side network pump ([`VmConfig::net_pump`]).
    net_pump: Option<NetPump>,
    /// Calls of the pump so far.
    net_pump_calls: u64,
}

/// The VMBus and IC log of a run: at most [`MAX_VMBUS_LOG_LINES`] lines, the last of them a note that the log is full,
/// and a count of the lines past that. Guest actions cause lines, so the bound is on the host's side.
#[derive(Debug, Default)]
struct VmbusLog {
    lines: Vec<String>,
    dropped: u64,
}

impl VmbusLog {
    fn push(&mut self, line: String) {
        if self.lines.len() + 1 < MAX_VMBUS_LOG_LINES {
            self.lines.push(line);
            return;
        }
        if self.lines.len() + 1 == MAX_VMBUS_LOG_LINES {
            self.lines.push(format!(
                "vmbus log full at {MAX_VMBUS_LOG_LINES} lines; later lines are counted, not kept"
            ));
        }
        self.dropped += 1;
    }
}

impl std::ops::Deref for VmbusLog {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.lines
    }
}

/// The probe records of a run, capped across the whole run.
#[derive(Debug, Default)]
struct ProbeLog {
    records: Vec<ProbeRecord>,
    packets: usize,
    events: usize,
    bytes: usize,
    dropped: u64,
}

impl ProbeLog {
    /// The bytes a record holds beyond its fixed fields, as the probe counts them.
    fn cost(event: &ProbeEvent) -> usize {
        match event {
            ProbeEvent::Opened { user_data, .. } => user_data.len(),
            ProbeEvent::Packet(packet) => packet.bytes.len(),
            ProbeEvent::Stalled { bytes, .. } => bytes.len(),
            ProbeEvent::Reply { reply, .. } => reply.payload.len(),
            ProbeEvent::Closed | ProbeEvent::Gpadl { .. } => 0,
        }
    }

    fn push(&mut self, record: ProbeRecord) {
        let cost = Self::cost(&record.event);
        let is_packet = matches!(record.event, ProbeEvent::Packet(_));
        let room = if is_packet {
            self.packets < MAX_PROBE_PACKETS
        } else {
            self.events < MAX_PROBE_EVENTS
        } && self.bytes.saturating_add(cost) <= MAX_PROBE_BYTES;
        if !room {
            self.dropped += 1;
            return;
        }
        self.bytes += cost;
        if is_packet {
            self.packets += 1;
        } else {
            self.events += 1;
        }
        self.records.push(record);
    }
}

/// A handle for asking the guest to shut down from another thread while [`Vm::run`] is running. Cloneable; the monitor is
/// woken and, as soon as the shutdown channel is negotiated, sends one shutdown request (flags 0, reason 0). Taken from
/// [`Vm::request_shutdown`]. Does nothing for the guest when the VM was not configured with [`VmConfig::shutdown`].
#[derive(Clone)]
pub struct ShutdownControl {
    flag: Arc<AtomicBool>,
    wake: mpsc::Sender<Request>,
}

impl ShutdownControl {
    /// Asks for the shutdown request and wakes the monitor.
    pub fn request(&self) {
        self.flag.store(true, Ordering::Release);
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }
}

/// A handle for feeding the console from another thread while [`Vm::run`] is running. Cloneable; the bytes reach the
/// guest as soon as it has receive buffers, and the monitor is woken to deliver them at once rather than at some later
/// poll. Taken from [`Vm::console_input`].
#[derive(Clone)]
pub struct ConsoleInput {
    queue: Arc<Mutex<Vec<u8>>>,
    wake: mpsc::Sender<Request>,
}

impl ConsoleInput {
    /// Queues `bytes` for the console and wakes the monitor. Does nothing for the guest when the VM has no console.
    pub fn push(&self, bytes: &[u8]) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.extend_from_slice(bytes);
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }

    /// The monitor recomputes how long to wait. No servicing pass is made.
    #[cfg(test)]
    fn recompute(&self) {
        let _ = self.wake.send(Request::Recompute);
    }
}

/// A handle for setting the balloon target from another thread while [`Vm::run`] is running. Cloneable; the monitor is
/// woken, sets the target and raises the balloon's configuration-change interrupt at once. Taken from
/// [`Vm::balloon_control`].
#[derive(Clone)]
pub struct BalloonControl {
    target: Arc<Mutex<Option<u32>>>,
    wake: mpsc::Sender<Request>,
}

impl BalloonControl {
    /// Asks the guest for `pages` pages (4 KiB units) in the balloon. Does nothing for the guest when the VM has no
    /// balloon.
    pub fn set_target_pages(&self, pages: u32) {
        if let Ok(mut target) = self.target.lock() {
            *target = Some(pages);
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }
}

impl Monitor {
    /// Installs the PCI host. With none, the configuration ports are still answered as an empty bus with a host bridge
    /// (`crate::empty_pci`); with one, the host answers them and the empty bus is not installed.
    fn set_pci(&mut self, pci: Option<PciHost>) {
        if pci.is_none() {
            self.bus.set_empty_pci();
        }
        self.pci = pci;
    }

    fn new(memory: GuestMemory, clock: Arc<dyn Clock>, cpus: u32) -> Self {
        let services = default_services();
        let host = Host::new(services.iter().map(|(_, offer)| offer.clone()).collect());
        let count = usize::try_from(cpus).unwrap_or(1);
        let (requests, inbox) = mpsc::channel();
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
            outbox_dropped: 0,
            post_refusals: 0,
            results: IcResults::default(),
            vmbus_log: VmbusLog::default(),
            unserved_noted: std::collections::BTreeSet::new(),
            vp_exits: vec![0; count],
            wake_counts: WakeCounts::default(),
            cancels: 0,
            last_service: Duration::ZERO,
            pci: None,
            chipset: None,
            msrs: MsrHandler::new(count),
            requests,
            inbox,
            input_queue: Arc::new(Mutex::new(Vec::new())),
            balloon_queue: Arc::new(Mutex::new(None)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_after: None,
            kvp_probe: false,
            power_line_seen: None,
            power_scanned: 0,
            power_line_found: false,
            power_scan_work: 0,
            follow: None,
            probes: Vec::new(),
            probes_open: std::collections::BTreeSet::new(),
            probe_log: ProbeLog::default(),
            net_pump: None,
            net_pump_calls: 0,
        }
    }

    /// Offers the services `config` asks for. Called once, before the first run.
    fn configure_services(&mut self, config: &VmConfig) {
        self.services = configured_services(config);
        self.host = Host::new(
            self.services
                .iter()
                .map(|(_, offer)| offer.clone())
                .collect(),
        );
        self.shutdown_after = config.shutdown_after;
        self.msrs.set_policy(config.unknown_msr);
        self.kvp_probe = config.kvp_probe;
        self.follow = config.follow.clone().map(crate::follow::FollowPump::new);
        self.net_pump.clone_from(&config.net_pump);
        self.probes.clear();
        for spec in &config.probe {
            let id = self.host.offer_probe(spec.class, spec.instance, &spec.name);
            if let Some(factory) = &spec.responder {
                self.host.set_probe_responder(id, (factory.0)());
            }
            self.probes.push(id);
        }
    }

    fn shutdown_control(&self) -> ShutdownControl {
        ShutdownControl {
            flag: self.shutdown_flag.clone(),
            wake: self.requests.clone(),
        }
    }

    fn balloon_control(&self) -> BalloonControl {
        BalloonControl {
            target: self.balloon_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    fn console_input(&self) -> ConsoleInput {
        ConsoleInput {
            queue: self.input_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    /// Moves what [`ConsoleInput::push`] queued into the console.
    fn take_pushed_input(&mut self) {
        let bytes = self
            .input_queue
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default();
        let target = self
            .balloon_queue
            .lock()
            .ok()
            .and_then(|mut target| target.take());
        if let Some(pci) = self.pci.as_mut() {
            if !bytes.is_empty() {
                pci.push_input(&bytes);
            }
            if let Some(pages) = target {
                let changed = pci.set_balloon_target(pages);
                pci.note(format!(
                    "balloon target {pages} pages from the host (changed: {changed})"
                ));
            }
        }
    }

    fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
        let now = self.clock.now();
        RunReport {
            ending,
            exits: self.vp_exits.iter().sum(),
            vp_exits: self.vp_exits.clone(),
            wakeups: self.wake_counts.total(),
            wake_counts: self.wake_counts,
            cancels: self.cancels,
            elapsed,
            port_counts: self.bus.counts().clone(),
            hypercall_counts: self.hypercalls.counts().clone(),
            hypercall_log: self.hypercalls.log().to_vec(),
            vmbus_log: self.vmbus_log.lines.clone(),
            vmbus_log_dropped: self.vmbus_log.dropped,
            post_refusals: self.post_refusals,
            outbox_dropped: self.outbox_dropped,
            pm1a_powered_off: self.bus.pm1a_powered_off(),
            serial: self.bus.uart().output().to_vec(),
            serial_dropped: self.bus.uart().dropped(),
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
            pci_devices: self
                .pci
                .as_ref()
                .map(PciHost::device_reports)
                .unwrap_or_default(),
            balloon_inflated: self
                .pci
                .as_ref()
                .map(PciHost::balloon_inflated)
                .unwrap_or_default(),
            net_frames: self
                .pci
                .as_ref()
                .map(PciHost::net_frames)
                .unwrap_or_default(),
            chipset: self.chipset.as_ref().map(ChipsetHost::report),
            probe_log: self.probe_log.records.clone(),
            probe_dropped: self.probe_log.dropped
                + self
                    .probes
                    .iter()
                    .filter_map(|&id| self.host.probe_stats(id))
                    .map(|stats| stats.packets_overflowed + stats.events_overflowed)
                    .sum::<u64>(),
            probe_stats: {
                let mut total = ProbeStats::default();
                for stats in self
                    .probes
                    .iter()
                    .filter_map(|&id| self.host.probe_stats(id))
                {
                    total.merge(&stats);
                }
                total
            },
            msr: self.msrs.report(),
            net_pump_calls: self.net_pump_calls,
        }
    }

    /// The monitor woke with no exit to answer: count why, pump the console, deliver its interrupts and service the
    /// channels and outboxes. No processor is cancelled: the hypervisor and the guest memory are reachable from this
    /// thread while the processors run, as `housekeep` already relied on when an exit of one processor posted to another.
    fn service(&mut self, hv: &impl Hypervisor, reason: WakeReason) {
        match reason {
            WakeReason::Timer => self.wake_counts.timer += 1,
            WakeReason::Poll => self.wake_counts.poll += 1,
            WakeReason::Input => self.wake_counts.input += 1,
            WakeReason::Cancelled => self.wake_counts.cancelled += 1,
        }
        if reason == WakeReason::Input {
            self.take_pushed_input();
        }
        self.pump_net();
        self.pump_console();
        self.deliver_msi(hv);
        self.deliver_chipset(hv);
        self.housekeep(hv, true);
    }

    /// Calls the network pump hook once, if there is one, with the monitor's clock in milliseconds. Called at most once per
    /// servicing pass and once per memory exit (a device register or queue kick): one call is a switch poll of at most 64
    /// frames and a peer poll of at most 64, so the work per pass is bounded. It runs before [`Monitor::pump_console`],
    /// whose device pass then takes what the hook delivered to the guest's port.
    fn pump_net(&mut self) {
        let Some(pump) = &self.net_pump else {
            return;
        };
        let millis = u64::try_from(self.clock.now().as_millis()).unwrap_or(u64::MAX);
        pump.call(millis);
        self.net_pump_calls += 1;
    }

    /// Hands the follow sink, if any, the serial and console bytes written since the last call.
    fn pump_follow(&mut self) {
        if let Some(follow) = self.follow.as_mut() {
            let uart = self.bus.uart();
            let console = self.pci.as_ref().map_or(&[][..], PciHost::output);
            follow.pump(uart.output(), uart.dropped(), console);
        }
    }

    fn pump_console(&mut self) {
        if let Some(pci) = self.pci.as_mut() {
            pci.pump(&mut self.memory);
        }
    }

    /// The earliest clock time at which something is due without an exit, and what it is. `None` when nothing is: the
    /// monitor then waits for an exit, a waker or the deadline.
    fn next_due(&self) -> Option<(Duration, WakeReason)> {
        let mut best: Option<(Duration, WakeReason)> = None;
        let mut consider = |at: Duration, why: WakeReason| {
            if best.is_none_or(|(earliest, _)| at < earliest) {
                best = Some((at, why));
            }
        };
        for at in self.channels.iter().filter_map(IcChannel::negotiation_due) {
            consider(at, WakeReason::Timer);
        }
        if self.outboxes.iter().any(|outbox| !outbox.is_empty()) {
            consider(self.last_service + OUTBOX_RETRY, WakeReason::Poll);
        }
        if self.net_pump.is_some() {
            // A frame another port puts on the switch raises no exit; look again unless an exit comes first.
            consider(self.last_service + NET_POLL, WakeReason::Poll);
        }
        for at in self.channels.iter().filter_map(IcChannel::request_due) {
            consider(at, WakeReason::Timer);
        }
        if self.channels.iter().any(IcChannel::awaiting_reply) || self.watching_for_power_off() {
            consider(self.last_service + REPLY_POLL, WakeReason::Poll);
        }
        if let Some(at) = self.chipset.as_ref().and_then(ChipsetHost::next_due) {
            consider(at, WakeReason::Timer);
        }
        if !self.probes_open.is_empty() {
            // A probe channel never says when the guest will write; look again unless an exit comes first.
            consider(self.last_service + REPLY_POLL, WakeReason::Poll);
        }
        best
    }

    /// Whether the guest has accepted a shutdown request and the run is waiting for it to go quiet.
    fn watching_for_power_off(&self) -> bool {
        self.results.shutdown_reply == Some(0)
    }

    /// Whether the guest has accepted a shutdown request and has since printed the kernel's halt or power-down line. It
    /// halts with interrupts off, which produces no exit, so nothing else tells the monitor.
    ///
    /// Each call looks only at the serial bytes written since the last call, plus as many before them as the longest line
    /// is long less one (a line may straddle two calls); the answer, once the line has been seen, is remembered.
    fn guest_powered_off(&mut self) -> bool {
        self.scan_for_power_line();
        self.watching_for_power_off() && self.power_line_found
    }

    fn scan_for_power_line(&mut self) {
        if self.power_line_found {
            return;
        }
        let uart = self.bus.uart();
        let total = uart.total_written();
        let new = total - self.power_scanned;
        if new == 0 {
            return;
        }
        let longest = POWER_OFF_LINES.iter().map(|l| l.len()).max().unwrap_or(0);
        let recent = uart.recent();
        let want = usize::try_from(new)
            .unwrap_or(usize::MAX)
            .saturating_add(longest - 1)
            .min(recent.len());
        let window = &recent[recent.len() - want..];
        self.power_scan_work += window.len() as u64;
        self.power_line_found = POWER_OFF_LINES.iter().any(|line| {
            window
                .windows(line.len())
                .any(|candidate| candidate == line.as_bytes())
        });
        self.power_scanned = total;
    }

    /// The console-text fallback: [`Monitor::guest_powered_off`] has held for [`POWER_OFF_GRACE`] of wall time without the
    /// guest's sleep-register write having ended the run.
    fn power_off_by_text(&mut self) -> bool {
        if !self.guest_powered_off() {
            return false;
        }
        self.power_line_seen
            .get_or_insert_with(Instant::now)
            .elapsed()
            >= POWER_OFF_GRACE
    }

    /// Services the monitor if something is due at the clock's time now. Returns whether it did.
    fn wake_if_due(&mut self, hv: &impl Hypervisor) -> bool {
        match self.next_due() {
            Some((at, reason)) if at <= self.clock.now() => {
                self.service(hv, reason);
                true
            }
            _ => false,
        }
    }

    /// How long the monitor may block for the next thing that is due, `None` for nothing.
    fn wait_for_due(&self) -> Option<Duration> {
        self.next_due()
            .map(|(at, _)| at.saturating_sub(self.clock.now()))
    }

    /// What the prototype did before every run: step the channel exchanges and, once a channel is open (or at a wake-up,
    /// which exists to deliver what is queued), offer each processor the message at the front of its outbox.
    fn housekeep(&mut self, hv: &impl Hypervisor, woken: bool) {
        self.last_service = self.clock.now();
        self.service_channels(hv);
        if woken || !self.channels.is_empty() {
            for vp in 0..self.cpus {
                self.post_next(hv, vp, "(wake)");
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
        // The instruction pointer the guest resumes at. A value the processor could not have (past 2^64, or an MSR
        // instruction whose length is not that of `rdmsr`/`wrmsr` with prefixes) ends the run instead of wrapping, panicking
        // or being re-executed forever.
        let next = match exit.reason {
            EXIT_IO_PORT | EXIT_HYPERCALL | EXIT_MSR_ACCESS => match next_rip(exit) {
                Some(next) => next,
                None => {
                    return Step::End(Ending::Unhandled(format!(
                        "instruction pointer overflows after the exit: {exit:x?}"
                    )));
                }
            },
            _ => 0,
        };
        if exit.reason == EXIT_MSR_ACCESS && !(2..=15).contains(&exit.instruction_length) {
            return Step::End(Ending::Unhandled(format!(
                "msr access with an impossible instruction length {}: {exit:x?}",
                exit.instruction_length
            )));
        }
        let answered = match exit.reason {
            EXIT_IO_PORT => self.io_exit(hv, vp, exit, next),
            EXIT_MEMORY_ACCESS => match self.memory_exit(hv, vp, exit) {
                Ok(done) => done,
                Err(why) => {
                    return Step::End(Ending::Unhandled(format!("{why}: {exit:x?}")));
                }
            },
            EXIT_HYPERCALL => self.hypercall_exit(hv, vp, exit, next),
            EXIT_APIC_EOI if self.chipset.is_some() => {
                // The exit context is the vector in its low 32 bits; `Rip` is left alone (nothing says the instruction
                // must be skipped, and nothing has been observed).
                if let Some(chipset) = self.chipset.as_mut() {
                    chipset.eoi(exit.union_words[0].to_le_bytes()[0]);
                }
                Ok(())
            }
            EXIT_MSR_ACCESS => match self.msr_exit(hv, vp, exit, next) {
                Some(done) => done,
                None => {
                    return Step::End(Ending::Unhandled(format!(
                        "msr access outside the table: {exit:x?}"
                    )));
                }
            },
            EXIT_HALT => return Step::End(Ending::Halt { rip: exit.rip }),
            _ => return Step::End(Ending::Unhandled(format!("{exit:x?}"))),
        };
        if let Err(error) = answered {
            return Step::End(Ending::Failed(format!(
                "answering exit at {:#x}: {error:?}",
                exit.rip
            )));
        }
        if exit.reason == EXIT_MEMORY_ACCESS {
            // A device register was touched, perhaps a queue kick: move frames through the switch, then serve the host
            // input the console was holding and the frames the switch delivered.
            self.pump_net();
            self.pump_console();
        }
        if exit.reason == EXIT_IO_PORT && self.bus.pm1a_powered_off() {
            return Step::End(Ending::GuestPoweredOff);
        }
        self.deliver_msi(hv);
        self.deliver_chipset(hv);
        self.housekeep(hv, false);
        Step::Continue
    }

    /// Runs the chipset's timers and lines to the clock's time and asks the platform to deliver what the I/O APIC and the
    /// HPET have to send. A request the platform refuses is counted and logged, and the interrupt is lost.
    fn deliver_chipset(&mut self, hv: &impl Hypervisor) {
        let Some(chipset) = self.chipset.as_mut() else {
            return;
        };
        for control in chipset.sync() {
            if let Err(error) = hv.request_interrupt(control) {
                chipset.request_failed(&control, &format!("{error:?}"));
            }
        }
    }

    /// Injects the MSI-X messages the console has raised (or that the guest's unmasking released). A message that does
    /// not decode as an x86 MSI, or that the platform refuses, is logged and dropped.
    fn deliver_msi(&mut self, hv: &impl Hypervisor) {
        let Some(pci) = self.pci.as_mut() else {
            return;
        };
        for (device, message) in pci.take_messages() {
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
                    pci.count_delivered(device);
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
        let chipset_hit = self.chipset.is_some() && ChipsetHost::claims_mmio(access.gpa);
        if !chipset_hit && self.pci.is_none() {
            return Err(format!(
                "memory access at {:#x} with no PCI host",
                access.gpa
            ));
        }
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
                let Some(loaded) = self.mmio_load(access.gpa, usize::from(size)) else {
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
                if !self.mmio_store(access.gpa, usize::from(size), value) {
                    return Err(format!("no BAR decodes the write at {:#x}", access.gpa));
                }
                Ok(hv.set_registers(vp, &[(reg::RIP, RegisterValue::from_u64(next))]))
            }
        }
    }

    /// A load of `size` bytes from guest-physical `gpa`: the chipset's pages first, then the PCI BARs. `None` when nothing
    /// decodes it.
    fn mmio_load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        if ChipsetHost::claims_mmio(gpa) {
            if let Some(chipset) = self.chipset.as_mut() {
                return chipset.mmio_read(gpa, size);
            }
        }
        self.pci.as_mut()?.mmio_read(gpa, size, &mut self.memory)
    }

    /// A store of the low `size` bytes of `value` to guest-physical `gpa`; false when nothing decodes it.
    fn mmio_store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        if ChipsetHost::claims_mmio(gpa) {
            if let Some(chipset) = self.chipset.as_mut() {
                return chipset.mmio_write(gpa, size, value);
            }
        }
        self.pci
            .as_mut()
            .is_some_and(|pci| pci.mmio_write(gpa, size, value, &mut self.memory))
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
                // Every refusal is counted; only the first few are written, because a retry that fails every 10 ms would
                // flood the log (and a guest can keep it failing).
                self.post_refusals += 1;
                if self.post_refusals <= MAX_REFUSAL_LINES {
                    self.vmbus_log
                        .push(format!("post to vp {vp} failed: {error:?}"));
                }
                false
            }
        }
    }

    fn service_channels(&mut self, hv: &impl Hypervisor) {
        let now = self.clock.now();
        if self.shutdown_flag.load(Ordering::Acquire) {
            if let Some(channel) = self
                .channels
                .iter_mut()
                .find(|c| c.kind == IcKind::Shutdown)
            {
                channel.request_shutdown();
                self.shutdown_flag.store(false, Ordering::Release);
            }
        }
        let mut memory = Mem(&mut self.memory);
        let mut lines = Vec::new();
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
            channel.service(&mut memory, now, &mut self.results, &mut lines, &mut signal);
        }
        for line in lines {
            self.vmbus_log.push(line);
        }
        self.service_probes(hv);
    }

    /// Reads what the guest wrote to each open probe channel, collects the records and, for a probe whose responder
    /// wrote replies, signals the guest as the IC path does.
    fn service_probes(&mut self, hv: &impl Hypervisor) {
        if self.probes_open.is_empty() {
            return;
        }
        let sent = |host: &Host, id: ChannelId| host.probe_stats(id).map_or(0, |s| s.replies_sent);
        let before: Vec<u64> = self.probes.iter().map(|&id| sent(&self.host, id)).collect();
        let mut memory = Mem(&mut self.memory);
        self.host.poll_probes(&mut memory);
        for (&id, before) in self.probes.iter().zip(before) {
            for record in self.host.drain_probe(id) {
                self.probe_log.push(record);
            }
            if sent(&self.host, id) > before {
                let vp = self.channel_vp.get(&id.0).copied().unwrap_or(0);
                let result = hv.signal_synic_event(vp, 2, u16::try_from(id.0).unwrap_or(u16::MAX));
                self.vmbus_log.push(format!(
                    "probe {}: signal event flag {} on vp {vp}: {result:?}",
                    id.0, id.0
                ));
            }
        }
    }

    fn io_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
    ) -> Result<(), HResult> {
        let access = IoAccess::decode(exit.union_words[2]);
        let rax = match (self.pci.as_mut(), self.chipset.as_mut()) {
            (_, Some(chipset)) if ChipsetHost::claims_port(exit.port) => {
                self.bus.count(exit.port);
                chipset.port_io(exit.port, access, exit.union_words[4])
            }
            (Some(pci), _) if PciHost::claims_port(exit.port) => {
                self.bus.count(exit.port);
                pci.port_io(exit.port, access, exit.union_words[4])
            }
            _ => self.bus.handle(exit.port, access, exit.union_words[4]),
        };
        hv.set_registers(
            vp,
            &[
                (reg::RAX, RegisterValue::from_u64(rax)),
                (reg::RIP, RegisterValue::from_u64(next)),
            ],
        )
    }

    /// An MSR exit, answered from the table in `crate::msr`; `None` when the table does not cover the access.
    fn msr_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
    ) -> Option<Result<(), HResult>> {
        let access = exit.msr_access()?;
        let at = usize::try_from(vp).unwrap_or(usize::MAX);
        let next = RegisterValue::from_u64(next);
        match self.msrs.handle(at, access) {
            MsrOutcome::Read(value) => Some(hv.set_registers(
                vp,
                &[
                    (reg::RAX, RegisterValue::from_u64(value & 0xffff_ffff)),
                    (reg::RDX, RegisterValue::from_u64(value >> 32)),
                    (reg::RIP, next),
                ],
            )),
            MsrOutcome::Written => Some(hv.set_registers(vp, &[(reg::RIP, next)])),
            // Not answered (outside the table under the `Fault` policy): the guest gets the `#GP` it would have had; `Rip`
            // stays on the instruction. Under `ReadZeroWriteIgnore` an unknown access comes back as `Read(0)` or `Written`.
            MsrOutcome::Fault => {
                Some(hv.set_registers(vp, &[(REG_PENDING_EVENT, hvworker_sys::pending_gp_fault())]))
            }
        }
    }

    fn hypercall_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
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
                (reg::RIP, RegisterValue::from_u64(next)),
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
        let Some(outbox) = self.outboxes.get_mut(at) else {
            return;
        };
        for message in replies {
            if outbox.len() >= MAX_OUTBOX {
                // The newest is the one dropped: what is queued keeps its order.
                self.outbox_dropped += 1;
                if self.outbox_dropped == 1 {
                    self.vmbus_log.push(format!(
                        "outbox of vp {at} holds {MAX_OUTBOX} messages the guest has not taken; newer ones are dropped"
                    ));
                }
                continue;
            }
            outbox.push_back(message.to_bytes().to_vec());
        }
    }

    /// The processor named by an OPEN's target, or processor 0 when it names none of this VM's.
    fn clamp_vp(&self, target: u32) -> u32 {
        if target < self.cpus { target } else { 0 }
    }

    /// Starts an exchange on every channel the guest has opened since the last call, and notes the processor named by
    /// its OPEN message for the channel's event flag. A probe channel's processor follows each OPEN, and a probe the guest
    /// has closed (or unloaded) is no longer polled.
    fn discover_channels(&mut self) {
        let opened: Vec<(u32, u32)> = self
            .host
            .channels()
            .iter()
            .map(|c| (c.open.relid, c.open.target_vcpu))
            .collect();
        self.probes_open
            .retain(|relid| opened.iter().any(|(open, _)| open == relid));
        for (relid, target) in opened {
            if self.channels.iter().any(|c| c.relid == relid) {
                continue;
            }
            if self.probes.iter().any(|id| id.0 == relid) {
                let vp = self.clamp_vp(target);
                let newly_open = self.probes_open.insert(relid);
                let moved = self.channel_vp.insert(relid, vp) != Some(vp);
                if newly_open || moved {
                    if target >= self.cpus {
                        self.vmbus_log.push(format!(
                            "probe channel target vcpu {target} is not a processor of this VM ({}); using vp 0",
                            self.cpus
                        ));
                    }
                    self.vmbus_log.push(format!(
                        "probe channel {relid} opened; event flags go to vp {vp}"
                    ));
                }
                continue;
            }
            let Some(kind) = self
                .services
                .iter()
                .find_map(|(kind, offer)| (offer.relid == relid).then_some(*kind))
            else {
                if self.unserved_noted.insert(relid) {
                    self.vmbus_log
                        .push(format!("channel {relid} opened; no service for it"));
                }
                continue;
            };
            if let Some((send, recv)) = self.host.rings(relid) {
                let vp = self.in_range(target, "channel target vcpu");
                self.channel_vp.insert(relid, vp);
                self.vmbus_log
                    .push(format!("channel {relid} opened; event flags go to vp {vp}"));
                let now = self.clock.now();
                let mut channel = IcChannel::new(relid, kind, send, recv, now);
                if let Some(after) = self.shutdown_after {
                    channel.request_shutdown_at(now + after);
                }
                if self.kvp_probe {
                    channel.probe_kvp();
                }
                self.channels.push(channel);
            }
        }
    }
}

/// The `Rip` after the instruction that caused the exit, `None` if that is past 2^64. The exit context does not carry the
/// processor mode outside a memory-access exit, so a 32-bit guest's wrap at 2^32 is not modelled here.
fn next_rip(exit: &ExitContext) -> Option<u64> {
    exit.rip.checked_add(u64::from(exit.instruction_length))
}

/// A message to the monitor: from a processor thread, or from a [`ConsoleInput`].
enum Request {
    /// The processor exited; the monitor answers with a [`Reply`].
    Exit(u32, ExitContext),
    /// The processor's run ended without an exit and the deadline has not passed (the monitor cancels only to stop the
    /// run, so this is a stop in progress or a cancel from elsewhere); the monitor answers with a [`Reply`].
    Cancelled(u32),
    /// The processor stops for this reason and needs no answer.
    Finished(Ending),
    /// The processor's thread is ending; the last message it sends.
    Gone,
    /// Host work is ready for a device; the monitor makes a servicing pass.
    Wake(WakeReason),
    /// Nothing to service; the monitor recomputes how long to wait.
    #[cfg(test)]
    Recompute,
}

/// The monitor's answer to a processor thread.
enum Reply {
    Go,
    Stop,
}

/// One processor's thread: run, hand every exit to the monitor, wait for its answer. Holds no lock while in `run_once`.
/// Sends [`Request::Gone`] last, so that the monitor knows when every thread has ended.
fn vp_loop(
    hv: &impl Hypervisor,
    vp: u32,
    requests: &mpsc::Sender<Request>,
    replies: &mpsc::Receiver<Reply>,
    stop: &AtomicBool,
    started: Instant,
    deadline: Duration,
) {
    run_vp(hv, vp, requests, replies, stop, started, deadline);
    let _ = requests.send(Request::Gone);
}

fn run_vp(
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
                ask(Request::Cancelled(vp))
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
/// passes.
///
/// The monitor (this thread) blocks on its request channel for at most the time to the next thing that is due: the
/// deadline, or whatever [`Monitor::next_due`] names (an IC negotiation delay, a retry of a refused post, a poll for an
/// unanswered IC request). With nothing due it waits for the deadline alone. It cancels the processors once, to end the
/// run; a servicing pass needs no processor to leave `run_once`.
fn run_vps(
    hv: &impl Hypervisor,
    monitor: &mut Monitor,
    started: Instant,
    deadline: Duration,
) -> Ending {
    let stop = AtomicBool::new(false);
    let cpus = monitor.cpus;
    let requests = monitor.requests.clone();
    let mut answers = Vec::new();
    let mut ending: Option<Ending> = None;
    let mut cancels = 0u32;
    std::thread::scope(|scope| {
        for vp in 0..cpus {
            let (answer, replies) = mpsc::channel();
            answers.push(answer);
            let requests = requests.clone();
            let stop = &stop;
            scope.spawn(move || vp_loop(hv, vp, &requests, &replies, stop, started, deadline));
        }
        drop(requests);
        let mut finish = |reason: Ending, ending: &mut Option<Ending>| {
            // A real reason outranks the deadline, whichever processor reported first.
            if ending.is_none() || (*ending == Some(Ending::Deadline) && reason != Ending::Deadline)
            {
                *ending = Some(reason);
            }
            if !stop.swap(true, Ordering::AcqRel) {
                for vp in 0..cpus {
                    hv.cancel(vp);
                }
                cancels += 1;
            }
        };
        let mut live = cpus;
        while live > 0 {
            monitor.pump_follow();
            if !stop.load(Ordering::Acquire) && monitor.power_off_by_text() {
                finish(Ending::GuestPoweredOff, &mut ending);
            }
            let request = if stop.load(Ordering::Acquire) {
                // Stopping: every processor was cancelled and will say `Gone`.
                match monitor.inbox.recv() {
                    Ok(request) => request,
                    Err(_) => break,
                }
            } else {
                let left = deadline.saturating_sub(started.elapsed());
                let wait = monitor.wait_for_due().map_or(left, |due| due.min(left));
                match monitor.inbox.recv_timeout(wait) {
                    Ok(request) => request,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if started.elapsed() >= deadline {
                            finish(Ending::Deadline, &mut ending);
                        } else {
                            monitor.wake_if_due(hv);
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            };
            let (from, outcome) = match request {
                Request::Gone => {
                    live -= 1;
                    continue;
                }
                #[cfg(test)]
                Request::Recompute => continue,
                Request::Wake(reason) => {
                    if !stop.load(Ordering::Acquire) {
                        monitor.service(hv, reason);
                    }
                    continue;
                }
                Request::Finished(reason) => {
                    finish(reason, &mut ending);
                    continue;
                }
                Request::Exit(from, _) | Request::Cancelled(from)
                    if stop.load(Ordering::Acquire) =>
                {
                    send_reply(&answers, from, Reply::Stop);
                    continue;
                }
                Request::Exit(from, exit) => (from, monitor.handle_exit(hv, from, &exit)),
                Request::Cancelled(from) => {
                    monitor.service(hv, WakeReason::Cancelled);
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
    monitor.cancels += cancels;
    // Every processor has stopped, so guest memory is quiet: take what the guest wrote since the last pass (a packet
    // written just before a halt, a power-off or the deadline raises no exit, and the report would otherwise miss it).
    monitor.service_channels(hv);
    monitor.pump_net();
    monitor.pump_follow();
    ending.unwrap_or(Ending::Deadline)
}

fn send_reply(answers: &[mpsc::Sender<Reply>], vp: u32, reply: Reply) {
    if let Some(answer) = usize::try_from(vp).ok().and_then(|at| answers.get(at)) {
        let _ = answer.send(reply);
    }
}

/// The devices a [`Vm`] is built with, beyond the always-present serial port, PIT, CMOS and `VMBus` services.
#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent on/off switches for independent devices, not a state machine
pub struct VmConfig {
    /// Declare a PCI host bridge and put one virtio console (modern virtio-pci, MSI-X) on it. The PCI devices
    /// (console, `net`, `balloon`) take consecutive slots from [`crate::pci_host::FIRST_DEVICE_SLOT`] in that order.
    pub console: bool,
    /// Bytes the console hands the guest as input, from the first receive buffer it supplies.
    pub console_input: Vec<u8>,
    /// Bytes the console hands the guest only after the guest has written something to it: a port nobody has opened
    /// discards its input, so a host that wants a reply read (or echoed) sends it once the guest is demonstrably there.
    pub console_reply: Vec<u8>,
    /// Put a virtio network device on the PCI host (declaring the bridge): an echo peer behind it, MAC address
    /// [`crate::pci_host::NET_MAC`]. Every frame the guest sends comes back with source and destination swapped.
    pub net: bool,
    /// Put a virtio memory balloon on the PCI host (declaring the bridge). Its target starts at zero pages.
    pub balloon: bool,
    /// A balloon target the monitor sets the moment the balloon driver reaches DRIVER_OK, so that the driver learns of
    /// it through a configuration-change interrupt after probe. Needs `balloon`.
    pub balloon_target_pages: Option<u32>,
    /// Offer the shutdown integration component (relid 3). Once its channel is negotiated the host sends one shutdown
    /// request (flags 0, reason 0) when [`Vm::request_shutdown`]'s handle is used or [`VmConfig::shutdown_after`] has passed.
    pub shutdown: bool,
    /// Send the shutdown request this long after the shutdown channel opened (or at negotiation, if later). Implies
    /// `shutdown`.
    pub shutdown_after: Option<Duration>,
    /// Offer the data-exchange (KVP) integration component (relid 4) and negotiate it. No daemon answers for the guest:
    /// see `docs/vmbus-observed.md`.
    pub kvp: bool,
    /// Send one KVP enumerate request (pool 0, index 0) once the KVP channel is negotiated, and record the answer or its
    /// absence. Implies `kvp`.
    pub kvp_probe: bool,
    /// Attach an I/O APIC (MMIO `0xFEC0_0000`), an HPET (`0xFED0_0000`) and a CMOS RTC (ports 0x70 and 0x71, replacing the
    /// stub that reads zero). The MADT then carries an I/O APIC structure (ID = the processor count, GSI base 0, no source
    /// override: the ISA interrupts are identity-mapped) and the DSDT a `PNP0B00` RTC device with IRQ 8. **No `HPET` ACPI table is built**: its layout is in the IA-PC HPET
    /// specification, which is not in the `primarysource` catalogue, so a guest does not discover the HPET (see
    /// [`crate::chipset_host`]). Off by default; with it off the ACPI bytes and every device are as before.
    pub chipset: bool,
    /// VMBus probe channels to offer, after the integration components (relids from the next free one up, in this order).
    /// Each is a channel the host accepts and records and, without a responder, never writes to
    /// (`hvworker_vmbus::probe`). Empty by default; empty, the offers and every other behaviour are as before.
    pub probe: Vec<ProbeSpec>,
    /// Receives the serial port's and the console's output as it arrives, while [`Vm::run`] is running. The report holds
    /// the same bytes afterwards and its caps are unchanged. `None` by default.
    pub follow: Option<crate::follow::FollowHandle>,
    /// Reserve the top of guest RAM as a linear framebuffer and describe it to the guest through `screen_info`
    /// (`docs/graphics-plan.md`, milestone 1); [`Vm::framebuffer`] copies what the guest drew. `None` by default: the
    /// guest has no display and the boot plan is as before.
    pub framebuffer: Option<crate::fb::FbConfig>,
    /// PCI devices beyond [`PciDevices`]: a virtio-gpu and the network device's MAC address. They count for [`ram_limit`]
    /// like any PCI device. Empty by default.
    pub extras: PciExtras,
    /// Makes the network device's backend (called once, at boot) instead of the echo peer; needs `net`. `None` by default.
    pub net_backend: Option<NetBackendFactory>,
    /// A hook the monitor calls to move frames through whatever the backend is attached to (see [`NetPump`]). `None` by
    /// default.
    pub net_pump: Option<NetPump>,
    /// What the monitor does with an MSR access its table does not cover: [`UnknownMsrPolicy::Fault`] (inject `#GP`, the
    /// default) or [`UnknownMsrPolicy::ReadZeroWriteIgnore`] (an experiment: the guest sees the MSR as present and zero).
    pub unknown_msr: UnknownMsrPolicy,
}

/// Makes the [`BoxedNetBackend`] of a [`VmConfig`] when the [`Vm`] is created: a factory rather than the backend so that
/// [`VmConfig`] stays `Clone` (every clone builds its own port).
#[derive(Clone)]
pub struct NetBackendFactory(Arc<dyn Fn() -> BoxedNetBackend + Send + Sync>);

impl NetBackendFactory {
    /// A factory from a closure that makes a fresh backend each time.
    pub fn new(make: impl Fn() -> BoxedNetBackend + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl fmt::Debug for NetBackendFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetBackendFactory")
    }
}

/// The hook that drives what a network backend is attached to, from the monitor's own thread and on its existing wake
/// cadence (no thread is started for it). `hvworker-vm` cannot depend on the switch crate, so the caller closes over its own
/// `SwitchHandle` and peer and does the work in the closure: typically `handle.pump(secs, budget)`, `peer.poll(secs)`,
/// `handle.pump(secs, budget)`.
///
/// **Unit.** The closure is given *milliseconds*. The switch's ageing (300 ticks) and move hold-down (10 ticks) are tuned for
/// seconds, so a closure that passes the argument to `SwitchHandle::pump` unchanged ages a MAC out after 300 ms: convert
/// with `millis / 1000` first (`hvworker::netsim` does).
///
/// The closure gets the monitor clock in milliseconds since the [`Vm`] was created (the clock of [`Vm::boot_linux_with_clock`], monotonic). It is
/// called once per servicing pass (a wake-up with no exit, which with a hook installed happens at least every 50 ms) and once
/// per memory-access exit, never in a loop, so the work per pass is the closure's own bound. Clones share the one closure.
#[derive(Clone)]
pub struct NetPump(Arc<Mutex<PumpFn>>);

type PumpFn = Box<dyn FnMut(u64) + Send>;

impl NetPump {
    /// A pump hook from a closure.
    pub fn new(hook: impl FnMut(u64) + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(hook))))
    }

    /// Calls the hook once with `millis`. The monitor does this; a test or another driver may too.
    pub fn call(&self, millis: u64) {
        let mut hook = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (*hook)(millis);
    }
}

impl fmt::Debug for NetPump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetPump")
    }
}

/// Builds the [`ProbeResponder`] of one probe when the [`Vm`] is created. A factory rather than the responder itself so
/// that [`VmConfig`] stays `Clone`: every clone of the config builds its own responder.
#[derive(Clone)]
pub struct ProbeResponderFactory(Arc<dyn Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync>);

impl ProbeResponderFactory {
    /// A factory from a closure that makes a fresh responder each time.
    pub fn new(make: impl Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl fmt::Debug for ProbeResponderFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeResponderFactory")
    }
}

/// One probe channel to offer: any class and instance GUID (mixed-endian bytes, as in `hvworker_vmbus::message::Offer`), a
/// name for the log, and optionally scripted replies.
#[derive(Clone, Debug)]
pub struct ProbeSpec {
    /// Device class GUID bytes.
    pub class: [u8; 16],
    /// Device instance GUID bytes.
    pub instance: [u8; 16],
    /// A name for the monitor's log.
    pub name: String,
    /// Makes the responder; `None` means the probe says nothing to the guest.
    pub responder: Option<ProbeResponderFactory>,
}

impl ProbeSpec {
    /// A silent probe.
    #[must_use]
    pub fn new(class: [u8; 16], instance: [u8; 16], name: &str) -> Self {
        Self {
            class,
            instance,
            name: name.to_owned(),
            responder: None,
        }
    }

    /// The same probe with a responder made by `factory`.
    #[must_use]
    pub fn with_responder(mut self, factory: ProbeResponderFactory) -> Self {
        self.responder = Some(factory);
        self
    }
}

impl VmConfig {
    /// The PCI devices this configuration asks for (the console, the network device and the balloon; the GPU is in
    /// [`VmConfig::extras`]). [`Vm::boot_linux_with_config`] builds its [`PciHost`] from this and `extras`.
    #[must_use]
    pub fn pci_devices(&self) -> PciDevices {
        PciDevices {
            console: self.console,
            console_input: self.console_input.clone(),
            console_reply: self.console_reply.clone(),
            net: self.net,
            balloon: self.balloon,
            balloon_target_pages: self.balloon_target_pages,
        }
    }
}

/// Where a snapshot frame came from ([`Vm::snapshot_frame`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameSource {
    /// The virtio-gpu scanout, after a flush.
    Gpu,
    /// The boot linear framebuffer (`efifb`).
    BootFramebuffer,
}

/// The precedence of [`Vm::snapshot_frame`], on its inputs: a GPU frame that converts to a frame beats the boot framebuffer.
fn choose_frame(
    gpu: Option<(u32, u32, Vec<u8>)>,
    boot: Option<crate::fb::FbFrame>,
) -> Option<(crate::fb::FbFrame, FrameSource)> {
    let from_gpu = gpu.and_then(|(w, h, bytes)| {
        let stride = w.checked_mul(4)?;
        crate::fb::FbFrame::new(w, h, stride, bytes).ok()
    });
    match (from_gpu, boot) {
        (Some(frame), _) => Some((frame, FrameSource::Gpu)),
        (None, Some(frame)) => Some((frame, FrameSource::BootFramebuffer)),
        (None, None) => None,
    }
}

/// A partition, its virtual processors and everything the monitor keeps for them.
pub struct Vm {
    // The partition is declared first so that it is dropped, and its mapping with it, before the memory it maps (the
    // memory is inside the monitor).
    partition: Partition,
    monitor: Monitor,
    /// The framebuffer's configuration and guest-physical base, when [`VmConfig::framebuffer`] was set.
    fb: Option<(crate::fb::FbConfig, u64)>,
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

    /// As [`Vm::boot_linux`], with the devices of `config`: with `console`, `net` or `balloon` the ACPI tables declare a PCI host bridge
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

    #[allow(clippy::too_many_lines)] // one partition property per step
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
        check_ram(ram, config)?;
        if hypervisor_present() != Ok(true) {
            return Err(VmError::NoHypervisor);
        }
        let devices = config.pci_devices();
        if config.net_backend.is_some() && !devices.net {
            return Err(VmError::Pci(
                "a network backend was given without a network device".to_owned(),
            ));
        }
        let pci = if devices.any() || config.extras.any() {
            let backend = config.net_backend.as_ref().map(|f| (f.0)());
            Some(
                PciHost::with_extras(&devices, &config.extras, backend)
                    .map_err(|e| VmError::Pci(e.to_string()))?,
            )
        } else {
            None
        };
        let madt_chipset = config.chipset.then(|| chipset_tables(cpus));
        let plan = boot::plan_with_framebuffer(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            pci.as_ref().map(|_| PciHost::bridge()),
            Some(power_management()),
            madt_chipset.as_ref(),
            config.framebuffer,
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
        // Topology leaves (HTT, NC, ApicIdSize) so that the processors share one package; empty for one processor.
        let topology: Vec<_> = hvworker_hv::cpuid::topology_overrides(u32::from(cpus))
            .iter()
            .map(hvworker_hv::cpuid::CpuidResult2::to_bytes)
            .collect();
        if !topology.is_empty() {
            partition
                .set_cpuid_results2(&topology)
                .map_err(platform("CpuidResultList2"))?;
        }
        partition
            .set_property_raw(SYNTHETIC_FEATURES_BANKS, &features_buffer(SYNTHETIC_MASK))
            .map_err(platform("SyntheticProcessorFeaturesBanks"))?;
        partition
            .set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes())
            .map_err(platform("ExtendedVmExits"))?;
        partition
            .set_msr_action_list(&crate::msr::action_entries())
            .map_err(platform("MsrActionList"))?;
        partition
            .exit_on_unhandled_msrs()
            .map_err(platform("X64MsrExitBitmap"))?;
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

        let chipset = config
            .chipset
            .then(|| ChipsetHost::new(clock.clone(), wall_seconds()));
        let mut monitor = Monitor::new(memory, clock, u32::from(cpus));
        monitor.chipset = chipset;
        monitor.bus.set_sleep_regs(SleepRegs::new(
            SLEEP_CONTROL_PORT,
            SLEEP_STATUS_PORT,
            S5_SLP_TYP,
        ));
        monitor.set_pci(pci);
        monitor.configure_services(config);
        let fb = config
            .framebuffer
            .and_then(|fb| fb.base_in(ram).map(|base| (fb, base)));
        Ok(Self {
            partition,
            monitor,
            fb,
        })
    }

    /// A copy of the guest's framebuffer, or `None` without [`VmConfig::framebuffer`]. The size is the host's own (the
    /// configured width, height and stride), never anything the guest wrote; the guest may be running, so the frame can
    /// be torn but not mis-sized. Its pixels are guest output and untrusted.
    #[must_use]
    pub fn framebuffer(&self) -> Option<crate::fb::FbFrame> {
        let (fb, base) = self.fb?;
        let bytes = self.monitor.memory.read(
            usize::try_from(base).ok()?,
            usize::try_from(fb.size()).ok()?,
        )?;
        crate::fb::FbFrame::new(fb.width(), fb.height(), fb.stride(), bytes).ok()
    }

    /// The frame a snapshot should show, and where it came from. The rule: the GPU's scanout frame once the guest has flushed
    /// it ([`PciHost::gpu_flushed_frame`]), else the boot framebuffer (`efifb`, [`Vm::framebuffer`]), else `None`. A GPU
    /// that was set up but never flushed has only a black frame, so the boot framebuffer wins there.
    #[must_use]
    pub fn snapshot_frame(&self) -> Option<(crate::fb::FbFrame, FrameSource)> {
        choose_frame(
            self.monitor
                .pci
                .as_ref()
                .and_then(PciHost::gpu_flushed_frame),
            self.framebuffer(),
        )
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

    /// Sets the balloon target before or between runs and raises the configuration change. Returns whether the target
    /// changed; false without a balloon.
    pub fn set_balloon_target(&mut self, pages: u32) -> bool {
        self.monitor
            .pci
            .as_mut()
            .is_some_and(|pci| pci.set_balloon_target(pages))
    }

    /// A handle that sets the balloon target from another thread during [`Vm::run`] (see [`BalloonControl`]).
    #[must_use]
    pub fn balloon_control(&self) -> BalloonControl {
        self.monitor.balloon_control()
    }

    /// A handle that asks the guest to shut down from another thread during [`Vm::run`] (see [`ShutdownControl`]).
    #[must_use]
    pub fn request_shutdown(&self) -> ShutdownControl {
        self.monitor.shutdown_control()
    }

    /// A handle that feeds the console from another thread during [`Vm::run`] (see [`ConsoleInput`]).
    #[must_use]
    pub fn console_input(&self) -> ConsoleInput {
        self.monitor.console_input()
    }

    /// Runs the processors until the guest halts, an exit cannot be handled, a call fails or `deadline` has passed.
    ///
    /// One host thread runs each processor; this thread handles their exits one at a time. It is event-driven: it blocks
    /// until an exit arrives, a waker calls, something is due (an IC negotiation delay; a retry while a host message is
    /// queued or an IC reply is awaited) or the deadline passes, and a processor is cancelled only to end the run. After
    /// each exit and each wake-up the monitor services the opened channels and posts at most one queued message per
    /// processor. A halt, an unhandled exit or a failure on any processor ends the run for all of them.
    /// [`RunReport::wake_counts`] says what woke it.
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
    fn a_ram_size_that_overlaps_the_device_windows_is_refused_before_anything_is_created() {
        // Without a PCI device the I/O APIC page at 0xFEC0_0000 is the lowest window; with one, the 32-bit PCI window at
        // 0xC000_0000. The boot plan alone accepts up to 4 GiB.
        let plain = VmConfig::default();
        assert_eq!(ram_limit(&plain), 0xFEC0_0000);
        let with_pci = VmConfig {
            console: true,
            ..VmConfig::default()
        };
        assert_eq!(ram_limit(&with_pci), 0xC000_0000);
        for (config, ram) in [
            (&plain, 0xFEC0_0001u64),
            (&plain, 4 << 30),
            (&with_pci, 0xC000_0001),
            (&with_pci, 3 << 30 | 1),
        ] {
            let error = Vm::boot_linux_with_config(&[], &[], "", ram, 1, config)
                .err()
                .unwrap();
            assert_eq!(
                error,
                VmError::RamOverlapsMmio {
                    ram,
                    limit: ram_limit(config)
                }
            );
            assert!(error.to_string().contains("overlap"), "{error}");
        }
        // At the limit itself the request is not refused for this reason (it fails later, on the empty kernel or the
        // missing hypervisor).
        for (config, ram) in [(&plain, 0xFEC0_0000u64), (&with_pci, 0xC000_0000)] {
            let error = Vm::boot_linux_with_config(&[], &[], "", ram, 1, config)
                .err()
                .unwrap();
            assert!(!matches!(error, VmError::RamOverlapsMmio { .. }), "{error}");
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

    fn boot_frame(width: u32, height: u32, fill: u8) -> crate::fb::FbFrame {
        let bytes = vec![fill; (width * height * 4) as usize];
        crate::fb::FbFrame::new(width, height, width * 4, bytes).unwrap()
    }

    #[test]
    fn a_snapshot_is_the_flushed_gpu_frame_else_the_boot_framebuffer_else_nothing() {
        let gpu = || Some((2u32, 2u32, vec![0x10u8; 16]));
        let (frame, source) = choose_frame(gpu(), Some(boot_frame(4, 4, 0x20))).unwrap();
        assert_eq!(
            source,
            FrameSource::Gpu,
            "the GPU frame wins when both exist"
        );
        assert_eq!((frame.width(), frame.height()), (2, 2));
        let (frame, source) = choose_frame(None, Some(boot_frame(4, 4, 0x20))).unwrap();
        assert_eq!(source, FrameSource::BootFramebuffer);
        assert_eq!((frame.width(), frame.height()), (4, 4));
        assert_eq!(choose_frame(gpu(), None).unwrap().1, FrameSource::Gpu);
        assert!(choose_frame(None, None).is_none());
        // A GPU frame that does not make a frame (here: too short for its own size) falls back instead of hiding the boot one.
        let broken = Some((64u32, 64u32, vec![0u8; 8]));
        assert_eq!(
            choose_frame(broken, Some(boot_frame(4, 4, 0x20)))
                .unwrap()
                .1,
            FrameSource::BootFramebuffer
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
            wakeups: 0,
            wake_counts: WakeCounts::default(),
            cancels: 0,
            elapsed: Duration::ZERO,
            port_counts: BTreeMap::new(),
            hypercall_counts: counts,
            hypercall_log: Vec::new(),
            vmbus_log: Vec::new(),
            vmbus_log_dropped: 0,
            post_refusals: 0,
            outbox_dropped: 0,
            pm1a_powered_off: false,
            serial: b"login:".to_vec(),
            serial_dropped: 0,
            channels: Vec::new(),
            ic: IcResults::default(),
            console_output: Vec::new(),
            console_status: None,
            console_driver_ok: false,
            msi_delivered: 0,
            msi_dropped: 0,
            pci_log: Vec::new(),
            pci_devices: Vec::new(),
            balloon_inflated: Vec::new(),
            net_frames: Vec::new(),
            chipset: None,
            probe_log: Vec::new(),
            probe_dropped: 0,
            probe_stats: ProbeStats::default(),
            msr: MsrReport::default(),
            net_pump_calls: 0,
        };
        assert_eq!(report.hypercalls(0x5d), 4);
        assert_eq!(report.hypercalls(0x5c), 0);
        assert_eq!(report.serial_text(), "login:");
    }
}

#[cfg(test)]
mod monitor_tests;
