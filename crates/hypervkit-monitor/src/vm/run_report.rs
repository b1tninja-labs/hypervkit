//! [`RunReport`] and the types it is made of: how a run [`Ending`], the [`WakeCounts`], and the text a report renders to.

#[cfg(doc)]
use super::{MAX_OUTBOX, MAX_VMBUS_LOG_LINES, Vm, VmConfig};
#[cfg(doc)]
use crate::chipset_host::ChipsetHost;
use crate::chipset_host::ChipsetReport;
use crate::msr::MsrReport;
use crate::pci_host::PciDeviceReport;
#[cfg(doc)]
use crate::services::IcChannel;
use crate::services::IcResults;
use crate::storvsc::StorvscStats;
use crate::storvsc::disk::DiskStats;
use crate::synthdev::hid::InputStats;
use crate::synthdev::video::{Mode, VideoStats};
use hypervkit_hv::ic::engine::{EngineStats, GuestState, ShutdownOutcome};
use hypervkit_hv::ic::kvp::EnumerateReply;
use hypervkit_netvsp::NetVspStats;
#[cfg(doc)]
use hypervkit_vmbus::probe::{MAX_PROBE_BYTES, MAX_PROBE_EVENTS, MAX_PROBE_PACKETS};
use hypervkit_vmbus::probe::{ProbeRecord, ProbeStats};
use hypervkit_vmbus::{GpadlStats, LateStats};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::time::Duration;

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
    /// The guest asked the legacy PC platform for a reset: the 8042 command `0xFE` or bit 0 of system control port A (0x92).
    /// Only a run with the legacy PC devices ([`ChipsetHost::with_legacy_pc`]) can end this way. The monitor does not
    /// restart the guest; the run ends at the exit that wrote the request, as it does for a power-off.
    GuestReset,
    /// The host asked for the run to stop ([`crate::SerialInput::stop_run`], the `Ctrl-] .` of `--serial-stdin`). The guest was not
    /// told; it is torn down with the partition.
    HostStopped,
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
            Self::GuestReset => write!(f, "guest reset"),
            Self::HostStopped => write!(f, "stopped by the host"),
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

/// Most event lines [`EngineReport::log`] keeps for a run; the rest are counted in [`EngineReport::log_dropped`]. The host's
/// choice.
pub const MAX_ENGINE_LOG_LINES: usize = 64;
/// Most harvested pools [`EngineReport::harvests`] keeps; the rest are counted in [`EngineReport::harvests_dropped`]. A pool
/// is at most `kvp::MAX_ITEMS_PER_POOL` items. The host's choice.
pub const MAX_ENGINE_HARVESTS: usize = 16;

/// One KVP pool the engine read to its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarvestedPool {
    /// The pool, 0 to 3.
    pub pool: u8,
    /// Its items in the guest's enumeration order. Guest data, untrusted.
    pub items: Vec<EnumerateReply>,
    /// Whether the pool was cut at the item cap.
    pub truncated: bool,
}

/// What the periodic integration engine did over the life of the [`Vm`] (present only when it ran, see
/// [`VmConfig::ic_engine`]). Every drop and refusal the engine made is a counter in [`EngineReport::stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineReport {
    /// The engine's counters of what it dropped or ignored.
    pub stats: EngineStats,
    /// The last heartbeat verdict, or `None` before the first valid reply.
    pub guest_state: Option<GuestState>,
    /// Guest-state changes and other engine news, one line each, at most [`MAX_ENGINE_LOG_LINES`].
    pub log: Vec<String>,
    /// Lines [`EngineReport::log`] did not keep.
    pub log_dropped: u64,
    /// Pools read from the guest, oldest first, at most [`MAX_ENGINE_HARVESTS`].
    pub harvests: Vec<HarvestedPool>,
    /// Harvested pools not kept in [`EngineReport::harvests`].
    pub harvests_dropped: u64,
    /// How the shutdown request ended, once it has.
    pub shutdown: Option<ShutdownOutcome>,
    /// Engine packets the guest's receive ring had no room for.
    pub send_failed: u64,
}

/// What the Windows disk's channel did ([`VmConfig::windows_disk`]): the storage responder's counters and the disk's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsDiskReport {
    /// The responder's counters (handshake, `EXECUTE_SRB` answered and dropped, refusals).
    pub storvsc: StorvscStats,
    /// The disk's counters (commands, reads, bytes, writes refused, check conditions, backend errors).
    pub disk: DiskStats,
}

/// What the synthetic display and input channels did ([`VmConfig::windows_display`]): each responder's counters, what the
/// video channel was told, and the host-side input queue's two counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayReport {
    /// The video responder's counters.
    pub video: VideoStats,
    /// Whether the guest asked for protocol 3.5 and it was accepted.
    pub video_negotiated: bool,
    /// The VRAM location the guest set (guest data, untrusted).
    pub vram_gpa: Option<u64>,
    /// The mode of output 0 the guest last set.
    pub mode: Option<Mode>,
    /// The pointer (HID) responder's counters.
    pub pointer: InputStats,
    /// Whether the guest completed the pointer's device-info handshake.
    pub pointer_ready: bool,
    /// The keyboard responder's counters.
    pub keyboard: InputStats,
    /// Whether the keyboard protocol was accepted.
    pub keyboard_negotiated: bool,
    /// Events [`crate::vm::DisplayInput`] queued, over the life of the [`Vm`].
    pub events_queued: u64,
    /// Events refused because a device's queue held [`crate::vm::MAX_QUEUED_EVENTS`].
    pub events_dropped: u64,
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
    // ---- hypercall_profile: begin (own block) ----
    /// Calls answered without being served, by `(code, disposition)` ([`crate::hypercall::HypercallHandler::dispositions`]). Empty in a run
    /// that issued none, and then nothing is printed.
    pub hypercall_dispositions: BTreeMap<(u16, crate::hypercall::Disposition), u32>,
    // ---- hypercall_profile: end ----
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
    /// The first [`crate::devices::Uart16550::MAX_OUTPUT`] bytes the guest wrote to the serial port, which with
    /// [`VmConfig::legacy_irq`] are the bytes it wrote to the legacy COM1 (counted in
    /// `chipset.legacy.com1_merged`; the chipset owns the port then and the bus's own device sees none).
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
    /// What the periodic integration engine did; `None` unless [`VmConfig::ic_engine`] (or the Windows dialect) turned it on.
    pub engine: Option<EngineReport>,
    /// What the Windows disk's channel did; `None` unless [`VmConfig::windows_disk`] was set and offered.
    pub windows_disk: Option<WindowsDiskReport>,
    /// What the Windows network responder did; `None` unless [`VmConfig::windows_netvsc`] was set.
    pub windows_netvsc: Option<NetVspStats>,
    /// What the synthetic display and input channels did; `None` unless [`VmConfig::windows_display`] was set and offered.
    pub display: Option<DisplayReport>,
    // ---- mmio_refusals: begin (own block) ----
    /// Memory-access exits the MMIO bridge refused, by reason (a fixed name per reason); empty in a run that refused none.
    /// A refusal ends the run, so the map holds the refusal that ended it and those of earlier runs of the same [`Vm`].
    pub mmio_refusals: BTreeMap<&'static str, u64>,
    // ---- mmio_refusals: end ----
    // ---- mmio_string: begin (own block) ----
    /// Elements moved by emulated string MMIO (`movs` and `stos` between a device window and guest RAM); 0 in a run with none.
    pub mmio_string_elements: u64,
    // ---- mmio_string: end ----
    // ---- control_stats: begin (own block) ----
    /// The Control seam's counters ([`crate::Vm::control`]); all zero in a run that never attached one.
    pub control: super::seam::ControlStats,
    // ---- control_stats: end ----
    // ---- vmbus_host_stats: begin (own block) ----
    /// The VMBus host's counters of the late-offer and rescind paths (`Host::late_stats`); all zero in a run that used none.
    pub vmbus_late: LateStats,
    /// The VMBus host's counters of the half-built GPADL bounds (`Host::gpadl_stats`); all zero in a run that hit none.
    pub vmbus_gpadl: GpadlStats,
    // ---- vmbus_host_stats: end ----
}

/// The one report line of the engine (`None` when it did not run).
#[must_use]
pub fn engine_report_text(report: &RunReport) -> Option<String> {
    let e = report.engine.as_ref()?;
    let s = &e.stats;
    let mut text = format!(
        "ic engine: guest {:?}; events dropped {}, bad packets {}, not negotiated {}, unexpected requests {}, unexpected replies {}, bad replies {}, time regressions {}, heartbeat misses {}, time samples skipped {}, harvests truncated {}, store refused {}, sends failed {}, log lines dropped {}, harvests {} (dropped {}), shutdown {:?}\n",
        e.guest_state,
        s.events_dropped,
        s.bad_packets,
        s.not_negotiated,
        s.unexpected_requests,
        s.unexpected_replies,
        s.bad_replies,
        s.time_regressions,
        s.heartbeat_misses,
        s.timesync_skipped,
        s.harvest_truncated,
        s.store_refused,
        e.send_failed,
        e.log_dropped,
        e.harvests.len(),
        e.harvests_dropped,
        e.shutdown
    );
    for line in &e.log {
        let _ = writeln!(text, "ic engine: {line}");
    }
    Some(text)
}

/// The report lines of the Windows disk and network channels, each only when that feature was active (empty otherwise, so a
/// run without them prints the same bytes as before). The short form names the counters of the data path; `verbose` adds
/// every counter of the responder and of the link. No host path appears: the report never held one.
#[must_use]
pub fn windows_report_text(report: &RunReport, verbose: bool) -> String {
    let mut text = String::new();
    if let Some(w) = &report.windows_disk {
        let (s, d) = (&w.storvsc, &w.disk);
        let _ = writeln!(
            text,
            "windows disk: commands {} reads {} read bytes {} writes refused {} check conditions {} backend errors {} other address {}; storvsc packets {} srb answered {} dropped {} refused oversize {}",
            d.commands,
            d.reads,
            d.read_bytes,
            d.writes_refused,
            d.check_conditions,
            d.backend_errors,
            d.other_address,
            s.packets,
            s.answered_srb,
            s.dropped_srb,
            s.refused_oversize
        );
        if verbose {
            let _ = writeln!(text, "windows disk storvsc: {s:?}");
            let _ = writeln!(text, "windows disk: {d:?}");
        }
        // Its own block, only once the Windows driver's never-sent addresses were seen: the short and the long report both
        // carry it (`StorvscStats::unexpected_address_block`).
        if let Some(block) = s.unexpected_address_block() {
            text.push_str(&block);
        }
    }
    if let Some(n) = &report.windows_netvsc {
        let _ = writeln!(
            text,
            "windows netvsc: media requested {} published {} superseded {} refused (profile) {} no buffer {} no section {} write errors {}; hybrid sends {} (bad shape {}); injected queued {} pad dropped {}",
            n.media_requested,
            n.media_published,
            n.media_superseded,
            n.media_refused_profile,
            n.media_no_buffer,
            n.media_no_section,
            n.media_write_errors,
            n.data_hybrid,
            n.data_hybrid_bad_shape,
            n.inject_queued,
            n.inject_pad_dropped
        );
        if verbose {
            let _ = writeln!(text, "windows netvsc: {n:?}");
        }
    }
    text
}

/// The report lines of the synthetic display and input channels, only when [`VmConfig::windows_display`] was active (empty
/// otherwise, so a run without it prints the same bytes as before). `verbose` adds every counter.
#[must_use]
pub fn display_report_text(report: &RunReport, verbose: bool) -> String {
    let mut text = String::new();
    if let Some(d) = &report.display {
        let (v, p, k) = (&d.video, &d.pointer, &d.keyboard);
        let _ = writeln!(
            text,
            "windows display: video negotiated {} packets {} replies {} dropped {} refused {} mode {:?}; pointer ready {} packets {} replies {} dropped {} reports sent {} refused {}; keyboard negotiated {} packets {} replies {} dropped {} events sent {} refused {}; input events queued {} dropped {}",
            d.video_negotiated,
            v.packets,
            v.replies(),
            v.dropped(),
            v.refused_invalid,
            d.mode,
            d.pointer_ready,
            p.packets,
            p.replies(),
            p.dropped(),
            p.reports_sent,
            p.reports_refused,
            d.keyboard_negotiated,
            k.packets,
            k.replies(),
            k.dropped(),
            k.reports_sent,
            k.reports_refused,
            d.events_queued,
            d.events_dropped
        );
        if verbose {
            let _ = writeln!(text, "windows display video: {v:?} vram {:#x?}", d.vram_gpa);
            let _ = writeln!(text, "windows display pointer: {p:?}");
            let _ = writeln!(text, "windows display keyboard: {k:?}");
        }
    }
    text
}

// ---- windows_clock report: begin (own block) ----
/// The one report line of the Windows clock opt-ins, only when [`VmConfig::windows_frequency_msrs`] or
/// [`VmConfig::windows_reference_tsc`] is set (empty otherwise, so a run without them prints the same bytes as before). It
/// names what was **requested** and the resulting synthetic feature mask; it says nothing about what WHP then served,
/// which is unconfirmed.
#[must_use]
pub fn windows_clock_text(config: &super::VmConfig) -> String {
    if !config.windows_frequency_msrs && !config.windows_reference_tsc {
        return String::new();
    }
    format!(
        "windows clock: frequency msrs {} reference tsc {}; synthetic feature mask {:#x}\n",
        config.windows_frequency_msrs,
        config.windows_reference_tsc,
        super::clock_mask::synthetic_mask(config)
    )
}

/// The report line of an explicit [`VmConfig::tsc_hz`]: empty unless it is set (and then, because the check refuses it
/// otherwise, [`VmConfig::windows_frequency_msrs`] is set too). It names the value **requested**; the host's own value, used
/// when it is not set, is not printed.
#[must_use]
pub fn windows_tsc_hz_text(config: &super::VmConfig) -> String {
    config
        .tsc_hz
        .map_or_else(String::new, |hz| format!("windows clock: tsc hz {hz}\n"))
}
// ---- windows_clock report: end ----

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

// ---- hypercall_profile: begin (own block) ----
impl RunReport {
    /// Most `hypercalls:` lines [`Self::hypercall_dispositions_text`] prints: a guest can issue every one of the 65 536
    /// call codes, so the summary keeps the busiest keys and totals the rest (F19 of
    /// `docs/security-review-2-2026-12-20.md`). The host's choice.
    pub const MAX_HYPERCALL_LINES: usize = 32;

    /// One line per stubbed or refused call code, `hypercalls: <code> x<n> (stubbed|refused)`; empty when there were none
    /// (so a run without them prints the same bytes as before). With more than [`Self::MAX_HYPERCALL_LINES`] keys only
    /// the busiest are listed (largest count first picks, ties by code), in code order, followed by one
    /// `hypercalls: other: <calls> calls in <codes> codes` line; that line is absent when everything fits.
    #[must_use]
    pub fn hypercall_dispositions_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let mut kept: Vec<_> = self.hypercall_dispositions.iter().collect();
        let mut omitted: Vec<_> = Vec::new();
        if kept.len() > Self::MAX_HYPERCALL_LINES {
            // Largest count first; the map's key order breaks ties (the sort is stable).
            kept.sort_by(|a, b| b.1.cmp(a.1));
            omitted = kept.split_off(Self::MAX_HYPERCALL_LINES);
            kept.sort_by(|a, b| a.0.cmp(b.0));
        }
        for ((code, disposition), n) in kept {
            let _ = writeln!(out, "hypercalls: {code:#x} x{n} ({})", disposition.as_str());
        }
        if !omitted.is_empty() {
            let calls = omitted
                .iter()
                .fold(0u64, |acc, (_, n)| acc.saturating_add(u64::from(**n)));
            let codes: std::collections::BTreeSet<_> =
                omitted.iter().map(|((code, _), _)| *code).collect();
            let _ = writeln!(
                out,
                "hypercalls: other: {calls} calls in {} codes",
                codes.len()
            );
        }
        out
    }
}
// ---- hypercall_profile: end ----

// ---- mmio_refusals: begin (own block) ----
impl RunReport {
    /// The report line of the refused memory accesses, empty when there were none (so that a run without a refusal prints
    /// the same bytes as before).
    #[must_use]
    pub fn mmio_refusals_text(&self) -> String {
        if self.mmio_refusals.is_empty() {
            return String::new();
        }
        let items: Vec<String> = self
            .mmio_refusals
            .iter()
            .map(|(reason, count)| format!("{reason} {count}"))
            .collect();
        format!("mmio refusals: {}\n", items.join(", "))
    }
}
// ---- mmio_refusals: end ----

// ---- mmio_string: begin (own block) ----
impl RunReport {
    /// The report line of the string MMIO elements moved, empty when there were none (so that a run without any prints the
    /// same bytes as before).
    #[must_use]
    pub fn mmio_string_text(&self) -> String {
        if self.mmio_string_elements == 0 {
            return String::new();
        }
        format!("mmio string elements: {}\n", self.mmio_string_elements)
    }
}
// ---- mmio_string: end ----

// ---- control_stats: begin (own block) ----
impl RunReport {
    /// The report line of the Control seam's counters, empty when all are zero (so that a run without a seam, or with a
    /// quiet one, prints the same bytes as before).
    #[must_use]
    pub fn control_text(&self) -> String {
        let c = &self.control;
        if c.console_dropped == 0 && c.events_dropped == 0 && c.pauses == 0 {
            return String::new();
        }
        format!(
            "control: console bytes dropped {}, events dropped {}, pauses {}\n",
            c.console_dropped, c.events_dropped, c.pauses
        )
    }
}
// ---- control_stats: end ----

// ---- vmbus_host_stats: begin (own block) ----
impl RunReport {
    /// One line with the VMBus host's late-offer, rescind and half-built-GPADL counters, and the empty string while every one
    /// of them is zero (so a report prints exactly what it printed before for a run that touched none).
    #[must_use]
    pub fn vmbus_host_stats_text(&self) -> String {
        if self.vmbus_late == LateStats::default() && self.vmbus_gpadl == GpadlStats::default() {
            return String::new();
        }
        let (l, g) = (&self.vmbus_late, &self.vmbus_gpadl);
        format!(
            "vmbus host: late offers {} (queued {}, refused {}), rescinds {} (refused {}), relids released {}, offers declined {}, stray releases {}, gpadls refused for a rescinded relid {}; incomplete gpadls refused {}, expired {}\n",
            l.late_offers,
            l.late_offers_queued,
            l.late_offers_refused,
            l.rescinds,
            l.rescinds_refused,
            l.relids_released,
            l.offers_declined,
            l.stray_releases,
            l.gpadls_refused_rescinded,
            g.incomplete_refused,
            g.incomplete_expired
        )
    }
}
// ---- vmbus_host_stats: end ----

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
        // ---- hypercall_profile: begin (own block) ----
        out.push_str(&self.hypercall_dispositions_text());
        // ---- hypercall_profile: end ----
        // ---- mmio_refusals: begin (own block) ----
        out.push_str(&self.mmio_refusals_text());
        // ---- mmio_refusals: end ----
        // ---- mmio_string: begin (own block) ----
        out.push_str(&self.mmio_string_text());
        // ---- mmio_string: end ----
        // ---- control_stats: begin (own block) ----
        out.push_str(&self.control_text());
        // ---- control_stats: end ----
        // ---- vmbus_host_stats: begin (own block) ----
        out.push_str(&self.vmbus_host_stats_text());
        // ---- vmbus_host_stats: end ----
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
            if let Some(legacy) = &chipset.legacy {
                let _ = writeln!(
                    out,
                    "chipset legacy: pic {} pit {} uart {} ide {} (port 0x43 shared writes {}) pic deliveries {} (last vector {:x?}) pit edges {} coalesced {} foreign {} ide irqs {} com1 tx {} kept {} dropped {} serial merged {} merge dropped {} rx accepted {} dropped {}",
                    legacy.pic_accesses,
                    legacy.pit_accesses,
                    legacy.uart_accesses,
                    legacy.ide_accesses,
                    legacy.pit_shared_writes,
                    legacy.pic_deliveries,
                    legacy.last_vector,
                    legacy.pit_edges,
                    legacy.pit_coalesced,
                    legacy.pit_foreign,
                    legacy.ide_irqs,
                    legacy.com1_tx_total,
                    legacy.com1_output.len(),
                    legacy.com1_output_dropped,
                    legacy.com1_merged,
                    legacy.com1_merge_dropped,
                    legacy.com1_input_accepted,
                    legacy.com1_input_dropped
                );
            }
            if let Some(extint) = chipset.legacy.as_ref().and_then(|l| l.extint) {
                let _ = writeln!(out, "{}", extint.text());
            }
            // ---- ide_compat: begin ----
            if let Some(legacy) = &chipset.legacy {
                if legacy.ide_compat == hypervkit_virtio::ata::AtaCompat::Legacy {
                    let _ = writeln!(
                        out,
                        "chipset ide: compat legacy (an older driver's probe commands also complete; unconfirmed)"
                    );
                }
            }
            // ---- ide_compat: end ----
            for line in &chipset.log {
                let _ = writeln!(out, "chipset: {line}");
            }
        }
        if let Some(text) = engine_report_text(self) {
            out.push_str(&text);
        }
        out.push_str(&windows_report_text(self, true));
        out.push_str(&display_report_text(self, true));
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
