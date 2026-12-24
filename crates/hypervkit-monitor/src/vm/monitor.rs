//! [`Monitor`]: everything the exits touch, and what it takes to build it, hand out handles to it and report on it.

use super::config::{GuestDialect, WINDOWS_DISK_INSTANCE, WINDOWS_NETVSC_INSTANCE};
use super::logs::{ProbeLog, VmbusLog};
use super::offers::{build_host, configured_services, default_services};
use super::{
    BalloonControl, ChannelSummary, ConsoleInput, Ending, NetPump, Request, RunReport, SerialInput,
    ShutdownControl, VmConfig, WakeCounts, WindowsDiskReport,
};
use crate::bus::PortBus;
use crate::chipset_host::ChipsetHost;
use crate::clock::Clock;
use crate::msr::MsrHandler;
use crate::pci_host::PciHost;
use hypervkit_ic::engine::EngineConfig;
use hypervkit_ic::proto::IcProfile;
use hypervkit_ic::{EngineHost, IcChannel, IcKind, IcResults};
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_netvsp::{NetVspLink, NetVspStats};
use hypervkit_storvsc_protocol::SCSI_CLASS;
use hypervkit_storvsp::disk::DiskStats;
use hypervkit_storvsp::{DiskReporting, StorProfile, StorVsp, StorVspStats};
use hypervkit_vmbus::Host;
use hypervkit_vmbus::hypercall::HypercallHandler;
use hypervkit_vmbus::probe::{ChannelId, ProbeStats};
use hypervkit_vmbus_protocol::message::Offer;
use hypervkit_vmui::wiring::{DisplayInput, DisplayWiring};
use hypervkit_whv::GuestMemory;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// The counters of the Windows disk's responder and of the disk itself, as they publish them.
pub(super) type WindowsDiskShared = (Arc<Mutex<StorVspStats>>, Arc<Mutex<DiskStats>>);

/// Why the monitor woke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WakeReason {
    Timer,
    Poll,
    Input,
    Cancelled,
}

/// What the monitor decided about an exit.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Continue,
    End(Ending),
}

/// Everything the exits touch. Owned by the thread that runs [`run_vps`]; the processor threads never see it.
pub(super) struct Monitor {
    pub(super) memory: GuestMemory,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) cpus: u32,
    pub(super) bus: PortBus,
    pub(super) hypercalls: HypercallHandler,
    pub(super) host: Host,
    pub(super) services: Vec<(IcKind, Offer)>,
    pub(super) channels: Vec<IcChannel>,
    /// The processor each opened channel's event flag goes to: the OPEN message's target vCPU.
    pub(super) channel_vp: BTreeMap<u32, u32>,
    /// The processor the host's messages go to: the INITIATE_CONTACT message's target vCPU (0 until the guest names one).
    pub(super) contact_vp: u32,
    /// Host messages waiting for the `SynIC` slot of each processor, indexed by processor.
    pub(super) outboxes: Vec<VecDeque<Vec<u8>>>,
    /// Host messages dropped because an outbox held [`MAX_OUTBOX`].
    pub(super) outbox_dropped: u64,
    /// Posts the platform refused, over all retries.
    pub(super) post_refusals: u64,
    pub(super) results: IcResults,
    pub(super) vmbus_log: VmbusLog,
    /// Channels whose open was logged as having no service, so that it is said once per relid.
    pub(super) unserved_noted: std::collections::BTreeSet<u32>,
    pub(super) vp_exits: Vec<u32>,
    pub(super) wake_counts: WakeCounts,
    pub(super) cancels: u32,
    /// Clock time of the last servicing pass, from an exit or a wake-up; the retry and poll intervals run from it.
    pub(super) last_service: Duration,
    /// The PCI bus and its console, when the VM was configured with one.
    pub(super) pci: Option<PciHost>,
    /// The I/O APIC, HPET and RTC, when [`VmConfig::chipset`] asked for them.
    pub(super) chipset: Option<ChipsetHost>,
    /// The MSRs the monitor answers itself (`crate::msr`).
    pub(super) msrs: MsrHandler,
    /// Where processor threads and wakers send; the monitor holds the sender so that it can hand out [`Waker`]s.
    pub(super) requests: mpsc::Sender<Request>,
    pub(super) inbox: mpsc::Receiver<Request>,
    /// Bytes [`ConsoleInput`] handles queued and the monitor has not yet given the console.
    pub(super) input_queue: Arc<Mutex<Vec<u8>>>,
    /// Bytes [`SerialInput`] handles queued and the monitor has not yet given COM1.
    pub(super) serial_queue: Arc<Mutex<Vec<u8>>>,
    /// What waited in the UART's queue at the last servicing pass, for [`SerialInput::pending`].
    pub(super) serial_backlog: Arc<AtomicUsize>,
    /// A balloon target [`BalloonControl`] handles queued and the monitor has not yet given the balloon.
    pub(super) balloon_queue: Arc<Mutex<Option<u32>>>,
    /// Set by [`ShutdownControl::request`]; the monitor hands it to the shutdown channel and clears it.
    pub(super) shutdown_flag: Arc<AtomicBool>,
    /// Seconds after a shutdown channel opens that its request is sent without a handle ([`VmConfig::shutdown_after`]).
    pub(super) shutdown_after: Option<Duration>,
    /// Probe the KVP channel with an enumerate request once negotiated ([`VmConfig::kvp_probe`]).
    pub(super) kvp_probe: bool,
    /// The codec profile of the integration channels the guest opens ([`VmConfig::dialect`]).
    pub(super) ic_profile: IcProfile,
    /// When the console-text fallback first saw the kernel's power-off line.
    pub(super) power_line_seen: Option<Instant>,
    /// How many serial bytes ([`Uart16550::total_written`]) have been scanned for a power-off line.
    pub(super) power_scanned: u64,
    /// Whether a power-off line has appeared on the serial port.
    pub(super) power_line_found: bool,
    /// Bytes examined by the power-off scan, over the run (for the tests: the scan looks at each new byte once).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) power_scan_work: u64,
    /// Live output to a sink ([`VmConfig::follow`]).
    pub(super) follow: Option<crate::follow::FollowPump>,
    /// The probe channels offered ([`VmConfig::probe`]), by channel.
    pub(super) probes: Vec<ChannelId>,
    /// Probe channels the guest has opened.
    pub(super) probes_open: std::collections::BTreeSet<u32>,
    /// What the probes recorded, held for the report under the caps of [`RunReport::probe_log`].
    pub(super) probe_log: ProbeLog,
    /// The host-side network pump ([`VmConfig::net_pump`]).
    pub(super) net_pump: Option<NetPump>,
    /// Calls of the pump so far.
    pub(super) net_pump_calls: u64,
    /// The counters of the Windows disk's responder and of the disk, shared with them ([`VmConfig::windows_disk`]).
    pub(super) windows_disk_stats: Option<WindowsDiskShared>,
    /// The counters of the Windows network responder ([`VmConfig::windows_netvsc`]).
    pub(super) windows_netvsc_stats: Option<Arc<Mutex<NetVspStats>>>,
    /// The periodic integration engine and what it has told the report, when [`VmConfig::ic_engine_enabled`].
    pub(super) engine: Option<EngineHost>,
    /// The synthetic display and input channels' shared state, when [`VmConfig::windows_display`] offered them.
    pub(super) display: Option<DisplayWiring>,
    // ---- mmio_refusals: begin (own block) ----
    /// Memory-access exits the MMIO bridge refused, by reason (`mmio_bridge::BridgeError::reason`).
    pub(super) mmio_refusals: BTreeMap<&'static str, u64>,
    // ---- mmio_refusals: end ----
    // ---- mmio_string: begin (own block) ----
    /// Elements moved by emulated string MMIO (`movs`, `stos` against a device window).
    pub(super) mmio_string_elements: u64,
    // ---- mmio_string: end ----
    // ---- extint: begin (own block) ----
    /// The clock time of the last cancel of processor 0 for an external interrupt (`vm::extint`).
    pub(super) extint_last_stop: Option<Duration>,
    // ---- extint: end ----
    // ---- control: begin (own block) ----
    /// The `Control` seam, when [`Vm::control`] attached it.
    pub(super) control: Option<super::seam::ControlState>,
    // ---- control: end ----
}

impl Monitor {
    /// Installs the PCI host. With none, the configuration ports are still answered as an empty bus with a host bridge
    /// (`crate::empty_pci`); with one, the host answers them and the empty bus is not installed.
    pub(super) fn set_pci(&mut self, pci: Option<PciHost>) {
        if pci.is_none() {
            self.bus.set_empty_pci();
        }
        self.pci = pci;
    }

    pub(super) fn new(memory: GuestMemory, clock: Arc<dyn Clock>, cpus: u32) -> Self {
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
            serial_queue: Arc::new(Mutex::new(Vec::new())),
            serial_backlog: Arc::new(AtomicUsize::new(0)),
            balloon_queue: Arc::new(Mutex::new(None)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_after: None,
            kvp_probe: false,
            ic_profile: IcProfile::LinuxObserved,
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
            engine: None,
            windows_disk_stats: None,
            windows_netvsc_stats: None,
            display: None,
            // ---- mmio_refusals: begin (own block) ----
            mmio_refusals: BTreeMap::new(),
            // ---- mmio_refusals: end ----
            // ---- mmio_string: begin (own block) ----
            mmio_string_elements: 0,
            // ---- mmio_string: end ----
            // ---- extint: begin (own block) ----
            extint_last_stop: None,
            // ---- extint: end ----
            // ---- control: begin (own block) ----
            control: None,
            // ---- control: end ----
        }
    }

    /// Offers the services `config` asks for. Called once, before the first run.
    pub(super) fn configure_services(&mut self, config: &VmConfig) {
        self.services = configured_services(config);
        self.host = build_host(config, &self.services);
        self.shutdown_after = config.shutdown_after;
        self.msrs.set_policy(config.unknown_msr);
        self.kvp_probe = config.kvp_probe;
        self.ic_profile = config.ic_profile();
        self.engine = config.ic_engine_enabled().then(|| {
            EngineHost::new(
                EngineConfig {
                    profile: self.ic_profile,
                    ..config.ic_engine_config
                },
                config.guest_clock.clone().map(|c| c.0),
            )
        });
        // ---- hypercall_profile: begin (own block) ----
        self.hypercalls
            .set_profile(config.effective_hypercall_profile());
        // ---- hypercall_profile: end ----
        self.follow = config.follow.clone().map(crate::follow::FollowPump::new);
        self.net_pump.clone_from(&config.net_pump);
        self.probes.clear();
        for spec in &config.probe {
            let id = self.host.offer_probe(spec.class, spec.instance, &spec.name);
            if let Some(factory) = &spec.responder {
                self.host.set_probe_responder(id, factory.make());
            }
            self.probes.push(id);
        }
        if config.dialect == GuestDialect::Windows {
            self.offer_windows_devices(config);
        }
    }

    /// Offers the channels of [`VmConfig::windows_disk`] and [`VmConfig::windows_netvsc`], after every probe, and keeps the
    /// counters their responders publish. A disk that cannot be built (the boot refuses it first) offers nothing and says so
    /// in the VMBus log.
    fn offer_windows_devices(&mut self, config: &VmConfig) {
        self.windows_disk_stats = None;
        self.windows_netvsc_stats = None;
        if let Some(disk) = &config.windows_disk {
            match disk.make_disk() {
                Ok(disk) => {
                    let storvsc = Arc::new(Mutex::new(StorVspStats::default()));
                    let disk_stats = Arc::new(Mutex::new(DiskStats::default()));
                    let id =
                        self.host
                            .offer_probe(SCSI_CLASS, WINDOWS_DISK_INSTANCE, "windows-disk");
                    let responder = StorVsp::with_shared_stats(Arc::clone(&storvsc))
                        .with_profile(StorProfile::WindowsShaped)
                        .with_read_only_disk(disk);
                    self.host.set_probe_responder(
                        id,
                        Box::new(DiskReporting::new(responder, Arc::clone(&disk_stats))),
                    );
                    self.probes.push(id);
                    self.windows_disk_stats = Some((storvsc, disk_stats));
                }
                Err(error) => self
                    .vmbus_log
                    .push(format!("windows disk not offered: {error}")),
            }
        }
        if config.windows_netvsc {
            let shared = Arc::new(Mutex::new(NetVspStats::default()));
            let factory = config.netvsc_factory(NetVspLink::new(), Arc::clone(&shared));
            let id =
                self.host
                    .offer_probe(NETWORK_CLASS, WINDOWS_NETVSC_INSTANCE, "windows-netvsc");
            self.host.set_probe_responder(id, factory.make());
            self.probes.push(id);
            self.windows_netvsc_stats = Some(shared);
        }
        self.offer_windows_display(config);
    }

    /// Offers the video, HID and keyboard channels of [`VmConfig::windows_display`], after every other offer, each with its
    /// responder; with the field off nothing is offered and `display` stays `None`.
    fn offer_windows_display(&mut self, config: &VmConfig) {
        self.display = None;
        if !config.windows_display {
            return;
        }
        let (wiring, channels) = DisplayWiring::new();
        for (ident, responder) in channels {
            let id = self
                .host
                .offer_probe(ident.class, ident.instance, ident.name);
            self.host.set_probe_responder(id, responder);
            self.probes.push(id);
        }
        self.display = Some(wiring);
    }

    /// The handle that injects pointer and key events, when the display channels were offered.
    pub(super) fn display_input(&self) -> Option<DisplayInput> {
        self.display.as_ref().map(|display| {
            let requests = self.requests.clone();
            display.input(Arc::new(move || {
                let _ = requests.send(Request::Wake(WakeReason::Input));
            }))
        })
    }

    pub(super) fn shutdown_control(&self) -> ShutdownControl {
        ShutdownControl {
            flag: self.shutdown_flag.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(super) fn balloon_control(&self) -> BalloonControl {
        BalloonControl {
            target: self.balloon_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(super) fn console_input(&self) -> ConsoleInput {
        ConsoleInput {
            queue: self.input_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(super) fn serial_input(&self) -> SerialInput {
        SerialInput {
            queue: self.serial_queue.clone(),
            backlog: self.serial_backlog.clone(),
            wake: self.requests.clone(),
        }
    }

    /// Moves what [`SerialInput::push`] queued into COM1's receiver and records how much still waits there.
    fn take_serial_input(&mut self) {
        let bytes = self
            .serial_queue
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default();
        let Some(chipset) = self.chipset.as_mut() else {
            return;
        };
        if !bytes.is_empty() {
            chipset.push_com1_input(&bytes);
        }
        self.serial_backlog
            .store(chipset.com1_queued_input(), Ordering::Release);
    }

    /// Moves what [`ConsoleInput::push`] queued into the console.
    pub(super) fn take_pushed_input(&mut self) {
        self.take_serial_input();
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

    /// The chipset's report, with one more line for a legacy network card when there is one (so the default report is as it was).
    fn chipset_report(&self) -> Option<crate::chipset_host::ChipsetReport> {
        self.chipset.as_ref().map(|c| {
            let mut report = c.report();
            if let Some(card) = self.bus.legacy_pci() {
                report.log.push(card.report_line());
                report.log.push(card.trace_line());
            }
            report
        })
    }

    pub(super) fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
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
            // ---- hypercall_profile: begin (own block) ----
            hypercall_dispositions: self.hypercalls.dispositions().clone(),
            // ---- hypercall_profile: end ----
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
            chipset: self.chipset_report(),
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
            engine: self.engine.as_ref().map(EngineHost::report),
            windows_disk: self.windows_disk_stats.as_ref().map(|(storvsc, disk)| {
                WindowsDiskReport {
                    storvsc: storvsc.lock().map(|s| *s).unwrap_or_default(),
                    disk: disk.lock().map(|s| *s).unwrap_or_default(),
                }
            }),
            windows_netvsc: self
                .windows_netvsc_stats
                .as_ref()
                .map(|s| s.lock().map(|s| *s).unwrap_or_default()),
            display: self.display.as_ref().map(DisplayWiring::report),
            // ---- mmio_refusals: begin (own block) ----
            mmio_refusals: self.mmio_refusals.clone(),
            // ---- mmio_refusals: end ----
            // ---- mmio_string: begin (own block) ----
            mmio_string_elements: self.mmio_string_elements,
            // ---- mmio_string: end ----
            // ---- control_stats: begin (own block) ----
            control: self.control_stats(),
            // ---- control_stats: end ----
            // ---- vmbus_host_stats: begin (own block) ----
            vmbus_late: self.host.late_stats(),
            vmbus_gpadl: self.host.gpadl_stats(),
            // ---- vmbus_host_stats: end ----
        }
    }
}
