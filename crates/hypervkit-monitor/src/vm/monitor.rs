//! [`Monitor`]: everything the exits touch, and what it takes to build it, hand out handles to it and report on it.

use super::logs::{ProbeLog, VmbusLog};
use super::offers::default_services;
use super::tally::ExitTally;
use super::{
    BalloonControl, ConsoleInput, Ending, NetPump, Request, SerialInput, ShutdownControl,
    WakeCounts,
};
#[cfg(doc)]
use crate::assemble::VmConfig;
use crate::bus::PortBus;
use crate::clock::Clock;
use crate::device::InterruptController;
use crate::msr::MsrHandler;
use crate::pci_host::PciHost;
use hypervkit_ic::proto::IcProfile;
use hypervkit_ic::{EngineHost, IcChannel, IcKind, IcResults};
use hypervkit_vmbus::hypercall::HypercallHandler;
use hypervkit_vmbus::probe::ChannelId;
use hypervkit_vmbus::{Host, VmbusPlugin, Waker};
use hypervkit_vmbus_protocol::message::Offer;
use hypervkit_whv::GuestMemory;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// Why the monitor woke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeReason {
    Timer,
    Poll,
    Input,
    Cancelled,
}

/// What the monitor decided about an exit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Continue,
    End(Ending),
}

/// Everything the exits touch. Owned by the thread that runs [`run_vps`]; the processor threads never see it.
pub(crate) struct Monitor {
    pub(crate) memory: GuestMemory,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) cpus: u32,
    pub(crate) bus: PortBus,
    pub(crate) hypercalls: HypercallHandler,
    pub(crate) host: Host,
    pub(crate) services: Vec<(IcKind, Offer)>,
    pub(crate) channels: Vec<IcChannel>,
    /// The processor each opened channel's event flag goes to: the OPEN message's target vCPU.
    pub(crate) channel_vp: BTreeMap<u32, u32>,
    /// The processor the host's messages go to: the INITIATE_CONTACT message's target vCPU (0 until the guest names one).
    pub(crate) contact_vp: u32,
    /// Host messages waiting for the `SynIC` slot of each processor, indexed by processor.
    pub(crate) outboxes: Vec<VecDeque<Vec<u8>>>,
    /// Host messages dropped because an outbox held [`MAX_OUTBOX`].
    pub(crate) outbox_dropped: u64,
    /// Posts the platform refused, over all retries.
    pub(crate) post_refusals: u64,
    pub(crate) results: IcResults,
    pub(crate) vmbus_log: VmbusLog,
    /// Channels whose open was logged as having no service, so that it is said once per relid.
    pub(crate) unserved_noted: std::collections::BTreeSet<u32>,
    pub(crate) vp_exits: Vec<u32>,
    /// The same exits by kind.
    pub(crate) tally: ExitTally,
    pub(crate) wake_counts: WakeCounts,
    pub(crate) cancels: u32,
    /// Clock time of the last servicing pass, from an exit or a wake-up; the retry and poll intervals run from it.
    pub(crate) last_service: Duration,
    /// The PCI bus and its console, when the VM was configured with one.
    pub(crate) pci: Option<PciHost>,
    /// The I/O APIC, HPET and RTC, when [`VmConfig::chipset`] asked for them.
    pub(crate) chipset: Option<Box<dyn InterruptController>>,
    /// The MSRs the monitor answers itself (`crate::msr`).
    pub(crate) msrs: MsrHandler,
    /// Where processor threads and wakers send; the monitor holds the sender so that it can hand out [`Waker`]s.
    pub(crate) requests: mpsc::Sender<Request>,
    pub(crate) inbox: mpsc::Receiver<Request>,
    /// Bytes [`ConsoleInput`] handles queued and the monitor has not yet given the console.
    pub(crate) input_queue: Arc<Mutex<Vec<u8>>>,
    /// Bytes [`SerialInput`] handles queued and the monitor has not yet given COM1.
    pub(crate) serial_queue: Arc<Mutex<Vec<u8>>>,
    /// What waited in the UART's queue at the last servicing pass, for [`SerialInput::pending`].
    pub(crate) serial_backlog: Arc<AtomicUsize>,
    /// A balloon target [`BalloonControl`] handles queued and the monitor has not yet given the balloon.
    pub(crate) balloon_queue: Arc<Mutex<Option<u32>>>,
    /// Set by [`ShutdownControl::request`]; the monitor hands it to the shutdown channel and clears it.
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    /// Seconds after a shutdown channel opens that its request is sent without a handle ([`VmConfig::shutdown_after`]).
    pub(crate) shutdown_after: Option<Duration>,
    /// Probe the KVP channel with an enumerate request once negotiated ([`VmConfig::kvp_probe`]).
    pub(crate) kvp_probe: bool,
    /// The codec profile of the integration channels the guest opens ([`VmConfig::dialect`]).
    pub(crate) ic_profile: IcProfile,
    /// When the console-text fallback first saw the kernel's power-off line.
    pub(crate) power_line_seen: Option<Instant>,
    /// How many serial bytes ([`Uart16550::total_written`]) have been scanned for a power-off line.
    pub(crate) power_scanned: u64,
    /// Whether a power-off line has appeared on the serial port.
    pub(crate) power_line_found: bool,
    /// Bytes examined by the power-off scan, over the run (for the tests: the scan looks at each new byte once).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) power_scan_work: u64,
    /// Live output to a sink ([`VmConfig::follow`]).
    pub(crate) follow: Option<crate::follow::FollowPump>,
    /// The probe channels offered ([`VmConfig::probe`]), by channel.
    pub(crate) probes: Vec<ChannelId>,
    /// Probe channels the guest has opened.
    pub(crate) probes_open: std::collections::BTreeSet<u32>,
    /// Each probe's reply count before the poll of the current pass, in the order of `probes`.
    pub(crate) probe_sent: Vec<u64>,
    /// What the probes recorded, held for the report under the caps of [`RunReport::probe_log`].
    pub(crate) probe_log: ProbeLog,
    /// The host-side network pump ([`VmConfig::net_pump`]).
    pub(crate) net_pump: Option<NetPump>,
    /// Clock time of the last [`Monitor::pump_net`] call; [`NET_POLL`](super::NET_POLL) runs from it, not from
    /// `last_service`, which every exit moves.
    pub(crate) last_net_pump: Duration,
    /// Calls of the pump so far.
    pub(crate) net_pump_calls: u64,
    /// The Windows disk's device ([`VmConfig::windows_disk`]), which publishes its counters.
    pub(crate) windows_disk_stats: Option<Box<dyn VmbusPlugin>>,
    /// The Windows network device ([`VmConfig::windows_netvsc`]), which publishes its counters.
    pub(crate) windows_netvsc_stats: Option<Box<dyn VmbusPlugin>>,
    /// The periodic integration engine and what it has told the report, when [`VmConfig::ic_engine_enabled`].
    pub(crate) engine: Option<EngineHost>,
    /// The synthetic display and input device, when [`VmConfig::windows_display`] offered it.
    pub(crate) display: Option<Box<dyn VmbusPlugin>>,
    // ---- mmio_refusals: begin (own block) ----
    /// Memory-access exits the MMIO bridge refused, by reason (`mmio_bridge::BridgeError::reason`).
    pub(crate) mmio_refusals: BTreeMap<&'static str, u64>,
    // ---- mmio_refusals: end ----
    // ---- mmio_string: begin (own block) ----
    /// Elements moved by emulated string MMIO (`movs`, `stos` against a device window).
    pub(crate) mmio_string_elements: u64,
    // ---- mmio_string: end ----
    // ---- extint: begin (own block) ----
    /// The clock time of the last cancel of processor 0 for an external interrupt (`vm::extint`).
    pub(crate) extint_last_stop: Option<Duration>,
    /// Processor 0 was given a page fault it may not have taken yet: an external interrupt must not be written over it.
    pub(crate) fault_pending: bool,
    // ---- extint: end ----
    // ---- control: begin (own block) ----
    /// The `Control` seam, when [`Vm::control`] attached it.
    pub(crate) control: Option<super::seam::ControlState>,
    // ---- control: end ----
}

impl Monitor {
    /// Installs the PCI host. With none, the configuration ports are still answered as an empty bus with a host bridge
    /// (`crate::empty_pci`); with one, the host answers them and the empty bus is not installed.
    pub(crate) fn set_pci(&mut self, pci: Option<PciHost>) {
        if pci.is_none() {
            self.bus.set_empty_pci();
        }
        self.pci = pci;
    }

    pub(crate) fn new(memory: GuestMemory, clock: Arc<dyn Clock>, cpus: u32) -> Self {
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
            tally: ExitTally::default(),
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
            probe_sent: Vec::new(),
            probe_log: ProbeLog::default(),
            net_pump: None,
            last_net_pump: Duration::ZERO,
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
            fault_pending: false,
            // ---- extint: end ----
            // ---- control: begin (own block) ----
            control: None,
            // ---- control: end ----
        }
    }

    /// Offers the channels of `plugin`, in its order, and counts them among the probes.
    pub(crate) fn attach(&mut self, plugin: &mut dyn VmbusPlugin) {
        let requests = self.requests.clone();
        let wake: Waker = Arc::new(move || {
            let _ = requests.send(Request::Wake(WakeReason::Input));
        });
        for offer in plugin.offers(wake) {
            let id = self
                .host
                .offer_probe(offer.class, offer.instance, offer.name);
            self.host.set_probe_responder(id, offer.responder);
            self.probes.push(id);
        }
    }

    pub(crate) fn shutdown_control(&self) -> ShutdownControl {
        ShutdownControl {
            flag: self.shutdown_flag.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(crate) fn balloon_control(&self) -> BalloonControl {
        BalloonControl {
            target: self.balloon_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(crate) fn console_input(&self) -> ConsoleInput {
        ConsoleInput {
            queue: self.input_queue.clone(),
            wake: self.requests.clone(),
        }
    }

    pub(crate) fn serial_input(&self) -> SerialInput {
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
            chipset.push_serial_input(&bytes);
        }
        self.serial_backlog
            .store(chipset.serial_input_queued(), Ordering::Release);
    }

    /// Moves what [`ConsoleInput::push`] queued into the console.
    pub(crate) fn take_pushed_input(&mut self) {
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
}
