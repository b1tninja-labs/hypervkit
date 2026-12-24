//! The monitor as a configuration builds it: what it offers over VMBus, and the report of a run.

use super::config::{GuestDialect, VmConfig, WINDOWS_DISK_INSTANCE, WINDOWS_NETVSC_INSTANCE};
use super::offers::{build_host, configured_services};
use super::run_report::{ChannelSummary, RunReport, WindowsDiskReport};
use crate::chipset_host::ChipsetHost;
use crate::pci_host::PciHost;
use crate::vm::{Ending, Monitor, Request, WakeReason};
use hypervkit_ic::EngineHost;
use hypervkit_ic::engine::EngineConfig;
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_netvsp::{NetVspLink, NetVspStats};
use hypervkit_storvsc_protocol::SCSI_CLASS;
use hypervkit_storvsp::disk::DiskStats;
use hypervkit_storvsp::{DiskReporting, StorProfile, StorVsp, StorVspStats};
use hypervkit_vmbus::probe::ProbeStats;
use hypervkit_vmui::wiring::{DisplayInput, DisplayWiring};
use std::sync::{Arc, Mutex};
use std::time::Duration;

impl Monitor {
    /// Offers the services `config` asks for. Called once, before the first run.
    pub(crate) fn configure_services(&mut self, config: &VmConfig) {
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
    pub(crate) fn offer_windows_devices(&mut self, config: &VmConfig) {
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
    pub(crate) fn offer_windows_display(&mut self, config: &VmConfig) {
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
    pub(crate) fn display_input(&self) -> Option<DisplayInput> {
        self.display.as_ref().map(|display| {
            let requests = self.requests.clone();
            display.input(Arc::new(move || {
                let _ = requests.send(Request::Wake(WakeReason::Input));
            }))
        })
    }

    /// The chipset's report, with one more line for a legacy network card when there is one (so the default report is as it was).
    fn chipset_report(&self) -> Option<crate::chipset_host::ChipsetReport> {
        self.chipset
            .as_ref()?
            .as_any()
            .downcast_ref()
            .map(|c: &ChipsetHost| {
                let mut report = c.report();
                if let Some(card) = self.bus.legacy_pci() {
                    report.log.push(card.report_line());
                    report.log.push(card.trace_line());
                }
                report
            })
    }

    pub(crate) fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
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
