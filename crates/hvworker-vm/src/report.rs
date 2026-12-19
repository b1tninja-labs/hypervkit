//! The end-of-run report of the command-line program: a short default and a long `--verbose` form.
//!
//! [`RunReport::diagnostics`] (what the integration tests print) is unchanged and still writes everything, the guest's serial
//! text included. These renderers never repeat the serial text: the program has already printed it, or streamed it with
//! `--follow`.

use crate::vm::{RunReport, probe_report_text};
use std::fmt::Write as _;

impl RunReport {
    /// The default report: the outcome, the exits and the elapsed time, a summary of the VMBus channels, the counters, and
    /// the probe and limit warnings when they are non-zero. Everything else is in [`RunReport::verbose_summary`].
    #[must_use]
    pub fn summary(&self) -> String {
        self.render(false)
    }

    /// The long report: [`RunReport::summary`] plus the port, hypercall and VMBus dumps, the PCI and chipset logs and the
    /// console line. No serial text.
    #[must_use]
    pub fn verbose_summary(&self) -> String {
        self.render(true)
    }

    #[allow(clippy::too_many_lines)] // one line of text per counter of the report
    fn render(&self, verbose: bool) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "ended: {} after {} exits, {:.2?}",
            self.ending, self.exits, self.elapsed
        );
        let _ = writeln!(
            out,
            "exits per vp: {:?}; wakeups {} (timer {}, poll {}, input {}, cancelled {}); cancels {}",
            self.vp_exits,
            self.wakeups,
            self.wake_counts.timer,
            self.wake_counts.poll,
            self.wake_counts.input,
            self.wake_counts.cancelled,
            self.cancels
        );
        let channels: Vec<String> = self
            .channels
            .iter()
            .map(|c| format!("{}:stage {} age {:.1?}", c.relid, c.stage, c.age))
            .collect();
        let _ = writeln!(
            out,
            "channels: {} open{}{}",
            self.channels.len(),
            if channels.is_empty() {
                ""
            } else {
                " (relid:stage age) "
            },
            channels.join(", ")
        );
        let port_total: u64 = self.port_counts.values().map(|&n| u64::from(n)).sum();
        let hypercalls: u64 = self.hypercall_counts.values().map(|&n| u64::from(n)).sum();
        let _ = writeln!(
            out,
            "counters: port accesses {} on {} ports; hypercalls {} of {} codes; msr answered {}; pm1a power-off write seen {}",
            port_total,
            self.port_counts.len(),
            hypercalls,
            self.hypercall_counts.len(),
            self.msr.total(),
            self.pm1a_powered_off
        );
        let msrs: Vec<String> = self
            .msr
            .counts
            .iter()
            .filter(|c| c.reads + c.writes > 0)
            .map(|c| format!("{} {:#x} r{} w{}", c.name, c.index, c.reads, c.writes))
            .collect();
        if !msrs.is_empty() {
            let _ = writeln!(out, "msr: {}", msrs.join(", "));
        }
        if self.msr.faulted > 0 {
            let first: Vec<String> = self
                .msr
                .faulted_first
                .iter()
                .map(|&(msr, write)| format!("{} {msr:#x}", if write { "wrmsr" } else { "rdmsr" }))
                .collect();
            let _ = writeln!(
                out,
                "msr faults (the guest got #GP; not in the table): {}; first: {}",
                self.msr.faulted,
                first.join(", ")
            );
        }
        if self.vmbus_log_dropped + self.post_refusals + self.outbox_dropped + self.serial_dropped
            > 0
        {
            let _ = writeln!(
                out,
                "limits: vmbus log lines dropped {}, refused posts {} (the occupied-slot retry is benign), outbox messages dropped {}, serial bytes dropped {}",
                self.vmbus_log_dropped,
                self.post_refusals,
                self.outbox_dropped,
                self.serial_dropped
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
        if let Some(c) = &self.chipset {
            let _ = writeln!(
                out,
                "chipset: ioapic {} hpet {} rtc {} refused {} deliveries {} hpet fires {} failures {}",
                c.ioapic_accesses,
                c.hpet_accesses,
                c.rtc_accesses,
                c.refused,
                c.ioapic_deliveries,
                c.hpet_fires,
                c.request_failures
            );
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
        if !verbose {
            if !self.vmbus_log.is_empty() || !self.hypercall_log.is_empty() {
                let _ = writeln!(
                    out,
                    "(--verbose adds the I/O port and hypercall counts, {} VMBus lines, {} hypercall lines and the PCI and chipset logs)",
                    self.vmbus_log.len(),
                    self.hypercall_log.len()
                );
            }
            return out;
        }
        let _ = writeln!(out, "io ports (port: count): {:x?}", self.port_counts);
        let _ = writeln!(
            out,
            "hypercall codes (code: count): {:x?}",
            self.hypercall_counts
        );
        for line in &self.vmbus_log {
            let _ = writeln!(out, "vmbus: {line}");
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
        if let Some(c) = &self.chipset {
            let _ = writeln!(
                out,
                "chipset: level deliveries {} hpet messages {} dropped {} eois {} hpet counter {}",
                c.level_deliveries, c.hpet_messages, c.dropped, c.eois, c.hpet_counter
            );
            let _ = writeln!(
                out,
                "chipset i/o apic entries (pin, raw, unmasked): {:x?}",
                c.ioapic_entries
            );
            for line in &c.log {
                let _ = writeln!(out, "chipset: {line}");
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::IcResults;
    use crate::vm::{Ending, WakeCounts};
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn sample() -> RunReport {
        let mut r = RunReport {
            ending: Ending::GuestPoweredOff,
            exits: 0,
            vp_exits: Vec::new(),
            wakeups: 0,
            wake_counts: WakeCounts::default(),
            cancels: 0,
            elapsed: Duration::ZERO,
            port_counts: BTreeMap::new(),
            hypercall_counts: BTreeMap::new(),
            hypercall_log: Vec::new(),
            vmbus_log: Vec::new(),
            vmbus_log_dropped: 0,
            post_refusals: 0,
            outbox_dropped: 0,
            pm1a_powered_off: false,
            serial: Vec::new(),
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
            probe_stats: hvworker_vmbus::probe::ProbeStats::default(),
            msr: crate::msr::MsrReport::default(),
        };
        r.exits = 5;
        r.vp_exits = vec![5];
        r.elapsed = Duration::from_millis(1500);
        r.port_counts.insert(0x3f8, 40);
        r.hypercall_counts.insert(0x5c, 2);
        r.vmbus_log.push("host channel message 1".into());
        r.hypercall_log.push("control 0x5c".into());
        r.serial = b"login: ".to_vec();
        r
    }

    #[test]
    fn the_default_report_has_the_counters_and_no_dumps() {
        let text = sample().summary();
        assert!(text.contains("ended: "), "{text}");
        assert!(text.contains("after 5 exits"), "{text}");
        assert!(text.contains("port accesses 40 on 1 ports"), "{text}");
        assert!(text.contains("hypercalls 2 of 1 codes"), "{text}");
        assert!(text.contains("channels: 0 open"), "{text}");
        assert!(!text.contains("vmbus: host channel"), "{text}");
        assert!(!text.contains("hypercall: control"), "{text}");
        assert!(!text.contains("io ports"), "{text}");
        assert!(text.contains("--verbose"), "says where the rest is: {text}");
        assert!(!text.contains("limits:"), "only when non-zero: {text}");
        assert!(
            !text.contains("msr:"),
            "only when something was answered: {text}"
        );
        assert!(text.lines().count() < 10, "{text}");
    }

    #[test]
    fn neither_form_repeats_the_serial_text() {
        let r = sample();
        for text in [r.summary(), r.verbose_summary()] {
            assert!(!text.contains("login:"), "{text}");
            assert!(!text.contains("serial output"), "{text}");
        }
        // The long form of the integration tests still has it.
        assert!(r.diagnostics().contains("login:"));
    }

    #[test]
    fn the_verbose_report_keeps_every_dump() {
        let text = sample().verbose_summary();
        assert!(text.contains("vmbus: host channel message 1"), "{text}");
        assert!(text.contains("hypercall: control 0x5c"), "{text}");
        assert!(text.contains("io ports (port: count): {3f8: 28}"), "{text}");
        assert!(
            text.contains("hypercall codes (code: count): {5c: 2}"),
            "{text}"
        );
        assert!(!text.contains("--verbose"), "{text}");
    }

    #[test]
    fn warnings_appear_only_when_non_zero() {
        let mut r = sample();
        r.post_refusals = 7;
        r.msr.faulted = 1;
        r.msr.faulted_first = vec![(0x1234, true)];
        let text = r.summary();
        assert!(
            text.contains("limits: ") && text.contains("refused posts 7"),
            "{text}"
        );
        assert!(
            text.contains("msr faults") && text.contains("wrmsr 0x1234"),
            "{text}"
        );
    }
}
