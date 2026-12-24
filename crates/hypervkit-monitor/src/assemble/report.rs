//! The end-of-run report of the command-line program: a short default and a long `--verbose` form.
//!
//! [`RunReport::diagnostics`] (what the integration tests print) is unchanged and still writes everything, the guest's serial
//! text included. These renderers never repeat the serial text: the program has already printed it, or streamed it with
//! `--follow`.

use super::run_report::{
    RunReport, display_report_text, engine_report_text, probe_report_text, windows_report_text,
};
use crate::vm::Ending;
use std::fmt::Write as _;
use std::time::Duration;

/// Runs a guest in slices of at most `every` (all of `total` when `None`) until it ends or `total` has passed on `now`,
/// which reports the time since the run began. After each slice that ended only because its time was up, `between` is called
/// with the context and the number of snapshots taken so far plus one; it returns whether it took one.
///
/// The returned report is the last slice's, with [`RunReport::elapsed`] set to the whole run (`now()` at the end): a slice's
/// own elapsed time says nothing about how long the guest ran.
pub fn run_sliced<T>(
    context: &mut T,
    total: Duration,
    every: Option<Duration>,
    mut now: impl FnMut() -> Duration,
    mut run: impl FnMut(&mut T, Duration) -> RunReport,
    mut between: impl FnMut(&mut T, u32) -> bool,
) -> RunReport {
    let mut index = 1u32;
    let mut report = loop {
        let left = total.saturating_sub(now());
        let slice = every.map_or(left, |every| every.min(left));
        let report = run(context, slice);
        if report.ending != Ending::Deadline || now() >= total {
            break report;
        }
        if every.is_some() && between(context, index) {
            index += 1;
        }
    };
    report.elapsed = now();
    report
}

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
        let serial_dropped = self.chipset.as_ref().map_or(0, |c| {
            let legacy = c.legacy.as_ref().map_or(0, |l| l.com1_input_dropped);
            legacy.saturating_add(c.com1.map_or(0, |r| r.input_dropped))
        });
        if serial_dropped > 0 {
            let _ = writeln!(
                out,
                "serial input: {serial_dropped} bytes dropped: the guest did not read them and COM1's queue was full"
            );
        }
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
        let named_by = |by: &[(u32, bool, u64)], other: u64| {
            let named: Vec<String> = by
                .iter()
                .map(|&(msr, write, count)| {
                    format!(
                        "{} {msr:#x} x{count}",
                        if write { "wrmsr" } else { "rdmsr" }
                    )
                })
                .collect();
            let other = if other > 0 {
                format!(", and {other} more of other MSRs")
            } else {
                String::new()
            };
            format!("{}{other}", named.join(", "))
        };
        if self.msr.faulted > 0 {
            let _ = writeln!(
                out,
                "msr faults (the guest got #GP; not in the table; policy {}): {}; by MSR: {}",
                self.msr.policy,
                self.msr.faulted,
                named_by(&self.msr.faulted_by, self.msr.faulted_other)
            );
        }
        if self.msr.policy != crate::msr::UnknownMsrPolicy::Fault {
            let _ = writeln!(
                out,
                "msr unknown reads answered 0 and writes ignored (policy {}; not in the table; the guest did not get #GP): {}; by MSR: {}",
                self.msr.policy,
                self.msr.unknown_answered,
                named_by(
                    &self.msr.unknown_answered_by,
                    self.msr.unknown_answered_other
                )
            );
        }
        let chipset_dropped = u64::from(self.chipset.as_ref().map_or(0, |c| c.dropped));
        let msi_dropped = u64::from(self.msi_dropped);
        if self.vmbus_log_dropped
            + self.post_refusals
            + self.outbox_dropped
            + self.serial_dropped
            + msi_dropped
            + chipset_dropped
            > 0
        {
            let _ = write!(
                out,
                "limits: vmbus log lines dropped {}, refused posts {} (the occupied-slot retry is benign), outbox messages dropped {}, serial bytes dropped {}",
                self.vmbus_log_dropped,
                self.post_refusals,
                self.outbox_dropped,
                self.serial_dropped
            );
            if msi_dropped > 0 {
                let _ = write!(out, ", msi messages dropped {msi_dropped}");
            }
            if chipset_dropped > 0 {
                let _ = write!(out, ", chipset messages dropped {chipset_dropped}");
            }
            let _ = writeln!(out);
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
        // ---- vmbus_host_stats: begin (own block) ----
        out.push_str(&self.vmbus_host_stats_text());
        // ---- vmbus_host_stats: end ----
        for device in &self.pci_devices {
            // The GPU has some twenty counters, nearly all zero in a healthy run: the short report names only the
            // non-zero ones (the long report has them all).
            let counters: Vec<(&'static str, u64)> = if !verbose && device.name == "gpu" {
                device
                    .counters
                    .iter()
                    .copied()
                    .filter(|&(_, value)| value != 0)
                    .collect()
            } else {
                device.counters.clone()
            };
            let _ = writeln!(
                out,
                "pci device {} slot {}: status {:#x} driver_ok_seen {} notifies {:?} msi {} {:?}",
                device.name,
                device.slot,
                device.status,
                device.driver_ok_seen,
                device.queue_notifies,
                device.msi_delivered,
                counters
            );
        }
        if self.net_pump_calls > 0 {
            let _ = writeln!(out, "net pump: {} calls", self.net_pump_calls);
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
        // Each is empty unless that feature ran, so a run without any of them prints what it always did.
        if let Some(text) = engine_report_text(self) {
            out.push_str(&text);
        }
        out.push_str(&windows_report_text(self, verbose));
        out.push_str(&display_report_text(self, verbose));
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
            let _ = writeln!(
                out,
                "(--verbose adds the I/O port and hypercall counts, {} VMBus lines, {} hypercall lines and the PCI and chipset logs)",
                self.vmbus_log.len(),
                self.hypercall_log.len()
            );
            return out;
        }
        let _ = writeln!(
            out,
            "io ports (port: count): {}",
            port_counts_text(&self.port_counts)
        );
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
            if let Some(extint) = c.legacy.as_ref().and_then(|l| l.extint) {
                let _ = writeln!(out, "{}", extint.text());
            }
            for line in &c.log {
                let _ = writeln!(out, "chipset: {line}");
            }
        }
        out
    }
}

/// `{3f8: 40, 70: 2}`: the port in hex (as a guest's port number is written), the count in decimal.
pub(crate) fn port_counts_text(counts: &std::collections::BTreeMap<u16, u32>) -> String {
    let items: Vec<String> = counts
        .iter()
        .map(|(port, count)| format!("{port:x}: {count}"))
        .collect();
    format!("{{{}}}", items.join(", "))
}

#[cfg(test)]
mod tests;
