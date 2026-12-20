//! The end-of-run report of the command-line program: a short default and a long `--verbose` form.
//!
//! [`RunReport::diagnostics`] (what the integration tests print) is unchanged and still writes everything, the guest's serial
//! text included. These renderers never repeat the serial text: the program has already printed it, or streamed it with
//! `--follow`.

use crate::vm::{Ending, RunReport, probe_report_text};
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
            net_pump_calls: 0,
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

    fn with_gpu(mut r: RunReport) -> RunReport {
        r.pci_devices.push(crate::PciDeviceReport {
            name: "gpu",
            slot: 4,
            status: 0xf,
            driver_ok_seen: true,
            queue_notifies: vec![2, 0],
            msi_delivered: 1,
            counters: vec![
                ("commands", 7),
                ("errors", 0),
                ("flushes", 3),
                ("resets", 0),
            ],
        });
        r.net_pump_calls = 12;
        r
    }

    #[test]
    fn the_default_report_names_only_the_non_zero_gpu_counters_and_the_long_one_all() {
        let short = with_gpu(sample()).summary();
        assert!(short.contains("pci device gpu slot 4"), "{short}");
        assert!(
            short.contains("[(\"commands\", 7), (\"flushes\", 3)]"),
            "{short}"
        );
        assert!(!short.contains("\"errors\""), "{short}");
        assert!(short.contains("net pump: 12 calls"), "{short}");
        let long = with_gpu(sample()).verbose_summary();
        assert!(long.contains("(\"errors\", 0)"), "{long}");
        assert!(long.contains("(\"resets\", 0)"), "{long}");
        // Without a GPU or a pump the report has neither line.
        let plain = sample().summary();
        assert!(!plain.contains("pci device"), "{plain}");
        assert!(!plain.contains("net pump"), "{plain}");
    }

    #[test]
    fn other_devices_keep_all_their_counters_in_the_short_report() {
        let mut r = sample();
        r.pci_devices.push(crate::PciDeviceReport {
            name: "net",
            slot: 3,
            status: 0xf,
            driver_ok_seen: true,
            queue_notifies: vec![],
            msi_delivered: 0,
            counters: vec![("transmitted", 0)],
        });
        assert!(r.summary().contains("(\"transmitted\", 0)"));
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
        assert!(text.contains("io ports (port: count): {3f8: 40}"), "{text}");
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
        r.msr.faulted_by = vec![(0x1234, true, 3)];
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

    #[test]
    fn the_msr_lines_say_which_policy_was_in_force() {
        let mut r = sample();
        r.msr.faulted = 2;
        r.msr.faulted_by = vec![(0x10, false, 2)];
        let text = r.summary();
        assert!(text.contains("policy fault"), "{text}");
        assert!(!text.contains("unknown reads"), "{text}");
        r.msr.policy = crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore;
        r.msr.unknown_answered = 50;
        r.msr.unknown_answered_by = vec![(0x20, false, 40), (0xc001_1029, true, 4)];
        r.msr.unknown_answered_other = 6;
        let text = r.summary();
        assert!(
            text.contains(
                "msr unknown reads answered 0 and writes ignored (policy read-zero-write-ignore"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "): 50; by MSR: rdmsr 0x20 x40, wrmsr 0xc0011029 x4, and 6 more of other MSRs"
            ),
            "{text}"
        );
        // a faults line for the missing-processor case still reads as a fault, with the policy named
        assert!(
            text.contains("msr faults") && text.contains("policy read-zero-write-ignore): 2"),
            "{text}"
        );
    }

    #[test]
    fn a_lenient_policy_with_no_unknown_access_still_names_the_policy() {
        let mut r = sample();
        r.msr.policy = crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore;
        let text = r.summary();
        assert!(
            text.contains("policy read-zero-write-ignore") && text.contains("): 0; by MSR: "),
            "{text}"
        );
        assert!(!text.contains("msr faults"), "{text}");
    }

    #[test]
    fn the_limits_line_counts_dropped_msi_and_chipset_messages_too() {
        let mut r = sample();
        r.msi_dropped = 3;
        let text = r.summary();
        assert!(text.contains("limits: "), "{text}");
        assert!(text.contains("msi messages dropped 3"), "{text}");
        let mut r = sample();
        r.chipset = Some(crate::ChipsetReport {
            dropped: 4,
            ..crate::ChipsetReport::default()
        });
        let text = r.summary();
        assert!(text.contains("chipset messages dropped 4"), "{text}");
        assert!(!text.contains("msi messages dropped"), "{text}");
    }

    #[test]
    fn the_verbose_hint_is_printed_even_when_both_logs_are_empty() {
        let mut r = sample();
        r.vmbus_log.clear();
        r.hypercall_log.clear();
        let text = r.summary();
        assert!(text.contains("--verbose adds"), "{text}");
        assert!(text.contains("0 VMBus lines"), "{text}");
    }

    #[test]
    fn port_counts_are_decimal_and_ports_are_hex() {
        let mut r = sample();
        r.port_counts.insert(0xcf8, 255);
        let text = r.verbose_summary();
        assert!(
            text.contains("io ports (port: count): {3f8: 40, cf8: 255}"),
            "{text}"
        );
        assert!(r.diagnostics().contains("{3f8: 40, cf8: 255}"));
    }

    #[test]
    fn the_msr_fault_line_names_each_distinct_msr_with_its_count_and_the_overflow() {
        let mut r = sample();
        r.msr.faulted = 50;
        r.msr.faulted_by = vec![(0x10, false, 40), (0xc001_1029, true, 4)];
        r.msr.faulted_other = 6;
        let text = r.summary();
        assert!(text.contains("rdmsr 0x10 x40"), "{text}");
        assert!(text.contains("wrmsr 0xc0011029 x4"), "{text}");
        assert!(text.contains("6 more of other MSRs"), "{text}");
    }

    /// A report as `Vm::run` returns it: the slice's own elapsed time.
    fn slice_report(ending: Ending, slice: Duration) -> RunReport {
        let mut r = sample();
        r.ending = ending;
        r.elapsed = slice;
        r
    }

    #[test]
    fn a_sliced_run_reports_the_whole_elapsed_time_not_the_last_slice() {
        // A fake clock that advances by what each slice ran. Three full slices of 2 s, then the guest powers off after 1 s
        // of a fourth: the run took 7 s, the last slice's own elapsed time is 1 s.
        let clock = std::cell::Cell::new(Duration::ZERO);
        let mut snapshots: Vec<u32> = Vec::new();
        let mut runs = 0;
        let report = run_sliced(
            &mut snapshots,
            Duration::from_secs(60),
            Some(Duration::from_secs(2)),
            || clock.get(),
            |_, slice| {
                runs += 1;
                if runs < 4 {
                    clock.set(clock.get() + slice);
                    slice_report(Ending::Deadline, slice)
                } else {
                    clock.set(clock.get() + Duration::from_secs(1));
                    slice_report(Ending::GuestPoweredOff, Duration::from_secs(1))
                }
            },
            |snapshots, index| {
                snapshots.push(index);
                true
            },
        );
        assert_eq!(report.ending, Ending::GuestPoweredOff);
        assert_eq!(report.elapsed, Duration::from_secs(7));
        assert!(report.summary().contains("7.00s"), "{}", report.summary());
        assert_eq!(
            snapshots,
            [1, 2, 3],
            "one between every slice that timed out"
        );
    }

    #[test]
    fn a_sliced_run_that_uses_its_whole_budget_stops_there() {
        let clock = std::cell::Cell::new(Duration::ZERO);
        let report = run_sliced(
            &mut (),
            Duration::from_secs(5),
            Some(Duration::from_secs(2)),
            || clock.get(),
            |(), slice| {
                clock.set(clock.get() + slice);
                slice_report(Ending::Deadline, slice)
            },
            |(), _| false,
        );
        assert_eq!(report.ending, Ending::Deadline);
        assert_eq!(report.elapsed, Duration::from_secs(5));
    }
}
