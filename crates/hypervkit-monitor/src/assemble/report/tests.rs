use super::*;
use crate::vm::{Ending, WakeCounts};
use hypervkit_ic::IcResults;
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
        probe_stats: hypervkit_vmbus::probe::ProbeStats::default(),
        msr: crate::msr::MsrReport::default(),
        net_pump_calls: 0,
        engine: None,
        windows_disk: None,
        windows_netvsc: None,
        display: None,
        // ---- hypercall_profile: begin (own block) ----
        hypercall_dispositions: std::collections::BTreeMap::new(),
        // ---- hypercall_profile: end ----
        // ---- mmio_refusals: begin (own block) ----
        mmio_refusals: std::collections::BTreeMap::new(),
        // ---- mmio_refusals: end ----
        // ---- mmio_string: begin (own block) ----
        mmio_string_elements: 0,
        control: crate::ControlStats::default(),
        // ---- mmio_string: end ----
        // ---- vmbus_host_stats: begin (own block) ----
        vmbus_late: hypervkit_vmbus::LateStats::default(),
        vmbus_gpadl: hypervkit_vmbus::GpadlStats::default(),
        // ---- vmbus_host_stats: end ----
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
fn the_legacy_line_appears_only_when_the_legacy_devices_were_attached() {
    let mut r = sample();
    r.chipset = Some(crate::ChipsetReport::default());
    assert!(!r.diagnostics().contains("chipset legacy"));
    r.chipset = Some(crate::ChipsetReport {
        legacy: Some(crate::LegacyReport {
            pic_deliveries: 3,
            pit_edges: 9,
            com1_tx_total: 11,
            ..crate::LegacyReport::default()
        }),
        ..crate::ChipsetReport::default()
    });
    let text = r.diagnostics();
    assert!(text.contains("chipset legacy: "), "{text}");
    assert!(text.contains("pic deliveries 3 "), "{text}");
    assert!(text.contains("pit edges 9 "), "{text}");
    assert!(text.contains("com1 tx 11 "), "{text}");
}

#[test]
fn the_cdrom_line_appears_only_when_a_cdrom_was_attached() {
    let mut r = sample();
    let report = |ide_cdrom| crate::ChipsetReport {
        legacy: Some(crate::LegacyReport {
            ide_cdrom,
            ..crate::LegacyReport::default()
        }),
        ..crate::ChipsetReport::default()
    };
    r.chipset = Some(report(None));
    assert!(!r.diagnostics().contains("cdrom"));
    r.chipset = Some(report(Some(hypervkit_virtio::atapi::AtapiStats {
        packets: 7,
        blocks_read: 5,
        ..hypervkit_virtio::atapi::AtapiStats::default()
    })));
    let text = r.diagnostics();
    assert!(
        text.contains(
            "chipset ide cdrom: commands 0 (ignored 0) packets 7 errors 0 blocks read 5 "
        ),
        "{text}"
    );
}

#[test]
fn the_legacy_line_counts_the_com1_bytes_merged_into_the_serial_output_and_those_the_cap_refused() {
    let mut r = sample();
    r.chipset = Some(crate::ChipsetReport {
        legacy: Some(crate::LegacyReport {
            com1_merged: 123,
            com1_merge_dropped: 45,
            ..crate::LegacyReport::default()
        }),
        ..crate::ChipsetReport::default()
    });
    let text = r.diagnostics();
    assert!(
        text.contains("serial merged 123 merge dropped 45 "),
        "{text}"
    );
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

/// The summary of [`sample`] as it was before the Windows-profile sections existed.
const SAMPLE_SUMMARY: &str = "ended: guest powered off after 5 exits, 1.50s
exits per vp: [5]; wakeups 0 (timer 0, poll 0, input 0, cancelled 0); cancels 0
channels: 0 open
counters: port accesses 40 on 1 ports; hypercalls 2 of 1 codes; msr answered 0; pm1a power-off write seen false
(--verbose adds the I/O port and hypercall counts, 1 VMBus lines, 1 hypercall lines and the PCI and chipset logs)
";

/// The long report of [`sample`], likewise.
const SAMPLE_VERBOSE: &str = "ended: guest powered off after 5 exits, 1.50s
exits per vp: [5]; wakeups 0 (timer 0, poll 0, input 0, cancelled 0); cancels 0
channels: 0 open
counters: port accesses 40 on 1 ports; hypercalls 2 of 1 codes; msr answered 0; pm1a power-off write seen false
io ports (port: count): {3f8: 40}
hypercall codes (code: count): {5c: 2}
vmbus: host channel message 1
hypercall: control 0x5c
";

fn with_windows(mut r: RunReport) -> RunReport {
    use crate::assemble::WindowsDiskReport;
    use hypervkit_storvsp::StorVspStats;
    use hypervkit_storvsp::disk::DiskStats;
    r.windows_disk = Some(WindowsDiskReport {
        storvsc: StorVspStats {
            packets: 9,
            answered_srb: 4,
            dropped_srb: 1,
            refused_oversize: 2,
            ..StorVspStats::default()
        },
        disk: DiskStats {
            commands: 4,
            reads: 3,
            read_bytes: 1536,
            writes_refused: 1,
            check_conditions: 2,
            backend_errors: 5,
            other_address: 6,
        },
    });
    r.windows_netvsc = Some(hypervkit_netvsp::NetVspStats {
        media_requested: 3,
        media_published: 2,
        media_superseded: 1,
        media_refused_profile: 4,
        media_no_buffer: 5,
        media_no_section: 6,
        media_write_errors: 7,
        data_hybrid: 8,
        data_hybrid_bad_shape: 9,
        inject_queued: 10,
        inject_pad_dropped: 11,
        ..hypervkit_netvsp::NetVspStats::default()
    });
    r
}

#[test]
fn a_run_without_the_engine_or_the_windows_devices_prints_exactly_what_it_always_did() {
    assert_eq!(sample().summary(), SAMPLE_SUMMARY);
    assert_eq!(sample().verbose_summary(), SAMPLE_VERBOSE);
    assert!(!sample().diagnostics().contains("windows "));
    assert!(!sample().diagnostics().contains("ic engine"));
}

#[test]
fn the_engine_section_is_printed_in_both_forms_only_when_the_engine_ran() {
    let mut r = sample();
    r.engine = Some(crate::vm::EngineReport {
        log: vec!["guest Responsive".to_owned()],
        ..crate::vm::EngineReport::default()
    });
    let line = "ic engine: guest None; events dropped 0, bad packets 0, not negotiated 0, unexpected requests 0, unexpected replies 0, bad replies 0, time regressions 0, heartbeat misses 0, time samples skipped 0, harvests truncated 0, store refused 0, sends failed 0, log lines dropped 0, harvests 0 (dropped 0), shutdown None\nic engine: guest Responsive\n";
    let short = r.summary();
    let long = r.verbose_summary();
    assert_eq!(
        short,
        SAMPLE_SUMMARY.replace("(--verbose", &format!("{line}(--verbose"))
    );
    assert_eq!(
        long,
        SAMPLE_VERBOSE.replace("io ports", &format!("{line}io ports"))
    );
}

#[test]
fn the_windows_sections_are_printed_only_when_those_features_were_active() {
    let r = with_windows(sample());
    let disk = "windows disk: commands 4 reads 3 read bytes 1536 writes refused 1 check conditions 2 backend errors 5 other address 6; storvsc packets 9 srb answered 4 dropped 1 refused oversize 2\n";
    let net = "windows netvsc: media requested 3 published 2 superseded 1 refused (profile) 4 no buffer 5 no section 6 write errors 7; hybrid sends 8 (bad shape 9); injected queued 10 pad dropped 11\n";
    assert_eq!(
        r.summary(),
        SAMPLE_SUMMARY.replace("(--verbose", &format!("{disk}{net}(--verbose"))
    );
    let long = r.verbose_summary();
    assert!(
        long.contains(&format!("{disk}windows disk storvsc: StorVspStats {{")),
        "{long}"
    );
    assert!(
        long.contains("windows disk: DiskStats { commands: 4,"),
        "{long}"
    );
    assert!(
        long.contains(&format!("{net}windows netvsc: NetVspStats {{")),
        "{long}"
    );
    assert!(long.contains("inject_pad_dropped: 11"), "{long}");
    // One feature at a time: the other prints nothing.
    let mut only_disk = r.clone();
    only_disk.windows_netvsc = None;
    assert!(only_disk.summary().contains("windows disk:"));
    assert!(!only_disk.summary().contains("windows netvsc"));
    let mut only_net = r.clone();
    only_net.windows_disk = None;
    assert!(only_net.summary().contains("windows netvsc:"));
    assert!(!only_net.summary().contains("windows disk"));
    // The diagnostics print them too, and no path can be in them: the report holds none.
    let text = r.diagnostics();
    assert!(
        text.contains("windows disk:") && text.contains("windows netvsc:"),
        "{text}"
    );
}

// ---- windows_clock report: begin (own block) ----

#[test]
fn the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set() {
    use crate::assemble::{GuestDialect, VmConfig, windows_clock_text};
    let config = |frequency, tsc| VmConfig {
        dialect: GuestDialect::Windows,
        windows_frequency_msrs: frequency,
        windows_reference_tsc: tsc,
        ..VmConfig::default()
    };
    // Off: no bytes at all, and the golden report is as before.
    assert_eq!(windows_clock_text(&VmConfig::default()), "");
    assert_eq!(windows_clock_text(&config(false, false)), "");
    assert_eq!(sample().summary(), SAMPLE_SUMMARY);
    assert_eq!(sample().verbose_summary(), SAMPLE_VERBOSE);
    assert_eq!(
        windows_clock_text(&config(true, false)),
        "windows clock: frequency msrs true reference tsc false; synthetic feature mask 0x400dff\n"
    );
    assert_eq!(
        windows_clock_text(&config(false, true)),
        "windows clock: frequency msrs false reference tsc true; synthetic feature mask 0x4007ff\n"
    );
    assert_eq!(
        windows_clock_text(&config(true, true)),
        "windows clock: frequency msrs true reference tsc true; synthetic feature mask 0x400fff\n"
    );
}

#[test]
fn the_tsc_hz_line_is_printed_only_when_tsc_hz_is_set_and_names_the_requested_value() {
    use crate::assemble::{VmConfig, windows_clock_text, windows_tsc_hz_text};
    assert_eq!(windows_tsc_hz_text(&VmConfig::default()), "");
    let frequency = VmConfig {
        windows_frequency_msrs: true,
        ..VmConfig::default()
    };
    assert_eq!(windows_tsc_hz_text(&frequency), "");
    let given = VmConfig {
        tsc_hz: Some(2_995_200_000),
        ..frequency.clone()
    };
    assert_eq!(
        windows_tsc_hz_text(&given),
        "windows clock: tsc hz 2995200000\n"
    );
    // The existing line is untouched by the new field.
    assert_eq!(windows_clock_text(&given), windows_clock_text(&frequency));
}
// ---- windows_clock report: end ----

// ---- ide_compat: begin ----
#[test]
fn the_ide_compat_line_appears_only_for_legacy() {
    use hypervkit_virtio::ata::AtaCompat;
    let mut r = sample();
    let with = |compat| crate::ChipsetReport {
        legacy: Some(crate::LegacyReport {
            ide_compat: compat,
            ..crate::LegacyReport::default()
        }),
        ..crate::ChipsetReport::default()
    };
    r.chipset = Some(with(AtaCompat::Strict));
    let strict = r.diagnostics();
    assert!(!strict.contains("chipset ide"), "{strict}");
    r.chipset = Some(with(AtaCompat::Legacy));
    let legacy = r.diagnostics();
    assert!(legacy.contains("chipset ide: compat legacy"), "{legacy}");
    // Nothing else changes: removing the one line gives the strict text.
    let without: Vec<&str> = legacy
        .lines()
        .filter(|l| !l.starts_with("chipset ide: "))
        .collect();
    assert_eq!(without, strict.lines().collect::<Vec<_>>());
}
// ---- ide_compat: end ----

// ---- hypercall_profile report: begin (own block) ----
#[test]
fn the_hypercall_disposition_lines_appear_only_when_a_call_was_stubbed_or_refused() {
    use hypervkit_vmbus::hypercall::Disposition;
    // Empty: the golden reports are untouched and the helper prints nothing.
    assert_eq!(sample().hypercall_dispositions_text(), "");
    assert_eq!(sample().summary(), SAMPLE_SUMMARY);
    assert_eq!(sample().verbose_summary(), SAMPLE_VERBOSE);
    let mut r = sample();
    r.hypercall_dispositions
        .insert((0x46, Disposition::Refused), 3);
    r.hypercall_dispositions
        .insert((0x5c, Disposition::Stubbed), 1);
    let text = "hypercalls: 0x46 x3 (refused)\nhypercalls: 0x5c x1 (stubbed)\n";
    assert_eq!(r.hypercall_dispositions_text(), text);
    assert!(r.summary().contains(text), "{}", r.summary());
    assert!(
        r.verbose_summary().contains(text),
        "{}",
        r.verbose_summary()
    );
    // Nothing else changed.
    assert_eq!(r.summary().replace(text, ""), SAMPLE_SUMMARY);
    assert_eq!(r.verbose_summary().replace(text, ""), SAMPLE_VERBOSE);
}

#[test]
fn the_effective_hypercall_profile_follows_the_dialect() {
    use crate::assemble::{GuestDialect, VmConfig};
    use hypervkit_vmbus::hypercall::HypercallProfile::{LinuxObserved, WindowsShaped};
    assert_eq!(
        VmConfig::default().effective_hypercall_profile(),
        LinuxObserved
    );
    let windows = VmConfig {
        dialect: GuestDialect::Windows,
        ..VmConfig::default()
    };
    assert_eq!(windows.effective_hypercall_profile(), WindowsShaped);
    assert_eq!(windows.check_windows(), Ok(()));
    // The field alone, without the Windows dialect, is refused and does not reach the program.
    let field_only = VmConfig {
        hypercall_profile: WindowsShaped,
        ..VmConfig::default()
    };
    assert!(field_only.check_windows().is_err());
}
// ---- hypercall_profile report: end ----

// ---- hypercall summary cap (F19): begin (own block) ----
#[test]
fn a_guest_that_issued_every_call_code_gets_a_bounded_summary_with_an_other_line() {
    use hypervkit_vmbus::hypercall::Disposition;
    let mut r = sample();
    // 40 codes; code 0x100 + i was issued i + 1 times, so the 32 busiest are the last 32 (codes 0x108..=0x127).
    for i in 0..40u16 {
        r.hypercall_dispositions
            .insert((0x100 + i, Disposition::Stubbed), u32::from(i) + 1);
    }
    let text = r.hypercall_dispositions_text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), RunReport::MAX_HYPERCALL_LINES + 1);
    assert_eq!(lines[0], "hypercalls: 0x108 x9 (stubbed)", "code order");
    assert_eq!(lines[31], "hypercalls: 0x127 x40 (stubbed)");
    // The 8 omitted codes were issued 1 + 2 + ... + 8 = 36 times.
    assert_eq!(lines[32], "hypercalls: other: 36 calls in 8 codes");
    // Exactly at the cap there is no other line.
    let mut r = sample();
    for i in 0..32u16 {
        r.hypercall_dispositions
            .insert((i, Disposition::Refused), 1);
    }
    let text = r.hypercall_dispositions_text();
    assert_eq!(text.lines().count(), 32);
    assert!(!text.contains("other"));
    // A 65 536-code guest prints at most 33 lines.
    let mut r = sample();
    for code in 0..=u16::MAX {
        r.hypercall_dispositions
            .insert((code, Disposition::Stubbed), u32::MAX);
    }
    assert_eq!(r.hypercall_dispositions_text().lines().count(), 33);
    assert!(
        r.hypercall_dispositions_text()
            .contains("hypercalls: other: 281337537691680 calls in 65504 codes")
    );
}
// ---- hypercall summary cap (F19): end ----

// ---- storvsc unexpected addresses: own block ----
#[test]
fn the_storvsc_unexpected_address_block_is_printed_in_every_form_only_when_non_zero() {
    let quiet = with_windows(sample());
    for text in [
        quiet.summary(),
        quiet.verbose_summary(),
        quiet.diagnostics(),
    ] {
        assert!(!text.contains("storvsc unexpected addresses"), "{text}");
    }
    let mut r = with_windows(sample());
    r.windows_disk.as_mut().unwrap().storvsc.unexpected_address = 3;
    let block = "--- storvsc unexpected addresses ---\nexecute_srb requests with path_id >= 8, target_id >= 2 or lun 0xFF: 3\n--- end storvsc unexpected addresses ---\n";
    for text in [r.summary(), r.verbose_summary(), r.diagnostics()] {
        assert_eq!(text.matches(block).count(), 1, "{text}");
    }
    // The disk line stays directly above its verbose detail; the block follows the detail.
    let long = r.verbose_summary();
    assert!(long.contains("windows disk storvsc: StorVspStats {"));
    let (detail, after) = long.split_once("windows disk: DiskStats").unwrap();
    assert!(!detail.contains("storvsc unexpected addresses"));
    assert!(after.contains(block));
}

// ---- vmbus host counters: own block ----
#[test]
fn the_vmbus_host_counters_are_printed_in_every_form_only_when_non_zero() {
    let quiet = sample();
    assert_eq!(quiet.vmbus_host_stats_text(), "");
    assert_eq!(quiet.summary(), SAMPLE_SUMMARY);
    assert_eq!(quiet.verbose_summary(), SAMPLE_VERBOSE);
    let mut late = sample();
    late.vmbus_late.stray_releases = 2;
    let mut gpadl = sample();
    gpadl.vmbus_gpadl.incomplete_expired = 5;
    for (r, want) in [
        (&late, "stray releases 2, gpadls"),
        (&gpadl, "incomplete gpadls refused 0, expired 5\n"),
    ] {
        assert!(
            r.vmbus_host_stats_text()
                .starts_with("vmbus host: late offers 0")
        );
        for text in [r.summary(), r.verbose_summary(), r.diagnostics()] {
            assert_eq!(text.matches("vmbus host: ").count(), 1, "{text}");
            assert!(text.contains(want), "{text}");
        }
    }
}
