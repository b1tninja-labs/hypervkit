use super::*;

fn read(msr: u32) -> MsrAccess {
    MsrAccess {
        msr,
        write: false,
        rax: 0xdead,
        rdx: 0xbeef,
    }
}

fn write(msr: u32, value: u64) -> MsrAccess {
    MsrAccess {
        msr,
        write: true,
        rax: value & 0xffff_ffff,
        rdx: value >> 32,
    }
}

/// The whole table, one row per (MSR, direction): what a guest gets.
#[test]
fn the_table_decides_every_listed_access_and_nothing_else() {
    let mut h = MsrHandler::new(1);
    // (access, expected outcome)
    let cases = [
        (read(OSVW_ID_LENGTH), MsrOutcome::Read(0)),
        (write(OSVW_ID_LENGTH, 1), MsrOutcome::Fault), // left to the platform
        (read(NB_CFG), MsrOutcome::Read(0)),
        (write(NB_CFG, 0x0000_4000_0000_0000), MsrOutcome::Written),
        (read(NB_CFG), MsrOutcome::Read(0x0000_4000_0000_0000)),
        (read(HWCR), MsrOutcome::Read(HWCR_TSC_FREQ_SEL)),
        (write(HWCR, 0x0100_0040), MsrOutcome::Written),
        (read(HWCR), MsrOutcome::Read(0x0100_0040)),
        (read(0xc001_0141), MsrOutcome::Fault), // OSVW_Status: not ours
        (read(0x1234_5678), MsrOutcome::Fault),
        (write(0xc001_0000, 5), MsrOutcome::Fault),
    ];
    for (access, expected) in cases {
        assert_eq!(h.handle(0, access), expected, "{access:?}");
    }
    let r = h.report();
    let count = |i: u32| r.counts.iter().find(|c| c.index == i).unwrap().clone();
    assert_eq!(
        (count(OSVW_ID_LENGTH).reads, count(OSVW_ID_LENGTH).writes),
        (1, 0)
    );
    assert_eq!((count(NB_CFG).reads, count(NB_CFG).writes), (2, 1));
    assert_eq!((count(HWCR).reads, count(HWCR).writes), (2, 1));
    assert_eq!(r.faulted, 4);
    assert_eq!(r.faulted_by[0], (0x1234_5678, false, 1));
    assert!(r.faulted_by.contains(&(OSVW_ID_LENGTH, true, 1)));
    assert_eq!(r.faulted_by.len(), 4);
    assert_eq!(r.total(), 7);
}

#[test]
fn the_action_list_exits_exactly_the_handled_directions() {
    let entries = action_entries();
    let listed: Vec<&MsrRule> = RULES.iter().filter(|r| r.listed).collect();
    assert_eq!(entries.len(), listed.len());
    assert!(
        entries.iter().all(|e| e.index != NB_CFG),
        "the platform refuses 0xC001001F in the list (setup 0xC0350006, observed 2026-12-19)"
    );
    for (e, r) in entries.iter().zip(listed) {
        assert_eq!(e.index, r.index);
        assert_eq!(
            e.read == MsrAction::Exit,
            r.read != Rule::Platform,
            "{}",
            r.name
        );
        assert_eq!(
            e.write == MsrAction::Exit,
            r.write != Rule::Platform,
            "{}",
            r.name
        );
        assert_ne!(
            e.read,
            MsrAction::IgnoreWriteReadZero,
            "no entry lets the platform ignore"
        );
    }
    let mut seen: Vec<u32> = entries.iter().map(|e| e.index).collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), entries.len(), "an MSR appears once");
    let mut all: Vec<u32> = RULES.iter().map(|r| r.index).collect();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), RULES.len());
    assert!(
        RULES
            .iter()
            .all(|r| r.read != Rule::Platform || r.write != Rule::Platform)
    );
}

#[test]
fn the_p0_bit_is_set_on_every_processor_and_a_write_is_per_processor() {
    let mut h = MsrHandler::new(2);
    assert_eq!(h.handle(1, write(HWCR, 0)), MsrOutcome::Written);
    assert_eq!(h.handle(0, read(HWCR)), MsrOutcome::Read(HWCR_TSC_FREQ_SEL));
    assert_eq!(h.handle(1, read(HWCR)), MsrOutcome::Read(0));
    assert_eq!(HWCR_TSC_FREQ_SEL, 0x0100_0000);
    // A processor the VM does not have is not answered.
    assert_eq!(h.handle(9, read(HWCR)), MsrOutcome::Fault);
    assert_eq!(h.report().faulted, 1);
}

#[test]
fn the_fault_log_is_bounded_and_every_fault_is_counted() {
    let mut h = MsrHandler::new(1);
    for i in 0..100 {
        assert_eq!(h.handle(0, read(0x1000 + i)), MsrOutcome::Fault);
    }
    let r = h.report();
    assert_eq!(r.faulted, 100);
    assert_eq!(r.faulted_by.len(), MAX_FAULT_KEYS);
    assert_eq!(r.faulted_other, 100 - MAX_FAULT_KEYS as u64);
    assert_eq!(
        r.faulted_by.iter().map(|k| k.2).sum::<u64>() + r.faulted_other,
        r.faulted,
        "every fault is in a named pair or in the other counter"
    );
    assert_eq!(r.total(), 0);
}

/// One MSR probed over and over must not hide a different MSR probed later (the old log kept the first 16 accesses).
#[test]
fn one_msr_hammered_does_not_hide_later_distinct_probes() {
    let mut h = MsrHandler::new(1);
    for _ in 0..40 {
        assert_eq!(h.handle(0, read(0xc001_0000)), MsrOutcome::Fault);
    }
    assert_eq!(h.handle(0, read(0xc001_1029)), MsrOutcome::Fault);
    assert_eq!(h.handle(0, write(0xc001_1029, 7)), MsrOutcome::Fault);
    let r = h.report();
    assert_eq!(r.faulted, 42);
    assert_eq!(
        r.faulted_by,
        [
            (0xc001_0000, false, 40),
            (0xc001_1029, false, 1),
            (0xc001_1029, true, 1)
        ]
    );
    assert_eq!(r.faulted_other, 0);
}

fn lenient(cpus: usize) -> MsrHandler {
    MsrHandler::with_policy(cpus, UnknownMsrPolicy::ReadZeroWriteIgnore)
}

#[test]
fn the_default_policy_is_fault_and_the_names_round_trip() {
    assert_eq!(UnknownMsrPolicy::default(), UnknownMsrPolicy::Fault);
    assert_eq!(MsrHandler::new(1).policy(), UnknownMsrPolicy::Fault);
    for p in [
        UnknownMsrPolicy::Fault,
        UnknownMsrPolicy::ReadZeroWriteIgnore,
    ] {
        assert_eq!(UnknownMsrPolicy::parse(&p.to_string()), Ok(p));
        assert_eq!(p.to_string().parse::<UnknownMsrPolicy>(), Ok(p));
    }
    assert_eq!(
        UnknownMsrPolicy::parse(" Read_Zero-Write-Ignore "),
        Ok(UnknownMsrPolicy::ReadZeroWriteIgnore)
    );
    assert!(UnknownMsrPolicy::parse("ignore").is_err());
    assert!(UnknownMsrPolicy::parse("").is_err());
}

/// The table, run under both policies: every row of an explicit entry is the same; only the unknown rows differ.
#[test]
fn the_explicit_table_wins_under_both_policies_and_only_unknown_accesses_differ() {
    // (access, outcome under Fault, outcome under ReadZeroWriteIgnore)
    let cases = [
        (
            read(OSVW_ID_LENGTH),
            MsrOutcome::Read(0),
            MsrOutcome::Read(0),
        ),
        (read(NB_CFG), MsrOutcome::Read(0), MsrOutcome::Read(0)),
        (write(NB_CFG, 7), MsrOutcome::Written, MsrOutcome::Written),
        (read(NB_CFG), MsrOutcome::Read(7), MsrOutcome::Read(7)),
        (
            read(HWCR),
            MsrOutcome::Read(HWCR_TSC_FREQ_SEL),
            MsrOutcome::Read(HWCR_TSC_FREQ_SEL),
        ),
        (write(HWCR, 9), MsrOutcome::Written, MsrOutcome::Written),
        (read(HWCR), MsrOutcome::Read(9), MsrOutcome::Read(9)),
        // Unknown, or a direction the table leaves to the platform:
        (
            write(OSVW_ID_LENGTH, 1),
            MsrOutcome::Fault,
            MsrOutcome::Written,
        ),
        (read(0x1234_5678), MsrOutcome::Fault, MsrOutcome::Read(0)),
        (
            write(0xc001_0000, 5),
            MsrOutcome::Fault,
            MsrOutcome::Written,
        ),
    ];
    let mut strict = MsrHandler::new(1);
    let mut easy = lenient(1);
    for (access, on_fault, on_zero) in cases {
        assert_eq!(strict.handle(0, access), on_fault, "fault: {access:?}");
        assert_eq!(easy.handle(0, access), on_zero, "lenient: {access:?}");
    }
    let (a, b) = (strict.report(), easy.report());
    assert_eq!(
        a.counts, b.counts,
        "the table's counters do not depend on the policy"
    );
    assert_eq!((a.faulted, a.unknown_answered), (3, 0));
    assert_eq!((b.faulted, b.unknown_answered), (0, 3));
    assert_eq!(a.policy, UnknownMsrPolicy::Fault);
    assert_eq!(b.policy, UnknownMsrPolicy::ReadZeroWriteIgnore);
    assert_eq!(
        b.unknown_answered_by,
        [
            (0x1234_5678, false, 1),
            (0xc001_0000, true, 1),
            (OSVW_ID_LENGTH, true, 1)
        ]
    );
    assert!(b.faulted_by.is_empty());
    assert_eq!(a.total(), b.total());
}

#[test]
fn a_read_zero_answer_ignores_the_registers_the_guest_had_and_a_write_value_is_dropped() {
    let mut h = lenient(1);
    // `read()` carries junk in rax/rdx; the answer is still 0, not an echo.
    assert_eq!(h.handle(0, read(0x77)), MsrOutcome::Read(0));
    assert_eq!(h.handle(0, write(0x77, u64::MAX)), MsrOutcome::Written);
    assert_eq!(
        h.handle(0, read(0x77)),
        MsrOutcome::Read(0),
        "a write does not stick"
    );
}

#[test]
fn under_the_lenient_policy_a_processor_the_vm_does_not_have_still_faults() {
    let mut h = lenient(2);
    assert_eq!(h.handle(1, read(0x55)), MsrOutcome::Read(0));
    assert_eq!(h.handle(2, read(0x55)), MsrOutcome::Fault);
    assert_eq!(h.handle(9, write(0x55, 1)), MsrOutcome::Fault);
    // a table register of a missing processor is a fault under both policies
    assert_eq!(h.handle(9, read(HWCR)), MsrOutcome::Fault);
    let r = h.report();
    assert_eq!((r.faulted, r.unknown_answered), (3, 1));
    // the table's per-processor registers stay per processor
    assert_eq!(h.handle(1, write(HWCR, 0)), MsrOutcome::Written);
    assert_eq!(h.handle(0, read(HWCR)), MsrOutcome::Read(HWCR_TSC_FREQ_SEL));
    assert_eq!(h.handle(1, read(HWCR)), MsrOutcome::Read(0));
}

#[test]
fn the_answered_log_is_bounded_like_the_fault_log_and_every_access_is_counted() {
    let mut h = lenient(1);
    for i in 0..100 {
        assert_eq!(h.handle(0, read(0x1000 + i)), MsrOutcome::Read(0));
    }
    for _ in 0..5 {
        assert_eq!(h.handle(0, write(0x1000, 1)), MsrOutcome::Written);
    }
    let r = h.report();
    assert_eq!(r.unknown_answered, 105);
    assert_eq!(r.unknown_answered_by.len(), MAX_FAULT_KEYS);
    // 0x1000 read and write both fit (the write key was the 65th distinct pair: it did not), so check the identity.
    assert_eq!(
        r.unknown_answered_by.iter().map(|k| k.2).sum::<u64>() + r.unknown_answered_other,
        r.unknown_answered
    );
    assert_eq!(r.unknown_answered_other, 105 - 64);
    assert_eq!(r.faulted, 0);
    assert_eq!(r.faulted_other, 0);
    assert_eq!(r.total(), 0);
}

#[test]
fn counters_saturate_instead_of_overflowing() {
    let mut h = lenient(1);
    h.answered = u64::MAX;
    h.answered_by.insert((0x42, false), u64::MAX);
    assert_eq!(h.handle(0, read(0x42)), MsrOutcome::Read(0));
    assert_eq!(h.report().unknown_answered, u64::MAX);
    assert_eq!(h.report().unknown_answered_by, [(0x42, false, u64::MAX)]);
    h.answered_other = u64::MAX;
    for i in 0..u32::try_from(MAX_FAULT_KEYS).unwrap() {
        h.handle(0, read(0x100 + i));
    }
    assert_eq!(h.handle(0, read(0x9999)), MsrOutcome::Read(0));
    assert_eq!(h.report().unknown_answered_other, u64::MAX);
    let mut f = MsrHandler::new(1);
    f.faulted = u64::MAX;
    f.counts[0].0 = u64::MAX;
    assert_eq!(f.handle(0, read(0x42)), MsrOutcome::Fault);
    assert_eq!(f.handle(0, read(OSVW_ID_LENGTH)), MsrOutcome::Read(0));
    assert_eq!(f.report().faulted, u64::MAX);
    assert_eq!(f.report().counts[0].reads, u64::MAX);
}

#[test]
fn a_policy_set_later_applies_to_later_accesses_and_keeps_the_counters() {
    let mut h = MsrHandler::new(1);
    assert_eq!(h.handle(0, read(0x10)), MsrOutcome::Fault);
    h.set_policy(UnknownMsrPolicy::ReadZeroWriteIgnore);
    assert_eq!(h.handle(0, read(0x10)), MsrOutcome::Read(0));
    let r = h.report();
    assert_eq!((r.faulted, r.unknown_answered), (1, 1));
}
