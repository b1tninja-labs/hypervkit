//! The MSRs the monitor answers itself: one explicit table, a counter per entry, and nothing else.
//!
//! The platform implements the MSRs a hypervisor must; for one it does not, the guest gets `#GP`. A Linux guest on an AMD
//! host probes a few of them anyway (first real boot, 2026-12-19, kernel 6.6.87.2, `docs/boot-log-notes.md`). Each entry
//! below is installed in the partition's MSR action list (`hvworker_sys::MsrAction::Exit`) where the platform accepts it.
//!
//! The platform refuses one of them in the action list (`0xC001001F`), so the partition also asks for every MSR it does not
//! implement to come back as an exit (`X64MsrExitBitmap.UnhandledMsrs`). That catch-all also intercepts reads the platform
//! used to answer silently (`docs/boot-log-notes.md`: NB_CFG's read was one), so the table is the whole policy: the monitor
//! answers the table and gives every other access the `#GP` the guest would have got, counted per MSR and direction in the
//! report (a bounded set of distinct accesses, see [`MAX_FAULT_KEYS`]).
//!
//! The AMD register descriptions are **unconfirmed**: the `primarysource` catalogue has no AMD document loaded in the
//! session that wrote this, so the meanings come from the Linux kernel's names for the registers (`MSR_AMD64_OSVW_ID_LENGTH`,
//! `MSR_AMD64_NB_CFG`, `MSR_K7_HWCR`) as remembered, and from the guest's own log lines. What the table guarantees is what
//! the guest observed, not what the silicon does.

use hvworker_sys::{MsrAccess, MsrAction, MsrActionEntry};
use std::collections::BTreeMap;
use std::fmt;

/// What the monitor does with an MSR access the table does not cover (an access outside [`RULES`], or a direction the table
/// leaves to the platform). The explicit table keeps precedence under every policy.
///
/// **Caveat for [`UnknownMsrPolicy::ReadZeroWriteIgnore`]:** a guest that probes an MSR by reading it and sees `#GP` concludes
/// the MSR is absent; under this policy it sees "present, value zero" and a write that "worked", which can change the
/// guest's feature detection and the code paths it then takes. It is an experiment option, not the default, and the table
/// and the AMD register meanings stay unconfirmed (see the module documentation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnknownMsrPolicy {
    /// Inject `#GP(0)` and count the access (the behaviour of every earlier version, and the default).
    #[default]
    Fault,
    /// `rdmsr` returns 0 in `edx:eax`, `wrmsr` is ignored, `Rip` steps over the instruction; counted and named like faults.
    ReadZeroWriteIgnore,
}

impl UnknownMsrPolicy {
    /// The name [`UnknownMsrPolicy::parse`] accepts and [`fmt::Display`] prints.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fault => "fault",
            Self::ReadZeroWriteIgnore => "read-zero-write-ignore",
        }
    }

    /// Parses a policy name (`fault`, `read-zero-write-ignore`; case-insensitive, `_` allowed for `-`).
    ///
    /// # Errors
    /// The unknown name, with the accepted ones.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "fault" => Ok(Self::Fault),
            "read-zero-write-ignore" => Ok(Self::ReadZeroWriteIgnore),
            _ => Err(format!(
                "unknown msr policy {text:?}: expected `fault` or `read-zero-write-ignore`"
            )),
        }
    }
}

impl fmt::Display for UnknownMsrPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for UnknownMsrPolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Self::parse(text)
    }
}

/// What the monitor does with one direction of an access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Not intercepted: the platform's behaviour stands (a `#GP` if it has no such MSR).
    Platform,
    /// A read returns 0.
    ReadZero,
    /// A per-processor 64-bit register the monitor holds: reads return it, writes replace it.
    Virtual,
}

/// One MSR the monitor answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsrRule {
    /// The MSR number.
    pub index: u32,
    /// The kernel's name for it.
    pub name: &'static str,
    /// What `rdmsr` does.
    pub read: Rule,
    /// What `wrmsr` does.
    pub write: Rule,
    /// Whether the entry goes in the partition's MSR action list. The platform refuses some MSRs there (`0xC001001F`: setup
    /// fails with `0xC0350006`); such an access reaches the monitor through the unhandled-MSR exit instead.
    pub listed: bool,
    /// Why it is here.
    pub why: &'static str,
}

/// `MSR_AMD64_OSVW_ID_LENGTH`.
pub const OSVW_ID_LENGTH: u32 = 0xc001_0140;
/// `MSR_AMD64_NB_CFG`.
pub const NB_CFG: u32 = 0xc001_001f;
/// `MSR_K7_HWCR`.
pub const HWCR: u32 = 0xc001_0015;
/// `HWCR` bit 24, the one Linux tests ("TSC counts with P0 frequency"). Unconfirmed against an AMD document.
pub const HWCR_TSC_FREQ_SEL: u64 = 1 << 24;

/// Every MSR the monitor answers. Adding one is a decision: it needs an entry here, a test and a line in
/// `docs/boot-log-notes.md`.
pub const RULES: [MsrRule; 3] = [
    MsrRule {
        index: OSVW_ID_LENGTH,
        name: "OSVW_ID_LENGTH",
        read: Rule::ReadZero,
        write: Rule::Platform,
        listed: true,
        why: "read by early_init_amd/cpu_has_amd_erratum because CPUID advertises OSVW; length 0 makes the kernel fall back to its family/model errata table",
    },
    MsrRule {
        index: NB_CFG,
        name: "NB_CFG",
        read: Rule::Virtual,
        write: Rule::Virtual,
        listed: false,
        why: "amd_bus_cpu_online reads it and sets bit 46 (EnableCf8ExtCfg): the platform answered the read (0) and faulted the write; a register the monitor holds (reset 0) lets the guest's read-modify-write complete; extended CF8 addressing reaches no device here",
    },
    MsrRule {
        index: HWCR,
        name: "HWCR",
        read: Rule::Virtual,
        write: Rule::Virtual,
        listed: true,
        why: "early_init_amd warns '[Firmware Bug]: TSC doesn't count with P0 frequency!' when bit 24 is clear; the guest has no P-states, so the register is the monitor's with that bit set",
    },
];

/// Whether a table direction is left to the platform (so the access is an unknown one for the policy).
const fn rule_leaves(rule: Rule) -> bool {
    matches!(rule, Rule::Platform)
}

/// The partition's MSR action list for [`RULES`]: `Exit` for each direction the table handles, the platform's default
/// for the other.
#[must_use]
pub fn action_entries() -> Vec<MsrActionEntry> {
    let action = |rule: Rule| match rule {
        Rule::Platform => MsrAction::ArchitectureDefault,
        _ => MsrAction::Exit,
    };
    RULES
        .iter()
        .filter(|r| r.listed)
        .map(|r| MsrActionEntry {
            index: r.index,
            read: action(r.read),
            write: action(r.write),
        })
        .collect()
}

/// What the monitor does with an MSR exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsrOutcome {
    /// A read: put this value in `edx:eax` and step over the instruction.
    Read(u64),
    /// A write that was taken (stored or dropped): step over the instruction.
    Written,
    /// Not in the table, or a direction the table leaves to the platform: the guest gets the `#GP` it would have had.
    Fault,
}

/// Accesses answered, per table entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsrCount {
    /// The MSR number.
    pub index: u32,
    /// The kernel's name.
    pub name: &'static str,
    /// Reads answered.
    pub reads: u64,
    /// Writes answered.
    pub writes: u64,
}

/// What the MSR handler did over a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsrReport {
    /// One count per table entry, in table order.
    pub counts: Vec<MsrCount>,
    /// Accesses the monitor answered with `#GP` because the table does not cover them.
    pub faulted: u64,
    /// The distinct faulted accesses, at most [`MAX_FAULT_KEYS`], with how often each happened: (MSR, was a write, count).
    /// Sorted by MSR, reads before writes.
    pub faulted_by: Vec<(u32, bool, u64)>,
    /// Faulted accesses of a (MSR, direction) that did not fit in [`MsrReport::faulted_by`] once it was full.
    pub faulted_other: u64,
    /// The policy in force for accesses the table does not cover.
    pub policy: UnknownMsrPolicy,
    /// Under [`UnknownMsrPolicy::ReadZeroWriteIgnore`]: accesses answered (read as 0, write ignored) instead of faulted.
    /// Always 0 under [`UnknownMsrPolicy::Fault`]. (A processor the VM does not have still faults under both policies.)
    pub unknown_answered: u64,
    /// The distinct answered accesses, at most [`MAX_FAULT_KEYS`]: (MSR, was a write, count), sorted as `faulted_by`.
    pub unknown_answered_by: Vec<(u32, bool, u64)>,
    /// Answered accesses that did not fit in [`MsrReport::unknown_answered_by`] once it was full.
    pub unknown_answered_other: u64,
}

impl MsrReport {
    /// All accesses answered.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts.iter().map(|c| c.reads + c.writes).sum()
    }
}

/// The reset value of each [`Rule::Virtual`] register, in table order (others are unused).
const RESET: [u64; RULES.len()] = [0, 0, HWCR_TSC_FREQ_SEL];

/// How many distinct (MSR, direction) pairs the report names with a count; later new pairs go to
/// [`MsrReport::faulted_other`]. One MSR hammered any number of times takes one slot.
pub const MAX_FAULT_KEYS: usize = 64;

/// The handler: the per-processor registers and the counters.
#[derive(Debug)]
pub struct MsrHandler {
    /// Per processor, the value of each [`Rule::Virtual`] register, in table order.
    regs: Vec<[u64; RULES.len()]>,
    counts: Vec<(u64, u64)>,
    faulted: u64,
    faulted_by: BTreeMap<(u32, bool), u64>,
    faulted_other: u64,
    policy: UnknownMsrPolicy,
    answered: u64,
    answered_by: BTreeMap<(u32, bool), u64>,
    answered_other: u64,
}

/// Counts one access into a total, a bounded distinct-key map and an overflow counter.
fn tally(total: &mut u64, by: &mut BTreeMap<(u32, bool), u64>, other: &mut u64, access: MsrAccess) {
    *total = total.saturating_add(1);
    let key = (access.msr, access.write);
    if let Some(count) = by.get_mut(&key) {
        *count = count.saturating_add(1);
    } else if by.len() < MAX_FAULT_KEYS {
        by.insert(key, 1);
    } else {
        *other = other.saturating_add(1);
    }
}

impl MsrHandler {
    /// A handler for `cpus` processors.
    #[must_use]
    pub fn new(cpus: usize) -> Self {
        Self::with_policy(cpus, UnknownMsrPolicy::Fault)
    }

    /// A handler for `cpus` processors with `policy` for the accesses the table does not cover.
    #[must_use]
    pub fn with_policy(cpus: usize, policy: UnknownMsrPolicy) -> Self {
        Self {
            regs: vec![RESET; cpus.max(1)],
            counts: vec![(0, 0); RULES.len()],
            faulted: 0,
            faulted_by: BTreeMap::new(),
            faulted_other: 0,
            policy,
            answered: 0,
            answered_by: BTreeMap::new(),
            answered_other: 0,
        }
    }

    /// Sets the policy for the accesses the table does not cover (the counters are kept).
    pub fn set_policy(&mut self, policy: UnknownMsrPolicy) {
        self.policy = policy;
    }

    /// The policy in force.
    #[must_use]
    pub fn policy(&self) -> UnknownMsrPolicy {
        self.policy
    }

    /// Answers an access of processor `vp`.
    pub fn handle(&mut self, vp: usize, access: MsrAccess) -> MsrOutcome {
        let Some(at) = RULES.iter().position(|r| r.index == access.msr) else {
            return self.unknown(vp, access);
        };
        let rule = RULES[at];
        let which = if access.write { rule.write } else { rule.read };
        let slot = self.regs.get_mut(vp).map(|regs| &mut regs[at]);
        let outcome = match (which, access.write) {
            (Rule::ReadZero, false) => MsrOutcome::Read(0),
            (Rule::Virtual, false) => slot.map_or(MsrOutcome::Fault, |v| MsrOutcome::Read(*v)),
            (Rule::Virtual, true) => slot.map_or(MsrOutcome::Fault, |v| {
                *v = access.value();
                MsrOutcome::Written
            }),
            _ => MsrOutcome::Fault,
        };
        match outcome {
            // A direction the table leaves to the platform is an unknown access; a table register of a processor the VM
            // does not have is a fault under every policy.
            MsrOutcome::Fault if rule_leaves(which) => return self.unknown(vp, access),
            MsrOutcome::Fault => return self.fault(access),
            _ if access.write => self.counts[at].1 = self.counts[at].1.saturating_add(1),
            _ => self.counts[at].0 = self.counts[at].0.saturating_add(1),
        }
        outcome
    }

    /// An access the table does not answer: the policy decides.
    fn unknown(&mut self, vp: usize, access: MsrAccess) -> MsrOutcome {
        // A processor the VM does not have is never answered, whatever the policy.
        if self.policy == UnknownMsrPolicy::Fault || vp >= self.regs.len() {
            return self.fault(access);
        }
        tally(
            &mut self.answered,
            &mut self.answered_by,
            &mut self.answered_other,
            access,
        );
        if access.write {
            MsrOutcome::Written
        } else {
            MsrOutcome::Read(0)
        }
    }

    fn fault(&mut self, access: MsrAccess) -> MsrOutcome {
        tally(
            &mut self.faulted,
            &mut self.faulted_by,
            &mut self.faulted_other,
            access,
        );
        MsrOutcome::Fault
    }

    /// The counters.
    #[must_use]
    pub fn report(&self) -> MsrReport {
        MsrReport {
            counts: RULES
                .iter()
                .zip(&self.counts)
                .map(|(r, &(reads, writes))| MsrCount {
                    index: r.index,
                    name: r.name,
                    reads,
                    writes,
                })
                .collect(),
            faulted: self.faulted,
            faulted_by: self
                .faulted_by
                .iter()
                .map(|(&(msr, write), &count)| (msr, write, count))
                .collect(),
            faulted_other: self.faulted_other,
            policy: self.policy,
            unknown_answered: self.answered,
            unknown_answered_by: self
                .answered_by
                .iter()
                .map(|(&(msr, write), &count)| (msr, write, count))
                .collect(),
            unknown_answered_other: self.answered_other,
        }
    }
}

#[cfg(test)]
mod tests {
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
}
