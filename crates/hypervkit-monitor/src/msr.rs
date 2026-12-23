//! The MSRs the monitor answers itself: one explicit table, a counter per entry, and nothing else.
//!
//! The platform implements the MSRs a hypervisor must; for one it does not, the guest gets `#GP`. A Linux guest on an AMD
//! host probes a few of them anyway (first real boot, 2026-12-19, kernel 6.6.87.2, `docs/boot-log-notes.md`). Each entry
//! below is installed in the partition's MSR action list (`hypervkit_whv::MsrAction::Exit`) where the platform accepts it.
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

use hypervkit_whv::{MsrAccess, MsrAction, MsrActionEntry};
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
mod tests;
