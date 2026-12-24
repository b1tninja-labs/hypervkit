//! [`ExitTally`]: how many exits of each kind a run took, and which memory-mapped addresses they named.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The most distinct guest-physical addresses [`ExitTally::memory_addresses`] holds; the guest chooses the addresses, so
/// accesses to further ones are counted together. The host's choice.
pub const MAX_TALLIED_ADDRESSES: usize = 256;

/// Exit counts by kind, over the life of the VM. Every count saturates. Port numbers are counted by the port devices
/// ([`crate::assemble::RunReport::port_counts`]) and hypercalls by the hypercall handler; this has what they do not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitTally {
    /// I/O port accesses, string instructions included.
    pub port_io: u64,
    /// Memory accesses to addresses that are not RAM.
    pub memory: u64,
    /// Hypercalls.
    pub hypercall: u64,
    /// MSR accesses.
    pub msr: u64,
    /// Local APIC end-of-interrupt notifications for a level-triggered interrupt.
    pub apic_eoi: u64,
    /// Interrupt windows.
    pub interrupt_window: u64,
    /// Halts.
    pub halt: u64,
    /// Every other reason.
    pub other: u64,
    /// Memory-access exits by the guest-physical address accessed.
    pub memory_addresses: BTreeMap<u64, u64>,
    /// Memory-access exits at addresses the full map had no room for.
    pub memory_unlisted: u64,
}

impl ExitTally {
    /// Counts one memory access at `gpa`.
    pub(crate) fn address(&mut self, gpa: u64) {
        if let Some(count) = self.memory_addresses.get_mut(&gpa) {
            *count = count.saturating_add(1);
        } else if self.memory_addresses.len() < MAX_TALLIED_ADDRESSES {
            self.memory_addresses.insert(gpa, 1);
        } else {
            self.memory_unlisted = self.memory_unlisted.saturating_add(1);
        }
    }

    /// The counts as lines: the kinds, then the addresses, the busiest first.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = format!(
            "exit kinds: port io {} memory {} hypercall {} msr {} apic eoi {} interrupt window {} halt {} other {}\n",
            self.port_io,
            self.memory,
            self.hypercall,
            self.msr,
            self.apic_eoi,
            self.interrupt_window,
            self.halt,
            self.other
        );
        let mut addresses: Vec<_> = self.memory_addresses.iter().collect();
        addresses.sort_by_key(|&(&gpa, &count)| (std::cmp::Reverse(count), gpa));
        for (gpa, count) in addresses {
            let _ = writeln!(out, "memory exit {gpa:#x} {count}");
        }
        if self.memory_unlisted > 0 {
            let _ = writeln!(out, "memory exit elsewhere {}", self.memory_unlisted);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_map_is_bounded_and_what_does_not_fit_is_counted() {
        let mut tally = ExitTally::default();
        for gpa in 0..=MAX_TALLIED_ADDRESSES as u64 {
            tally.address(gpa);
        }
        tally.address(7);
        assert_eq!(tally.memory_addresses.len(), MAX_TALLIED_ADDRESSES);
        assert_eq!(tally.memory_addresses[&7], 2);
        assert_eq!(tally.memory_unlisted, 1);
    }

    #[test]
    fn the_text_lists_the_busiest_address_first_and_mentions_overflow_only_when_there_is_some() {
        let mut tally = ExitTally {
            port_io: 3,
            ..ExitTally::default()
        };
        for gpa in [0x10, 0x20, 0x20] {
            tally.address(gpa);
        }
        assert_eq!(
            tally.text(),
            "exit kinds: port io 3 memory 0 hypercall 0 msr 0 apic eoi 0 interrupt window 0 halt 0 other 0\n\
             memory exit 0x20 2\nmemory exit 0x10 1\n"
        );
    }
}
