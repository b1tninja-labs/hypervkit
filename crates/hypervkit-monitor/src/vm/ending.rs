//! How a run [`Ending`] and why the monitor woke in it ([`WakeCounts`]).

#[cfg(doc)]
use crate::assemble::Vm;
#[cfg(doc)]
use crate::chipset_host::ChipsetHost;
use std::fmt;

/// How a [`Vm::run`] ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The deadline passed.
    Deadline,
    /// The guest accepted the host's shutdown request and powered off. The primary signal is the guest's ACPI
    /// sleep-control write (port 0x608, `SLP_EN` with the S5 type); the fallback is the console text `reboot: Power down`
    /// or `reboot: System halted` (from the kernel's `kernel_power_off` and `kernel_halt`), needed because a halted
    /// processor with interrupts off produces no exit under the hypervisor's local APIC emulation (`docs/vmbus-observed.md`).
    GuestPoweredOff,
    /// The guest asked the legacy PC platform for a reset: the 8042 command `0xFE` or bit 0 of system control port A (0x92).
    /// Only a run with the legacy PC devices ([`ChipsetHost::with_legacy_pc`]) can end this way. The monitor does not
    /// restart the guest; the run ends at the exit that wrote the request, as it does for a power-off.
    GuestReset,
    /// The host asked for the run to stop ([`crate::SerialInput::stop_run`], the `Ctrl-] .` of `--serial-stdin`). The guest was not
    /// told; it is torn down with the partition.
    HostStopped,
    /// The guest executed `hlt` with interrupts it cannot take.
    Halt {
        /// The instruction pointer at the halt.
        rip: u64,
    },
    /// The run call, or an answer to an exit, failed.
    Failed(String),
    /// An exit this monitor does not handle; the exit is printed.
    Unhandled(String),
}

impl fmt::Display for Ending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline => write!(f, "deadline"),
            Self::GuestPoweredOff => write!(f, "guest powered off"),
            Self::GuestReset => write!(f, "guest reset"),
            Self::HostStopped => write!(f, "stopped by the host"),
            Self::Halt { rip } => write!(f, "halt at rip {rip:#x}"),
            Self::Failed(why) => write!(f, "run failed: {why}"),
            Self::Unhandled(exit) => write!(f, "unhandled exit {exit}"),
        }
    }
}

/// Why the monitor woke without an exit, counted over the life of the [`Vm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeCounts {
    /// A host timer was due: an IC channel's negotiation delay ran out.
    pub timer: u32,
    /// A queued host message (10 ms) or an unanswered IC request (50 ms) had waited that long with no exit.
    pub poll: u32,
    /// Something host-side produced work for a device (console input) and said so through the monitor's waker.
    pub input: u32,
    /// A processor's run ended without an exit, for a reason this monitor did not give.
    pub cancelled: u32,
}

impl WakeCounts {
    /// All wake-ups.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.timer + self.poll + self.input + self.cancelled
    }
}
