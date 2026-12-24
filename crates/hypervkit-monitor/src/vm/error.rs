//! [`VmError`]: why a partition could not be built or started.

use super::MAX_CPUS;
#[cfg(doc)]
use crate::assemble::ram_limit;
use hypervkit_boot::boot::BootError;
use hypervkit_whv::HResult;
use std::fmt;

/// Why a partition could not be built or started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmError {
    /// The hypervisor is not present (or the platform could not say).
    NoHypervisor,
    /// The boot plan could not be made.
    Boot(BootError),
    /// The processor count is 0 or more than [`MAX_CPUS`].
    InvalidProcessorCount(u8),
    /// The amount of guest memory does not fit this host's address space, or the host could not allocate it.
    Memory(u64),
    /// A segment of the boot plan did not fit the guest memory.
    Segment(u64),
    /// The guest memory would reach `limit`, the lowest address of a device window the monitor emulates (see
    /// [`ram_limit`]); RAM and MMIO may not overlap.
    RamOverlapsMmio {
        /// The amount of memory asked for.
        ram: u64,
        /// The most that is allowed with this configuration.
        limit: u64,
    },
    /// The PCI host (the console and its bus) could not be built.
    Pci(String),
    /// A platform call failed; the name is the call.
    Platform(&'static str, HResult),
    /// The Multiboot boot mode was refused ([`crate::assemble::VmConfig::multiboot`]); the text names no path.
    Multiboot(String),
    /// The clock frequencies of the Windows opt-in could not be decided or set ([`crate::assemble::VmConfig::tsc_hz`]).
    Clock(String),
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHypervisor => write!(f, "the hypervisor is not present"),
            Self::Boot(error) => write!(f, "boot plan: {error:?}"),
            Self::InvalidProcessorCount(n) => {
                write!(f, "{n} processors requested; 1 to {MAX_CPUS} are supported")
            }
            Self::Memory(bytes) => write!(f, "could not allocate {bytes} bytes of guest memory"),
            Self::Segment(gpa) => write!(f, "boot segment at {gpa:#x} does not fit the memory"),
            Self::RamOverlapsMmio { ram, limit } => write!(
                f,
                "{ram:#x} bytes of guest memory would overlap the device windows from {limit:#x}"
            ),
            Self::Pci(why) => write!(f, "pci host: {why}"),
            Self::Platform(call, HResult(code)) => write!(f, "{call} failed: {code:#x}"),
            Self::Multiboot(why) => write!(f, "{why}"),
            Self::Clock(why) => write!(f, "clock frequencies: {why}"),
        }
    }
}

impl std::error::Error for VmError {}
