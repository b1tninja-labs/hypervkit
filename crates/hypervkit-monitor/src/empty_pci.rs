//! The PCI configuration ports of a VM that has no PCI device: a host bridge and nothing else.
//!
//! Linux decides whether configuration mechanism #1 exists by writing `0x8000_0000` to port 0xCF8, reading the same value
//! back, and then (with no DMI date, as here) finding a host bridge or a VGA controller on bus 0
//! (`pci_check_type1`, `pci_sanity_check`). With no PCI host the ports read all ones, so the kernel logged
//! `PCI: Fatal: No config space access function found` and `PCI: System does not support PCI` (first real boot,
//! 2026-12-19). This answers the same ports as an otherwise empty bus: [`hypervkit_pci::PciBus`] with the host bridge of
//! [`crate::pci_host`] at slot 0, every other function absent (reads all ones). It is not described to the guest in the
//! ACPI tables and owns no memory window, so RAM limits and the tables are unchanged; with a PCI device configured the
//! real [`crate::PciHost`] answers and this is not installed.

use crate::bus::IoAccess;
use crate::pci_host::{HOST_BRIDGE_SLOT, PciHost};
use hypervkit_pci::{Function, PciBus};

/// Vendor and device id of the bridge: the same as the one the PCI host carries.
const VENDOR: u16 = 0x1B36;
const DEVICE: u16 = 0x0008;

/// The empty bus and a count of the accesses it answered.
pub struct EmptyPci {
    bus: PciBus,
    /// Accesses to ports 0xCF8 to 0xCFF.
    pub accesses: u64,
}

impl EmptyPci {
    /// An empty bus with the host bridge at slot 0.
    ///
    /// # Panics
    ///
    /// Never in practice: the function and the slot are constants the bus accepts.
    #[must_use]
    pub fn new() -> Self {
        let mut bus = PciBus::new();
        let bridge = Function::builder(VENDOR, DEVICE)
            .class(0x06, 0x00, 0x00)
            .build()
            .expect("a host bridge function builds");
        bus.add(HOST_BRIDGE_SLOT, bridge)
            .expect("slot 0 is free on a new bus");
        Self { bus, accesses: 0 }
    }

    /// Whether `port` belongs to mechanism #1.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        PciHost::claims_port(port)
    }

    /// An `in` from a configuration port: the value, all ones of the width for a port the bus does not decode.
    pub fn read(&mut self, port: u16, access: IoAccess) -> u32 {
        self.accesses += 1;
        self.bus
            .io_read(port, usize::from(access.size))
            .unwrap_or(access.mask())
    }

    /// An `out` to a configuration port.
    pub fn write(&mut self, port: u16, access: IoAccess, value: u32) {
        self.accesses += 1;
        self.bus
            .io_write(port, usize::from(access.size), value & access.mask());
    }
}

impl Default for EmptyPci {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
