//! The PCI configuration ports of a VM that has no PCI device: a host bridge and nothing else.
//!
//! Linux decides whether configuration mechanism #1 exists by writing `0x8000_0000` to port 0xCF8, reading the same value
//! back, and then (with no DMI date, as here) finding a host bridge or a VGA controller on bus 0
//! (`pci_check_type1`, `pci_sanity_check`). With no PCI host the ports read all ones, so the kernel logged
//! `PCI: Fatal: No config space access function found` and `PCI: System does not support PCI` (first real boot,
//! 2026-12-19). This answers the same ports as an otherwise empty bus: [`hvworker_pci::PciBus`] with the host bridge of
//! [`crate::pci_host`] at slot 0, every other function absent (reads all ones). It is not described to the guest in the
//! ACPI tables and owns no memory window, so RAM limits and the tables are unchanged; with a PCI device configured the
//! real [`crate::PciHost`] answers and this is not installed.

use crate::bus::IoAccess;
use crate::pci_host::{HOST_BRIDGE_SLOT, PciHost};
use hvworker_pci::{Function, PciBus};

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
mod tests {
    use super::*;

    const IN32: IoAccess = IoAccess {
        write: false,
        size: 4,
    };
    const OUT32: IoAccess = IoAccess {
        write: true,
        size: 4,
    };

    fn select(p: &mut EmptyPci, device: u32, offset: u32) {
        p.write(0xCF8, OUT32, 0x8000_0000 | device << 11 | offset);
    }

    /// The kernel's `pci_check_type1`: the address register reads back what was written.
    #[test]
    fn the_address_register_reads_back() {
        let mut p = EmptyPci::new();
        p.write(0xCF8, OUT32, 0x8000_0000);
        assert_eq!(p.read(0xCF8, IN32), 0x8000_0000);
    }

    /// The kernel's `pci_sanity_check`: bus 0 device 0 is a host bridge (class 0x0600), read as a 16-bit value at 0xCFE.
    #[test]
    fn device_zero_is_a_host_bridge_and_the_rest_are_absent() {
        let mut p = EmptyPci::new();
        select(&mut p, 0, 0x08);
        let class = p.read(0xCFC, IN32) >> 16;
        assert_eq!(class, 0x0600);
        let word = IoAccess {
            write: false,
            size: 2,
        };
        assert_eq!(p.read(0xCFE, word), 0x0600);
        select(&mut p, 0, 0);
        assert_eq!(p.read(0xCFC, IN32) & 0xffff, u32::from(VENDOR));
        for device in 1..32 {
            select(&mut p, device, 0);
            assert_eq!(p.read(0xCFC, IN32), 0xffff_ffff, "device {device}");
        }
        assert_eq!(p.accesses, 5 + 31 * 2);
    }

    #[test]
    fn only_the_configuration_ports_are_claimed() {
        assert!(EmptyPci::claims(0xCF8) && EmptyPci::claims(0xCFF));
        assert!(!EmptyPci::claims(0xCF7) && !EmptyPci::claims(0xD00));
    }
}
