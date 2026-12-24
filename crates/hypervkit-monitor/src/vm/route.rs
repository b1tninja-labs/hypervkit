//! Which device answers a port or a memory-mapped access, and in what order they are asked.
//!
//! The order is behaviour. A port goes to the chipset, then to the PCI configuration ports, and otherwise to the port bus
//! (its stubs, COM1 and the legacy PCI bus). A memory access goes to the chipset, then to the legacy network card, then to
//! the virtio PCI host: a guest can move a BAR over another device's window.
//!
//! The devices stay typed fields of the monitor, which reads their reports and hands them host input; a route borrows them
//! as [`Device`]s for one access.

use super::Mem;
use crate::bus::{IoAccess, PortBus};
use crate::chipset_host::ChipsetHost;
use crate::legacy_pci::LegacyPci;
use crate::pci_host::PciHost;
use hypervkit_whv::GuestMemory;

/// A device behind the exit loop. A device implements the accesses it can be given: the defaults claim nothing.
pub(crate) trait Device {
    /// Whether an access to `port` is this device's.
    fn answers_port(&mut self, port: u16) -> bool {
        let _ = port;
        false
    }

    /// Serves an access to a port this device answers: the new `rax`. `bus` is the port bus, which counts accesses and
    /// holds the COM1 transmit path.
    fn access_port(&mut self, port: u16, access: IoAccess, rax: u64, bus: &mut PortBus) -> u64 {
        let _ = (port, access, bus);
        rax
    }

    /// A load of `size` bytes at `gpa`; `None` when this device does not decode it.
    fn load(&mut self, gpa: u64, size: usize, memory: &mut GuestMemory) -> Option<u64> {
        let _ = (gpa, size, memory);
        None
    }

    /// A store of the low `size` bytes of `value` at `gpa`; false when this device does not decode it.
    fn store(&mut self, gpa: u64, size: usize, value: u64, memory: &mut GuestMemory) -> bool {
        let _ = (gpa, size, value, memory);
        false
    }
}

impl Device for ChipsetHost {
    fn answers_port(&mut self, port: u16) -> bool {
        self.claims_port_here(port)
    }

    fn access_port(&mut self, port: u16, access: IoAccess, rax: u64, bus: &mut PortBus) -> u64 {
        self.serve_port(bus, port, access, rax)
    }

    // The chipset answers every access in its pages, a refused one with all ones, so being asked first it has them.
    fn load(&mut self, gpa: u64, size: usize, _memory: &mut GuestMemory) -> Option<u64> {
        self.mmio_read(gpa, size)
    }

    fn store(&mut self, gpa: u64, size: usize, value: u64, _memory: &mut GuestMemory) -> bool {
        self.mmio_write(gpa, size, value)
    }
}

/// The legacy card's memory BAR. Its ports are the port bus's ([`PortBus::handle`]).
impl Device for LegacyPci {
    fn load(&mut self, gpa: u64, size: usize, _memory: &mut GuestMemory) -> Option<u64> {
        self.mmio_read(gpa, size)
    }

    fn store(&mut self, gpa: u64, size: usize, value: u64, memory: &mut GuestMemory) -> bool {
        self.mmio_write(gpa, size, value, &mut Mem(memory))
    }
}

impl Device for PciHost {
    fn answers_port(&mut self, port: u16) -> bool {
        Self::claims_port(port)
    }

    fn access_port(&mut self, port: u16, access: IoAccess, rax: u64, bus: &mut PortBus) -> u64 {
        bus.count(port);
        self.port_io(port, access, rax)
    }

    fn load(&mut self, gpa: u64, size: usize, memory: &mut GuestMemory) -> Option<u64> {
        self.mmio_read(gpa, size, memory)
    }

    fn store(&mut self, gpa: u64, size: usize, value: u64, memory: &mut GuestMemory) -> bool {
        self.mmio_write(gpa, size, value, memory)
    }
}

/// The devices of one monitor, borrowed for one access.
pub(crate) struct Route<'a> {
    pub chipset: Option<&'a mut ChipsetHost>,
    pub pci: Option<&'a mut PciHost>,
    pub bus: &'a mut PortBus,
}

impl Route<'_> {
    /// A port access: the new `rax`.
    pub fn port(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        let devices: [Option<&mut dyn Device>; 2] = [
            self.chipset.as_deref_mut().map(|d| d as &mut dyn Device),
            self.pci.as_deref_mut().map(|d| d as &mut dyn Device),
        ];
        for device in devices.into_iter().flatten() {
            if device.answers_port(port) {
                return device.access_port(port, access, rax, self.bus);
            }
        }
        self.bus.handle(port, access, rax)
    }

    /// A load; `None` when nothing decodes it.
    pub fn load(&mut self, gpa: u64, size: usize, memory: &mut GuestMemory) -> Option<u64> {
        self.memory_devices()
            .into_iter()
            .flatten()
            .find_map(|device| device.load(gpa, size, memory))
    }

    /// A store; false when nothing decodes it.
    pub fn store(&mut self, gpa: u64, size: usize, value: u64, memory: &mut GuestMemory) -> bool {
        self.memory_devices()
            .into_iter()
            .flatten()
            .any(|device| device.store(gpa, size, value, memory))
    }

    fn memory_devices(&mut self) -> [Option<&mut dyn Device>; 3] {
        [
            self.chipset.as_deref_mut().map(|d| d as &mut dyn Device),
            self.bus.legacy_pci_mut().map(|d| d as &mut dyn Device),
            self.pci.as_deref_mut().map(|d| d as &mut dyn Device),
        ]
    }
}

#[cfg(test)]
mod tests;
