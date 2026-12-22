//! The PCI bus of a legacy (Multiboot) run that carries one network card: a host bridge at slot 0 and the card at
//! [`CARD_SLOT`], answering configuration mechanism #1 and the card's I/O BARs.
//!
//! A Multiboot guest is given no firmware, so nothing has placed the card's BARs. This type does what a BIOS would, at
//! construction: it writes each BAR, the command register (I/O, memory, bus master) and the interrupt line through the
//! bus's own configuration writes. **Inferred, not read:** that the Hurd's `pci-arbiter` and `netdde` take the BARs they
//! find and do not assign them (`docs/targets/legacy.md` 16.32). It replaces [`crate::empty_pci::EmptyPci`] on the port
//! bus ([`crate::PortBus::set_legacy_pci`]); with no card configured nothing here exists and every byte is as before.
//!
//! Only port I/O is routed here (the NE2000's whole register file, and the e1000's I/O window). The e1000's memory BAR, the
//! interrupt line into the 8259 and the frame pump are later steps (16.32 steps 3 to 5): `irq_asserted` reports the line
//! and nothing reads it yet.

use crate::bus::IoAccess;
use crate::pci_host::{FIRST_DEVICE_SLOT, HOST_BRIDGE_SLOT, MEM32_BASE, PciHost};
use hvworker_nic_legacy::{VecMemory, e1000::E1000, ne2k::Ne2k};
use hvworker_pci::{Function, PciBus, PciError, Space};

/// Vendor and device id of the host bridge, as in [`crate::empty_pci`].
const BRIDGE_VENDOR: u16 = 0x1B36;
const BRIDGE_DEVICE: u16 = 0x0008;

/// The card's slot: the first device slot, as the virtio host uses.
pub const CARD_SLOT: u8 = FIRST_DEVICE_SLOT;
/// Where the host places the NE2000's I/O BAR (0x20 bytes). The host's choice, not an observed value.
pub const NE2K_IO_BASE: u16 = 0xC000;
/// Where the host places the e1000's register BAR (128 KiB, 32-bit memory). The host's choice.
pub const E1000_MEM_BASE: u64 = MEM32_BASE;
/// Where the host places the e1000's I/O BAR (32 bytes). The host's choice.
pub const E1000_IO_BASE: u16 = 0xC100;
/// The PC interrupt line written to the card's interrupt-line register (IRQ 11). The host's choice.
pub const CARD_IRQ: u8 = 11;
/// A BAR below this port is never claimed (the legacy devices live there); the host's choice.
pub const MIN_CLAIMED_PORT: u16 = 0x100;

/// Which card the bus carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyNicKind {
    /// An NE2000-compatible PCI card (RealTek RTL-8029).
    Ne2000,
    /// An Intel 82540EM e1000.
    E1000,
}

enum Nic {
    Ne2k(Box<Ne2k>),
    E1000(Box<E1000>),
}

/// Counters of what the bus saw, all saturating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LegacyPciCounters {
    /// Accesses to ports 0xCF8 to 0xCFF.
    pub config_accesses: u64,
    /// Accesses that reached the card's I/O BAR.
    pub card_io_accesses: u64,
    /// Accesses to a port the card's BAR covers but that the bus refuses to claim (a BAR moved onto the legacy ports or
    /// onto the configuration ports).
    pub refused_claims: u64,
}

/// The bus and the card.
pub struct LegacyPci {
    bus: PciBus,
    nic: Nic,
    counters: LegacyPciCounters,
}

impl LegacyPci {
    /// A bus with a host bridge at slot 0 and the card at [`CARD_SLOT`], its BARs placed and enabled.
    ///
    /// # Errors
    ///
    /// The card's PCI function does not build (not expected: the models build their own constants).
    pub fn new(kind: LegacyNicKind, mac: [u8; 6]) -> Result<Self, PciError> {
        let mut bus = PciBus::new();
        bus.add(
            HOST_BRIDGE_SLOT,
            Function::builder(BRIDGE_VENDOR, BRIDGE_DEVICE)
                .class(0x06, 0x00, 0x00)
                .build()?,
        )?;
        let (nic, function) = match kind {
            LegacyNicKind::Ne2000 => {
                let n = Ne2k::new(mac);
                let f = n.pci_function()?;
                (Nic::Ne2k(Box::new(n)), f)
            }
            LegacyNicKind::E1000 => (
                Nic::E1000(Box::new(E1000::new(mac))),
                E1000::pci_function()?,
            ),
        };
        bus.add(CARD_SLOT, function)?;
        let mut me = Self {
            bus,
            nic,
            counters: LegacyPciCounters::default(),
        };
        me.place_bars();
        Ok(me)
    }

    /// What a BIOS would do: program the BARs, then enable I/O, memory and bus mastering, and set the interrupt line.
    fn place_bars(&mut self) {
        let dev = CARD_SLOT;
        let cfg = |bus: &mut PciBus, off: u16, size: usize, value: u32| {
            bus.config_write(0, dev, 0, off, size, value);
        };
        match self.nic {
            Nic::Ne2k(_) => cfg(&mut self.bus, 0x10, 4, u32::from(NE2K_IO_BASE) | 1),
            Nic::E1000(_) => {
                cfg(
                    &mut self.bus,
                    0x10,
                    4,
                    u32::try_from(E1000_MEM_BASE).unwrap_or(0),
                );
                cfg(&mut self.bus, 0x18, 4, u32::from(E1000_IO_BASE) | 1);
            }
        }
        cfg(&mut self.bus, 0x04, 2, 0x7);
        cfg(&mut self.bus, 0x3c, 1, u32::from(CARD_IRQ));
    }

    /// Whether `port` is one this bus answers: mechanism #1, or a port the card's I/O BAR currently decodes (the BAR is
    /// where the guest has put it now). A port below [`MIN_CLAIMED_PORT`], the legacy serial range or the configuration
    /// ports is never taken by a BAR, whatever the guest wrote.
    pub fn claims(&mut self, port: u16) -> bool {
        if PciHost::claims_port(port) {
            return true;
        }
        if self.bus.decode(Space::Io, u64::from(port), 1).is_none() {
            return false;
        }
        if port < MIN_CLAIMED_PORT || (0x3F8..=0x3FF).contains(&port) {
            self.counters.refused_claims = self.counters.refused_claims.saturating_add(1);
            return false;
        }
        true
    }

    /// An `in`: all ones of the width for a port the bus does not decode.
    pub fn read(&mut self, port: u16, access: IoAccess) -> u32 {
        let size = usize::from(access.size);
        if PciHost::claims_port(port) {
            self.counters.config_accesses = self.counters.config_accesses.saturating_add(1);
            return self.bus.io_read(port, size).unwrap_or(access.mask());
        }
        let Some(hit) = self
            .bus
            .decode(Space::Io, u64::from(port), u64::from(access.size))
        else {
            return access.mask();
        };
        self.counters.card_io_accesses = self.counters.card_io_accesses.saturating_add(1);
        let off = u32::try_from(hit.offset).unwrap_or(u32::MAX);
        match &mut self.nic {
            Nic::Ne2k(n) => n.io_read(off, size) & access.mask(),
            Nic::E1000(n) => n.io_read(u64::from(off), size) & access.mask(),
        }
    }

    /// An `out`.
    pub fn write(&mut self, port: u16, access: IoAccess, value: u32) {
        let size = usize::from(access.size);
        let value = value & access.mask();
        if PciHost::claims_port(port) {
            self.counters.config_accesses = self.counters.config_accesses.saturating_add(1);
            self.bus.io_write(port, size, value);
            return;
        }
        let Some(hit) = self
            .bus
            .decode(Space::Io, u64::from(port), u64::from(access.size))
        else {
            return;
        };
        self.counters.card_io_accesses = self.counters.card_io_accesses.saturating_add(1);
        let off = u32::try_from(hit.offset).unwrap_or(u32::MAX);
        match &mut self.nic {
            Nic::Ne2k(n) => n.io_write(off, size, value),
            // The I/O window of the e1000 can reach a ring-kicking register; with no guest memory here (step 3 adds it)
            // such a kick is counted by the model as a memory fault.
            Nic::E1000(n) => n.io_write(&mut VecMemory::new(0), u64::from(off), size, value),
        }
    }

    /// The card's interrupt line: asserted while the model says so. Nothing reads it yet (16.32 step 4).
    #[must_use]
    pub fn irq_asserted(&self) -> bool {
        match &self.nic {
            Nic::Ne2k(n) => n.irq_asserted(),
            Nic::E1000(n) => n.irq_asserted(),
        }
    }

    /// The bus counters.
    #[must_use]
    pub fn counters(&self) -> LegacyPciCounters {
        self.counters
    }

    /// The bus, for a test that reads the configuration space.
    #[must_use]
    pub fn bus(&self) -> &PciBus {
        &self.bus
    }
}

#[cfg(test)]
mod tests;
