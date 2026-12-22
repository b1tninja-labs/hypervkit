//! The port-I/O bus: routes an I/O port exit to the device that owns the port.

use crate::clock::Clock;
use crate::devices::{CmosStub, Pit, Pm1a, SleepRegs, Uart16550};
use crate::empty_pci::EmptyPci;
use crate::legacy_pci::LegacyPci;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What an I/O port exit says about the access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoAccess {
    /// True for `out`, false for `in`.
    pub write: bool,
    /// Width in bytes: 1, 2 or 4.
    pub size: u8,
}

impl IoAccess {
    /// Decodes the access-information word of an I/O port exit (the high half of the third exit-union word): bit 0 is
    /// the direction, bits 1 to 3 the width in bytes. A width other than 1 or 2 is taken as 4, as the prototype did.
    /// String and repeated forms are not decoded.
    #[must_use]
    pub fn decode(union_word_2: u64) -> Self {
        let info = union_word_2 >> 32;
        let size = match (info >> 1) & 7 {
            1 => 1,
            2 => 2,
            _ => 4,
        };
        Self {
            write: info & 1 == 1,
            size,
        }
    }

    /// The mask of the bits an access of this width touches.
    #[must_use]
    pub fn mask(self) -> u32 {
        match self.size {
            1 => 0xff,
            2 => 0xffff,
            _ => 0xffff_ffff,
        }
    }
}

/// Puts the result of an `in` of width `size` into `rax` the way the processor does: an 8- or 16-bit read replaces only
/// the low bits, a 32-bit read replaces the register and clears the upper half.
#[must_use]
pub fn merge_read(rax: u64, value: u32, access: IoAccess) -> u64 {
    match access.size {
        1 => (rax & !0xff) | u64::from(value & 0xff),
        2 => (rax & !0xffff) | u64::from(value & 0xffff),
        _ => u64::from(value),
    }
}

/// The devices on the port bus and the number of accesses each port saw.
pub struct PortBus {
    uart: Uart16550,
    pit: Pit,
    cmos: CmosStub,
    pm1a: Option<Pm1a>,
    sleep: Option<SleepRegs>,
    empty_pci: Option<EmptyPci>,
    legacy_pci: Option<LegacyPci>,
    counts: BTreeMap<u16, u32>,
}

impl PortBus {
    /// A bus with a 16550 on 0x3F8, a PIT channel 2 with port 0x61 (reading `clock`) and a CMOS stub.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            uart: Uart16550::new(),
            pit: Pit::new(clock),
            cmos: CmosStub,
            pm1a: None,
            sleep: None,
            empty_pci: None,
            legacy_pci: None,
            counts: BTreeMap::new(),
        }
    }

    /// Answers the PCI configuration ports (0xCF8 to 0xCFF) as an empty bus with a host bridge. Install it only when no
    /// [`crate::PciHost`] exists; see [`EmptyPci`].
    pub fn set_empty_pci(&mut self) {
        self.empty_pci = Some(EmptyPci::new());
    }

    /// Installs the legacy PCI bus with a network card ([`LegacyPci`]); it answers the configuration ports and the card's
    /// I/O BAR in place of the empty bus, which is removed.
    pub fn set_legacy_pci(&mut self, pci: LegacyPci) {
        self.empty_pci = None;
        self.legacy_pci = Some(pci);
    }

    /// The legacy PCI bus, when installed, for the monitor's memory and interrupt paths.
    pub fn legacy_pci_mut(&mut self) -> Option<&mut LegacyPci> {
        self.legacy_pci.as_mut()
    }

    /// The legacy PCI bus, when installed.
    #[must_use]
    pub fn legacy_pci(&self) -> Option<&LegacyPci> {
        self.legacy_pci.as_ref()
    }

    /// The empty PCI bus, when installed.
    #[must_use]
    pub fn empty_pci(&self) -> Option<&EmptyPci> {
        self.empty_pci.as_ref()
    }

    /// Adds the ACPI PM1a registers (see [`Pm1a`]) to the bus.
    pub fn set_pm1a(&mut self, pm1a: Pm1a) {
        self.pm1a = Some(pm1a);
    }

    /// Adds the hardware-reduced ACPI sleep registers (see [`SleepRegs`]) to the bus.
    pub fn set_sleep_regs(&mut self, sleep: SleepRegs) {
        self.sleep = Some(sleep);
    }

    /// Whether the guest wrote `SLP_EN` with the S5 sleep type to the PM1a control register or the sleep control register.
    #[must_use]
    pub fn pm1a_powered_off(&self) -> bool {
        self.pm1a.as_ref().is_some_and(Pm1a::powered_off)
            || self.sleep.as_ref().is_some_and(SleepRegs::powered_off)
    }

    /// The serial port.
    #[must_use]
    pub fn uart(&self) -> &Uart16550 {
        &self.uart
    }

    /// Accesses per port, as counted by [`PortBus::handle`].
    #[must_use]
    pub fn counts(&self) -> &BTreeMap<u16, u32> {
        &self.counts
    }

    /// An `in` of `access.size` bytes from `port`. A port no device answers reads as all ones (of the access width).
    pub fn read(&mut self, port: u16, access: IoAccess) -> u32 {
        if let Some(pm1a) = self.pm1a.as_ref().filter(|pm| pm.claims(port)) {
            return pm1a.read(port, access.size);
        }
        if let Some(sleep) = self.sleep.as_ref().filter(|s| s.claims(port)) {
            return u32::from(sleep.read(port));
        }
        if let Some(pci) = self.legacy_pci.as_mut() {
            if pci.claims(port) {
                return pci.read(port, access);
            }
        }
        if let Some(pci) = self.empty_pci.as_mut().filter(|_| EmptyPci::claims(port)) {
            return pci.read(port, access);
        }
        let answer = if Uart16550::claims(port) {
            Some(self.uart.read(port - Uart16550::BASE))
        } else if Pit::claims(port) {
            Some(self.pit.read(port))
        } else if CmosStub::claims(port) {
            self.cmos.read(port)
        } else {
            None
        };
        answer.map_or(access.mask(), u32::from)
    }

    /// An `out` to `port`; only the low byte is passed to a device, and a port no device owns drops the write.
    pub fn write(&mut self, port: u16, value: u32) {
        self.write_sized(port, 1, value);
    }

    /// An `out` of `size` bytes: the PM1a registers take the whole value, every other device only its low byte.
    pub fn write_sized(&mut self, port: u16, size: u8, value: u32) {
        if let Some(pm1a) = self.pm1a.as_mut().filter(|pm| pm.claims(port)) {
            pm1a.write(port, size, value);
            return;
        }
        if let Some(sleep) = self.sleep.as_mut().filter(|s| s.claims(port)) {
            sleep.write(port, value.to_le_bytes()[0]);
            return;
        }
        if let Some(pci) = self.legacy_pci.as_mut() {
            if pci.claims(port) {
                pci.write(port, IoAccess { write: true, size }, value);
                return;
            }
        }
        if let Some(pci) = self.empty_pci.as_mut().filter(|_| EmptyPci::claims(port)) {
            pci.write(port, IoAccess { write: true, size }, value);
            return;
        }
        let byte = value.to_le_bytes()[0];
        if Uart16550::claims(port) {
            self.uart.write(port - Uart16550::BASE, byte);
        } else if Pit::claims(port) {
            self.pit.write(port, byte);
        } else if CmosStub::claims(port) {
            self.cmos.write(port, byte);
        }
    }

    /// Counts one access to `port` that a device outside the bus served.
    pub fn count(&mut self, port: u16) {
        self.bump(port);
    }

    /// One more access to `port`; a count stops at `u32::MAX` rather than wrapping or panicking.
    fn bump(&mut self, port: u16) {
        let count = self.counts.entry(port).or_default();
        *count = count.saturating_add(1);
    }

    /// Counts the access and performs it against `rax`, returning the new `rax`: for an `in` the merged result, for an
    /// `out` the register unchanged.
    pub fn handle(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        self.bump(port);
        if access.write {
            self.write_sized(
                port,
                access.size,
                u32::try_from(rax & 0xffff_ffff).unwrap_or(0),
            );
            rax
        } else {
            let value = self.read(port, access);
            merge_read(rax, value, access)
        }
    }
}

#[cfg(test)]
mod tests;
