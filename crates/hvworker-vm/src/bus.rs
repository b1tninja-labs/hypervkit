//! The port-I/O bus: routes an I/O port exit to the device that owns the port.

use crate::clock::Clock;
use crate::devices::{CmosStub, Pit, Pm1a, SleepRegs, Uart16550};
use crate::empty_pci::EmptyPci;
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
            counts: BTreeMap::new(),
        }
    }

    /// Answers the PCI configuration ports (0xCF8 to 0xCFF) as an empty bus with a host bridge. Install it only when no
    /// [`crate::PciHost`] exists; see [`EmptyPci`].
    pub fn set_empty_pci(&mut self) {
        self.empty_pci = Some(EmptyPci::new());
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
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn bus() -> PortBus {
        PortBus::new(Arc::new(ManualClock::new()))
    }

    const IN8: IoAccess = IoAccess {
        write: false,
        size: 1,
    };
    const OUT8: IoAccess = IoAccess {
        write: true,
        size: 1,
    };

    #[test]
    fn the_access_word_decodes_direction_and_width() {
        // The prototype's reading: info = word >> 32, bit 0 write, bits 1-3 size.
        assert_eq!(
            IoAccess::decode(1 << 32 | 1 << 33),
            IoAccess {
                write: true,
                size: 1
            }
        );
        assert_eq!(
            IoAccess::decode(2 << 33),
            IoAccess {
                write: false,
                size: 2
            }
        );
        assert_eq!(IoAccess::decode(4 << 33).size, 4);
        assert_eq!(
            IoAccess::decode(0).size,
            4,
            "an unknown width is taken as 4"
        );
        // Bits below 32 belong to something else and are ignored.
        assert_eq!(IoAccess::decode(0xffff_ffff), IoAccess::decode(0));
        assert_eq!(
            IoAccess {
                write: false,
                size: 2
            }
            .mask(),
            0xffff
        );
    }

    #[test]
    fn a_read_merges_into_rax_the_way_the_processor_does() {
        let wide = 0x1122_3344_5566_7788u64;
        let access = |size| IoAccess { write: false, size };
        assert_eq!(merge_read(wide, 0xab, access(1)), 0x1122_3344_5566_77ab);
        assert_eq!(merge_read(wide, 0xabcd, access(2)), 0x1122_3344_5566_abcd);
        assert_eq!(merge_read(wide, 0xaabb_ccdd, access(4)), 0xaabb_ccdd);
    }

    #[test]
    fn serial_output_goes_to_the_uart_and_the_port_is_counted() {
        let mut bus = bus();
        for byte in b"ok" {
            assert_eq!(bus.handle(0x3f8, OUT8, u64::from(*byte)), u64::from(*byte));
        }
        assert_eq!(bus.uart().output(), b"ok");
        assert_eq!(bus.counts().get(&0x3f8), Some(&2));
        // The line status register tells the guest the transmitter is empty.
        assert_eq!(bus.handle(0x3fd, IN8, 0xffff_ff00), 0xffff_ff60);
    }

    #[test]
    fn an_unclaimed_read_is_all_ones_of_the_access_width() {
        let mut bus = bus();
        assert_eq!(bus.read(0x1234, IN8), 0xff);
        assert_eq!(
            bus.read(
                0x1234,
                IoAccess {
                    write: false,
                    size: 2
                }
            ),
            0xffff
        );
        assert_eq!(
            bus.read(
                0x1234,
                IoAccess {
                    write: false,
                    size: 4
                }
            ),
            0xffff_ffff
        );
        assert_eq!(bus.handle(0x1234, IN8, 0), 0xff);
        // An unclaimed write is dropped, but still counted.
        assert_eq!(bus.handle(0x1234, OUT8, 7), 7);
        assert_eq!(bus.counts().get(&0x1234), Some(&2));
    }

    #[test]
    fn cmos_reads_zero_at_0x71_and_all_ones_at_0x70() {
        let mut bus = bus();
        assert_eq!(bus.handle(0x71, IN8, 0xff), 0);
        assert_eq!(bus.handle(0x70, IN8, 0), 0xff);
        assert_eq!(bus.handle(0x70, OUT8, 0x0a), 0x0a);
    }

    #[test]
    fn config_ports_are_all_ones_until_the_empty_bus_is_installed() {
        let w32 = IoAccess {
            write: true,
            size: 4,
        };
        let r32 = IoAccess {
            write: false,
            size: 4,
        };
        let mut bus = bus();
        bus.handle(0xcf8, w32, 0x8000_0000);
        assert_eq!(
            bus.handle(0xcf8, r32, 0),
            0xffff_ffff,
            "no readback: the failing case"
        );
        let mut bus = self::bus();
        bus.set_empty_pci();
        bus.handle(0xcf8, w32, 0x8000_0000);
        assert_eq!(bus.handle(0xcf8, r32, 0), 0x8000_0000);
        assert_eq!(bus.counts().get(&0xcf8), Some(&2));
        // Other ports are unaffected.
        assert_eq!(bus.handle(0x1234, IN8, 0), 0xff);
        assert_eq!(bus.empty_pci().unwrap().accesses, 2);
    }

    #[test]
    fn the_pit_ports_reach_the_timer() {
        let clock = Arc::new(ManualClock::new());
        let mut bus = PortBus::new(clock.clone());
        for (port, value) in [(0x43, 0xb0), (0x42, 0x00), (0x42, 0x10)] {
            bus.handle(port, OUT8, value);
        }
        assert_eq!(bus.handle(0x61, IN8, 0) & 0x20, 0);
        clock.advance(std::time::Duration::from_millis(4)); // 4772 ticks of a 4096-tick count
        assert_eq!(bus.handle(0x61, IN8, 0) & 0x20, 0x20);
        assert_eq!(bus.counts().get(&0x61), Some(&2));
    }

    #[test]
    fn a_port_count_saturates_instead_of_overflowing() {
        let mut b = bus();
        b.counts.insert(0x80, u32::MAX - 1);
        b.count(0x80);
        assert_eq!(b.counts()[&0x80], u32::MAX);
        b.count(0x80);
        b.handle(0x80, OUT8, 0);
        assert_eq!(b.counts()[&0x80], u32::MAX, "stays at the maximum");
    }
}
