//! The order of a route, with windows that overlap because the guest put them there.

use super::super::Monitor;
use crate::bus::IoAccess;
use crate::chipset_host::{ChipsetHost, IOAPIC_BASE};
use crate::clock::ManualClock;
#[cfg(feature = "legacy-nic")]
use crate::legacy_pci::{CARD_MAC, E1000_MEM_BASE, LegacyNicKind, LegacyPci};
use crate::pci_host::{PciDevices, PciHost};
use hypervkit_whv::GuestMemory;
use std::sync::Arc;

/// A balloon at slot 3 whose memory BAR the guest has put at `base`.
fn balloon_at(base: u64) -> PciHost {
    let mut host = PciHost::with_devices(&PciDevices {
        balloon: true,
        ..PciDevices::default()
    })
    .expect("a balloon");
    let io = IoAccess {
        write: true,
        size: 4,
    };
    for (register, value) in [(0x10, base), (0x14, base >> 32), (0x04, 0x2)] {
        host.port_io(0xCF8, io, 0x8000_0000 | 3 << 11 | register);
        host.port_io(0xCFC, io, value & 0xffff_ffff);
    }
    host
}

fn monitor() -> Monitor {
    let memory = GuestMemory::new(1 << 16).expect("guest memory");
    Monitor::new(memory, Arc::new(ManualClock::new()), 1)
}

#[cfg(feature = "legacy-nic")]
fn card() -> LegacyPci {
    LegacyPci::new(LegacyNicKind::E1000, CARD_MAC).expect("a card")
}

#[test]
fn a_bar_over_the_chipset_does_not_take_its_pages() {
    let mut m = monitor();
    m.chipset = Some(Box::new(ChipsetHost::new(Arc::new(ManualClock::new()), 0)));
    m.set_pci(Some(balloon_at(IOAPIC_BASE)));
    assert!(m.mmio_store(IOAPIC_BASE, 4, 1));
    // The I/O APIC's version register, and all ones for an access it refuses.
    assert_eq!(m.mmio_load(IOAPIC_BASE + 0x10, 4), Some(0x0017_0020));
    assert_eq!(m.mmio_load(IOAPIC_BASE + 0x800, 4), Some(0xffff_ffff));
}

#[cfg(feature = "legacy-nic")]
#[test]
fn the_legacy_card_is_asked_before_the_virtio_host() {
    let mut m = monitor();
    m.bus.set_legacy_pci(card());
    let status = card().mmio_read(E1000_MEM_BASE + 8, 4);
    assert!(status.is_some_and(|s| s != 0), "{status:?}");
    m.set_pci(Some(balloon_at(E1000_MEM_BASE)));
    assert_eq!(m.mmio_load(E1000_MEM_BASE + 8, 4), status);
}

#[cfg(feature = "legacy-nic")]
#[test]
fn the_virtio_host_has_the_configuration_ports_before_the_legacy_bus() {
    let mut m = monitor();
    m.bus.set_legacy_pci(card());
    m.set_pci(Some(balloon_at(0)));
    let access = |write| IoAccess { write, size: 4 };
    let (mut route, _) = m.route();
    route.port(0xCF8, access(true), 0x8000_0000 | 3 << 11);
    assert_eq!(route.port(0xCFC, access(false), 0) & 0xffff, 0x1af4);
}
