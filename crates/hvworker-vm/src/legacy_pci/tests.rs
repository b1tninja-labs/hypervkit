#![allow(clippy::cast_possible_truncation)]
use super::*;
use crate::bus::PortBus;
use crate::clock::ManualClock;
use hvworker_nic_legacy::e1000::E1000;
use std::sync::Arc;

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

fn acc(write: bool, size: u8) -> IoAccess {
    IoAccess { write, size }
}

/// A port bus with the legacy PCI bus installed, as the monitor will hold it.
fn bus_with(kind: LegacyNicKind) -> PortBus {
    let mut bus = PortBus::new(Arc::new(ManualClock::new()));
    bus.set_legacy_pci(LegacyPci::new(kind, MAC).unwrap());
    bus
}

fn out(bus: &mut PortBus, port: u16, size: u8, value: u32) {
    bus.handle(port, acc(true, size), u64::from(value));
}

fn inp(bus: &mut PortBus, port: u16, size: u8) -> u32 {
    let a = acc(false, size);
    (bus.handle(port, a, 0) & u64::from(a.mask())) as u32
}

/// A configuration dword read through ports 0xCF8 and 0xCFC, as the kernel's mechanism #1 does.
fn cfg_read(bus: &mut PortBus, slot: u32, reg: u32) -> u32 {
    out(bus, 0xCF8, 4, 0x8000_0000 | slot << 11 | reg);
    inp(bus, 0xCFC, 4)
}

fn cfg_write(bus: &mut PortBus, slot: u32, reg: u32, value: u32) {
    out(bus, 0xCF8, 4, 0x8000_0000 | slot << 11 | reg);
    out(bus, 0xCFC, 4, value);
}

#[test]
fn a_scan_of_the_bus_finds_the_bridge_and_the_ne2000_and_nothing_else() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let mut found = Vec::new();
    for slot in 0..32 {
        let id = cfg_read(&mut bus, slot, 0);
        if id != 0xffff_ffff {
            found.push((slot, id & 0xffff, id >> 16));
        }
    }
    assert_eq!(
        found,
        vec![(0, 0x1B36, 0x0008), (u32::from(CARD_SLOT), 0x10ec, 0x8029)]
    );
    // Class 02:00:00 (an Ethernet controller), pin A, and the line the host set.
    assert_eq!(
        cfg_read(&mut bus, u32::from(CARD_SLOT), 8) >> 8,
        0x0002_0000
    );
    let irq = cfg_read(&mut bus, u32::from(CARD_SLOT), 0x3c);
    assert_eq!(irq & 0xff, u32::from(CARD_IRQ));
    assert_eq!((irq >> 8) & 0xff, 1);
}

#[test]
fn the_host_has_placed_and_enabled_the_ne2000_bar() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let slot = u32::from(CARD_SLOT);
    assert_eq!(cfg_read(&mut bus, slot, 0x10), u32::from(NE2K_IO_BASE) | 1);
    assert_eq!(cfg_read(&mut bus, slot, 4) & 7, 7);
}

/// The size probe the kernel runs: all ones, read back (size mask plus the I/O flag), restore.
#[test]
fn the_bar_size_probe_gives_0x20_bytes_and_the_restore_keeps_the_claim() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let slot = u32::from(CARD_SLOT);
    cfg_write(&mut bus, slot, 0x10, 0xffff_ffff);
    let probe = cfg_read(&mut bus, slot, 0x10);
    assert_eq!((!(probe & !3)).wrapping_add(1), 0x20);
    cfg_write(&mut bus, slot, 0x10, u32::from(NE2K_IO_BASE) | 1);
    assert_ne!(
        inp(&mut bus, NE2K_IO_BASE, 1),
        0xff,
        "the card answers again"
    );
}

/// The first steps of the driver's probe (16.28): the id byte is not 0xff, the reset port acknowledges with ISR bit 7,
/// and the PROM, read as dwords from the data port, starts with the MAC.
#[test]
fn the_ne2000_probe_steps_work_through_the_port_bus() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let b = NE2K_IO_BASE;
    assert_ne!(inp(&mut bus, b, 1), 0xff);
    let x = inp(&mut bus, b + 0x1f, 1);
    out(&mut bus, b + 0x1f, 1, x);
    assert_ne!(inp(&mut bus, b + 7, 1) & 0x80, 0, "reset acknowledged");
    out(&mut bus, b + 7, 1, 0xff);
    for (value, offset) in [
        (0x21u32, 0x00u16),
        (0x49, 0x0e),
        (0x00, 0x0a),
        (0x00, 0x0b),
        (0x00, 0x0f),
        (0xff, 0x07),
        (0x20, 0x0c),
        (0x02, 0x0d),
        (0x20, 0x0a),
        (0x00, 0x0b),
        (0x00, 0x08),
        (0x00, 0x09),
        (0x0a, 0x00),
    ] {
        out(&mut bus, b + offset, 1, value);
    }
    let mut prom = Vec::new();
    for _ in 0..8 {
        prom.extend_from_slice(&inp(&mut bus, b + 0x10, 4).to_le_bytes());
    }
    assert_eq!(&prom[..6], &MAC);
}

#[test]
fn a_guest_that_moves_the_bar_moves_the_claim() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let slot = u32::from(CARD_SLOT);
    cfg_write(&mut bus, slot, 0x10, 0xD000 | 1);
    assert_eq!(
        inp(&mut bus, NE2K_IO_BASE, 1),
        0xff,
        "the old place is empty"
    );
    assert_ne!(inp(&mut bus, 0xD000, 1), 0xff, "the new place answers");
}

#[test]
fn clearing_the_io_enable_bit_silences_the_card() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    cfg_write(&mut bus, u32::from(CARD_SLOT), 4, 0);
    assert_eq!(inp(&mut bus, NE2K_IO_BASE, 1), 0xff);
    assert_eq!(inp(&mut bus, NE2K_IO_BASE, 4), 0xffff_ffff);
}

/// A BAR the guest points at the serial port or at the low legacy range does not take those ports.
#[test]
fn a_bar_on_the_legacy_ports_is_refused_and_counted() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    let slot = u32::from(CARD_SLOT);
    cfg_write(&mut bus, slot, 0x10, (0x3F8 & !0x1f) | 1);
    // 0x3E0..0x3FF now decodes in the BAR; the UART's line control register must still be the UART's.
    out(&mut bus, 0x3F8 + 3, 1, 0x03);
    assert_eq!(inp(&mut bus, 0x3F8 + 3, 1), 0x03, "the UART kept its port");
    cfg_write(&mut bus, slot, 0x10, 0x40 | 1);
    let _ = inp(&mut bus, 0x40, 1);
    assert!(bus.legacy_pci().unwrap().counters().refused_claims >= 2);
}

#[test]
fn the_e1000_has_its_bars_placed_and_its_io_window_reaches_the_registers() {
    let mut bus = bus_with(LegacyNicKind::E1000);
    let slot = u32::from(CARD_SLOT);
    let id = cfg_read(&mut bus, slot, 0);
    assert_eq!((id & 0xffff, id >> 16), (0x8086, 0x100e));
    assert_eq!(cfg_read(&mut bus, slot, 0x10), E1000_MEM_BASE as u32);
    assert_eq!(cfg_read(&mut bus, slot, 0x18), u32::from(E1000_IO_BASE) | 1);
    // IOADDR selects the status register, IODATA reads what the model's own register read gives.
    let mut reference = E1000::new(MAC);
    out(&mut bus, E1000_IO_BASE, 4, 0x8);
    assert_eq!(
        inp(&mut bus, E1000_IO_BASE + 4, 4),
        reference.mmio_read(0x8, 4)
    );
}

#[test]
fn the_interrupt_line_follows_the_model() {
    let mut bus = bus_with(LegacyNicKind::Ne2000);
    assert!(!bus.legacy_pci().unwrap().irq_asserted());
    let b = NE2K_IO_BASE;
    // Unmask everything, then a remote DMA write of four bytes: its completion sets ISR bit 6 (unconfirmed, from memory).
    out(&mut bus, b, 1, 0x22);
    out(&mut bus, b + 0x0f, 1, 0x7f);
    out(&mut bus, b + 0x0a, 1, 4);
    out(&mut bus, b + 0x0b, 1, 0);
    out(&mut bus, b + 0x08, 1, 0);
    out(&mut bus, b + 0x09, 1, 0x40);
    out(&mut bus, b, 1, 0x12);
    out(&mut bus, b + 0x10, 4, 0);
    assert!(bus.legacy_pci().unwrap().irq_asserted());
}

/// Odd widths and every port in and around the ranges: nothing panics, and the counters only grow.
#[test]
fn a_seeded_storm_of_port_accesses_does_not_panic() {
    for kind in [LegacyNicKind::Ne2000, LegacyNicKind::E1000] {
        let mut bus = bus_with(kind);
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut last = 0;
        for _ in 0..20_000 {
            let r = next();
            let port = match r % 4 {
                0 => 0xCF8 + (r >> 8) as u16 % 8,
                1 => 0xC000 + (r >> 8) as u16 % 0x140,
                2 => (r >> 8) as u16,
                _ => 0xD000 + (r >> 8) as u16 % 0x40,
            };
            let size = [1u8, 2, 4][((r >> 40) % 3) as usize];
            let value = (r >> 16) as u32;
            if (r >> 60) & 1 == 1 {
                out(&mut bus, port, size, value);
            } else {
                let _ = inp(&mut bus, port, size);
            }
            let c = bus.legacy_pci().unwrap().counters();
            let total = c.config_accesses + c.card_io_accesses + c.refused_claims;
            assert!(total >= last);
            last = total;
        }
    }
}
