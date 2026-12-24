#![allow(clippy::cast_possible_truncation)]
use super::*;
use crate::bus::IoAccess;
use crate::bus::PortBus;
use crate::clock::ManualClock;
use hypervkit_mem::{GuestMemory as _, VecMemory};
use hypervkit_nic_legacy::e1000::E1000;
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

// ---- steps 3 and 5 of 16.32: the register BAR with guest memory, and the frame pump ---------------------------------------

mod datapath {
    use super::*;
    use hypervkit_nic_legacy::e1000 as e;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Shared {
        sent: Vec<Vec<u8>>,
        inbox: VecDeque<Vec<u8>>,
        refuse: bool,
    }

    struct Link(Arc<Mutex<Shared>>);

    impl LegacyLink for Link {
        fn send(&mut self, frame: &[u8]) -> bool {
            let mut s = self.0.lock().unwrap();
            if s.refuse {
                return false;
            }
            s.sent.push(frame.to_vec());
            true
        }

        fn take(&mut self) -> Option<Vec<u8>> {
            self.0.lock().unwrap().inbox.pop_front()
        }
    }

    const TX_RING: u64 = 0x1000;
    const RX_RING: u64 = 0x2000;
    const TX_BUF: u64 = 0x1_0000;
    const RX_BUF: u64 = 0x2_0000;

    fn frame(tag: u8) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, tag]);
        f.extend_from_slice(&[0x08, 0x00]);
        f.resize(60, tag);
        f
    }

    fn rig(kind: LegacyNicKind) -> (LegacyPci, Arc<Mutex<Shared>>, VecMemory) {
        let mut pci = LegacyPci::new(kind, MAC).unwrap();
        let shared = Arc::new(Mutex::new(Shared::default()));
        pci.attach_link(Box::new(Link(shared.clone())));
        (pci, shared, VecMemory::new(0x10_0000))
    }

    fn wr(pci: &mut LegacyPci, mem: &mut VecMemory, reg: u32, value: u32) {
        assert!(pci.mmio_write(E1000_MEM_BASE + u64::from(reg), 4, u64::from(value), mem));
    }

    fn rd(pci: &mut LegacyPci, reg: u32) -> u32 {
        pci.mmio_read(E1000_MEM_BASE + u64::from(reg), 4).unwrap() as u32
    }

    /// One legacy transmit descriptor at ring slot `slot`.
    fn tx_desc(mem: &mut VecMemory, slot: u64, buf: u64, len: u16) {
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&buf.to_le_bytes());
        d[8..10].copy_from_slice(&len.to_le_bytes());
        d[11] = e::CMD_EOP | e::CMD_IFCS | e::CMD_RS;
        assert!(mem.write(TX_RING + slot * 16, &d));
    }

    fn setup_tx(pci: &mut LegacyPci, mem: &mut VecMemory) {
        wr(pci, mem, e::TDBAL, TX_RING as u32);
        wr(pci, mem, e::TDLEN, 8 * 16);
        wr(pci, mem, e::TDH, 0);
        wr(pci, mem, e::TDT, 0);
        wr(pci, mem, e::TCTL, e::TCTL_EN | e::TCTL_PSP);
    }

    fn setup_rx(pci: &mut LegacyPci, mem: &mut VecMemory) {
        for slot in 0..8u64 {
            let mut d = [0u8; 16];
            d[..8].copy_from_slice(&(RX_BUF + slot * 0x800).to_le_bytes());
            assert!(mem.write(RX_RING + slot * 16, &d));
        }
        wr(pci, mem, e::RDBAL, RX_RING as u32);
        wr(pci, mem, e::RDLEN, 8 * 16);
        wr(pci, mem, e::RDH, 0);
        wr(pci, mem, e::RCTL, e::RCTL_EN | e::RCTL_BAM);
        wr(pci, mem, e::RDT, 7);
    }

    #[test]
    fn the_register_bar_answers_where_the_host_put_it_and_nowhere_else() {
        let (mut pci, _, mut mem) = rig(LegacyNicKind::E1000);
        let mut reference = E1000::new(MAC);
        assert_eq!(
            pci.mmio_read(E1000_MEM_BASE + 8, 4),
            Some(u64::from(reference.mmio_read(8, 4)))
        );
        assert_eq!(pci.mmio_read(E1000_MEM_BASE - 4, 4), None);
        assert_eq!(pci.mmio_read(E1000_MEM_BASE + e::REG_BAR_SIZE, 4), None);
        assert_eq!(
            pci.mmio_read(E1000_MEM_BASE, 8),
            None,
            "an 8-byte access is refused"
        );
        assert!(!pci.mmio_write(E1000_MEM_BASE + e::REG_BAR_SIZE, 4, 0, &mut mem));
        // A guest that clears the memory enable bit silences it.
        pci.bus.config_write(0, CARD_SLOT, 0, 4, 2, 0x5);
        assert_eq!(pci.mmio_read(E1000_MEM_BASE + 8, 4), None);
    }

    #[test]
    fn the_ne2000_has_no_register_bar() {
        let (mut pci, _, mut mem) = rig(LegacyNicKind::Ne2000);
        assert_eq!(pci.mmio_read(E1000_MEM_BASE, 4), None);
        assert!(!pci.mmio_write(E1000_MEM_BASE, 4, 0, &mut mem));
    }

    #[test]
    fn a_tail_write_through_the_bar_reads_the_ring_and_the_pump_sends_the_frame() {
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::E1000);
        setup_tx(&mut pci, &mut mem);
        let f = frame(7);
        assert!(mem.write(TX_BUF, &f));
        tx_desc(&mut mem, 0, TX_BUF, f.len() as u16);
        wr(&mut pci, &mut mem, e::TDT, 1);
        pci.pump(&mut mem);
        assert_eq!(shared.lock().unwrap().sent, vec![f]);
        assert_eq!(pci.counters().tx_frames, 1);
        let mut status = [0u8; 1];
        assert!(mem.read(TX_RING + 12, &mut status));
        assert_ne!(status[0] & e::STAT_DD, 0, "write-back reached guest memory");
    }

    #[test]
    fn a_frame_from_the_link_lands_in_the_ring_and_raises_the_line() {
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::E1000);
        setup_rx(&mut pci, &mut mem);
        wr(&mut pci, &mut mem, e::IMS, e::INT_RXT0);
        assert!(!pci.irq_asserted());
        let f = frame(9);
        shared.lock().unwrap().inbox.push_back(f.clone());
        pci.pump(&mut mem);
        assert_eq!(pci.counters().rx_frames, 1);
        assert!(pci.irq_asserted(), "RXT0 is unmasked");
        let mut got = vec![0u8; f.len()];
        assert!(mem.read(RX_BUF, &mut got));
        assert_eq!(got, f);
        // Reading ICR clears the cause and drops the line, as the driver's handler expects.
        assert_ne!(rd(&mut pci, e::ICR) & e::INT_RXT0, 0);
        assert!(!pci.irq_asserted());
    }

    #[test]
    fn frames_wait_at_the_link_while_the_card_has_no_buffer_and_arrive_in_order() {
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::E1000);
        setup_rx(&mut pci, &mut mem);
        // Seven buffers are posted (RDH 0, RDT 7).
        for tag in 0..10 {
            shared.lock().unwrap().inbox.push_back(frame(tag));
        }
        pci.pump(&mut mem);
        pci.pump(&mut mem);
        assert_eq!(pci.counters().rx_frames, 7);
        assert_eq!(pci.counters().rx_dropped, 0);
        assert_eq!(shared.lock().unwrap().inbox.len(), 2, "one more is held");
        // The driver gives three buffers back.
        wr(&mut pci, &mut mem, e::RDT, 2);
        pci.pump(&mut mem);
        assert_eq!(pci.counters().rx_frames, 10);
        assert_eq!(pci.counters().rx_dropped, 0);
        // The eighth frame went into slot 7, the last two into slots 0 and 1.
        for (slot, tag) in [(7, 7), (0, 8), (1, 9)] {
            let mut got = vec![0u8; 60];
            assert!(mem.read(RX_BUF + slot * 0x800, &mut got));
            assert_eq!(got, frame(tag), "slot {slot}");
        }
    }

    #[test]
    fn without_a_link_or_with_a_refusing_one_transmitted_frames_are_counted_and_dropped() {
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::E1000);
        setup_tx(&mut pci, &mut mem);
        shared.lock().unwrap().refuse = true;
        let f = frame(1);
        assert!(mem.write(TX_BUF, &f));
        tx_desc(&mut mem, 0, TX_BUF, f.len() as u16);
        wr(&mut pci, &mut mem, e::TDT, 1);
        pci.pump(&mut mem);
        assert_eq!(
            (pci.counters().tx_frames, pci.counters().tx_dropped),
            (0, 1)
        );
        let mut bare = LegacyPci::new(LegacyNicKind::E1000, MAC).unwrap();
        setup_tx(&mut bare, &mut mem);
        tx_desc(&mut mem, 0, TX_BUF, f.len() as u16);
        wr(&mut bare, &mut mem, e::TDT, 1);
        bare.pump(&mut mem);
        assert_eq!(bare.counters().tx_dropped, 1);
    }

    #[test]
    fn one_pump_moves_a_bounded_number_of_frames_and_the_rest_wait() {
        // The receiver is off, so the card refuses every frame outright rather than making it wait for room.
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::E1000);
        {
            let mut s = shared.lock().unwrap();
            for n in 0..200u8 {
                s.inbox.push_back(frame(n));
            }
        }
        pci.pump(&mut mem);
        let c = pci.counters();
        assert_eq!(c.rx_dropped, MAX_PUMP_FRAMES as u64);
        assert!(c.pump_budget_hits >= 1);
        assert_eq!(shared.lock().unwrap().inbox.len(), 200 - MAX_PUMP_FRAMES);
    }

    #[test]
    fn the_ne2000_sends_through_the_pump_and_receives_from_it() {
        let (mut pci, shared, mut mem) = rig(LegacyNicKind::Ne2000);
        let b = NE2K_IO_BASE;
        let io = |pci: &mut LegacyPci, off: u16, v: u32| {
            pci.write(b + off, acc(true, 1), v);
        };
        // Transmit: remote-DMA the frame into page 0x40, then TPSR, TBCR, TXP.
        let f = frame(3);
        io(&mut pci, 0, 0x22);
        io(&mut pci, 0x0e, 0x49);
        io(&mut pci, 0x0a, f.len() as u32);
        io(&mut pci, 0x0b, 0);
        io(&mut pci, 0x08, 0);
        io(&mut pci, 0x09, 0x40);
        io(&mut pci, 0, 0x12);
        for chunk in f.chunks(4) {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            pci.write(b + 0x10, acc(true, 4), u32::from_le_bytes(w));
        }
        io(&mut pci, 0x04, 0x40);
        io(&mut pci, 0x05, f.len() as u32);
        io(&mut pci, 0x06, 0);
        io(&mut pci, 0, 0x26);
        pci.pump(&mut mem);
        assert_eq!(shared.lock().unwrap().sent, vec![f]);
        // Receive: a started card in normal mode takes a broadcast frame from the link.
        // The driver's `ei_init` (16.28, 8390 initialisation): stop, set the ring, put the station address in page 1, start.
        for (off, v) in [
            (0u16, 0x21u32),
            (0x0e, 0x49),
            (0x0a, 0),
            (0x0b, 0),
            (0x0c, 0x20),
            (0x0d, 2),
            (0x04, 0x40),
            (0x01, 0x4c),
            (0x03, 0x7f),
            (0x02, 0x80),
            (0x07, 0xff),
            (0x0f, 0),
            (0x00, 0x61),
        ] {
            io(&mut pci, off, v);
        }
        for (i, byte) in MAC.iter().enumerate() {
            io(&mut pci, 1 + i as u16, u32::from(*byte));
        }
        for (off, v) in [
            (0x07u16, 0x4cu32),
            (0x00, 0x21),
            (0x07, 0xff),
            (0x0f, 0x3f),
            (0x00, 0x22),
            (0x0d, 0),
            (0x0c, 4),
        ] {
            io(&mut pci, off, v);
        }
        shared.lock().unwrap().inbox.push_back(frame(5));
        pci.pump(&mut mem);
        assert_eq!(pci.counters().rx_frames, 1);
    }
}

// ---- the configuration field (16.32 step 6) ------------------------------------------------------------------------------

mod config {
    use super::*;
    use crate::assemble::{MultibootBoot, VmConfig, ram_limit};

    fn nic() -> LegacyNic {
        LegacyNic {
            kind: LegacyNicKind::Ne2000,
            mac: MAC,
            link: None,
        }
    }

    fn legacy_config() -> VmConfig {
        VmConfig {
            chipset: true,
            legacy_irq: true,
            legacy_pc: true,
            multiboot: Some(MultibootBoot {
                kernel: Arc::from(vec![1u8; 3]),
                modules: Vec::new(),
                cmdline: String::new(),
                ram_mib: 64,
            }),
            ..VmConfig::default()
        }
    }

    #[test]
    fn the_default_has_no_card_and_changes_nothing() {
        let c = VmConfig::default();
        assert!(c.legacy_nic.is_none());
        assert_eq!(c.check_legacy(), Ok(()));
        assert_eq!(ram_limit(&c), crate::assemble::LOWEST_CHIPSET_MMIO);
    }

    #[test]
    fn a_card_needs_the_legacy_pc_devices() {
        let bare = VmConfig {
            legacy_nic: Some(nic()),
            ..VmConfig::default()
        };
        assert!(
            bare.check_legacy()
                .unwrap_err()
                .contains("legacy_nic needs legacy_pc")
        );
        let legacy_irq_only = VmConfig {
            chipset: true,
            legacy_irq: true,
            legacy_nic: Some(nic()),
            ..VmConfig::default()
        };
        assert!(legacy_irq_only.check_legacy().is_err());
        let full = VmConfig {
            legacy_nic: Some(nic()),
            ..legacy_config()
        };
        assert_eq!(full.check_legacy(), Ok(()));
        // The placeholder kernel has no Multiboot header, so the check fails, but not for PCI devices.
        let why = full.check_multiboot().unwrap_err();
        assert!(
            !why.contains("PCI"),
            "the card is not a virtio PCI device: {why}"
        );
    }

    #[test]
    fn a_card_keeps_ram_below_the_register_window() {
        let c = VmConfig {
            legacy_nic: Some(nic()),
            ..legacy_config()
        };
        assert_eq!(ram_limit(&c), crate::pci_host::MEM32_BASE);
    }

    #[test]
    fn the_card_is_built_with_its_link() {
        struct Nobody;
        impl LegacyLink for Nobody {
            fn send(&mut self, _: &[u8]) -> bool {
                true
            }
            fn take(&mut self) -> Option<Vec<u8>> {
                None
            }
        }
        let with = LegacyNic {
            link: Some(LegacyLinkFactory::new(|| Box::new(Nobody))),
            ..nic()
        };
        let mut card = with.build().unwrap();
        card.pump(&mut VecMemory::new(16));
        assert_eq!(card.counters().tx_dropped, 0);
        assert_eq!(format!("{:?}", with.link.unwrap()), "LegacyLinkFactory");
    }
}

// ---- what the guest did to the card, for the report --------------------------------------------------------------------

mod card_counters {
    use super::*;

    fn counters(bus: &mut PortBus) -> LegacyPciCounters {
        bus.legacy_pci().unwrap().counters()
    }

    #[test]
    fn only_accesses_addressed_to_the_cards_slot_count_as_the_cards() {
        let mut bus = bus_with(LegacyNicKind::Ne2000);
        // The host bridge (slot 0) and an empty slot: configuration accesses, none of them the card's.
        cfg_read(&mut bus, 0, 0);
        cfg_read(&mut bus, 7, 0);
        cfg_write(&mut bus, 0, 4, 0);
        let c = counters(&mut bus);
        assert_eq!((c.card_config_reads, c.card_config_writes), (0, 0));
        assert!(c.config_accesses >= 6);
        // The card's: a vendor read, a command write, a BAR size probe and its restore.
        cfg_read(&mut bus, u32::from(CARD_SLOT), 0);
        cfg_write(&mut bus, u32::from(CARD_SLOT), 4, 0x0007);
        cfg_write(&mut bus, u32::from(CARD_SLOT), 0x10, 0xffff_ffff);
        cfg_write(
            &mut bus,
            u32::from(CARD_SLOT),
            0x10,
            u32::from(NE2K_IO_BASE) | 1,
        );
        let c = counters(&mut bus);
        assert_eq!(c.card_config_reads, 1);
        assert_eq!(c.card_config_writes, 3);
        assert_eq!((c.card_bar_writes, c.card_command_writes), (2, 1));
    }

    #[test]
    fn the_report_line_is_the_counters_and_names_the_line_level() {
        let mut bus = bus_with(LegacyNicKind::Ne2000);
        cfg_read(&mut bus, u32::from(CARD_SLOT), 0);
        let line = bus.legacy_pci().unwrap().report_line();
        assert!(
            line.starts_with("legacy nic: command 0x0007, config reads 1 writes 0 (bar 0 command 0) io 0 mmio 0 refused claims 0 tx 0"),
            "{line}"
        );
        assert!(line.ends_with("irq low"), "{line}");
    }
    #[test]
    fn the_card_line_names_the_models_own_counters() {
        let bus = bus_with(LegacyNicKind::Ne2000);
        let line = bus.legacy_pci().unwrap().card_line();
        assert!(
            line.starts_with("legacy nic card: frames held 0, "),
            "{line}"
        );
        assert!(
            line.contains("rx_overflow: 0") && line.contains("stops_with_unread: 0"),
            "{line}"
        );
    }

    #[test]
    fn the_trace_keeps_the_cards_accesses_in_order_with_their_values() {
        let mut bus = bus_with(LegacyNicKind::Ne2000);
        cfg_read(&mut bus, 0, 0); // the bridge: not the card's
        cfg_read(&mut bus, u32::from(CARD_SLOT), 0);
        cfg_write(&mut bus, u32::from(CARD_SLOT), 4, 0x0006);
        let trace = bus.legacy_pci().unwrap().config_trace().to_vec();
        assert_eq!(trace.len(), 2);
        assert_eq!(
            (
                trace[0].write,
                trace[0].register,
                trace[0].size,
                trace[0].value
            ),
            (false, 0, 4, 0x8029_10ec)
        );
        assert_eq!(
            (
                trace[1].write,
                trace[1].register,
                trace[1].size,
                trace[1].value
            ),
            (true, 4, 4, 0x0006)
        );
        let line = bus.legacy_pci().unwrap().trace_line();
        assert_eq!(
            line,
            "legacy nic trace: r00:4=0x802910ec w04:4=0x6 (kept 2, not kept 0)"
        );
    }

    #[test]
    fn the_trace_stops_at_its_cap_and_counts_the_rest() {
        let mut bus = bus_with(LegacyNicKind::Ne2000);
        for _ in 0..(MAX_CONFIG_TRACE + 5) {
            cfg_read(&mut bus, u32::from(CARD_SLOT), 0);
        }
        let card = bus.legacy_pci().unwrap();
        assert_eq!(card.config_trace().len(), MAX_CONFIG_TRACE);
        assert_eq!(card.counters().config_trace_dropped, 5);
        assert!(card.trace_line().ends_with("(kept 64, not kept 5)"));
    }
}
