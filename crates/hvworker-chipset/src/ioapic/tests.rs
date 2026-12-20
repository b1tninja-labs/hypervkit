use super::*;

fn program(io: &mut IoApic, pin: u8, lo: u32, hi: u32) -> Option<Delivery> {
    io.mmio_write(IOREGSEL, 4, 0x11 + 2 * u32::from(pin));
    io.mmio_write(IOWIN, 4, hi);
    io.mmio_write(IOREGSEL, 4, 0x10 + 2 * u32::from(pin));
    io.mmio_write(IOWIN, 4, lo)
}

fn read_reg(io: &mut IoApic, reg: u32) -> u32 {
    io.mmio_write(IOREGSEL, 4, reg);
    io.mmio_read(IOWIN, 4)
}

#[test]
fn reset_state_is_all_masked() {
    let mut io = IoApic::new();
    assert_eq!(read_reg(&mut io, 0), 0);
    assert_eq!(read_reg(&mut io, 1), 0x0017_0020);
    assert_eq!(read_reg(&mut io, 2), 0);
    for pin in 0..PINS as u32 {
        assert_eq!(read_reg(&mut io, 0x10 + 2 * pin), 0x1_0000);
        assert_eq!(read_reg(&mut io, 0x11 + 2 * pin), 0);
    }
    assert_eq!(io.assert_irq(3), None, "masked entries deliver nothing");
}

#[test]
fn id_register_keeps_four_bits_and_arb_follows_it() {
    let mut io = IoApic::new();
    io.mmio_write(IOREGSEL, 4, 0);
    io.mmio_write(IOWIN, 4, 0xffff_ffff);
    assert_eq!(read_reg(&mut io, 0), 0x0f00_0000);
    assert_eq!(read_reg(&mut io, 2), 0x0f00_0000);
    io.mmio_write(IOREGSEL, 4, 2);
    io.mmio_write(IOWIN, 4, 0);
    assert_eq!(read_reg(&mut io, 2), 0x0f00_0000, "ARB is read-only");
    io.mmio_write(IOREGSEL, 4, 1);
    io.mmio_write(IOWIN, 4, 0);
    assert_eq!(read_reg(&mut io, 1), 0x0017_0020, "VER is read-only");
}

#[test]
fn read_only_entry_bits_cannot_be_written() {
    let mut io = IoApic::new();
    program(&mut io, 5, 0xffff_ffff, 0xffff_ffff);
    let lo = read_reg(&mut io, 0x10 + 10);
    assert_eq!(lo & (1 << 12), 0, "delivery status");
    assert_eq!(lo & (1 << 14), 0, "remote IRR");
    assert_eq!(lo & 0xfffe_0000, 0, "reserved");
    assert_eq!(lo & 0xafff, 0xafff);
    assert_eq!(
        read_reg(&mut io, 0x11 + 10),
        0xff00_0000,
        "only the destination is stored"
    );
}

#[test]
fn edge_entry_delivers_once_per_rising_edge() {
    let mut io = IoApic::new();
    program(&mut io, 1, 0x41, 0x0300_0000);
    let d = io.assert_irq(1).expect("delivered");
    assert_eq!(
        d,
        Delivery {
            pin: 1,
            vector: 0x41,
            dest: 3,
            dest_mode: DestMode::Physical,
            delivery_mode: DeliveryMode::Fixed,
            trigger: Trigger::Edge
        }
    );
    assert_eq!(io.assert_irq(1), None, "line already high");
    io.deassert_irq(1);
    assert!(io.assert_irq(1).is_some(), "a new rising edge");
    assert_eq!(io.eoi(0x41), None, "edge entries ignore EOI");
    assert!(!io.remote_irr(1));
}

#[test]
fn a_masked_edge_is_held_until_unmask() {
    let mut io = IoApic::new();
    program(&mut io, 2, 0x10041, 0);
    assert_eq!(io.assert_irq(2), None);
    io.deassert_irq(2);
    let released = program(&mut io, 2, 0x41, 0).expect("released on unmask");
    assert_eq!(released.vector, 0x41);
    assert_eq!(io.poll(), None, "delivered exactly once");
}

#[test]
fn level_entry_sets_remote_irr_and_redelivers_after_eoi_while_high() {
    let mut io = IoApic::new();
    program(&mut io, 9, 0xa850, 0x0100_0000); // level, active low, logical, vector 0x50
    let d = io.assert_irq(9).expect("delivered");
    assert_eq!(d.trigger, Trigger::Level);
    assert_eq!(d.dest_mode, DestMode::Logical);
    assert!(io.remote_irr(9));
    assert_eq!(read_reg(&mut io, 0x10 + 18) & (1 << 14), 1 << 14);
    assert_eq!(io.assert_irq(9), None);
    assert_eq!(
        io.eoi(0x50).map(|d| d.pin),
        Some(9),
        "still asserted: delivered again"
    );
    assert!(io.remote_irr(9));
    io.deassert_irq(9);
    assert_eq!(io.eoi(0x50), None);
    assert!(!io.remote_irr(9));
    assert_eq!(io.poll(), None);
}

#[test]
fn eoi_for_another_vector_changes_nothing() {
    let mut io = IoApic::new();
    program(&mut io, 4, 0x8050, 0);
    io.assert_irq(4);
    assert_eq!(io.eoi(0x51), None);
    assert!(io.remote_irr(4));
}

#[test]
fn eoi_register_acts_like_the_method() {
    let mut io = IoApic::new();
    program(&mut io, 4, 0x8050, 0);
    io.assert_irq(4);
    assert_eq!(io.mmio_write(EOI_REG, 4, 0x50).map(|d| d.pin), Some(4));
    io.deassert_irq(4);
    assert_eq!(io.mmio_write(EOI_REG, 4, 0x50), None);
    assert!(!io.remote_irr(4));
}

#[test]
fn same_vector_on_two_pins_drains_through_poll() {
    let mut io = IoApic::new();
    program(&mut io, 3, 0x8060, 0);
    program(&mut io, 7, 0x8060, 0);
    io.assert_irq(3);
    io.assert_irq(7);
    assert_eq!(io.eoi(0x60).map(|d| d.pin), Some(3));
    assert_eq!(io.poll().map(|d| d.pin), Some(7));
    assert_eq!(io.poll(), None);
}

#[test]
fn switching_a_level_entry_to_edge_clears_remote_irr() {
    let mut io = IoApic::new();
    program(&mut io, 6, 0x8070, 0);
    io.assert_irq(6);
    assert!(io.remote_irr(6));
    program(&mut io, 6, 0x10070, 0); // edge, masked
    assert!(!io.remote_irr(6));
}

#[test]
fn making_an_entry_level_while_the_line_is_high_delivers() {
    let mut io = IoApic::new();
    program(&mut io, 8, 0x10070, 0);
    io.assert_irq(8);
    let d = program(&mut io, 8, 0x8070, 0).expect("level + unmasked + high");
    assert_eq!(d.trigger, Trigger::Level);
}

#[test]
fn a_level_line_high_before_a_switch_to_edge_is_not_a_phantom_edge() {
    let mut io = IoApic::new();
    program(&mut io, 5, 0x1_8070, 0); // level, masked
    assert_eq!(io.assert_irq(5), None);
    assert_eq!(
        program(&mut io, 5, 0x70, 0),
        None,
        "edge, unmasked, no edge seen"
    );
    assert_eq!(io.poll(), None);
    io.deassert_irq(5);
    assert!(
        io.assert_irq(5).is_some(),
        "a real rising edge still delivers"
    );
}

#[test]
fn delivery_modes_decode() {
    let cases = [
        (0u32, DeliveryMode::Fixed),
        (1, DeliveryMode::LowestPriority),
        (2, DeliveryMode::Smi),
        (3, DeliveryMode::Reserved(3)),
        (4, DeliveryMode::Nmi),
        (5, DeliveryMode::Init),
        (6, DeliveryMode::Reserved(6)),
        (7, DeliveryMode::ExtInt),
    ];
    for (bits, want) in cases {
        let mut io = IoApic::new();
        program(&mut io, 0, (bits << 8) | 0x20, 0);
        assert_eq!(io.assert_irq(0).expect("delivered").delivery_mode, want);
    }
}

#[test]
fn index_register_and_window_edges() {
    let mut io = IoApic::new();
    io.mmio_write(IOREGSEL, 4, 0x1234_56ab);
    assert_eq!(io.mmio_read(IOREGSEL, 4), 0xab);
    assert_eq!(io.mmio_read(IOREGSEL, 1), 0xab);
    assert_eq!(io.mmio_read(IOREGSEL + 1, 1), 0);
    assert_eq!(
        io.mmio_read(IOREGSEL + 3, 2),
        u32::MAX,
        "straddles the register"
    );
    // Unimplemented indirect registers read zero and ignore writes.
    for reg in [3u32, 0x0f, 0x40, 0xff] {
        io.mmio_write(IOREGSEL, 4, reg);
        assert_eq!(io.mmio_write(IOWIN, 4, 0xffff_ffff), None);
        assert_eq!(io.mmio_read(IOWIN, 4), 0);
    }
    // IOWIN only answers 32-bit accesses; others are dropped.
    io.mmio_write(IOREGSEL, 4, 0x10);
    assert_eq!(io.mmio_read(IOWIN, 2), u32::MAX);
    io.mmio_write(IOWIN, 2, 0);
    io.mmio_write(IOWIN, 1, 0);
    assert_eq!(io.mmio_read(IOWIN, 4), 0x1_0000);
    assert_eq!(io.mmio_read(0x20, 4), u32::MAX);
    assert_eq!(io.mmio_read(u64::MAX, 4), u32::MAX);
    assert_eq!(io.mmio_read(0, 0), u32::MAX);
    assert_eq!(io.mmio_read(0, 8), u32::MAX);
    assert_eq!(io.mmio_write(u64::MAX, 4, 1), None);
}

#[test]
fn pins_out_of_range_are_ignored() {
    let mut io = IoApic::new();
    assert_eq!(io.assert_irq(24), None);
    assert_eq!(io.assert_irq(255), None);
    io.deassert_irq(255);
    assert_eq!(io.entry(24), None);
    assert!(!io.line_level(40));
}

#[test]
fn claims_handles_overflow() {
    assert!(IoApic::claims(MMIO_BASE, MMIO_BASE));
    assert!(IoApic::claims(MMIO_BASE, MMIO_BASE + MMIO_SIZE - 1));
    assert!(!IoApic::claims(MMIO_BASE, MMIO_BASE + MMIO_SIZE));
    assert!(!IoApic::claims(MMIO_BASE, MMIO_BASE - 1));
    assert!(!IoApic::claims(u64::MAX, 0));
}
