//! The probe of `docs/targets/legacy.md` 16.28 steps 1 to 6, replayed against the model.
#![allow(clippy::cast_possible_truncation)]
mod ne2k_common;
use ne2k_common::{Driver, MAC};

#[test]
fn the_probe_sequence_finds_the_card_and_the_mac() {
    let mut d = Driver::new();
    assert_eq!(
        d.inb(0),
        0x21,
        "power-on command register is stop plus abort"
    );
    let prom = d.probe();
    assert_eq!(prom.len(), 32);
    assert_eq!(&prom[..6], &MAC);
    // The 32 bytes repeat (unconfirmed (from memory) as a layout, but stable).
    assert_eq!(prom[..16], prom[16..]);
    assert_eq!(
        d.nic.counters().resets,
        2,
        "one read and one write of port 0x1f"
    );
    // The remote read of 32 bytes completed: RDC is set.
    assert_ne!(d.inb(7) & 0x40, 0);
}

#[test]
fn the_counter_clear_test_needs_page_1_to_keep_a_value_and_page_0_to_clear_it() {
    let mut d = Driver::new();
    d.out(0, 0x61);
    d.out(0x0d, 0xff);
    assert_eq!(d.inb(0x0d), 0xff, "page 1 register keeps the value (MAR5)");
    d.out(0, 0x20);
    assert_eq!(d.inb(0x0d), 0, "page 0 offset 0x0d is the tally counter");
    assert_eq!(d.inb(0x0d), 0);
}

#[test]
fn reset_sets_bit_7_and_a_write_of_ff_acknowledges_it() {
    let mut d = Driver::new();
    d.out(0, 0x22);
    assert_eq!(d.inb(7), 0);
    let _ = d.inb(0x1f);
    assert_eq!(d.inb(7), 0x80);
    assert_eq!(d.inb(0), 0x21, "reset leaves the card stopped");
    d.out(7, 0xff);
    assert_eq!(d.inb(7), 0);
}

#[test]
fn the_init_table_leaves_the_registers_the_driver_wrote() {
    let mut d = Driver::new();
    d.probe();
    d.ei_init(true, 0x04, [0; 8]);
    let r = d.nic.ring_registers();
    assert_eq!(
        (r.pstart, r.pstop, r.bnry, r.curr),
        (0x4c, 0x80, 0x7f, 0x4c)
    );
    assert!(d.nic.ring_is_valid());
    // Page 1 holds the station address and CURR; page 2 reads back RCR, TCR, DCR and IMR.
    d.out(0, 0x62);
    for (i, b) in MAC.iter().enumerate() {
        assert_eq!(d.inb(1 + i as u32), *b);
    }
    assert_eq!(d.inb(7), 0x4c);
    d.out(0, 0xa2);
    assert_eq!(d.inb(0x0c), 0x04);
    assert_eq!(d.inb(0x0d), 0x00);
    assert_eq!(d.inb(0x0e), 0x49);
    assert_eq!(d.inb(0x0f), 0x3f);
    assert_eq!((d.inb(1), d.inb(2)), (0x4c, 0x80));
}

#[test]
fn the_byte_wise_prom_read_gives_the_same_bytes() {
    let mut d = Driver::new();
    d.out(0, 0x21);
    d.out(0x0a, 0x20);
    d.out(0x0b, 0);
    d.out(8, 0);
    d.out(9, 0);
    d.out(0, 0x0a);
    let prom: Vec<u8> = (0..32).map(|_| d.inb(0x10)).collect();
    assert_eq!(&prom[..6], &MAC);
}

#[test]
fn a_blank_bus_value_is_not_returned_by_the_command_register() {
    let mut d = Driver::new();
    assert_ne!(d.inb(0), 0xff);
}
