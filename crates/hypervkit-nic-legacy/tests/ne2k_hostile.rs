//! A hostile guest: every value it writes is checked before any copy.
#![allow(clippy::cast_possible_truncation)]
mod ne2k_common;
use hypervkit_nic_legacy::ne2k::{IO_SIZE, MAX_TX_FRAME};
use ne2k_common::{Driver, frame};

fn started() -> Driver {
    let mut d = Driver::new();
    d.probe();
    d.ei_init(true, 0x04, [0; 8]);
    d
}

fn tx(d: &mut Driver, tpsr: u8, len: u16) {
    d.out(0, 0x22);
    d.out(4, tpsr);
    d.out(5, len as u8);
    d.out(6, (len >> 8) as u8);
    d.out(0, 0x26);
}

#[test]
fn transmit_lengths_and_pages_outside_the_buffer_are_refused() {
    let mut d = started();
    tx(&mut d, 0x40, 0);
    tx(&mut d, 0x40, 13);
    assert_eq!(d.nic.counters().tx_runt, 2);
    tx(&mut d, 0x40, MAX_TX_FRAME as u16 + 1);
    tx(&mut d, 0x40, 0xffff);
    assert_eq!(d.nic.counters().tx_too_long, 2);
    tx(&mut d, 0x00, 60); // below the buffer
    tx(&mut d, 0x3f, 60);
    tx(&mut d, 0xff, 60); // above it
    tx(&mut d, 0x7f, 600); // runs off the end
    tx(&mut d, 0x7b, 1518); // 0x7b00 + 1518 > 0x8000
    assert_eq!(d.nic.counters().tx_out_of_buffer, 5);
    assert!(d.nic.take_tx().is_none());
    assert_eq!(d.inb(7) & 2, 0, "no completion for a refused command");
    // The largest frame that fits is carried.
    tx(&mut d, 0x7a, 1518);
    assert_eq!(d.nic.take_tx().map(|f| f.len()), Some(1518));
}

#[test]
fn remote_dma_outside_the_buffer_is_counted_and_never_panics() {
    let mut d = started();
    for addr in [0x0000u16, 0x0020, 0x3fff, 0x7fff, 0x8000, 0xffff] {
        d.out(0, 0x22);
        d.out(0x0a, 16);
        d.out(0x0b, 0);
        d.out(8, addr as u8);
        d.out(9, (addr >> 8) as u8);
        d.out(0, 0x0a);
        for _ in 0..4 {
            let _ = d.nic.io_read(0x10, 4);
        }
        d.out(0, 0x22);
        d.out(0x0a, 16);
        d.out(0x0b, 0);
        d.out(0, 0x12);
        for _ in 0..4 {
            d.nic.io_write(0x10, 4, 0xdead_beef);
        }
    }
    assert!(d.nic.counters().rdma_oob_bytes > 0);
    assert!(d.nic.counters().rdma_prom_writes > 0);
    assert_eq!(d.nic.take_tx(), None);
}

#[test]
fn data_port_accesses_beyond_the_programmed_count_are_counted_not_served() {
    let mut d = started();
    d.out(0, 0x22);
    d.out(0x0a, 4);
    d.out(0x0b, 0);
    d.out(8, 0);
    d.out(9, 0x41);
    d.out(0, 0x12);
    d.nic.io_write(0x10, 4, 0x0403_0201);
    d.nic.io_write(0x10, 4, 0x0807_0605);
    d.nic.io_write(0x10, 1, 9);
    assert_eq!(d.nic.counters().data_port_idle_writes, 2);
    assert_eq!(
        d.block_input(0x4100, 8)[4..],
        [0; 4],
        "nothing past the count was stored"
    );
    // Idle reads give zero.
    assert_eq!(d.nic.io_read(0x10, 4), 0);
}

#[test]
fn a_zero_remote_count_and_the_send_packet_mode_are_refused() {
    let mut d = started();
    d.out(0, 0x22);
    d.out(0x0a, 0);
    d.out(0x0b, 0);
    d.out(0, 0x0a);
    assert_eq!(d.nic.counters().rdma_zero_count, 1);
    d.out(0, 0x1a);
    assert_eq!(d.nic.counters().rdma_send_packet_refused, 1);
}

#[test]
fn ring_registers_outside_the_buffer_never_reach_memory() {
    let mut d = started();
    d.out(0, 0x22);
    for (reg, v) in [
        (1u32, 0x00u8),
        (1, 0x3f),
        (2, 0x81),
        (2, 0xff),
        (3, 0x00),
        (3, 0xff),
        (1, 0x90),
    ] {
        d.out(reg, v);
        assert!(!d.nic.receive(&frame(ne2k_common::MAC, 800)) || d.nic.ring_is_valid());
        d.out(1, 0x4c);
        d.out(2, 0x80);
        d.out(3, 0x7f);
    }
    d.out(0, 0x62);
    for v in [0x00u8, 0x3f, 0x80, 0xff] {
        d.out(7, v);
        assert!(!d.nic.receive(&frame(ne2k_common::MAC, 800)), "CURR {v:#x}");
    }
    assert!(d.nic.counters().rx_bad_ring >= 4);
}

#[test]
fn unknown_registers_odd_sizes_and_offsets_are_counted() {
    let mut d = started();
    let before = d.nic.counters().clone();
    assert_eq!(d.nic.io_read(IO_SIZE, 1), 0xff);
    assert_eq!(d.nic.io_read(0x1000, 4), 0xffff_ffff);
    d.nic.io_write(IO_SIZE + 5, 2, 7);
    assert_eq!(d.nic.io_read(0, 3), 0);
    d.nic.io_write(0, 8, 0);
    d.out(0, 0xe2); // page 3
    let _ = d.inb(5);
    d.out(5, 1);
    d.out(0, 0xa2); // page 2 writes
    d.out(1, 0x55);
    d.out(0, 0x22);
    let _ = d.inb(0x1c);
    d.out(0x1c, 1);
    let c = d.nic.counters();
    assert_eq!(c.out_of_range_accesses - before.out_of_range_accesses, 3);
    assert_eq!(c.bad_access_sizes, 2);
    assert!(c.page3_accesses >= 2 && c.unknown_writes >= 3 && c.unknown_reads >= 2);
    // A wide access to a register is split into bytes and counted.
    let _ = d.nic.io_read(0x0a, 2);
    assert_eq!(d.nic.counters().wide_register_accesses, 1);
}

#[test]
fn the_pci_function_matches_the_probe_requirements() {
    let nic = Driver::new().nic;
    let mut f = nic.pci_function().expect("builds");
    assert_eq!((f.vendor_id(), f.device_id()), (0x10ec, 0x8029));
    assert_eq!(f.config_read(0x0a, 2), 0x0200, "class 02, subclass 00");
    assert_eq!(f.config_read(0x3d, 1), 1, "pin A");
    // BAR 0: an I/O range of 0x20 bytes.
    f.config_write(0x10, 4, 0xffff_ffff);
    assert_eq!(f.config_read(0x10, 4), 0xffff_ffe1);
    f.config_write(0x10, 4, 0xc000);
    assert_eq!(f.config_read(0x10, 4), 0xc001);
    // The interrupt line is the guest's to write.
    f.config_write(0x3c, 1, 11);
    assert_eq!(f.config_read(0x3c, 1), 11);
}
