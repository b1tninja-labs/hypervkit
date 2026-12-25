//! Behaviour taken from Intel's 8254x Software Developer's Manual (the sections are named on each test).

mod e1000_common;

use e1000_common::{MAC, RING_DESCS, RX_BUF, RX_RING, Rig, TX_BUF, TX_RING, frame_to};
use hypervkit_nic_legacy::e1000 as e;

/// RCTL.BSIZE 11b without BSEX: 256-byte buffers.
const BSIZE_256: u32 = 3 << 16;

/// Receive descriptor `i` as (length, status).
fn rx_desc(r: &Rig, i: u32) -> (u16, u8) {
    let d = r.get_bytes(RX_RING + u64::from(i) * 16, 16);
    (u16::from_le_bytes([d[8], d[9]]), d[12])
}

fn rx_rig(rctl_extra: u32, posted: u32) -> Rig {
    let mut r = Rig::new();
    r.reset();
    r.setup_rx(RX_RING, RING_DESCS, rctl_extra);
    r.post_rx(posted);
    r
}

fn receive(r: &mut Rig, f: &[u8]) -> bool {
    r.dev.receive(&mut r.mem, f)
}

/// 3.2.3: a packet may span several descriptors; only the last has EOP, and each length is what went into its buffer.
#[test]
fn a_frame_larger_than_a_buffer_spans_descriptors() {
    let mut r = rx_rig(BSIZE_256 | e::RCTL_SECRC, 7);
    let f = frame_to(MAC, 600);
    assert!(receive(&mut r, &f));
    assert_eq!(rx_desc(&r, 0), (256, e::STAT_DD));
    assert_eq!(rx_desc(&r, 1), (256, e::STAT_DD));
    assert_eq!(rx_desc(&r, 2), (88, e::STAT_DD | e::STAT_EOP));
    assert_eq!(rx_desc(&r, 3).1, 0);
    let mut got = r.get_bytes(RX_BUF, 256);
    got.extend(r.get_bytes(RX_BUF + 0x800, 256));
    got.extend(r.get_bytes(RX_BUF + 0x1000, 88));
    assert_eq!(got, f);
    assert_eq!(r.rd(e::RDH), 3);
    assert_eq!(r.dev.counters().rx_frames, 1);
}

/// 3.2.6: hardware stores nothing past the tail; 13.4.17: RXO when there are no buffers.
#[test]
fn a_frame_needing_more_descriptors_than_posted_is_dropped_with_rxo() {
    let mut r = rx_rig(BSIZE_256, 2);
    assert!(!receive(&mut r, &frame_to(MAC, 600)));
    assert_eq!(r.rd(e::RDH), 0);
    assert_eq!(rx_desc(&r, 0).1, 0);
    assert_eq!(r.dev.counters().rx_buffer_too_small, 1);
    assert_ne!(r.rd(e::ICR) & e::INT_RXO, 0);
}

/// 3.2.5, null descriptor padding: a null buffer address gets DD and no data.
#[test]
fn a_null_receive_descriptor_is_written_back_and_skipped() {
    let mut r = rx_rig(0, 3);
    r.put_bytes(RX_RING, &[0; 8]);
    r.put_bytes(0, &[0xee; 64]);
    assert!(receive(&mut r, &frame_to(MAC, 64)));
    assert_eq!(
        r.get_bytes(0, 64),
        vec![0xee; 64],
        "guest address 0 untouched"
    );
    assert_eq!(rx_desc(&r, 0), (0, e::STAT_DD));
    assert_eq!(rx_desc(&r, 1), (68, e::STAT_DD | e::STAT_EOP));
    assert_eq!(r.rd(e::RDH), 2);
}

/// 3.3.3: descriptors with a null address transfer no data but are reported when RS is set.
#[test]
fn a_null_transmit_descriptor_transfers_no_data() {
    let mut r = Rig::new();
    r.driver_up();
    r.put_bytes(0, &[0xee; 64]);
    r.put_bytes(TX_BUF, &[7; 70]);
    r.put_tx_desc(0, 0, 64, e::CMD_RS);
    r.put_tx_desc(1, TX_BUF, 70, e::CMD_EOP | e::CMD_RS);
    r.wr(e::TDT, 2);
    assert_eq!(r.dev.take_tx(), Some(vec![7; 70]));
    assert_eq!(r.tx_status(0), e::STAT_DD);
    assert_eq!(r.tx_status(1), e::STAT_DD);
    assert_eq!(r.get_bytes(TX_RING, 8), vec![0; 8]);
}

/// 13.2: a write of less than a dword is ignored.
#[test]
fn partial_register_writes_are_ignored() {
    let mut r = Rig::new();
    r.wr(e::IMS, 0x85);
    r.dev.mmio_write(&mut r.mem, u64::from(e::IMC), 1, 0x01);
    assert_eq!(r.rd(e::IMS), 0x85);
    r.wr(e::ICS, 0x81);
    r.dev.mmio_write(&mut r.mem, u64::from(e::ICR), 1, 0);
    assert_eq!(r.rd(e::ICR), 0x81);
    r.wr(e::TIPG, 0x0060_2008);
    r.dev
        .mmio_write(&mut r.mem, u64::from(e::TIPG) + 1, 1, 0xab);
    r.dev.io_write(&mut r.mem, 0, 4, e::TIPG);
    r.dev.io_write(&mut r.mem, 4, 2, 0xffff);
    assert_eq!(r.rd(e::TIPG), 0x0060_2008);
    assert_eq!(r.dev.counters().partial_writes, 4);
}

/// 13.2: a partial read reads all 32 bits, so it clears ICR.
#[test]
fn a_partial_read_of_icr_clears_it() {
    for size in [1, 2] {
        let mut r = Rig::new();
        r.wr(e::ICS, 0x81);
        assert_eq!(r.dev.mmio_read(u64::from(e::ICR), size), 0x81);
        assert_eq!(r.rd(e::ICR), 0, "size {size}");
        r.wr(e::ICS, 0x81);
        r.dev.io_write(&mut r.mem, 0, 4, e::ICR);
        assert_eq!(r.dev.io_read(4, size), 0x81);
        assert_eq!(r.rd(e::ICR), 0, "I/O window, size {size}");
    }
}

/// 13.4.25, 13.4.27 and 3.4: the low 4 bits of a ring base and the low 7 bits of a ring length are ignored.
#[test]
fn ring_base_and_length_ignore_their_low_bits() {
    let mut r = Rig::new();
    for (bal, len) in [(e::RDBAL, e::RDLEN), (e::TDBAL, e::TDLEN)] {
        r.wr(bal, 0x200f);
        r.wr(len, 128 + 0x7f);
        assert_eq!(r.rd(bal), 0x2000);
        assert_eq!(r.rd(len), 128);
    }
}

/// 13.4.22, RCTL.LPE: packets longer than 16384 bytes (CRC included) are discarded.
#[test]
fn the_long_packet_limit_includes_the_crc() {
    // BSEX with BSIZE 01b: 16384-byte buffers
    let mut r = rx_rig(e::RCTL_LPE | e::RCTL_BSEX | (1 << 16), 3);
    assert!(!receive(&mut r, &frame_to(MAC, 16381)));
    assert_eq!(r.dev.counters().rx_oversize_drops, 1);
    assert!(receive(&mut r, &frame_to(MAC, 16380)));
    assert_eq!(rx_desc(&r, 0).0, 16384);
}

/// 13.4.22, RCTL.MO: offset 11b indexes the table with destination address bits [43:32].
#[test]
fn multicast_offset_3_uses_address_bits_43_to_32() {
    let mut r = rx_rig(3 << e::RCTL_MO_SHIFT, 3);
    // bytes 4 and 5 are 9a bc (the manual's example address, made multicast): 0xbc9a & 0xfff
    let hash = 0xc9a;
    r.wr(e::MTA + 4 * (hash >> 5), 1 << (hash & 31));
    assert!(receive(
        &mut r,
        &frame_to([0x01, 0x34, 0x56, 0x78, 0x9a, 0xbc], 64)
    ));
}

/// 13.4.22, RCTL.BAM: with it clear a broadcast is still taken when another filter matches it.
#[test]
fn a_broadcast_without_bam_passes_through_the_other_filters() {
    let mut r = rx_rig(0, 3);
    r.wr(e::RCTL, e::RCTL_EN);
    assert!(!receive(&mut r, &frame_to([0xff; 6], 64)));
    r.wr(e::RCTL, e::RCTL_EN | e::RCTL_MPE);
    assert!(receive(&mut r, &frame_to([0xff; 6], 64)));
}

/// 13.4.7: MDIC bit 29 asks for an interrupt at the end of the MDI cycle (ICR bit 9, 13.4.17).
#[test]
fn an_mdic_cycle_with_interrupt_enable_sets_mdac() {
    let mut r = Rig::new();
    r.wr(e::MDIC, 1 << 16 | 0x0820_0000);
    assert_eq!(r.rd(e::ICR), 0);
    r.wr(e::MDIC, 1 << 16 | 0x2820_0000);
    assert_ne!(r.rd(e::MDIC) & 0x2000_0000, 0);
    assert_eq!(r.rd(e::ICR), 1 << 9);
}
