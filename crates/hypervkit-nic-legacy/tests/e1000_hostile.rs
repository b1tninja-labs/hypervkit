//! A hostile guest: every value it can write is checked, every refusal is counted, nothing panics or loops.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::decimal_bitwise_operands,
    clippy::identity_op
)]

mod e1000_common;

use e1000_common::*;
use hypervkit_mem::{GuestMemory, VecMemory};
use hypervkit_nic_legacy::e1000::{self as e, E1000};

const EOP_RS: u8 = e::CMD_EOP | e::CMD_RS;

fn tx_rig() -> Rig {
    let mut r = Rig::new();
    r.driver_up();
    r.rd(e::ICR);
    r
}

// ---- transmit ring registers ----

#[test]
fn tx_ring_length_zero_is_refused() {
    let mut r = tx_rig();
    r.put_tx_desc(0, TX_BUF, 64, EOP_RS);
    r.wr(e::TDLEN, 0);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_bad_ring, 1);
}

#[test]
fn tx_ring_length_not_a_multiple_of_128_is_refused() {
    let mut r = tx_rig();
    r.put_tx_desc(0, TX_BUF, 64, EOP_RS);
    // the low seven bits of the length are ignored: 64 reads back as zero
    r.wr(e::TDLEN, 16 * 4);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_bad_ring, 1);
}

#[test]
fn tx_ring_over_the_cap_is_refused() {
    let mut r = tx_rig();
    r.wr(e::TDLEN, e::MAX_RING_BYTES + 128);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.counters().tx_bad_ring, 1);
    // the cap itself is accepted
    r.wr(e::TDLEN, e::MAX_RING_BYTES);
    r.wr(e::TDT, 0);
    r.wr(e::TDH, 0);
    r.put_bytes(TX_BUF, &[1; 64]);
    r.put_tx_desc(0, TX_BUF, 64, EOP_RS);
    r.wr(e::TDT, 1);
    assert!(r.dev.take_tx().is_some());
}

#[test]
fn tx_ring_base_that_wraps_is_refused() {
    let mut r = tx_rig();
    r.wr(e::TDBAH, 0xffff_ffff);
    r.wr(e::TDBAL, 0xffff_ffc0);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_bad_ring, 1);
    assert_eq!(
        r.dev.counters().memory_faults,
        0,
        "refused before any access"
    );
}

#[test]
fn tx_head_or_tail_beyond_the_ring_is_refused() {
    let mut r = tx_rig();
    r.wr(e::TDT, RING_DESCS + 3);
    assert_eq!(r.dev.counters().tx_bad_index, 1);
    r.wr(e::TDT, 0);
    r.wr(e::TDH, RING_DESCS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.counters().tx_bad_index, 2);
    assert_eq!(r.dev.take_tx(), None);
}

#[test]
fn tx_ring_in_unbacked_memory_is_a_counted_fault() {
    let mut r = tx_rig();
    r.wr(e::TDBAH, 0);
    r.wr(e::TDBAL, (MEM_SIZE as u32) + 0x1000);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.counters().memory_faults, 1);
    assert_eq!(r.dev.take_tx(), None);
}

// ---- transmit descriptors ----

#[test]
fn tx_buffer_address_that_wraps_drops_the_frame() {
    let mut r = tx_rig();
    r.put_tx_desc(0, u64::MAX - 10, 100, EOP_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_bad_descriptor, 1);
    assert_eq!(r.dev.counters().tx_frames_dropped, 1);
    // the ring moved on and the next frame is fine
    r.put_bytes(TX_BUF, &[3; 64]);
    r.put_tx_desc(1, TX_BUF, 64, EOP_RS);
    r.wr(e::TDT, 2);
    assert_eq!(r.dev.take_tx(), Some(vec![3; 64]));
}

#[test]
fn tx_buffer_not_backed_by_memory_drops_the_frame() {
    let mut r = tx_rig();
    r.put_tx_desc(0, (MEM_SIZE as u64) - 8, 100, EOP_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().memory_faults, 1);
    assert_eq!(r.dev.counters().tx_frames_dropped, 1);
}

#[test]
fn tx_chain_over_the_frame_cap_is_dropped() {
    let mut r = tx_rig();
    // 5 descriptors of 4096 bytes: the fifth passes 16 KiB
    for i in 0..5u32 {
        r.put_tx_desc(i, TX_BUF, 4096, if i == 4 { EOP_RS } else { 0 });
    }
    r.wr(e::TDT, 5);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_oversize, 1);
    assert_eq!(r.dev.counters().tx_frames_dropped, 1);
    // exactly 16 KiB is accepted
    for i in 5..9u32 {
        r.put_tx_desc(i % 8, TX_BUF, 4096, if i == 8 { EOP_RS } else { 0 });
    }
    r.wr(e::TDT, 1);
    let f = r.dev.take_tx().unwrap();
    assert_eq!(f.len(), e::MAX_TX_FRAME);
}

#[test]
fn tx_extended_descriptor_with_a_huge_length_is_dropped() {
    let mut r = tx_rig();
    let d = TX_RING as usize;
    r.mem.as_mut_slice()[d..d + 8].copy_from_slice(&TX_BUF.to_le_bytes());
    let dw2 = 0xf_ffffu32 | 1 << 20 | u32::from(e::CMD_DEXT | EOP_RS) << 24;
    r.mem.as_mut_slice()[d + 8..d + 12].copy_from_slice(&dw2.to_le_bytes());
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_oversize, 1);
}

#[test]
fn tx_unknown_extended_type_is_counted() {
    let mut r = tx_rig();
    let d = TX_RING as usize;
    let dw2 = 5u32 << 20 | u32::from(e::CMD_DEXT | EOP_RS) << 24;
    r.mem.as_mut_slice()[d + 8..d + 12].copy_from_slice(&dw2.to_le_bytes());
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.counters().tx_bad_descriptor, 1);
    assert_eq!(r.dev.take_tx(), None);
}

#[test]
fn tx_chain_that_never_reaches_eop_is_bounded() {
    let mut r = tx_rig();
    // a 128-entry ring (2 KiB) of tiny descriptors without EOP
    r.wr(e::TDT, 0);
    r.wr(e::TDH, 0);
    r.wr(e::TDLEN, 128 * 16);
    for i in 0..100u32 {
        r.put_tx_desc(i, TX_BUF, 1, 0);
    }
    r.wr(e::TDT, 100);
    assert_eq!(r.dev.take_tx(), None);
    // the first kick stopped at the per-kick cap; keep polling until the ring is drained
    for _ in 0..4 {
        r.dev.poll_tx(&mut r.mem);
    }
    assert_eq!(r.rd(e::TDH), 100);
    assert!(r.dev.counters().tx_chain_too_long >= 1);
    // an EOP now closes the poisoned chain as a drop, then the next frame is clean
    r.put_tx_desc(100, TX_BUF, 1, EOP_RS);
    r.put_bytes(TX_BUF, &[8; 64]);
    r.put_tx_desc(101, TX_BUF, 64, EOP_RS);
    r.wr(e::TDT, 102);
    assert_eq!(r.dev.counters().tx_frames_dropped, 1);
    assert_eq!(r.dev.take_tx(), Some(vec![8; 64]));
}

#[test]
fn tx_kick_is_bounded_and_poll_continues() {
    let mut r = tx_rig();
    r.wr(e::TDLEN, 256 * 16);
    r.put_bytes(TX_BUF, &[1; 64]);
    for i in 0..200u32 {
        r.put_tx_desc(i, TX_BUF, 64, EOP_RS);
    }
    r.wr(e::TDT, 200);
    assert_eq!(
        r.dev.counters().tx_descriptors,
        e::MAX_TX_DESCRIPTORS_PER_KICK as u64
    );
    assert_eq!(r.dev.counters().tx_kick_limited, 1);
    assert_eq!(r.rd(e::TDH), e::MAX_TX_DESCRIPTORS_PER_KICK as u32);
    for _ in 0..3 {
        r.dev.poll_tx(&mut r.mem);
    }
    assert_eq!(r.rd(e::TDH), 200);
    assert_eq!(r.dev.counters().tx_frames, 200);
}

#[test]
fn tx_queue_applies_backpressure() {
    let mut r = tx_rig();
    r.wr(e::TDLEN, 1024 * 16);
    r.put_bytes(TX_BUF, &[1; 64]);
    for i in 0..400u32 {
        r.put_tx_desc(i, TX_BUF, 64, EOP_RS);
    }
    r.wr(e::TDT, 400);
    for _ in 0..8 {
        r.dev.poll_tx(&mut r.mem);
    }
    assert_eq!(r.dev.tx_pending(), e::MAX_TX_QUEUE);
    assert!(r.dev.counters().tx_backpressure >= 1);
    assert!(r.rd(e::TDH) < 400, "the ring stopped, nothing was lost");
    let mut got = 0;
    while r.dev.take_tx().is_some() {
        got += 1;
    }
    assert_eq!(got, e::MAX_TX_QUEUE);
    for _ in 0..8 {
        r.dev.poll_tx(&mut r.mem);
    }
    assert_eq!(r.dev.counters().tx_frames, 400);
}

#[test]
fn tx_empty_frame_is_not_sent() {
    let mut r = tx_rig();
    r.put_tx_desc(0, TX_BUF, 0, EOP_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_empty_frames, 1);
}

// ---- receive ----

fn rx_rig() -> Rig {
    let mut r = Rig::new();
    r.driver_up();
    r
}

#[test]
fn rx_bad_rings_are_refused() {
    let mut r = rx_rig();
    let f = frame_to(MAC, 64);
    r.wr(e::RDLEN, 0);
    assert!(!r.dev.receive(&mut r.mem, &f));
    r.wr(e::RDLEN, 16 * 4);
    assert!(!r.dev.receive(&mut r.mem, &f));
    r.wr(e::RDLEN, RING_DESCS * 16);
    r.wr(e::RDBAH, 0xffff_ffff);
    r.wr(e::RDBAL, 0xffff_ffc0);
    assert!(!r.dev.receive(&mut r.mem, &f));
    r.wr(e::RDBAH, 0);
    r.wr(e::RDBAL, RX_RING as u32);
    r.wr(e::RDH, RING_DESCS + 1);
    assert!(!r.dev.receive(&mut r.mem, &f));
    assert_eq!(r.dev.counters().rx_bad_ring, 4);
    assert!(!r.dev.rx_ready());
}

#[test]
fn rx_buffer_address_that_wraps_is_refused() {
    let mut r = rx_rig();
    r.mem.as_mut_slice()[RX_RING as usize..RX_RING as usize + 8]
        .copy_from_slice(&(u64::MAX - 20).to_le_bytes());
    assert!(!r.dev.receive(&mut r.mem, &frame_to(MAC, 64)));
    assert_eq!(r.dev.counters().rx_bad_descriptor, 1);
    assert_eq!(r.rd(e::RDH), 0, "the descriptor stays posted");
}

#[test]
fn rx_buffer_not_backed_is_a_fault() {
    let mut r = rx_rig();
    r.mem.as_mut_slice()[RX_RING as usize..RX_RING as usize + 8]
        .copy_from_slice(&((MEM_SIZE as u64) - 16).to_le_bytes());
    assert!(!r.dev.receive(&mut r.mem, &frame_to(MAC, 64)));
    assert_eq!(r.dev.counters().memory_faults, 1);
    assert_eq!(r.rd(e::RDH), 0);
}

#[test]
fn rx_ring_not_backed_is_a_fault() {
    let mut r = rx_rig();
    r.wr(e::RDBAL, (MEM_SIZE as u32) + 0x100);
    assert!(!r.dev.receive(&mut r.mem, &frame_to(MAC, 64)));
    assert_eq!(r.dev.counters().memory_faults, 1);
}

#[test]
fn rx_runts_oversize_and_disabled_are_counted() {
    let mut r = rx_rig();
    assert!(!r.dev.receive(&mut r.mem, &[0xff; 13]));
    assert_eq!(r.dev.counters().rx_runts, 1);
    assert!(
        !r.dev
            .receive(&mut r.mem, &frame_to(MAC, e::MAX_RX_FRAME_NO_LPE + 1))
    );
    assert_eq!(r.dev.counters().rx_oversize_drops, 1);
    let rc = r.rd(e::RCTL);
    r.wr(e::RCTL, rc & !e::RCTL_EN);
    assert!(!r.dev.receive(&mut r.mem, &frame_to(MAC, 64)));
    assert_eq!(r.dev.counters().rx_disabled_drops, 1);
    // with LPE the cap rises, and a frame over one 2048-byte buffer takes two
    r.wr(e::RCTL, rc | e::RCTL_LPE);
    assert!(r.dev.receive(&mut r.mem, &frame_to(MAC, 2040)));
    assert!(r.dev.receive(&mut r.mem, &frame_to(MAC, 2045)));
    assert_eq!(r.rd(e::RDH), 3);
    assert!(
        !r.dev
            .receive(&mut r.mem, &frame_to(MAC, e::MAX_RX_FRAME + 1))
    );
    assert_eq!(r.dev.counters().rx_oversize_drops, 2);
}

// ---- registers ----

#[test]
fn bad_register_accesses_are_counted() {
    let mut r = Rig::new();
    assert_eq!(r.dev.mmio_read(0x3, 4), 0);
    assert_eq!(
        r.dev.mmio_read(0x1, 2),
        0,
        "a 16-bit read at an odd lane crosses nothing but is odd"
    );
    assert_eq!(r.dev.mmio_read(0x0, 8), 0);
    assert_eq!(r.dev.mmio_read(0x3, 2), 0);
    r.dev.mmio_write(&mut r.mem, 0x3, 2, 1);
    r.dev.mmio_write(&mut r.mem, 0x0, 3, 1);
    assert!(r.dev.counters().bad_access >= 4);
    assert_eq!(r.dev.mmio_read(0x2_0000, 4), 0);
    assert_eq!(r.dev.mmio_read(u64::MAX, 4), 0);
    r.dev.mmio_write(&mut r.mem, 0x2_0000, 4, 1);
    r.dev.mmio_write(&mut r.mem, u64::MAX, 4, 1);
    assert_eq!(r.dev.counters().unknown_writes, 2);
    assert_eq!(r.dev.mmio_read(0x6000, 4), 0);
    r.wr(0x7000, 5);
    assert_eq!(r.dev.counters().unknown_writes, 3);
    assert!(r.dev.counters().unknown_reads >= 3);
}

#[test]
fn readonly_registers_ignore_writes() {
    let mut r = Rig::new();
    let st = r.rd(e::STATUS);
    r.wr(e::STATUS, 0);
    assert_eq!(r.rd(e::STATUS), st);
    r.wr(e::STAT_BASE + 0x74, 5);
    assert_eq!(r.rd(e::STAT_BASE + 0x74), 0);
    assert_eq!(r.dev.counters().readonly_writes, 2);
    assert_eq!(r.dev.counters().stat_reads, 1);
}

#[test]
fn narrow_reads_clear_icr_and_narrow_writes_are_ignored() {
    let mut r = Rig::new();
    r.wr(e::ICS, 0x81);
    assert_eq!(r.dev.mmio_read(u64::from(e::ICR), 1), 0x81);
    assert_eq!(r.dev.mmio_read(u64::from(e::ICR), 2), 0);
    r.wr(e::TIPG, 0x0060_2008);
    r.dev
        .mmio_write(&mut r.mem, u64::from(e::TIPG) + 1, 1, 0xab);
    assert_eq!(r.rd(e::TIPG), 0x0060_2008);
    assert_eq!(r.dev.counters().partial_writes, 1);
}

#[test]
fn io_window_refuses_bad_use() {
    let mut r = Rig::new();
    r.dev.io_write(&mut r.mem, 0, 4, 0x2_0000);
    assert_eq!(r.dev.io_read(4, 4), 0);
    r.dev.io_write(&mut r.mem, 4, 4, 1);
    assert_eq!(r.dev.counters().io_bad_address, 2);
    r.dev.io_write(&mut r.mem, 0, 4, 0x3);
    assert_eq!(r.dev.io_read(4, 4), 0);
    assert_eq!(r.dev.counters().io_bad_address, 3);
    assert_eq!(r.dev.io_read(8, 4), 0);
    r.dev.io_write(&mut r.mem, 12, 4, 1);
    assert_eq!(r.dev.counters().io_bad_offset, 2);
    assert_eq!(r.dev.io_read(1, 4), 0);
    assert_eq!(r.dev.counters().bad_access, 1);
}

#[test]
fn eeprom_hostile_bit_sequences() {
    let mut r = Rig::new();
    // clocking without the request: nothing happens, counted
    r.wr(e::EECD, 0x2);
    r.wr(e::EECD, 0x3);
    assert_eq!(r.dev.counters().eecd_without_request, 2);
    assert_eq!(r.rd(e::EECD) & 0xc0, 0);
    // a WRITE opcode (101) is refused: no data ever appears
    r.eeprom_acquire();
    r.eeprom_shift_out(0b101, 3);
    r.eeprom_shift_out(0, 6);
    assert_eq!(r.eeprom_shift_in(), 0);
    assert_eq!(r.dev.counters().eeprom_unsupported_ops, 1);
    r.eeprom_standby();
    // and the read still works afterwards; an address of 63 followed by sequential reads wraps to word 0
    r.eeprom_shift_out(0b110, 3);
    r.eeprom_shift_out(63, 6);
    assert_eq!(Some(r.eeprom_shift_in()), r.dev.eeprom_word(63));
    assert_eq!(Some(r.eeprom_shift_in()), r.dev.eeprom_word(0));
    // endless clocking is harmless
    for _ in 0..1000 {
        let _ = r.eeprom_shift_in();
    }
    r.eeprom_release();
    // EERD past the image
    r.wr(e::EERD, 1 | 200 << 8);
    assert_eq!(r.rd(e::EERD) >> 16, 0);
    assert_eq!(r.dev.counters().eerd_out_of_range, 1);
}

#[test]
fn mdic_hostile_commands_are_errors() {
    let mut r = Rig::new();
    // wrong PHY address
    r.wr(e::MDIC, 2 << 16 | 2 << 21 | 0x0800_0000);
    let v = r.rd(e::MDIC);
    assert!(v & 0x4000_0000 != 0 && v & 0x1000_0000 != 0);
    // unknown opcode 0 and 3
    r.wr(e::MDIC, 1 << 16 | 1 << 21);
    assert!(r.rd(e::MDIC) & 0x4000_0000 != 0);
    r.wr(e::MDIC, 1 << 16 | 1 << 21 | 0x0c00_0000);
    assert!(r.rd(e::MDIC) & 0x4000_0000 != 0);
    assert_eq!(r.dev.counters().mdic_errors, 3);
    // a PHY write to a register outside the file is a counted refusal (the field is 5 bits, so 31 is the last)
    r.wr(e::MDIC, 31 << 16 | 1 << 21 | 0x0400_0000 | 0x1234);
    assert_eq!(r.phy_read(31), 0x1234);
}

#[test]
fn reset_clears_the_state_but_keeps_the_card() {
    let mut r = tx_rig();
    r.put_bytes(TX_BUF, &[1; 64]);
    r.put_tx_desc(0, TX_BUF, 64, EOP_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.tx_pending(), 1);
    r.reset();
    assert_eq!(r.dev.tx_pending(), 0);
    assert_eq!(r.rd(e::TDLEN), 0);
    assert_eq!(r.rd(e::RDLEN), 0);
    assert!(!r.dev.irq_asserted());
    assert_eq!(r.dev.counters().resets, 2);
    // the station address is back in RAR 0 with the valid bit
    assert_eq!(r.rd(e::RAL0 + 4) & 0x8000_0000, 0x8000_0000);
    assert_eq!(
        r.rd(e::RAL0),
        u32::from_le_bytes([MAC[0], MAC[1], MAC[2], MAC[3]])
    );
}

#[test]
fn rx_ready_reflects_the_ring() {
    let mut r = Rig::new();
    assert!(!r.dev.rx_ready());
    r.driver_up();
    assert!(r.dev.rx_ready());
}

// a memory that refuses everything
struct Dead;
impl GuestMemory for Dead {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn write(&mut self, _: u64, _: &[u8]) -> bool {
        false
    }
}

#[test]
fn a_dead_memory_never_panics() {
    let mut d = E1000::new(MAC);
    let mut m = Dead;
    d.mmio_write(&mut m, u64::from(e::TDBAL), 4, 0x1000);
    d.mmio_write(&mut m, u64::from(e::TDLEN), 4, 128);
    d.mmio_write(&mut m, u64::from(e::TCTL), 4, 2);
    d.mmio_write(&mut m, u64::from(e::TDT), 4, 1);
    d.mmio_write(&mut m, u64::from(e::RDBAL), 4, 0x2000);
    d.mmio_write(&mut m, u64::from(e::RDLEN), 4, 128);
    d.mmio_write(&mut m, u64::from(e::RCTL), 4, e::RCTL_EN | e::RCTL_BAM);
    d.mmio_write(&mut m, u64::from(e::RDT), 4, 1);
    assert!(!d.receive(&mut m, &frame_to([0xff; 6], 64)));
    assert!(d.counters().memory_faults >= 2);
    let _ = VecMemory::new(0);
}
