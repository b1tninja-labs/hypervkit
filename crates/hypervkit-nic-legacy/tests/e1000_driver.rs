//! The driver's probe and open sequence, the transmit and receive paths, the filters and the I/O window, replayed
//! against the model.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::decimal_bitwise_operands,
    clippy::identity_op
)]

mod e1000_common;

use e1000_common::*;
use hypervkit_nic_legacy::e1000::{self as e, E1000};
use hypervkit_pci::Space;

const BCAST: [u8; 6] = [0xff; 6];

#[test]
fn probe_and_open_replay() {
    let mut r = Rig::new();
    // reset: CTRL.RST self-clears, interrupt state cleared
    r.wr(e::IMS, 0x9d);
    r.reset();
    assert_eq!(r.rd(e::CTRL) & e::CTRL_RST, 0);
    assert_eq!(r.rd(e::IMS), 0);
    assert_eq!(r.rd(e::RCTL), 0);
    // EECD size bit clear: 64 words
    assert_eq!(r.rd(e::EECD) & 0x200, 0);
    let mac = r.driver_up();
    assert_eq!(mac, MAC);
    // open forced a link-status interrupt: IMS 0x9d plus ICS 0x4
    assert!(r.dev.irq_asserted());
    // the handler reads ICR: the cause is LSC, the read clears it and the line drops
    assert_eq!(r.rd(e::ICR) & e::INT_LSC, e::INT_LSC);
    assert_eq!(r.rd(e::ICR), 0);
    assert!(!r.dev.irq_asserted());
    // handler writes IMC all, poll finishes, IMS 0x9d again
    r.wr(e::IMC, 0xffff_ffff);
    assert_eq!(r.rd(e::IMS), 0);
    r.wr(e::IMS, 0x9d);
    assert_eq!(r.rd(e::IMS), 0x9d);
}

#[test]
fn eeprom_image_checksum_and_mac() {
    let mut r = Rig::new();
    let words = r.eeprom_all();
    assert_eq!(words.len(), 64);
    for (i, w) in words.iter().enumerate() {
        assert_eq!(Some(*w), r.dev.eeprom_word(i), "word {i}");
    }
    assert_eq!(words.iter().fold(0u16, |a, &w| a.wrapping_add(w)), 0xbaba);
    assert_eq!(words[0], u16::from_le_bytes([MAC[0], MAC[1]]));
    assert_eq!(words[2], u16::from_le_bytes([MAC[4], MAC[5]]));
    // released: grant is gone
    assert_eq!(r.rd(e::EECD) & 0xc0, 0);
    assert_eq!(r.dev.counters().eeprom_unsupported_ops, 0);
}

#[test]
fn eeprom_sequential_read_without_standby() {
    let mut r = Rig::new();
    r.eeprom_acquire();
    r.eeprom_shift_out(0b110, 3);
    r.eeprom_shift_out(1, 6);
    let a = r.eeprom_shift_in();
    let b = r.eeprom_shift_in();
    r.eeprom_release();
    assert_eq!(Some(a), r.dev.eeprom_word(1));
    assert_eq!(Some(b), r.dev.eeprom_word(2));
}

#[test]
fn eerd_reads_a_word() {
    let mut r = Rig::new();
    r.wr(e::EERD, 1 | (2 << 8));
    let v = r.rd(e::EERD);
    assert!(v & 0x10 != 0);
    assert_eq!((v >> 16) as u16, u16::from_le_bytes([MAC[4], MAC[5]]));
}

#[test]
fn phy_registers_and_link() {
    let mut r = Rig::new();
    assert_eq!(r.phy_read(2), 0x0141);
    assert_eq!(r.phy_read(3), 0x0c20);
    let s1 = r.phy_read(1);
    assert!(s1 & 0x4 != 0 && s1 & 0x20 != 0, "link and autoneg complete");
    r.phy_write(0, 0x1940);
    assert_eq!(r.phy_read(0), 0x1940);
    // read-only register keeps its value and is counted
    r.phy_write(1, 0);
    assert_eq!(r.phy_read(1), s1);
    assert_eq!(r.dev.counters().phy_readonly_writes, 1);
    // link down: the PHY, STATUS and ICR.LSC follow
    r.wr(e::IMS, 0x4);
    r.dev.set_link(false);
    assert!(r.dev.irq_asserted());
    assert_eq!(r.phy_read(1) & 4, 0);
    assert_eq!(r.rd(e::STATUS) & e::STATUS_LU, 0);
    r.dev.set_link(true);
    assert!(r.phy_read(1) & 4 != 0);
    assert_eq!(r.rd(e::STATUS) & 0xc3, 0x83);
}

#[test]
fn transmit_one_frame() {
    let mut r = Rig::new();
    r.driver_up();
    r.rd(e::ICR);
    let frame = frame_to(BCAST, 100);
    r.put_bytes(TX_BUF, &frame);
    r.put_tx_desc(0, TX_BUF, 100, e::CMD_EOP | e::CMD_IFCS | e::CMD_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), Some(frame));
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.rd(e::TDH), 1);
    assert_eq!(r.tx_status(0) & e::STAT_DD, e::STAT_DD);
    assert!(r.dev.irq_asserted());
    let icr = r.rd(e::ICR);
    assert_eq!(icr & e::INT_TXDW, e::INT_TXDW);
    assert_eq!(icr & e::INT_TXQE, e::INT_TXQE);
    assert!(!r.dev.irq_asserted(), "ICR read cleared the line");
    // masked: the cause is recorded but the line stays low
    r.wr(e::IMC, e::INT_TXDW);
    r.put_tx_desc(1, TX_BUF, 100, e::CMD_EOP | e::CMD_RS);
    r.wr(e::TDT, 2);
    assert!(!r.dev.irq_asserted());
    assert_eq!(r.rd(e::ICR) & e::INT_TXDW, e::INT_TXDW);
    assert!(r.dev.take_tx().is_some());
    assert_eq!(r.dev.counters().tx_frames, 2);
}

#[test]
fn transmit_chain_pad_and_wraparound() {
    let mut r = Rig::new();
    r.driver_up();
    // three-descriptor chain; data descriptors carry IFCS only, the last EOP|IFCS|RS
    r.put_bytes(TX_BUF, &[1; 40]);
    r.put_bytes(TX_BUF + 0x100, &[2; 30]);
    r.put_bytes(TX_BUF + 0x200, &[3; 20]);
    r.put_tx_desc(0, TX_BUF, 40, e::CMD_IFCS);
    r.put_tx_desc(1, TX_BUF + 0x100, 30, e::CMD_IFCS);
    r.put_tx_desc(2, TX_BUF + 0x200, 20, e::CMD_EOP | e::CMD_IFCS | e::CMD_RS);
    r.wr(e::TDT, 3);
    let f = r.dev.take_tx().unwrap();
    assert_eq!(f.len(), 90);
    assert_eq!(&f[..40], &[1; 40][..]);
    assert_eq!(&f[40..70], &[2; 30][..]);
    assert_eq!(r.tx_status(0), 0, "no RS, no write-back");
    assert_eq!(r.tx_status(2), 1);
    // a short frame is padded to 60 bytes (PSP is in the driver's TCTL)
    r.put_bytes(TX_BUF, &[9; 20]);
    r.put_tx_desc(3, TX_BUF, 20, e::CMD_EOP | e::CMD_IFCS | e::CMD_RS);
    r.wr(e::TDT, 4);
    let f = r.dev.take_tx().unwrap();
    assert_eq!(f.len(), 60);
    assert_eq!(&f[20..], &[0; 40][..]);
    // wrap the 8-entry ring several times
    for k in 0..20u32 {
        let slot = (4 + k) % RING_DESCS;
        r.put_bytes(TX_BUF, &[k as u8; 64]);
        r.put_tx_desc(slot, TX_BUF, 64, e::CMD_EOP | e::CMD_RS);
        r.wr(e::TDT, (slot + 1) % RING_DESCS);
        assert_eq!(r.dev.take_tx(), Some(vec![k as u8; 64]));
    }
    assert_eq!(r.rd(e::TDH), r.rd(e::TDT));
}

#[test]
fn transmit_waits_for_the_enable_bit() {
    let mut r = Rig::new();
    r.reset();
    r.setup_tx(TX_RING, RING_DESCS);
    r.put_bytes(TX_BUF, &[5; 64]);
    r.put_tx_desc(0, TX_BUF, 64, e::CMD_EOP | e::CMD_RS);
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_disabled_kicks, 1);
    // the watchdog's TCTL |= 2 releases the queued descriptor
    let t = r.rd(e::TCTL);
    r.wr(e::TCTL, t | 2);
    assert_eq!(r.dev.take_tx(), Some(vec![5; 64]));
}

#[test]
fn transmit_extended_descriptors() {
    let mut r = Rig::new();
    r.driver_up();
    // context descriptor (DEXT, type 0) then an extended data descriptor (DEXT, type 1, 20-bit length)
    let at = TX_RING as usize;
    r.mem.as_mut_slice()[at..at + 16].fill(0);
    r.mem.as_mut_slice()[at + 11] = e::CMD_DEXT;
    r.put_bytes(TX_BUF, &[7; 70]);
    let d = (TX_RING + 16) as usize;
    r.mem.as_mut_slice()[d..d + 16].fill(0);
    r.mem.as_mut_slice()[d..d + 8].copy_from_slice(&TX_BUF.to_le_bytes());
    let dw2 = 70u32 | 1 << 20 | u32::from(e::CMD_DEXT | e::CMD_EOP | e::CMD_RS) << 24;
    r.mem.as_mut_slice()[d + 8..d + 12].copy_from_slice(&dw2.to_le_bytes());
    r.wr(e::TDT, 2);
    assert_eq!(r.dev.take_tx(), Some(vec![7; 70]));
    assert_eq!(r.dev.counters().tx_context_descriptors, 1);
}

fn recv(r: &mut Rig, f: &[u8]) -> bool {
    r.dev.receive(&mut r.mem, f)
}

#[test]
fn receive_one_frame_and_write_back() {
    let mut r = Rig::new();
    r.driver_up();
    r.rd(e::ICR);
    let f = frame_to(MAC, 200);
    assert!(recv(&mut r, &f));
    assert_eq!(r.rd(e::RDH), 1);
    let d = r.get_bytes(RX_RING, 16);
    assert_eq!(
        u16::from_le_bytes([d[8], d[9]]),
        204,
        "length counts the CRC"
    );
    assert_eq!(d[12], e::STAT_DD | e::STAT_EOP);
    assert_eq!(d[13], 0);
    let got = r.get_bytes(RX_BUF, 204);
    assert_eq!(&got[..200], &f[..]);
    // the CRC is the Ethernet CRC-32 of the frame (the residue check: crc of frame + fcs is the magic value)
    let mut all = got.clone();
    assert_eq!(
        crc32(&all[..200]).to_le_bytes(),
        [all[200], all[201], all[202], all[203]]
    );
    all.clear();
    assert!(r.dev.irq_asserted());
    assert_eq!(r.rd(e::ICR) & e::INT_RXT0, e::INT_RXT0);
    assert!(!r.dev.irq_asserted());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[test]
fn receive_wraps_and_refills() {
    let mut r = Rig::new();
    r.driver_up();
    for round in 0..3u32 {
        for k in 0..7u32 {
            let mut f = frame_to(MAC, 64);
            f[20] = (round * 10 + k) as u8;
            assert!(recv(&mut r, &f), "round {round} k {k}");
            let slot = (round * 7 + k) % 8;
            assert_eq!(
                r.get_bytes(RX_BUF + u64::from(slot) * 0x800 + 20, 1)[0],
                f[20]
            );
        }
        // the driver reposts the seven consumed buffers
        r.post_rx(7);
    }
    assert_eq!(r.dev.counters().rx_frames, 21);
}

#[test]
fn receive_on_an_empty_ring_overruns() {
    let mut r = Rig::new();
    r.reset();
    r.setup_rx(RX_RING, RING_DESCS, 0);
    r.wr(e::IMS, 0x9d);
    // RDH == RDT == 0: no buffer posted
    assert!(!recv(&mut r, &frame_to(MAC, 64)));
    assert_eq!(r.dev.counters().rx_no_descriptor_drops, 1);
    // RXO is bit 6, which the driver's 0x9d mask does not include: recorded but no interrupt
    assert!(!r.dev.irq_asserted());
    assert_eq!(r.rd(e::ICR) & e::INT_RXO, e::INT_RXO);
    r.wr(e::IMS, e::INT_RXO);
    assert!(!recv(&mut r, &frame_to(MAC, 64)));
    assert!(r.dev.irq_asserted());
}

#[test]
fn receive_min_threshold_interrupt() {
    let mut r = Rig::new();
    r.reset();
    r.setup_rx(RX_RING, RING_DESCS, 0);
    r.post_rx(7);
    // 7 posted of 8: free descriptors 6 after the first frame, threshold is half of 8 = 4
    for _ in 0..2 {
        assert!(recv(&mut r, &frame_to(MAC, 64)));
        assert_eq!(r.rd(e::ICR) & e::INT_RXDMT0, 0);
    }
    for _ in 0..2 {
        assert!(recv(&mut r, &frame_to(MAC, 64)));
    }
    assert_eq!(r.rd(e::ICR) & e::INT_RXDMT0, e::INT_RXDMT0);
}

#[test]
fn receive_secrc_strips_the_crc() {
    let mut r = Rig::new();
    r.reset();
    r.setup_rx(RX_RING, RING_DESCS, e::RCTL_SECRC);
    r.post_rx(3);
    assert!(recv(&mut r, &frame_to(MAC, 100)));
    let d = r.get_bytes(RX_RING, 16);
    assert_eq!(u16::from_le_bytes([d[8], d[9]]), 100);
}

#[test]
fn receive_buffer_sizes_follow_rctl() {
    let mut r = Rig::new();
    r.reset();
    // 256-byte buffers: BSIZE 3
    r.setup_rx(RX_RING, RING_DESCS, 3 << 16);
    r.post_rx(3);
    assert!(recv(&mut r, &frame_to(MAC, 200)));
    assert_eq!(r.rd(e::RDH), 1);
    assert!(
        recv(&mut r, &frame_to(MAC, 253)),
        "253 + 4 > 256: two buffers"
    );
    assert_eq!(r.rd(e::RDH), 3);
}

#[test]
fn filter_unicast_broadcast() {
    let mut r = Rig::new();
    r.driver_up();
    assert!(recv(&mut r, &frame_to(MAC, 64)));
    assert!(recv(&mut r, &frame_to(BCAST, 64)));
    assert!(!recv(
        &mut r,
        &frame_to([0x52, 0x54, 0, 0x12, 0x34, 0x57], 64)
    ));
    assert_eq!(r.dev.counters().rx_filtered, 1);
    // BAM off: broadcast is filtered
    let rc = r.rd(e::RCTL);
    r.wr(e::RCTL, rc & !e::RCTL_BAM);
    assert!(!recv(&mut r, &frame_to(BCAST, 64)));
    // a second unicast address in RAR 1 (set_rx_mode)
    let other = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    r.wr(
        e::RAL0 + 8,
        u32::from_le_bytes([other[0], other[1], other[2], other[3]]),
    );
    r.wr(
        e::RAL0 + 12,
        u32::from(other[4]) | u32::from(other[5]) << 8 | 0x8000_0000,
    );
    assert!(recv(&mut r, &frame_to(other, 64)));
}

#[test]
fn filter_multicast_hash() {
    let mut r = Rig::new();
    r.driver_up();
    let mc = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
    assert!(!recv(&mut r, &frame_to(mc, 64)));
    for mo in 0..4u32 {
        // address bits [47:36], [46:35], [45:34] and [43:32] (8254x manual 13.4.22)
        let h =
            (u32::from(u16::from_le_bytes([mc[4], mc[5]])) >> [4, 3, 2, 0][mo as usize]) & 0xfff;
        let rc = r.rd(e::RCTL) & !(3 << e::RCTL_MO_SHIFT) | (mo << e::RCTL_MO_SHIFT);
        r.wr(e::RCTL, rc);
        for i in 0..128 {
            r.wr(e::MTA + 4 * i, 0);
        }
        assert!(!recv(&mut r, &frame_to(mc, 64)), "mo {mo} empty table");
        r.wr(e::MTA + 4 * (h >> 5), 1 << (h & 31));
        assert!(recv(&mut r, &frame_to(mc, 64)), "mo {mo} hash {h:#x}");
        r.post_rx(1);
        // a neighbouring bit does not match
        r.wr(e::MTA + 4 * (h >> 5), 1 << ((h + 1) & 31));
        assert!(!recv(&mut r, &frame_to(mc, 64)), "mo {mo} wrong bit");
    }
}

#[test]
fn filter_promiscuous() {
    let mut r = Rig::new();
    r.driver_up();
    let stranger = [0x02, 9, 9, 9, 9, 9];
    let mc = [0x01, 0x00, 0x5e, 1, 2, 3];
    assert!(!recv(&mut r, &frame_to(stranger, 64)));
    assert!(!recv(&mut r, &frame_to(mc, 64)));
    let rc = r.rd(e::RCTL);
    r.wr(e::RCTL, rc | e::RCTL_MPE);
    assert!(recv(&mut r, &frame_to(mc, 64)));
    assert!(
        !recv(&mut r, &frame_to(stranger, 64)),
        "MPE is multicast only"
    );
    r.wr(e::RCTL, rc | e::RCTL_UPE);
    assert!(recv(&mut r, &frame_to(stranger, 64)));
    r.post_rx(2);
    assert!(!recv(&mut r, &frame_to(mc, 64)), "UPE is unicast only");
}

#[test]
fn filter_vlan() {
    let mut r = Rig::new();
    r.driver_up();
    let rc = r.rd(e::RCTL);
    r.wr(e::RCTL, rc | e::RCTL_VFE);
    let mut f = frame_to(MAC, 64);
    f[12..14].copy_from_slice(&[0x81, 0x00]);
    f[14] = 0x00;
    f[15] = 42;
    assert!(!recv(&mut r, &f));
    r.wr(e::VFTA + 4 * (42 / 32), 1 << (42 % 32));
    assert!(recv(&mut r, &f));
    // untagged frames pass
    assert!(recv(&mut r, &frame_to(MAC, 64)));
}

#[test]
fn io_window_reaches_the_registers() {
    let mut r = Rig::new();
    r.dev.io_write(&mut r.mem, 0, 4, e::STATUS);
    assert_eq!(r.dev.io_read(0, 4), e::STATUS);
    assert_eq!(r.dev.io_read(4, 4), 0x83);
    // write IMS through the window, read the cause with its side effect
    r.dev.io_write(&mut r.mem, 0, 4, e::IMS);
    r.dev.io_write(&mut r.mem, 4, 4, 0x4);
    assert_eq!(r.rd(e::IMS), 0x4);
    r.dev.io_write(&mut r.mem, 0, 4, e::ICS);
    r.dev.io_write(&mut r.mem, 4, 4, 0x4);
    assert!(r.dev.irq_asserted());
    r.dev.io_write(&mut r.mem, 0, 4, e::ICR);
    assert_eq!(r.dev.io_read(4, 4), 0x4);
    assert!(!r.dev.irq_asserted());
}

#[test]
fn interrupt_register_semantics() {
    let mut r = Rig::new();
    r.wr(e::ICS, 0x81);
    assert!(!r.dev.irq_asserted(), "unmasked causes do not assert");
    r.wr(e::IMS, 0x80);
    assert!(r.dev.irq_asserted());
    r.wr(e::IMS, 0x01);
    assert_eq!(r.rd(e::IMS), 0x81, "IMS ORs");
    r.wr(e::IMC, 0x80);
    assert_eq!(r.rd(e::IMS), 0x01);
    assert!(r.dev.irq_asserted());
    assert_eq!(r.rd(e::ICR), 0x81, "ICR read returns everything and clears");
    assert_eq!(r.rd(e::ICR), 0);
    assert!(!r.dev.irq_asserted());
    // a write of ones to ICR clears those bits
    r.wr(e::ICS, 0x5);
    r.wr(e::ICR, 0x1);
    assert_eq!(r.rd(e::ICR), 0x4);
}

#[test]
fn pci_function_matches_the_probe() {
    let f = E1000::pci_function().unwrap();
    assert_eq!(f.vendor_id(), 0x8086);
    assert_eq!(f.device_id(), 0x100e);
    assert_eq!(f.config_read(0x0b, 1), 0x02, "base class network");
    assert_eq!(f.config_read(0x0a, 1), 0x00);
    let b0 = f.bar_spec(0).unwrap();
    assert_eq!(b0.size, 0x2_0000);
    let b2 = f.bar_spec(2).unwrap();
    assert_eq!(b2.size, e::IO_BAR_SIZE);
    assert_eq!(f.config_read(0x3d, 1), 1, "pin A");
    let mut f = f;
    f.config_write(0x3c, 1, 11);
    assert_eq!(f.config_read(0x3c, 1), 11);
    let _ = Space::Io;
}
