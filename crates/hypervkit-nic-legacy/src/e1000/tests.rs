//! Unit tests of the internals the integration tests cannot reach: saturation, the caps, the PHY and EEPROM state.

use super::*;
use hypervkit_mem::VecMemory;

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

#[test]
fn counters_saturate() {
    let mut c = u64::MAX - 1;
    bump(&mut c);
    bump(&mut c);
    assert_eq!(c, u64::MAX);
    // through the model: a counter at its maximum stays there
    let mut d = E1000::new(MAC);
    d.counters.bad_access = u64::MAX;
    assert_eq!(d.mmio_read(0, 8), 0);
    assert_eq!(d.counters().bad_access, u64::MAX);
}

#[test]
fn the_caps_are_what_the_documents_say() {
    assert_eq!(MAX_TX_FRAME, 16384);
    assert_eq!(MAX_TX_DESCRIPTORS_PER_KICK, 64);
    assert_eq!(MAX_TX_CHAIN_DESCRIPTORS, 64);
    assert_eq!(MAX_TX_QUEUE, 256);
    assert_eq!(MAX_RING_BYTES, 4096 * 16);
    assert_eq!(MAX_RX_FRAME, 16384);
    assert_eq!(MAX_RING_BYTES % 128, 0);
}

#[test]
fn width_masks() {
    assert_eq!(width_mask(1), 0xff);
    assert_eq!(width_mask(2), 0xffff);
    assert_eq!(width_mask(4), u32::MAX);
}

#[test]
fn reset_restores_register_defaults_and_keeps_the_phy() {
    let mut d = E1000::new(MAC);
    let mut m = VecMemory::new(0);
    d.mmio_write(&mut m, u64::from(IMS), 4, 0x9d);
    d.mmio_write(&mut m, u64::from(RDLEN), 4, 128);
    d.mmio_write(&mut m, u64::from(MTA), 4, 5);
    d.mmio_write(&mut m, u64::from(CTRL), 4, CTRL_RST);
    assert_eq!(d.ims, 0);
    assert_eq!(d.rdlen, 0);
    assert_eq!(d.mta[0], 0);
    assert_eq!(d.ctrl & CTRL_RST, 0);
    assert_eq!(d.phy.read(2), 0x0141);
    assert!(d.link_up);
}

#[test]
fn eeprom_words_sum_to_the_checksum() {
    let d = E1000::new([1, 2, 3, 4, 5, 6]);
    let sum = (0..64).fold(0u16, |a, i| a.wrapping_add(d.eeprom_word(i).unwrap()));
    assert_eq!(sum, eeprom::CHECKSUM);
    assert_eq!(d.eeprom_word(0), Some(0x0201));
    assert_eq!(d.eeprom_word(64), None);
}

#[test]
fn phy_reset_bit_in_register_zero_self_clears() {
    let mut p = phy::Phy::new(true);
    assert!(p.write(4, 0x1234));
    assert!(p.write(0, 0x8000));
    assert_eq!(p.read(0) & 0x8000, 0);
    assert_eq!(p.read(4), 0x01e1, "a PHY reset restores the registers");
    assert!(p.write(0, 0x1340));
    assert_eq!(
        p.read(0),
        0x1140,
        "the restart-autonegotiation bit self-clears"
    );
    assert!(!p.write(1, 0));
    assert!(!p.write(40, 0));
    assert_eq!(p.read(40), 0);
}

#[test]
fn the_eeprom_ignores_clocks_when_chip_select_is_low() {
    let mut ee = eeprom::Eeprom::new(MAC);
    assert!(ee.write_eecd(eeprom::REQ));
    for _ in 0..40 {
        assert!(ee.write_eecd(eeprom::REQ | eeprom::SK | eeprom::DI));
        assert!(ee.write_eecd(eeprom::REQ | eeprom::DI));
    }
    // still at the start of a command: a read of word 0 works from here
    assert!(ee.write_eecd(eeprom::REQ | eeprom::CS));
    let mut bits = Vec::new();
    for b in [1, 1, 0, 0, 0, 0, 0, 0, 0] {
        let di = if b == 1 { eeprom::DI } else { 0 };
        assert!(ee.write_eecd(eeprom::REQ | eeprom::CS | di));
        assert!(ee.write_eecd(eeprom::REQ | eeprom::CS | di | eeprom::SK));
        assert!(ee.write_eecd(eeprom::REQ | eeprom::CS | di));
        bits.push(b);
    }
    let mut w = 0u16;
    for _ in 0..16 {
        ee.write_eecd(eeprom::REQ | eeprom::CS | eeprom::SK);
        w = w << 1 | u16::from(ee.eecd() & eeprom::DO != 0);
        ee.write_eecd(eeprom::REQ | eeprom::CS);
    }
    assert_eq!(Some(w), ee.word(0));
}

#[test]
fn a_write_to_tctl_without_the_enable_bit_does_not_drain() {
    let mut d = E1000::new(MAC);
    let mut m = VecMemory::new(0x4000);
    d.mmio_write(&mut m, u64::from(TDBAL), 4, 0x1000);
    d.mmio_write(&mut m, u64::from(TDLEN), 4, 128);
    d.mmio_write(&mut m, u64::from(TDT), 4, 1);
    assert_eq!(d.counters().tx_disabled_kicks, 1);
    d.mmio_write(&mut m, u64::from(TCTL), 4, 0xf8);
    assert_eq!(d.counters().tx_descriptors, 0);
    d.mmio_write(&mut m, u64::from(TCTL), 4, 0xfa);
    assert_eq!(d.counters().tx_descriptors, 1);
}
