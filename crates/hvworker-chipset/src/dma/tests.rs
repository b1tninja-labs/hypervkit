use super::*;

#[test]
fn an_address_register_reads_back_low_byte_then_high_byte() {
    let mut d = Dma::new();
    d.write(0x04, 0x34);
    d.write(0x04, 0x12);
    assert_eq!(d.read(0x04), Some(0x34));
    assert_eq!(d.read(0x04), Some(0x12));
}

#[test]
fn clearing_the_flip_flop_restarts_at_the_low_byte() {
    let mut d = Dma::new();
    d.write(0x05, 0xAA);
    d.write(0x0C, 0);
    d.write(0x05, 0xBB);
    d.write(0x05, 0xCC);
    d.write(0x0C, 0);
    assert_eq!(d.read(0x05), Some(0xBB));
    assert_eq!(d.read(0x05), Some(0xCC));
}

#[test]
fn the_second_controller_uses_even_ports_and_its_own_flip_flop() {
    let mut d = Dma::new();
    d.write(0xC4, 0x78);
    d.write(0xC4, 0x56);
    d.write(0x00, 0x11);
    assert_eq!(d.read(0xC4), Some(0x78));
    assert_eq!(d.read(0xC4), Some(0x56));
    assert!(!Dma::claims(0xC1));
    assert_eq!(d.read(0xC1), None);
    assert!(!d.write(0xC1, 5));
}

#[test]
fn the_page_registers_remember_what_was_written() {
    let mut d = Dma::new();
    for p in 0x80..=0x8F_u16 {
        d.write(p, p as u8 ^ 0x5A);
    }
    for p in 0x80..=0x8F_u16 {
        assert_eq!(d.read(p), Some(p as u8 ^ 0x5A));
    }
}

#[test]
fn masks_start_set_and_follow_the_single_and_all_mask_commands() {
    let mut d = Dma::new();
    assert_eq!(d.mask(0), 0x0F);
    d.write(0x0A, 0x01);
    assert_eq!(d.mask(0), 0x0D);
    d.write(0x0A, 0x05);
    assert_eq!(d.mask(0), 0x0F);
    d.write(0x0E, 0);
    assert_eq!(d.mask(0), 0);
    d.write(0x0F, 0xF6);
    assert_eq!(d.mask(0), 0x06);
    assert_eq!(d.read(0x0F), Some(0x06));
    assert_eq!(d.mask(1), 0x0F, "the second controller is separate");
    d.write(0xDE, 0xFF);
    assert_eq!(d.mask(1), 0x0F);
    d.write(0xDC, 0);
    assert_eq!(d.mask(1), 0);
}

#[test]
fn the_master_clear_resets_registers_and_masks_everything() {
    let mut d = Dma::new();
    d.write(0x00, 0x99);
    d.write(0x0E, 0);
    d.write(0x0D, 0);
    assert_eq!(d.mask(0), 0x0F);
    d.write(0x00, 0x01);
    d.write(0x00, 0x00);
    assert_eq!(d.read(0x00), Some(0x01));
}

#[test]
fn status_and_unmodelled_registers_read_zero() {
    let mut d = Dma::new();
    d.write(0x08, 0xFF);
    for p in [0x08, 0x09, 0x0B, 0x0D] {
        assert_eq!(d.read(p), Some(0), "port {p:#x}");
    }
}

#[test]
fn ports_outside_the_three_blocks_are_not_claimed() {
    for p in [0x10, 0x20, 0x7F, 0x90, 0xBF, 0xE0, 0x3F8] {
        assert!(!Dma::claims(p), "{p:#x}");
    }
    for p in [0x00, 0x0F, 0x80, 0x8F, 0xC0, 0xDE] {
        assert!(Dma::claims(p), "{p:#x}");
    }
}
