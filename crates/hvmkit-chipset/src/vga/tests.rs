use super::*;

#[test]
fn the_cursor_registers_read_back_through_the_colour_crtc() {
    let mut v = Vga::new();
    v.write(0x3D4, 0x0E);
    v.write(0x3D5, 0x01);
    v.write(0x3D4, 0x0F);
    v.write(0x3D5, 0x4F);
    v.write(0x3D4, 0x0E);
    assert_eq!(v.read(0x3D5), Some(0x01));
    assert_eq!(v.read(0x3D4), Some(0x0E));
    assert_eq!(v.cursor(), 0x014F);
}

#[test]
fn the_unselected_crtc_block_reads_all_ones_and_drops_writes() {
    let mut v = Vga::new();
    assert_eq!(v.read(0x3B4), Some(0xFF));
    assert_eq!(v.read(0x3B5), Some(0xFF));
    assert!(v.write(0x3B4, 3), "claimed, though dropped");
    v.write(0x3C2, 0x66);
    assert_eq!(v.read(0x3CC), Some(0x66));
    assert_eq!(v.read(0x3D5), Some(0xFF));
    v.write(0x3B4, 0x0F);
    v.write(0x3B5, 0x21);
    assert_eq!(v.cursor(), 0x0021);
}

#[test]
fn input_status_alternates_so_both_polling_loops_end() {
    let mut v = Vga::new();
    let seen: Vec<u8> = (0..6).map(|_| v.read(0x3DA).unwrap()).collect();
    assert_eq!(seen, [0x09, 0x00, 0x09, 0x00, 0x09, 0x00]);
    assert!(seen.iter().any(|b| b & 8 != 0) && seen.iter().any(|b| b & 8 == 0));
}

#[test]
fn the_attribute_controller_alternates_index_and_data_and_a_status_read_resyncs() {
    let mut v = Vga::new();
    v.write(0x3C0, 0x10);
    v.write(0x3C0, 0x41);
    assert_eq!(v.read(0x3C0), Some(0x10));
    assert_eq!(v.read(0x3C1), Some(0x41));
    v.write(0x3C0, 0x11); // index; the next write would be data
    v.read(0x3DA); // back to index mode
    v.write(0x3C0, 0x12);
    assert_eq!(v.read(0x3C0), Some(0x12));
    assert_eq!(v.read(0x3C1), Some(0), "register 0x12 was never written");
}

#[test]
fn sequencer_and_graphics_registers_remember_values_and_mask_the_index() {
    let mut v = Vga::new();
    v.write(0x3C4, 0x02);
    v.write(0x3C5, 0x03);
    assert_eq!(v.read(0x3C5), Some(0x03));
    v.write(0x3C4, 0x0A); // masked to 2
    assert_eq!(v.read(0x3C4), Some(0x02));
    v.write(0x3CE, 0x05);
    v.write(0x3CF, 0x10);
    assert_eq!(v.read(0x3CF), Some(0x10));
    v.write(0x3CE, 0xFF);
    assert_eq!(v.read(0x3CE), Some(0x0F));
}

#[test]
fn the_dac_keeps_six_bit_components_and_advances_after_three() {
    let mut v = Vga::new();
    v.write(0x3C8, 7);
    for b in [0xFF, 0x01, 0x20, 0x3F, 0x00, 0x15] {
        v.write(0x3C9, b);
    }
    assert_eq!(v.read(0x3C8), Some(9));
    v.write(0x3C7, 7);
    let got: Vec<u8> = (0..6).map(|_| v.read(0x3C9).unwrap()).collect();
    assert_eq!(got, [0x3F, 0x01, 0x20, 0x3F, 0x00, 0x15]);
    assert_eq!(v.read(0x3C6), Some(0xFF));
}

#[test]
fn claims_the_vga_ports_and_only_those() {
    for p in [0x3B4, 0x3B5, 0x3BA, 0x3C0, 0x3CF, 0x3D4, 0x3D5, 0x3DA] {
        assert!(Vga::claims(p), "{p:#x}");
    }
    for p in [0x3B6, 0x3BB, 0x3D0, 0x3DB, 0x3F8, 0x3F0, 0x3BC] {
        assert!(!Vga::claims(p), "{p:#x}");
    }
    let mut v = Vga::new();
    assert_eq!(v.read(0x3F0), None);
    assert!(!v.write(0x3F0, 1));
}
