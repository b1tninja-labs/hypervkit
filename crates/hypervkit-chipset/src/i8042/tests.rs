use super::*;

fn cmd(k: &mut I8042, c: u8) {
    assert!(k.write(PORT_STATUS, c));
}
fn data(k: &mut I8042, d: u8) {
    assert!(k.write(PORT_DATA, d));
}
fn read_data(k: &mut I8042) -> u8 {
    k.read(PORT_DATA).unwrap()
}

#[test]
fn the_gate_starts_enabled_and_status_says_an_empty_unlocked_buffer() {
    let mut k = I8042::new();
    assert!(k.a20_enabled());
    let st = k.read(PORT_STATUS).unwrap();
    assert_eq!(st & 0x03, 0, "no output, input buffer never full");
    assert_ne!(st & 0x10, 0);
    assert_eq!(st & 0x08, 0);
}

#[test]
fn dd_and_df_close_and_open_the_gate() {
    let mut k = I8042::new();
    cmd(&mut k, 0xDD);
    assert!(!k.a20_enabled());
    cmd(&mut k, 0xDF);
    assert!(k.a20_enabled());
}

#[test]
fn d1_takes_the_gate_from_bit_one_of_the_next_data_byte() {
    let mut k = I8042::new();
    cmd(&mut k, 0xD1);
    data(&mut k, 0xDD);
    assert!(!k.a20_enabled());
    cmd(&mut k, 0xD1);
    data(&mut k, 0xDF);
    assert!(k.a20_enabled());
    assert_eq!(k.reset_requests(), 0);
}

#[test]
fn d0_reads_the_output_port_with_the_gate_in_bit_one() {
    let mut k = I8042::new();
    cmd(&mut k, 0xD0);
    assert_eq!(read_data(&mut k), 0x03);
    cmd(&mut k, 0xDD);
    cmd(&mut k, 0xD0);
    assert_eq!(read_data(&mut k), 0x01);
}

#[test]
fn the_self_test_answers_55_and_sets_the_output_buffer_flag_until_read() {
    let mut k = I8042::new();
    cmd(&mut k, 0xAA);
    assert_ne!(k.read(PORT_STATUS).unwrap() & 1, 0);
    assert_ne!(
        k.read(PORT_STATUS).unwrap() & 0x08,
        0,
        "last write was a command"
    );
    assert_eq!(read_data(&mut k), 0x55);
    assert_eq!(k.read(PORT_STATUS).unwrap() & 1, 0);
    assert_eq!(
        read_data(&mut k),
        0x55,
        "an empty buffer repeats the last byte"
    );
}

#[test]
fn a_data_write_clears_the_command_flag() {
    let mut k = I8042::new();
    cmd(&mut k, 0xAD);
    data(&mut k, 0xF4);
    assert_eq!(k.read(PORT_STATUS).unwrap() & 0x08, 0);
}

#[test]
fn fe_pulses_reset_and_so_does_any_even_command_from_f0() {
    let mut k = I8042::new();
    cmd(&mut k, 0xFE);
    assert_eq!(k.reset_requests(), 1);
    cmd(&mut k, 0xF0);
    assert_eq!(k.reset_requests(), 2);
    cmd(&mut k, 0xFF);
    cmd(&mut k, 0xF1);
    assert_eq!(k.reset_requests(), 2, "bit 0 set does not pulse reset");
}

#[test]
fn the_command_byte_reads_back_and_is_written_by_60() {
    let mut k = I8042::new();
    cmd(&mut k, 0x20);
    assert_eq!(read_data(&mut k), 0x45);
    cmd(&mut k, 0x60);
    data(&mut k, 0x30);
    assert_eq!(k.command_byte(), 0x30);
    cmd(&mut k, 0xA8);
    cmd(&mut k, 0xAD);
    assert_eq!(k.command_byte(), 0x10);
}

#[test]
fn interface_tests_pass() {
    let mut k = I8042::new();
    for c in [0xAB, 0xA9] {
        cmd(&mut k, c);
        assert_eq!(read_data(&mut k), 0);
    }
}

#[test]
fn the_keyboard_resets_identifies_and_acknowledges() {
    let mut k = I8042::new();
    data(&mut k, 0xFF);
    assert_eq!([read_data(&mut k), read_data(&mut k)], [0xFA, 0xAA]);
    data(&mut k, 0xF2);
    assert_eq!(
        [read_data(&mut k), read_data(&mut k), read_data(&mut k)],
        [0xFA, 0xAB, 0x83]
    );
    data(&mut k, 0xF4);
    assert_eq!(read_data(&mut k), 0xFA);
    data(&mut k, 0xEE);
    assert_eq!(read_data(&mut k), 0xEE);
    data(&mut k, 0x77);
    assert_eq!(read_data(&mut k), 0xFE);
}

#[test]
fn a_keyboard_command_with_an_argument_acknowledges_twice() {
    let mut k = I8042::new();
    data(&mut k, 0xED);
    data(&mut k, 0x07);
    assert_eq!([read_data(&mut k), read_data(&mut k)], [0xFA, 0xFA]);
    assert_eq!(k.pending_output(), 0);
}

#[test]
fn there_is_no_mouse() {
    let mut k = I8042::new();
    cmd(&mut k, 0xD4);
    data(&mut k, 0xF4);
    assert_eq!(k.pending_output(), 0);
    assert_eq!(k.read(PORT_STATUS).unwrap() & 0x20, 0);
}

#[test]
fn the_output_buffer_is_capped_and_the_overflow_counted() {
    let mut k = I8042::new();
    for _ in 0..(OUTPUT_CAP + 3) {
        cmd(&mut k, 0xAA);
    }
    assert_eq!(k.pending_output(), OUTPUT_CAP);
    assert_eq!(k.dropped(), 3);
}

#[test]
fn other_ports_are_not_the_controllers() {
    let mut k = I8042::new();
    assert!(!I8042::claims(0x61));
    assert!(!k.write(0x61, 1));
    assert_eq!(k.read(0x61), None);
}
