//! Tests that kill the survivors of `docs/mutation-audit-round6-2026-12-20.md` for `hypervkit-chipset`: the CMOS image
//! map, the 8042, the legacy DMA pair, the VGA register file and the `LegacyPc` router. Public API only.
//!
//! The expected values are the values the modules write today, stated here as literals so that a changed constant or
//! register offset is a visible edit. The platform facts behind them (CMOS layout, 8042 command set, VGA ports) are
//! **unconfirmed (from memory)** as in the modules themselves.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use hypervkit_chipset::cmos_map::{self, image};
use hypervkit_chipset::dma::{self, Dma};
use hypervkit_chipset::i8042::{self, I8042};
use hypervkit_chipset::pcmisc::{self, LegacyPc};
use hypervkit_chipset::vga::{self, Vga};

const MIB: u64 = 1 << 20;

// ---- cmos_map ---------------------------------------------------------------------------------------------------

#[test]
fn the_cmos_register_numbers_are_pinned() {
    assert_eq!(cmos_map::REG_SHUTDOWN, 0x0F);
    assert_eq!(cmos_map::REG_FLOPPY, 0x10);
    assert_eq!(cmos_map::REG_EQUIPMENT, 0x14);
    assert_eq!(cmos_map::REG_BASE_LO, 0x15);
    assert_eq!(cmos_map::REG_EXT_LO, 0x17);
    assert_eq!(cmos_map::REG_EXT2_LO, 0x30);
    assert_eq!(cmos_map::REG_ABOVE16_LO, 0x34);
    assert_eq!(cmos_map::REG_CHECKSUM_HI, 0x2E);
    assert_eq!(cmos_map::BASE_KIB, 640);
}

#[test]
fn a_64_mib_image_has_every_register_at_its_literal_offset() {
    let im = image(64 * MIB);
    // equipment byte, base memory 640 KiB (little endian), extended memory twice, memory above 16 MiB in 64 KiB units
    assert_eq!(im[0x14], 0x02);
    assert_eq!([im[0x15], im[0x16]], [0x80, 0x02]);
    assert_eq!([im[0x17], im[0x18]], [0x00, 0xFC]);
    assert_eq!([im[0x30], im[0x31]], [0x00, 0xFC]);
    assert_eq!([im[0x34], im[0x35]], [0x00, 0x03]);
    // the checksum is the 16-bit sum of 0x10..=0x2D, high byte first
    let sum: u16 = im[0x10..=0x2D].iter().map(|b| u16::from(*b)).sum();
    assert_eq!(sum, 0x0180);
    assert_eq!([im[0x2E], im[0x2F]], [0x01, 0x80]);
    // nothing else is written
    let mut written = [false; 128];
    for i in [
        0x14, 0x15, 0x16, 0x17, 0x18, 0x2E, 0x2F, 0x30, 0x31, 0x34, 0x35,
    ] {
        written[i] = true;
    }
    for (i, b) in im.iter().enumerate() {
        if !written[i] {
            assert_eq!(*b, 0, "register {i:#x}");
        }
    }
}

#[test]
fn a_different_size_moves_the_extended_and_above_16m_fields_and_the_checksum() {
    let im = image(32 * MIB);
    // (32 MiB / 1 KiB) - 1024 = 31744 = 0x7C00; (32 - 16) MiB / 64 KiB = 256 = 0x0100
    assert_eq!([im[0x17], im[0x18]], [0x00, 0x7C]);
    assert_eq!([im[0x30], im[0x31]], [0x00, 0x7C]);
    assert_eq!([im[0x34], im[0x35]], [0x00, 0x01]);
    // 2 + 0x80 + 2 + 0x7C = 0x0100 in the 0x10..=0x2D sum
    assert_eq!([im[0x2E], im[0x2F]], [0x01, 0x00]);
}

// ---- i8042 ------------------------------------------------------------------------------------------------------

#[test]
fn the_8042_claims_exactly_ports_60_and_64() {
    assert_eq!(i8042::PORT_DATA, 0x60);
    assert_eq!(i8042::PORT_STATUS, 0x64);
    assert!(I8042::claims(0x60));
    assert!(I8042::claims(0x64));
    for p in [0x5F, 0x61, 0x63, 0x65] {
        assert!(!I8042::claims(p), "{p:#x}");
    }
    let mut k = I8042::new();
    assert_eq!(k.read(0x5F), None);
    assert_eq!(k.read(0x65), None);
    assert!(!k.write(0x5F, 0));
    assert!(!k.write(0x65, 0));
}

#[test]
fn the_output_buffer_holds_sixteen_bytes_and_counts_the_rest_as_dropped() {
    assert_eq!(i8042::OUTPUT_CAP, 16);
    let mut k = I8042::new();
    for _ in 0..20 {
        assert!(k.write(0x64, 0xAA));
    }
    assert_eq!(k.pending_output(), 16);
    assert_eq!(k.dropped(), 4);
}

#[test]
fn a_new_controller_command_cancels_a_pending_data_byte() {
    let mut k = I8042::new();
    let before = k.command_byte();
    k.write(0x64, 0x60); // next data byte would be the command byte
    k.write(0x64, 0xAA); // a different command: the pending write is gone
    k.write(0x60, 0x12); // so this is a keyboard command, not the command byte
    assert_eq!(k.command_byte(), before);
}

#[test]
fn a7_and_a8_set_and_clear_the_aux_disable_bit_0x20() {
    let mut k = I8042::new();
    assert_eq!(k.command_byte(), 0x45);
    k.write(0x64, 0xA7);
    assert_eq!(k.command_byte(), 0x65);
    k.write(0x64, 0xA8);
    assert_eq!(k.command_byte(), 0x45);
    k.write(0x64, 0xAD);
    assert_eq!(k.command_byte(), 0x55);
    k.write(0x64, 0xAE);
    assert_eq!(k.command_byte(), 0x45);
}

#[test]
fn the_zero_answer_commands_queue_one_byte_each() {
    for cmd in [0xA9, 0xAB, 0xC0, 0xE0] {
        let mut k = I8042::new();
        k.write(0x64, cmd);
        assert_eq!(k.pending_output(), 1, "{cmd:#x}");
        assert_eq!(k.read(0x64).unwrap() & 1, 1, "{cmd:#x}");
        assert_eq!(k.read(0x60), Some(0x00), "{cmd:#x}");
        assert_eq!(k.pending_output(), 0, "{cmd:#x}");
    }
}

#[test]
fn only_even_f0_to_ff_commands_request_a_reset() {
    for cmd in 0xF0..=0xFFu8 {
        let mut k = I8042::new();
        k.write(0x64, cmd);
        assert_eq!(k.reset_requests(), u32::from(cmd & 1 == 0), "{cmd:#x}");
    }
}

#[test]
fn keyboard_commands_with_an_argument_ack_twice_and_the_plain_ones_ack_once() {
    for cmd in [0xED, 0xF0, 0xF3] {
        let mut k = I8042::new();
        k.write(0x60, cmd);
        assert_eq!(k.pending_output(), 1, "{cmd:#x}");
        assert_eq!(k.read(0x60), Some(0xFA), "{cmd:#x}");
        k.write(0x60, 0x00); // the argument
        assert_eq!(k.read(0x60), Some(0xFA), "{cmd:#x} argument");
        assert_eq!(k.pending_output(), 0, "{cmd:#x}");
    }
    for cmd in [0xF4, 0xF5, 0xF6] {
        let mut k = I8042::new();
        k.write(0x60, cmd);
        assert_eq!(k.pending_output(), 1, "{cmd:#x}");
        assert_eq!(k.read(0x60), Some(0xFA), "{cmd:#x}");
    }
    let mut k = I8042::new();
    k.write(0x60, 0xF7); // outside the table: resend request
    assert_eq!(k.read(0x60), Some(0xFE));
}

// ---- dma --------------------------------------------------------------------------------------------------------

#[test]
fn the_dma_bases_are_pinned() {
    assert_eq!(dma::FIRST_BASE, 0x00);
    assert_eq!(dma::PAGE_BASE, 0x80);
    assert_eq!(dma::SECOND_BASE, 0xC0);
}

/// Writes a 16-bit value to a channel register through the low then the high byte.
fn write16(d: &mut Dma, port: u16, v: u16) {
    assert!(d.write(port, v as u8));
    assert!(d.write(port, (v >> 8) as u8));
}

fn read16(d: &mut Dma, port: u16) -> u16 {
    let lo = d.read(port).unwrap();
    let hi = d.read(port).unwrap();
    u16::from(lo) | u16::from(hi) << 8
}

#[test]
fn every_address_and_count_register_of_both_controllers_round_trips() {
    let mut d = Dma::new();
    // controller 0: ports 0..=7; controller 1: ports 0xC0 + 2 * reg
    for reg in 0..8u16 {
        write16(&mut d, reg, 0x1100 + reg * 0x0101);
        write16(&mut d, 0xC0 + reg * 2, 0x2200 + reg * 0x0101);
    }
    for reg in 0..8u16 {
        assert_eq!(read16(&mut d, reg), 0x1100 + reg * 0x0101, "ctl0 reg {reg}");
        assert_eq!(
            read16(&mut d, 0xC0 + reg * 2),
            0x2200 + reg * 0x0101,
            "ctl1 reg {reg}"
        );
    }
}

#[test]
fn rewriting_the_low_byte_keeps_the_high_byte_and_drops_the_old_low_byte() {
    let mut d = Dma::new();
    write16(&mut d, 0x00, 0x01FF);
    assert!(d.write(0x0C, 0)); // clear the byte flip-flop
    assert!(d.write(0x00, 0x00)); // low byte only
    assert!(d.write(0x0C, 0));
    assert_eq!(d.read(0x00), Some(0x00));
    assert_eq!(d.read(0x00), Some(0x01));
    // and the high byte write keeps the low byte
    assert!(d.write(0x0C, 0));
    write16(&mut d, 0x02, 0x00AB);
    assert!(d.write(0x0C, 0));
    assert!(d.write(0x02, 0xAB));
    assert!(d.write(0x02, 0x7F));
    assert!(d.write(0x0C, 0));
    assert_eq!(read16(&mut d, 0x02), 0x7FAB);
}

#[test]
fn clearing_the_flip_flop_makes_the_next_access_the_low_byte() {
    let mut d = Dma::new();
    assert!(d.write(0x00, 0x34)); // flip-flop now high
    assert!(d.write(0x0C, 0xFF)); // clear
    assert!(d.write(0x00, 0x56)); // low byte again, not the high byte
    assert!(d.write(0x0C, 0));
    assert_eq!(d.read(0x00), Some(0x56));
}

#[test]
fn page_registers_and_controller_writes_report_a_claimed_write() {
    let mut d = Dma::new();
    for p in 0x80..=0x8Fu16 {
        assert!(d.write(p, p as u8), "{p:#x}");
    }
    for p in 0x80..=0x8Fu16 {
        assert_eq!(d.read(p), Some(p as u8));
    }
    assert!(d.write(0x08, 0));
    assert!(d.write(0xD0, 0));
    assert!(!d.write(0xC1, 0));
    assert!(!d.write(0x10, 0));
    assert_eq!(d.read(0xC1), None);
}

#[test]
fn the_second_controller_claims_even_ports_c0_to_de_only() {
    assert!(Dma::claims(0xDE));
    assert!(!Dma::claims(0xDF));
    assert!(!Dma::claims(0xE0));
    assert!(!Dma::claims(0xBF));
    let mut d = Dma::new();
    assert!(d.write(0xDE, 0x05)); // controller 1 register 0xF: mask
    assert_eq!(d.mask(1), 0x05);
    assert_eq!(d.read(0xDE), Some(0x05));
}

#[test]
fn the_mask_of_a_missing_controller_is_all_masked() {
    let d = Dma::new();
    assert_eq!(d.mask(0), 0x0F);
    assert_eq!(d.mask(1), 0x0F);
    assert_eq!(d.mask(2), 0x0F);
    assert_eq!(d.mask(99), 0x0F);
}

// ---- vga --------------------------------------------------------------------------------------------------------

#[test]
fn the_crtc_index_ports_are_pinned() {
    assert_eq!(vga::MONO_INDEX, 0x3B4);
    assert_eq!(vga::COLOR_INDEX, 0x3D4);
}

#[test]
fn in_colour_mode_the_mono_ports_read_ff_and_ignore_writes_and_the_colour_ports_work() {
    let mut v = Vga::new(); // misc 0x67: colour
    for p in [0x3B4, 0x3B5, 0x3BA] {
        assert_eq!(v.read(p), Some(0xFF), "{p:#x}");
        assert!(v.write(p, 0x05), "{p:#x}");
    }
    assert!(v.write(0x3D4, 0x0E));
    assert!(v.write(0x3D5, 0x12));
    assert_eq!(v.read(0x3D4), Some(0x0E));
    assert_eq!(v.read(0x3D5), Some(0x12));
    // the ignored mono writes changed nothing
    assert!(v.write(0x3B4, 0x0F));
    assert!(v.write(0x3B5, 0x99));
    assert_eq!(v.read(0x3D4), Some(0x0E));
    assert_eq!(v.read(0x3D5), Some(0x12));
    // input status: bit 3 toggles
    assert_eq!(v.read(0x3DA), Some(0x09));
    assert_eq!(v.read(0x3DA), Some(0x00));
    assert!(v.write(0x3DA, 0)); // feature control: claimed, ignored
}

#[test]
fn in_mono_mode_the_colour_ports_read_ff_and_the_mono_ports_work() {
    let mut v = Vga::new();
    assert!(v.write(0x3C2, 0x66)); // bit 0 clear: mono
    for p in [0x3D4, 0x3D5, 0x3DA] {
        assert_eq!(v.read(p), Some(0xFF), "{p:#x}");
        assert!(v.write(p, 0x05), "{p:#x}");
    }
    // the ignored colour writes changed nothing: register 0 of the CRTC is still zero
    assert!(v.write(0x3B4, 0x00));
    assert_eq!(v.read(0x3B5), Some(0x00));
    assert!(v.write(0x3B4, 0x0F));
    assert!(v.write(0x3B5, 0x34));
    assert_eq!(v.read(0x3B4), Some(0x0F));
    assert_eq!(v.read(0x3B5), Some(0x34));
    assert_eq!(v.read(0x3BA), Some(0x09));
    assert_eq!(v.read(0x3BA), Some(0x00));
    assert!(v.write(0x3BA, 0));
    assert_eq!(v.cursor(), 0x0034);
}

#[test]
fn crtc_index_31_and_sequencer_index_7_are_reachable() {
    let mut v = Vga::new();
    assert!(v.write(0x3D4, 0x1F));
    assert_eq!(v.read(0x3D4), Some(0x1F));
    assert!(v.write(0x3D5, 0xAB));
    assert_eq!(v.read(0x3D5), Some(0xAB));
    assert!(v.write(0x3D4, 0x1E));
    assert_eq!(v.read(0x3D5), Some(0x00));

    assert!(v.write(0x3C4, 0x07));
    assert_eq!(v.read(0x3C4), Some(0x07));
    assert!(v.write(0x3C5, 0xCD));
    assert_eq!(v.read(0x3C5), Some(0xCD));
    assert!(v.write(0x3C4, 0x06));
    assert_eq!(v.read(0x3C5), Some(0x00));
}

#[test]
fn attribute_index_31_is_reachable_through_the_flip_flop() {
    let mut v = Vga::new();
    assert!(v.write(0x3C0, 0x1F)); // index
    assert_eq!(v.read(0x3C0), Some(0x1F));
    assert!(v.write(0x3C0, 0x5A)); // data into attr[31]
    assert_eq!(v.read(0x3C1), Some(0x5A));
    assert!(v.write(0x3C0, 0x1E)); // index 30
    assert!(v.write(0x3C0, 0x00));
    assert_eq!(v.read(0x3C1), Some(0x00));
}

#[test]
fn the_unused_vga_ports_read_ff_and_are_claimed_for_writes() {
    let mut v = Vga::new();
    assert_eq!(v.read(0x3CB), Some(0xFF));
    assert_eq!(v.read(0x3CD), Some(0xFF));
    for p in [0x3C1, 0x3CA, 0x3CB, 0x3CC, 0x3CD] {
        assert!(v.write(p, 0x00), "{p:#x}");
    }
    assert_eq!(v.read(0x3CC), Some(0x67)); // misc output is read-only through 0x3CC
    assert_eq!(v.read(0x3C2), Some(0x00));
    assert_eq!(v.read(0x3CA), Some(0x00));
}

#[test]
fn setting_a_dac_index_restarts_the_component_cycle() {
    let mut v = Vga::new();
    // one component written, then the write index is set again: the next three land in entry 0
    assert!(v.write(0x3C8, 0));
    assert!(v.write(0x3C9, 0x11));
    assert!(v.write(0x3C8, 0));
    for c in [0x21u8, 0x22, 0x23] {
        assert!(v.write(0x3C9, c));
    }
    assert!(v.write(0x3C7, 0));
    assert_eq!(
        [v.read(0x3C9), v.read(0x3C9), v.read(0x3C9)],
        [Some(0x21), Some(0x22), Some(0x23)]
    );
    // after a partial read, setting the read index restarts the cycle at component 0
    assert!(v.write(0x3C7, 0));
    assert_eq!(v.read(0x3C9), Some(0x21));
    assert!(v.write(0x3C7, 0));
    assert_eq!(v.read(0x3C9), Some(0x21));
    // a partial write followed by a read index set also restarts the shared cycle
    assert!(v.write(0x3C8, 1));
    assert!(v.write(0x3C9, 0x31));
    assert!(v.write(0x3C7, 0));
    assert_eq!(v.read(0x3C9), Some(0x21));
}

// ---- pcmisc -----------------------------------------------------------------------------------------------------

#[test]
fn the_router_claims_each_device_and_nothing_else() {
    assert_eq!(pcmisc::PORT_SYSCTL_A, 0x92);
    for p in [
        0x60, 0x64, 0x92, 0x00, 0x0F, 0x80, 0x8F, 0xC0, 0xDE, 0x3C0, 0x3DA, 0x3B4,
    ] {
        assert!(LegacyPc::claims(p), "{p:#x}");
    }
    for p in [0x61, 0x70, 0x91, 0x93, 0x10, 0x90, 0xDF, 0x3BB, 0x3E0] {
        assert!(!LegacyPc::claims(p), "{p:#x}");
    }
    let mut pc = LegacyPc::new();
    assert_eq!(pc.read(0x91), None);
    assert!(!pc.write(0x91, 0));
    assert!(pc.read(0x92).is_some());
}

#[test]
fn reading_port_92_is_counted_and_shows_the_a20_bit() {
    let mut pc = LegacyPc::new();
    assert_eq!(pc.counts().sysctl, 0);
    assert_eq!(pc.read(0x92), Some(0x02)); // A20 starts enabled
    assert_eq!(pc.counts().sysctl, 1);
    assert_eq!(pc.read(0x92), Some(0x02));
    assert_eq!(pc.counts().sysctl, 2);
    assert_eq!(pc.counts().accesses(), 2);
}

#[test]
fn only_bit_0_of_port_92_requests_a_reset_and_the_write_is_claimed() {
    let mut pc = LegacyPc::new();
    assert!(pc.write(0x92, 0x02));
    assert!(!pc.reset_requested());
    assert_eq!(pc.counts().reset_requests, 0);
    assert!(pc.write(0x92, 0xC2));
    assert!(!pc.reset_requested());
    assert_eq!(pc.counts().sysctl, 2);
    assert!(pc.write(0x92, 0x03));
    assert!(pc.reset_requested());
    assert_eq!(pc.counts().reset_requests, 1);
}
