//! The small PC platform devices behind [`ChipsetHost::with_legacy_pc`]: claims, sizes, the CMOS image, the report line, and
//! that nothing changes without the call.

use super::*;
use crate::clock::ManualClock;

const BASE: i64 = 1_800_000_000;
const MIB: u64 = 1 << 20;

fn access(write: bool, size: u8) -> IoAccess {
    IoAccess { write, size }
}

fn pc_host(ram: u64) -> ChipsetHost {
    let clock = Arc::new(ManualClock::new());
    ChipsetHost::new(clock, BASE)
        .with_legacy(None, &[])
        .with_legacy_pc(ram)
}

fn outb(h: &mut ChipsetHost, port: u16, value: u8) {
    h.port_io(port, access(true, 1), u64::from(value));
}

fn inb(h: &mut ChipsetHost, port: u16) -> u8 {
    (h.port_io(port, access(false, 1), 0) & 0xff) as u8
}

fn cmos(h: &mut ChipsetHost, reg: u8) -> u8 {
    outb(h, 0x70, reg);
    inb(h, 0x71)
}

fn cmos_word(h: &mut ChipsetHost, reg: u8) -> u16 {
    u16::from(cmos(h, reg)) | u16::from(cmos(h, reg + 1)) << 8
}

#[test]
fn the_cmos_memory_bytes_follow_the_guest_ram_size() {
    let mut h = pc_host(64 * MIB);
    assert_eq!(cmos_word(&mut h, 0x15), 640);
    assert_eq!(cmos_word(&mut h, 0x17), 63 * 1024);
    assert_eq!(cmos_word(&mut h, 0x30), 63 * 1024);
    assert_eq!(cmos_word(&mut h, 0x34), 48 * 16);
    assert_eq!(cmos(&mut h, 0x0F), 0);
    assert_eq!(cmos(&mut h, 0x10), 0);
    let mut small = pc_host(8 * MIB);
    assert_eq!(cmos_word(&mut small, 0x17), 7 * 1024);
    assert_eq!(cmos_word(&mut small, 0x34), 0);
}

#[test]
fn without_with_legacy_pc_the_cmos_is_blank_and_the_ports_are_unclaimed() {
    let clock = Arc::new(ManualClock::new());
    let mut plain = ChipsetHost::new(clock.clone(), BASE).with_legacy(None, &[]);
    assert_eq!(cmos(&mut plain, 0x15), 0);
    for port in [0x60, 0x64, 0x92, 0x80, 0x0C, 0x3D4, 0x3DA] {
        assert!(!plain.claims_port_here(port), "{port:#x}");
    }
    assert!(plain.legacy_pc().is_none());
    assert!(!plain.pc_reset_requested());
    let mut bare = ChipsetHost::new(clock, BASE).with_legacy_pc(64 * MIB);
    assert!(bare.legacy_pc().is_none(), "needs the legacy devices");
    assert_eq!(cmos(&mut bare, 0x15), 0);
    assert!(!bare.claims_port_here(0x64));
}

#[test]
fn the_ports_are_claimed_once_attached() {
    let h = pc_host(64 * MIB);
    for port in [
        0x60, 0x64, 0x92, 0x00, 0x0F, 0x80, 0x8F, 0xC0, 0xDE, 0x3B4, 0x3C0, 0x3D4, 0x3DA,
    ] {
        assert!(h.claims_port_here(port), "{port:#x}");
    }
    for port in [0x3F0, 0x3F7, 0x378, 0x2F8, 0x61, 0xC1, 0x3F6] {
        assert!(!h.claims_port_here(port), "{port:#x}");
    }
}

#[test]
fn a20_is_toggled_through_the_8042_and_port_92() {
    let mut h = pc_host(64 * MIB);
    assert_eq!(inb(&mut h, 0x92) & 2, 2, "on when the guest starts");
    outb(&mut h, 0x64, 0xDD);
    assert_eq!(inb(&mut h, 0x92) & 2, 0);
    outb(&mut h, 0x64, 0xD0);
    assert_eq!(inb(&mut h, 0x60) & 2, 0);
    outb(&mut h, 0x92, 0x02);
    outb(&mut h, 0x64, 0xD0);
    assert_eq!(inb(&mut h, 0x60) & 2, 2);
    assert!(h.legacy_pc().unwrap().a20_enabled());
    assert!(!h.pc_reset_requested());
}

#[test]
fn a_reset_request_is_recorded_and_the_run_goes_on() {
    let mut h = pc_host(64 * MIB);
    outb(&mut h, 0x64, 0xFE);
    assert!(h.pc_reset_requested());
    assert_eq!(h.legacy_pc().unwrap().counts().reset_requests, 1);
}

#[test]
fn only_byte_accesses_are_served_the_rest_are_refused_like_every_legacy_register() {
    let mut h = pc_host(64 * MIB);
    assert_eq!(h.port_io(0x64, access(false, 2), 0), 0xffff);
    assert_eq!(h.port_io(0x92, access(true, 4), 0), 0);
    assert_eq!(h.legacy_pc().unwrap().counts().accesses(), 0);
    assert_eq!(h.report().refused, 2);
}

#[test]
fn a_read_merges_into_the_low_byte_of_rax_only() {
    let mut h = pc_host(64 * MIB);
    let rax = h.port_io(0x92, access(false, 1), 0xAABB_CC00);
    assert_eq!(rax, 0xAABB_CC02);
}

#[test]
fn the_report_has_a_pc_line_only_when_the_devices_were_touched() {
    let mut h = pc_host(64 * MIB);
    assert!(
        !h.report().log.iter().any(|l| l.starts_with("legacy pc")),
        "{:?}",
        h.report().log
    );
    outb(&mut h, 0x64, 0xDD);
    outb(&mut h, 0x92, 0x02);
    inb(&mut h, 0x3DA);
    let report = h.report();
    let line = report
        .log
        .iter()
        .find(|l| l.starts_with("legacy pc"))
        .expect("a line");
    assert_eq!(
        line,
        "legacy pc: kbc 1 port92 1 dma 0 vga 1 a20 on (changes 2) reset requests 0"
    );
}

#[test]
fn the_dma_page_registers_and_vga_cursor_work_through_the_host() {
    let mut h = pc_host(64 * MIB);
    outb(&mut h, 0x81, 0x5A);
    assert_eq!(inb(&mut h, 0x81), 0x5A);
    outb(&mut h, 0x3D4, 0x0F);
    outb(&mut h, 0x3D5, 0x21);
    outb(&mut h, 0x3D4, 0x0F);
    assert_eq!(inb(&mut h, 0x3D5), 0x21);
}

#[test]
fn ide_and_com1_still_answer_beside_the_pc_devices() {
    let mut h = pc_host(64 * MIB);
    outb(&mut h, 0x3F8 + 7, 0x5A); // scratch register
    assert_eq!(inb(&mut h, 0x3F8 + 7), 0x5A);
    assert_eq!(
        inb(&mut h, 0x3F6),
        0xFF,
        "no disk: the alternate status is unclaimed"
    );
}
