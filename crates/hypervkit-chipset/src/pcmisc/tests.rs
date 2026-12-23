use super::*;

#[test]
fn port_92_shares_the_gate_with_the_8042() {
    let mut pc = LegacyPc::new();
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0x02), "enabled at power on");
    pc.write(PORT_SYSCTL_A, 0x00);
    assert!(!pc.a20_enabled());
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0x00));
    pc.write(KBC_STATUS, 0xDF);
    assert!(pc.a20_enabled());
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0x02));
    pc.write(KBC_STATUS, 0xDD);
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0x00));
    assert_eq!(pc.counts().a20_changes, 3);
}

#[test]
fn a_write_that_leaves_the_gate_alone_is_not_a_change() {
    let mut pc = LegacyPc::new();
    pc.write(PORT_SYSCTL_A, 0x02);
    pc.write(KBC_STATUS, 0xDF);
    assert_eq!(pc.counts().a20_changes, 0);
}

#[test]
fn port_92_bit_0_requests_a_reset_and_reads_back_zero() {
    let mut pc = LegacyPc::new();
    assert!(!pc.reset_requested());
    pc.write(PORT_SYSCTL_A, 0x03);
    assert!(pc.reset_requested());
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0x02));
    assert_eq!(pc.counts().reset_requests, 1);
}

#[test]
fn the_8042_reset_pulse_counts_with_port_92s() {
    let mut pc = LegacyPc::new();
    pc.write(KBC_STATUS, 0xFE);
    pc.write(PORT_SYSCTL_A, 0x03);
    assert_eq!(pc.counts().reset_requests, 2);
    assert!(pc.reset_requested());
}

#[test]
fn the_indicator_bits_are_remembered_and_the_rest_read_zero() {
    let mut pc = LegacyPc::new();
    pc.write(PORT_SYSCTL_A, 0xFC);
    assert_eq!(pc.read(PORT_SYSCTL_A), Some(0xC0));
}

#[test]
fn accesses_are_counted_per_device() {
    let mut pc = LegacyPc::new();
    pc.write(KBC_STATUS, 0xAA);
    pc.read(KBC_DATA);
    pc.write(PORT_SYSCTL_A, 2);
    pc.write(0x80, 0);
    pc.read(0x0C);
    pc.write(0x3D4, 1);
    pc.read(0x3DA);
    pc.read(0x3C0);
    let c = pc.counts();
    assert_eq!((c.kbc, c.sysctl, c.dma, c.vga), (2, 1, 2, 3));
    assert_eq!(c.accesses(), 8);
}

#[test]
fn unclaimed_ports_do_nothing_and_are_not_counted() {
    let mut pc = LegacyPc::new();
    for p in [0x61, 0x3F0, 0x3F7, 0x378, 0x2F8, 0x1F0, 0x70, 0x93, 0x20] {
        assert!(!LegacyPc::claims(p), "{p:#x}");
        assert_eq!(pc.read(p), None);
        assert!(!pc.write(p, 0xFF));
    }
    assert_eq!(pc.counts().accesses(), 0);
}

#[test]
fn a_gate_test_the_way_a_kernel_does_it_ends_enabled() {
    let mut pc = LegacyPc::new();
    // Disable by the 8042 output port, check, enable by 0x92, check.
    pc.write(KBC_STATUS, 0xD1);
    pc.write(KBC_DATA, 0xDD);
    pc.write(KBC_STATUS, 0xD0);
    assert_eq!(pc.read(KBC_DATA).unwrap() & 2, 0);
    let v = pc.read(PORT_SYSCTL_A).unwrap();
    pc.write(PORT_SYSCTL_A, v | 2);
    pc.write(KBC_STATUS, 0xD0);
    assert_eq!(pc.read(KBC_DATA).unwrap() & 2, 2);
    assert!(pc.a20_enabled());
}
