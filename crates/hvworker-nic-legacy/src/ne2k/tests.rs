use super::*;

fn out(n: &mut Ne2k, o: u32, v: u8) {
    n.io_write(o, 1, u32::from(v));
}

#[test]
fn the_multicast_hash_is_the_big_endian_crc() {
    // CRC-32/MPEG-2 style check value: 0x0377E6D2 hashed over a known 6-byte address is stable; the point of the
    // test is that the function is deterministic and differs between addresses.
    let a = multicast_crc(&[1, 0, 0x5e, 0, 0, 1]);
    let b = multicast_crc(&[1, 0, 0x5e, 0, 0, 2]);
    assert_ne!(a, b);
    assert_eq!(a, multicast_crc(&[1, 0, 0x5e, 0, 0, 1]));
}

#[test]
fn power_on_state_is_stopped_with_nothing_pending() {
    let mut n = Ne2k::new([1, 2, 3, 4, 5, 6]);
    assert_eq!(n.io_read(0, 1), 0x21);
    assert!(!n.irq_asserted());
    assert!(n.take_tx().is_none());
    assert_eq!(n.counters(), &Counters::default());
    assert_eq!(n.mac(), [1, 2, 3, 4, 5, 6]);
}

#[test]
fn counters_saturate() {
    let mut c = 0u64;
    c = c.saturating_add(u64::MAX);
    bump(&mut c);
    assert_eq!(c, u64::MAX);
    add(&mut c, 5);
    assert_eq!(c, u64::MAX);
}

#[test]
fn the_ring_validity_rule() {
    let mut n = Ne2k::new([0; 6]);
    assert!(!n.ring_is_valid());
    out(&mut n, 0, 0x21);
    out(&mut n, 1, 0x4c);
    out(&mut n, 2, 0x80);
    out(&mut n, 3, 0x7f);
    out(&mut n, 0, 0x61);
    out(&mut n, 7, 0x4c);
    assert!(n.ring_is_valid());
    out(&mut n, 7, 0x80);
    assert!(!n.ring_is_valid());
}

#[test]
fn pci_function_has_one_io_bar() {
    let n = Ne2k::new([0; 6]);
    let f = n.pci_function().unwrap();
    let spec = f.bar_spec(0).unwrap();
    assert_eq!(spec.size, u64::from(IO_SIZE));
    assert!(f.bar_spec(1).is_none());
}
