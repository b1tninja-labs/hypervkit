use super::*;

#[test]
fn reads_and_writes_inside_the_block_and_refuses_outside() {
    let mut m = VecMemory::new(16);
    assert!(m.write(4, &[1, 2, 3]));
    let mut b = [0u8; 3];
    assert!(m.read(4, &mut b));
    assert_eq!(b, [1, 2, 3]);
    assert!(m.write(13, &[9, 9, 9]));
    assert!(!m.write(14, &[9, 9, 9]));
    assert!(!m.read(u64::MAX, &mut b));
    assert!(!m.read(16, &mut b));
}

/// Records whether it was called, to show the wrap is refused before the implementation sees it.
#[derive(Default)]
struct Spy {
    calls: core::cell::Cell<u32>,
}

impl GuestMemory for Spy {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
    fn write(&mut self, _: u64, _: &[u8]) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
}

#[test]
fn a_range_that_wraps_the_address_space_never_reaches_the_memory() {
    let mut spy = Spy::default();
    let mut b = [0u8; 4];
    assert!(!read_checked(&spy, u64::MAX - 2, &mut b));
    assert!(!write_checked(&mut spy, u64::MAX, &[1]));
    assert_eq!(spy.calls.get(), 0);
    // The last byte of the address space is a legal one-byte range, and an empty range is always fine.
    assert!(write_checked(&mut spy, u64::MAX, &[]));
    assert!(read_checked(&spy, u64::MAX - 4, &mut b));
    assert_eq!(spy.calls.get(), 2);
}
