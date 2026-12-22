//! Guest memory as the device model sees it.

/// Byte access to guest-physical memory. Both methods return `false` when any part of the range is not backed;
/// a failed call leaves the caller to treat the access as a fault.
pub trait GuestMemory {
    /// Fill `buf` from guest-physical address `gpa`.
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool;
    /// Copy `buf` to guest-physical address `gpa`.
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool;
}

/// Read through `mem`, refusing without calling it when `gpa + buf.len()` wraps the 64-bit address space.
///
/// Every guest-memory access in this crate goes through this function or [`write_checked`], so a
/// [`GuestMemory`] implementation never sees a range that wraps and need not check for it itself.
pub(crate) fn read_checked<M: GuestMemory + ?Sized>(mem: &M, gpa: u64, buf: &mut [u8]) -> bool {
    gpa.checked_add(buf.len() as u64).is_some() && mem.read(gpa, buf)
}

/// Write through `mem`, refusing without calling it when `gpa + buf.len()` wraps the 64-bit address space.
pub(crate) fn write_checked<M: GuestMemory + ?Sized>(mem: &mut M, gpa: u64, buf: &[u8]) -> bool {
    gpa.checked_add(buf.len() as u64).is_some() && mem.write(gpa, buf)
}

/// A flat, zero-based guest memory backed by a `Vec`, for tests and for hosts that map one block.
#[derive(Debug, Clone, Default)]
pub struct VecMemory {
    bytes: Vec<u8>,
}

impl VecMemory {
    /// `len` zero bytes at guest-physical addresses `0..len`.
    pub fn new(len: usize) -> Self {
        Self {
            bytes: vec![0; len],
        }
    }

    /// The backing bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    fn range(&self, gpa: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(gpa).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.bytes.len()).then_some(start..end)
    }
}

impl GuestMemory for VecMemory {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        match self.range(gpa, buf.len()) {
            Some(r) => {
                buf.copy_from_slice(&self.bytes[r]);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        match self.range(gpa, buf.len()) {
            Some(r) => {
                self.bytes[r].copy_from_slice(buf);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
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
        calls: std::cell::Cell<u32>,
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
}
