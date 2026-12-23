//! The partition's memory block as [`hypervkit_mem::GuestMemory`]: guest-physical address `gpa` is the offset into it.

/// Guest memory as the device models and the VMBus rings see it.
pub struct Mem<'a>(pub &'a mut hypervkit_whv::GuestMemory);

impl hypervkit_mem::GuestMemory for Mem<'_> {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(bytes) = self.read_vec(gpa, buf.len()) else {
            return false;
        };
        buf.copy_from_slice(&bytes);
        true
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        usize::try_from(gpa).is_ok_and(|at| self.0.write(at, buf))
    }

    fn read_vec(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        self.0.read(usize::try_from(gpa).ok()?, len)
    }
}
