//! Pure models of legacy Ethernet cards: an NE2000 PCI ([`ne2k`]) and an Intel e1000 ([`e1000`]).
//!
//! Nothing here performs I/O or starts a partition. A caller routes the card's port or memory accesses to the model,
//! hands it the Ethernet frames the host side has for the guest, drains the frames the guest sent, and delivers the
//! interrupt line the model reports. The e1000 reads and writes guest memory through [`GuestMemory`]; the NE2000 has
//! none (programmed I/O only).
//!
//! # Sources
//!
//! Every register fact comes from reading the `netdde` driver of the GNU Hurd installer image with a decompiler, not
//! from a datasheet (`docs/targets/legacy.md` sections 16.27 to 16.30: no datasheet is served by the catalogue). Each
//! constant says where it was read; a fact the driver does not show is marked `unconfirmed`.

#![allow(clippy::doc_markdown)] // register names are prose, not code
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]

pub mod e1000;
pub mod ne2k;

/// Byte access to guest-physical memory, as the device model sees it. Both methods return `false` when any part of
/// the range is not backed; the model counts that as a fault and never panics.
pub trait GuestMemory {
    /// Fill `buf` from guest-physical address `gpa`.
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool;
    /// Copy `buf` to guest-physical address `gpa`.
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool;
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

    /// The backing bytes, mutable (a test seeds descriptors with it).
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl GuestMemory for VecMemory {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(gpa) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match self.bytes.get(start..end) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        let Ok(start) = usize::try_from(gpa) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match self.bytes.get_mut(start..end) {
            Some(dst) => {
                dst.copy_from_slice(buf);
                true
            }
            None => false,
        }
    }
}
