//! Guest memory as the device models see it.
//!
//! [`GuestMemory`] is the one byte-access trait: `read` and `write` on a caller's buffer. Loaders extend it (see
//! `hypervkit_boot::elf::BootMemory`); interfaces that mean something else, such as string instructions through the guest's
//! page tables or a responder's write-only window, keep traits of their own.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

/// Byte access to guest-physical memory. Both methods return `false` when any part of the range is not backed;
/// a failed call leaves the caller to treat the access as a fault.
pub trait GuestMemory {
    /// Fill `buf` from guest-physical address `gpa`.
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool;
    /// Copy `buf` to guest-physical address `gpa`.
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool;

    /// `len` bytes at `gpa` in a new vector, or `None` if any of them is not backed.
    ///
    /// The default allocates `len` bytes before it asks, so a caller bounds `len` first. An implementation that can
    /// refuse a range without allocating overrides this.
    fn read_vec(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0; len];
        self.read(gpa, &mut out).then_some(out)
    }
}

/// Read through `mem`, refusing without calling it when `gpa + buf.len()` wraps the 64-bit address space.
///
/// A caller that goes through this function or [`write_checked`] never shows a [`GuestMemory`] implementation a range
/// that wraps, so the implementation need not check for it itself.
pub fn read_checked<M: GuestMemory + ?Sized>(mem: &M, gpa: u64, buf: &mut [u8]) -> bool {
    gpa.checked_add(buf.len() as u64).is_some() && mem.read(gpa, buf)
}

/// Write through `mem`, refusing without calling it when `gpa + buf.len()` wraps the 64-bit address space.
pub fn write_checked<M: GuestMemory + ?Sized>(mem: &mut M, gpa: u64, buf: &[u8]) -> bool {
    gpa.checked_add(buf.len() as u64).is_some() && mem.write(gpa, buf)
}

/// The byte range of `len` bytes at `gpa` in a flat block of `size` bytes, if all of it is inside.
fn range(size: usize, gpa: u64, len: usize) -> Option<core::ops::Range<usize>> {
    let start = usize::try_from(gpa).ok()?;
    let end = start.checked_add(len)?;
    (end <= size).then_some(start..end)
}

/// A flat block whose first byte is guest-physical address 0.
impl GuestMemory for [u8] {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        match range(self.len(), gpa, buf.len()) {
            Some(r) => {
                buf.copy_from_slice(&self[r]);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        match range(self.len(), gpa, buf.len()) {
            Some(r) => {
                self[r].copy_from_slice(buf);
                true
            }
            None => false,
        }
    }
}

/// A flat, zero-based guest memory backed by a `Vec`, for tests and for hosts that map one block.
#[derive(Debug, Clone, Default)]
pub struct VecMemory {
    bytes: Vec<u8>,
}

impl VecMemory {
    /// `len` zero bytes at guest-physical addresses `0..len`.
    #[must_use]
    pub fn new(len: usize) -> Self {
        Self {
            bytes: vec![0; len],
        }
    }

    /// The backing bytes.
    #[must_use]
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
        self.bytes.as_slice().read(gpa, buf)
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        self.bytes.as_mut_slice().write(gpa, buf)
    }
}

#[cfg(test)]
mod tests;
