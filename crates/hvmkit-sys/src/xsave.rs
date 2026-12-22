//! `WHvGetVirtualProcessorXsaveState` / `WHvSetVirtualProcessorXsaveState` (`WinHvPlatform.h:258-281`, x64 only).
//! The header marks both deprecated in favour of `WHvGetVirtualProcessorState` /
//! `WHvSetVirtualProcessorState` with `WHvVirtualProcessorStateTypeXsaveState` (`WinHvPlatformDefs.h:3674`); they are
//! wrapped because they were asked for and still exist.

#![allow(unsafe_code)]

use crate::{E_INVALIDARG, HResult, Partition, ffi};

/// The smallest XSAVE area: 512-byte legacy region plus the 64-byte XSAVE header (Intel SDM vol. 1 §13.4; not from
/// the SDK headers, which give no size). Smaller buffers are refused before the call.
pub const XSAVE_MIN_SIZE: usize = 576;

/// `WHV_E_INSUFFICIENT_BUFFER` (`winerror.h:54391`, `0x80370301`).
const WHV_E_INSUFFICIENT_BUFFER: i32 = i32::from_ne_bytes(0x8037_0301_u32.to_ne_bytes());

/// One 64-byte unit. The XSAVE instructions need a 64-byte-aligned area and the header says nothing about the
/// alignment the platform copes with, so the buffers handed to it are built from these and not from a `Vec<u8>`.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Chunk([u8; 64]);

/// A zeroed 64-byte-aligned buffer of at least `bytes` bytes.
fn aligned_zeroed(bytes: usize) -> Vec<Chunk> {
    vec![Chunk([0; 64]); bytes.div_ceil(64)]
}

/// Largest buffer the get wrapper will try (the AMX-enabled XSAVE area is about 11 KiB).
const MAX_TRY: usize = 1 << 20;

impl Partition {
    /// Reads virtual processor `vp`'s XSAVE area (`WHvGetVirtualProcessorXsaveState`). Starts with a 4 KiB buffer and
    /// retries larger (up to 1 MiB) while the platform answers `WHV_E_INSUFFICIENT_BUFFER`. The returned vector is
    /// truncated to the bytes the platform wrote.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn xsave_state(&self, vp: u32) -> Result<Vec<u8>, HResult> {
        let mut size = 4096usize;
        loop {
            let mut buf = aligned_zeroed(size);
            let mut written: u32 = 0;
            let cap = u32::try_from(size).map_err(|_| E_INVALIDARG)?;
            // SAFETY: `buf` is a live, 64-byte-aligned buffer of at least `cap` bytes (`size` is a multiple of 64) and
            // `written` a live `u32`; the handle is live.
            let hr = unsafe {
                ffi::WHvGetVirtualProcessorXsaveState(
                    self.handle,
                    vp,
                    buf.as_mut_ptr().cast(),
                    cap,
                    &raw mut written,
                )
            };
            if hr == WHV_E_INSUFFICIENT_BUFFER && size < MAX_TRY {
                size = (written as usize)
                    .max(size * 2)
                    .min(MAX_TRY)
                    .next_multiple_of(64);
                continue;
            }
            if hr < 0 {
                return Err(HResult(hr));
            }
            let n = (written as usize).min(size);
            return Ok(buf.iter().flat_map(|c| c.0).take(n).collect());
        }
    }

    /// Writes virtual processor `vp`'s XSAVE area (`WHvSetVirtualProcessorXsaveState`). Only the exact bytes
    /// [`Partition::xsave_state`] returned (or a deliberate edit of them) are meaningful.
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `state` is shorter than [`XSAVE_MIN_SIZE`], longer than
    /// `u32::MAX`, or not a multiple of 8 bytes; otherwise the failed `HRESULT`.
    pub fn set_xsave_state(&self, vp: u32, state: &[u8]) -> Result<(), HResult> {
        if state.len() < XSAVE_MIN_SIZE || state.len() % 8 != 0 {
            return Err(E_INVALIDARG);
        }
        let size = u32::try_from(state.len()).map_err(|_| E_INVALIDARG)?;
        let mut aligned = aligned_zeroed(state.len());
        for (chunk, src) in aligned.iter_mut().zip(state.chunks(64)) {
            chunk.0[..src.len()].copy_from_slice(src);
        }
        // SAFETY: `aligned` is a live, 64-byte-aligned buffer holding `size` bytes of state (and zero padding to
        // a multiple of 64 that the call does not read); the handle is live.
        let hr = unsafe {
            ffi::WHvSetVirtualProcessorXsaveState(self.handle, vp, aligned.as_ptr().cast(), size)
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insufficient_buffer_is_the_winerror_value() {
        assert_eq!(
            u32::from_ne_bytes(WHV_E_INSUFFICIENT_BUFFER.to_ne_bytes()),
            0x8037_0301
        );
    }

    #[test]
    fn platform_buffers_are_sixty_four_byte_aligned_and_zeroed() {
        for bytes in [1, 63, 64, 576, 4096, 4097] {
            let b = aligned_zeroed(bytes);
            assert!(b.len() * 64 >= bytes);
            assert_eq!(b.as_ptr() as usize % 64, 0);
            assert!(b.iter().all(|c| c.0 == [0; 64]));
        }
    }

    #[test]
    fn short_or_ragged_states_are_refused_before_the_platform_is_called() {
        let p = core::mem::ManuallyDrop::new(Partition {
            handle: core::ptr::null_mut(),
        });
        assert_eq!(p.set_xsave_state(0, &[]), Err(E_INVALIDARG));
        assert_eq!(p.set_xsave_state(0, &[0; 575]), Err(E_INVALIDARG));
        assert_eq!(p.set_xsave_state(0, &[0; 577]), Err(E_INVALIDARG));
    }
}
