//! `WHvGetVirtualProcessorXsaveState` / `WHvSetVirtualProcessorXsaveState` (`WinHvPlatform.h:254-281`, x64 only).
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
            let mut buf = vec![0u8; size];
            let mut written: u32 = 0;
            let cap = u32::try_from(size).map_err(|_| E_INVALIDARG)?;
            // SAFETY: `buf` is a live buffer of `cap` bytes and `written` a live `u32`; the handle is live.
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
                size = (written as usize).max(size * 2).min(MAX_TRY);
                continue;
            }
            if hr < 0 {
                return Err(HResult(hr));
            }
            buf.truncate((written as usize).min(size));
            return Ok(buf);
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
        // SAFETY: `state` is a live buffer of `size` bytes; the handle is live.
        let hr = unsafe {
            ffi::WHvSetVirtualProcessorXsaveState(self.handle, vp, state.as_ptr().cast(), size)
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insufficient_buffer_is_the_winerror_value() {
        assert_eq!(WHV_E_INSUFFICIENT_BUFFER.cast_unsigned(), 0x8037_0301);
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
