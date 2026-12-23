//! Dirty-page tracking: the map flags (`WinHvPlatformDefs.h:2357-2365`) and `WHvQueryGpaRangeDirtyBitmap`
//! (`WinHvPlatform.h:285-293`). Read-only: the bitmap is a query, no migration is attempted.

#![allow(unsafe_code)]

use crate::{E_INVALIDARG, HResult, Partition, ffi};

/// `WHvMapGpaRangeFlagRead` (`WinHvPlatformDefs.h:2360`).
pub const MAP_READ: u32 = 0x1;
/// `WHvMapGpaRangeFlagWrite` (`WinHvPlatformDefs.h:2361`).
pub const MAP_WRITE: u32 = 0x2;
/// `WHvMapGpaRangeFlagExecute` (`WinHvPlatformDefs.h:2362`).
pub const MAP_EXECUTE: u32 = 0x4;
/// `WHvMapGpaRangeFlagTrackDirtyPages` (`WinHvPlatformDefs.h:2363`).
pub const MAP_TRACK_DIRTY_PAGES: u32 = 0x8;
pub(crate) const MAP_FLAGS_MASK: u32 = MAP_READ | MAP_WRITE | MAP_EXECUTE | MAP_TRACK_DIRTY_PAGES;

const PAGE: u64 = 4096;

/// The number of `UINT64` words the bitmap for `size` bytes needs: one bit per 4 KiB page, rounded up to a whole word.
///
/// Returns `None` if `size` is zero or not a multiple of 4 KiB, or if the bitmap would not fit the `UINT32` byte size
/// the call takes. The header's SAL annotation (`RangeSizeInBytes / 4096 / 64`) counts words before rounding.
#[must_use]
pub fn dirty_bitmap_words(size: u64) -> Option<usize> {
    if size == 0 || size % PAGE != 0 {
        return None;
    }
    let words = (size / PAGE).div_ceil(64);
    let bytes = words.checked_mul(8)?;
    u32::try_from(bytes).ok()?;
    usize::try_from(words).ok()
}

impl Partition {
    /// Reads the dirty bitmap of `size` bytes at guest-physical `gpa` (`WHvQueryGpaRangeDirtyBitmap`): bit `n` of the
    /// returned words (little-endian bit order within each word) is page `n` of the range. The range should have been
    /// mapped with [`MAP_TRACK_DIRTY_PAGES`]; whether the platform clears bits on read is its own behaviour, which this
    /// wrapper does not alter.
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `gpa` or `size` is not 4 KiB aligned, `size` is zero, the range
    /// wraps, or the bitmap would not fit; otherwise the failed `HRESULT`.
    pub fn query_dirty_bitmap(&self, gpa: u64, size: u64) -> Result<Vec<u64>, HResult> {
        if gpa % PAGE != 0 || gpa.checked_add(size).is_none() {
            return Err(E_INVALIDARG);
        }
        let words = dirty_bitmap_words(size).ok_or(E_INVALIDARG)?;
        let bytes = u32::try_from(words * 8).map_err(|_| E_INVALIDARG)?;
        let mut bitmap = vec![0u64; words];
        // SAFETY: `bitmap` is a live buffer of exactly `bytes` bytes; the handle is live.
        let hr = unsafe {
            ffi::WHvQueryGpaRangeDirtyBitmap(self.handle, gpa, size, bitmap.as_mut_ptr(), bytes)
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(bitmap) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_match_the_header() {
        assert_eq!(
            (MAP_READ, MAP_WRITE, MAP_EXECUTE, MAP_TRACK_DIRTY_PAGES),
            (1, 2, 4, 8)
        );
        assert_eq!(MAP_FLAGS_MASK, 0xF);
    }

    #[test]
    fn bitmap_words_round_up_one_bit_per_page() {
        assert_eq!(dirty_bitmap_words(0), None);
        assert_eq!(dirty_bitmap_words(100), None);
        assert_eq!(dirty_bitmap_words(4096), Some(1));
        assert_eq!(dirty_bitmap_words(64 * 4096), Some(1));
        assert_eq!(dirty_bitmap_words(65 * 4096), Some(2));
        assert_eq!(dirty_bitmap_words(16 << 20), Some(64));
        assert_eq!(dirty_bitmap_words(!4095_u64), None);
    }

    #[test]
    fn bad_arguments_are_refused_before_the_platform_is_called() {
        // A null handle would be handed to the platform if validation let the call through; ManuallyDrop keeps
        // `Drop` (WHvDeletePartition) from running on it.
        let p = core::mem::ManuallyDrop::new(Partition {
            handle: core::ptr::null_mut(),
        });
        assert_eq!(p.query_dirty_bitmap(1, 4096), Err(E_INVALIDARG));
        assert_eq!(p.query_dirty_bitmap(0, 0), Err(E_INVALIDARG));
        assert_eq!(p.query_dirty_bitmap(0, 5000), Err(E_INVALIDARG));
        assert_eq!(p.query_dirty_bitmap(!4095_u64, 8192), Err(E_INVALIDARG));
    }
}
