//! `WHvTranslateGva` (`WinHvPlatform.h:139-149`): guest-virtual to guest-physical translation through the virtual
//! processor's current page tables. Flags `WinHvPlatformDefs.h:2372-2386`, result codes
//! `WinHvPlatformDefs.h:2427-2442`, result structure `WinHvPlatformDefs.h:2447-2453` (8 bytes).

#![allow(unsafe_code)]

use crate::{E_INVALIDARG, HResult, Partition, ffi};

/// `WHV_TRANSLATE_GVA_FLAGS`: a set of flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TranslateFlags(pub u32);

impl TranslateFlags {
    /// `WHvTranslateGvaFlagNone` (`WinHvPlatformDefs.h:2374`).
    pub const NONE: Self = Self(0);
    /// `WHvTranslateGvaFlagValidateRead` (`WinHvPlatformDefs.h:2375`).
    pub const VALIDATE_READ: Self = Self(0x1);
    /// `WHvTranslateGvaFlagValidateWrite` (`WinHvPlatformDefs.h:2376`).
    pub const VALIDATE_WRITE: Self = Self(0x2);
    /// `WHvTranslateGvaFlagValidateExecute` (`WinHvPlatformDefs.h:2377`).
    pub const VALIDATE_EXECUTE: Self = Self(0x4);
    /// `WHvTranslateGvaFlagPrivilegeExempt` (`WinHvPlatformDefs.h:2379`, x64 only).
    pub const PRIVILEGE_EXEMPT: Self = Self(0x8);
    /// `WHvTranslateGvaFlagSetPageTableBits` (`WinHvPlatformDefs.h:2381`).
    pub const SET_PAGE_TABLE_BITS: Self = Self(0x10);
    /// `WHvTranslateGvaFlagEnforceSmap` (`WinHvPlatformDefs.h:2383`, x64 only).
    pub const ENFORCE_SMAP: Self = Self(0x100);
    /// `WHvTranslateGvaFlagOverrideSmap` (`WinHvPlatformDefs.h:2384`, x64 only).
    pub const OVERRIDE_SMAP: Self = Self(0x200);

    const KNOWN: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x100 | 0x200;

    /// The union of two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every set bit is one the header defines.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 & !Self::KNOWN == 0
    }
}

/// `WHV_TRANSLATE_GVA_RESULT_CODE` (`WinHvPlatformDefs.h:2427-2442`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslateResult {
    /// `WHvTranslateGvaResultSuccess` (0).
    Success,
    /// `WHvTranslateGvaResultPageNotPresent` (1).
    PageNotPresent,
    /// `WHvTranslateGvaResultPrivilegeViolation` (2).
    PrivilegeViolation,
    /// `WHvTranslateGvaResultInvalidPageTableFlags` (3).
    InvalidPageTableFlags,
    /// `WHvTranslateGvaResultGpaUnmapped` (4).
    GpaUnmapped,
    /// `WHvTranslateGvaResultGpaNoReadAccess` (5).
    GpaNoReadAccess,
    /// `WHvTranslateGvaResultGpaNoWriteAccess` (6).
    GpaNoWriteAccess,
    /// `WHvTranslateGvaResultGpaIllegalOverlayAccess` (7).
    GpaIllegalOverlayAccess,
    /// `WHvTranslateGvaResultIntercept` (8).
    Intercept,
    /// A value the header does not define.
    Other(u32),
}

impl TranslateResult {
    /// Decodes the platform's value.
    #[must_use]
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Success,
            1 => Self::PageNotPresent,
            2 => Self::PrivilegeViolation,
            3 => Self::InvalidPageTableFlags,
            4 => Self::GpaUnmapped,
            5 => Self::GpaNoReadAccess,
            6 => Self::GpaNoWriteAccess,
            7 => Self::GpaIllegalOverlayAccess,
            8 => Self::Intercept,
            other => Self::Other(other),
        }
    }
}

/// What `WHvTranslateGva` returned: the result code and the guest-physical address (meaningful only on success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    /// The result code.
    pub result: TranslateResult,
    /// The translated guest-physical address.
    pub gpa: u64,
}

impl Partition {
    /// Translates guest-virtual `gva` as virtual processor `vp` would (`WHvTranslateGva`). A failed translation is not
    /// an error: it is a [`Translation`] whose `result` is not `Success`.
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `flags` has a bit the header does not define; otherwise the
    /// failed `HRESULT`.
    pub fn translate_gva(
        &self,
        vp: u32,
        gva: u64,
        flags: TranslateFlags,
    ) -> Result<Translation, HResult> {
        if !flags.is_valid() {
            return Err(E_INVALIDARG);
        }
        // `WHV_TRANSLATE_GVA_RESULT` is a `UINT32` result code followed by a reserved `UINT32` (8 bytes).
        let mut result = [0u32; 2];
        let mut gpa: u64 = 0;
        // SAFETY: `result` is a live 8-byte `WHV_TRANSLATE_GVA_RESULT` and `gpa` a live `UINT64`; the handle is live.
        let hr = unsafe {
            ffi::WHvTranslateGva(
                self.handle,
                vp,
                gva,
                flags.0,
                result.as_mut_ptr(),
                &raw mut gpa,
            )
        };
        if hr < 0 {
            Err(HResult(hr))
        } else {
            Ok(Translation {
                result: TranslateResult::from_raw(result[0]),
                gpa,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_structure_size_and_flag_values_match_the_header() {
        assert_eq!(size_of::<[u32; 2]>(), 8);
        assert_eq!(TranslateFlags::VALIDATE_READ.0, 1);
        assert_eq!(TranslateFlags::VALIDATE_WRITE.0, 2);
        assert_eq!(TranslateFlags::VALIDATE_EXECUTE.0, 4);
        assert_eq!(TranslateFlags::PRIVILEGE_EXEMPT.0, 8);
        assert_eq!(TranslateFlags::SET_PAGE_TABLE_BITS.0, 0x10);
        assert_eq!(TranslateFlags::ENFORCE_SMAP.0, 0x100);
        assert_eq!(TranslateFlags::OVERRIDE_SMAP.0, 0x200);
    }

    #[test]
    fn result_codes_decode() {
        for (raw, want) in [
            (0, TranslateResult::Success),
            (1, TranslateResult::PageNotPresent),
            (4, TranslateResult::GpaUnmapped),
            (8, TranslateResult::Intercept),
            (9, TranslateResult::Other(9)),
        ] {
            assert_eq!(TranslateResult::from_raw(raw), want);
        }
    }

    #[test]
    fn unknown_flag_bits_are_refused_before_the_platform_is_called() {
        let p = core::mem::ManuallyDrop::new(Partition {
            handle: core::ptr::null_mut(),
        });
        assert_eq!(
            p.translate_gva(0, 0, TranslateFlags(0x20)),
            Err(E_INVALIDARG)
        );
        assert_eq!(
            p.translate_gva(0, 0, TranslateFlags(0x8000_0000)),
            Err(E_INVALIDARG)
        );
        assert!(
            TranslateFlags::VALIDATE_READ
                .union(TranslateFlags::ENFORCE_SMAP)
                .is_valid()
        );
    }
}
