//! The Windows Hypervisor Platform layer of `hvworker`: the only crate that may contain `unsafe` (`PLAN.md`, D2).
//!
//! Declarations come from the Windows SDK's `WinHvPlatform.h` and `WinHvPlatformDefs.h` (10.0.26100.0, read from disk:
//! `docs/sources.md`, S9). This first step asks the platform one question and creates no partition.

/// A failed `HRESULT` from the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HResult(pub i32);

/// `WHvCapabilityCodeHypervisorPresent` (`WHV_CAPABILITY_CODE`, `WinHvPlatformDefs.h`).
const CAPABILITY_HYPERVISOR_PRESENT: u32 = 0;

#[allow(unsafe_code)]
mod ffi {
    #[link(name = "WinHvPlatform")]
    unsafe extern "system" {
        /// `HRESULT WHvGetCapability(WHV_CAPABILITY_CODE, VOID*, UINT32, UINT32*)`.
        pub fn WHvGetCapability(
            code: u32,
            buffer: *mut core::ffi::c_void,
            size: u32,
            written: *mut u32,
        ) -> i32;
    }
}

/// Asks the platform whether the hypervisor is present (`WHvGetCapability`, `HypervisorPresent`, a `BOOL`).
///
/// Creates no partition and changes nothing on the host.
///
/// # Errors
///
/// The failed `HRESULT` the call returned.
pub fn hypervisor_present() -> Result<bool, HResult> {
    let mut value: i32 = 0;
    let mut written: u32 = 0;
    #[allow(unsafe_code)]
    // SAFETY: `value` is a live 4-byte `BOOL` and `written` a live `u32`; the size passed is the size of `value`.
    let hr = unsafe {
        ffi::WHvGetCapability(
            CAPABILITY_HYPERVISOR_PRESENT,
            core::ptr::addr_of_mut!(value).cast(),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
            &raw mut written,
        )
    };
    if hr < 0 {
        Err(HResult(hr))
    } else {
        Ok(value != 0)
    }
}
