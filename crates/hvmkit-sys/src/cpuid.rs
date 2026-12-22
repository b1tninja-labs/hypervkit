//! What the partition answers for a CPUID leaf (`WHvGetVirtualProcessorCpuidOutput`, `WinHvPlatform.h:642-650`) and the
//! per-VP CPUID override property (`WHvPartitionPropertyCodeCpuidResultList2`, `WinHvPlatformDefs.h:2240`).

#![allow(unsafe_code)]

use crate::{HResult, Partition, ffi};

/// `WHvPartitionPropertyCodeCpuidResultList2` (`WinHvPlatformDefs.h:2240`); the buffer is an array of 48-byte
/// `WHV_X64_CPUID_RESULT2` (`WinHvPlatformDefs.h:2645-2655`).
pub const PROPERTY_CPUID_RESULT_LIST2: u32 = 0x0000_100D;

/// Size of one `WHV_X64_CPUID_RESULT2`.
pub const CPUID_RESULT2_SIZE: usize = 48;

/// The four registers of a `WHV_CPUID_OUTPUT` (16 bytes, `WinHvPlatformDefs.h:2632-2638`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuidOutput {
    /// EAX.
    pub eax: u32,
    /// EBX.
    pub ebx: u32,
    /// ECX.
    pub ecx: u32,
    /// EDX.
    pub edx: u32,
}

impl CpuidOutput {
    /// Decodes the platform's `[Eax, Ebx, Ecx, Edx]` layout.
    #[must_use]
    pub fn from_raw(raw: [u32; 4]) -> Self {
        Self {
            eax: raw[0],
            ebx: raw[1],
            ecx: raw[2],
            edx: raw[3],
        }
    }

    /// The platform's `[Eax, Ebx, Ecx, Edx]` layout.
    #[must_use]
    pub fn to_raw(self) -> [u32; 4] {
        [self.eax, self.ebx, self.ecx, self.edx]
    }
}

impl Partition {
    /// Reads what the partition returns to virtual processor `vp` for CPUID leaf `eax`, sub-leaf `ecx`
    /// (`WHvGetVirtualProcessorCpuidOutput`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn cpuid_output(&self, vp: u32, eax: u32, ecx: u32) -> Result<CpuidOutput, HResult> {
        let mut raw = [0u32; 4];
        // SAFETY: `raw` is a live 16-byte `WHV_CPUID_OUTPUT`; the handle is live.
        let hr = unsafe {
            ffi::WHvGetVirtualProcessorCpuidOutput(self.handle, vp, eax, ecx, raw.as_mut_ptr())
        };
        if hr < 0 {
            Err(HResult(hr))
        } else {
            Ok(CpuidOutput::from_raw(raw))
        }
    }

    /// Sets the per-VP CPUID override list (`WHvPartitionPropertyCodeCpuidResultList2`, 0x100D) from encoded
    /// 48-byte `WHV_X64_CPUID_RESULT2` entries. Must be called before [`Partition::setup`].
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn set_cpuid_results2(&self, entries: &[[u8; CPUID_RESULT2_SIZE]]) -> Result<(), HResult> {
        let bytes: Vec<u8> = entries.iter().flatten().copied().collect();
        self.set_property_raw(PROPERTY_CPUID_RESULT_LIST2, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_layout_is_eax_ebx_ecx_edx() {
        let out = CpuidOutput::from_raw([1, 2, 3, 4]);
        assert_eq!(
            out,
            CpuidOutput {
                eax: 1,
                ebx: 2,
                ecx: 3,
                edx: 4
            }
        );
        assert_eq!(out.to_raw(), [1, 2, 3, 4]);
    }

    #[test]
    fn property_code_and_entry_size_match_the_header() {
        assert_eq!(PROPERTY_CPUID_RESULT_LIST2, 0x100D);
        assert_eq!(CPUID_RESULT2_SIZE, 48);
    }
}
