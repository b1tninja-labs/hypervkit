//! Typed accessors over `WHvGetCapability` (`WinHvPlatform.h:94-100`; codes `WinHvPlatformDefs.h:1385-1437`, the
//! output union `WinHvPlatformDefs.h:2576-2610`). Every query is read-only and creates no partition.
//!
//! Only the capabilities a monitor reads are wrapped; the nested-virtualization `Vmx*` codes
//! (`WinHvPlatformDefs.h:1417-1433`), the exception-exit bitmap and the MSR-exit bitmap are not.

#![allow(unsafe_code)]

use crate::{HResult, ffi};

/// `WHvCapabilityCodeFeatures` (`WinHvPlatformDefs.h:1388`).
const CODE_FEATURES: u32 = 0x0000_0001;
/// `WHvCapabilityCodeExtendedVmExits` (`WinHvPlatformDefs.h:1389`).
const CODE_EXTENDED_VM_EXITS: u32 = 0x0000_0002;
/// `WHvCapabilityCodeSchedulerFeatures` (`WinHvPlatformDefs.h:1395`).
const CODE_SCHEDULER_FEATURES: u32 = 0x0000_0006;
/// `WHvCapabilityCodeProcessorVendor` (`WinHvPlatformDefs.h:1398`).
const CODE_PROCESSOR_VENDOR: u32 = 0x0000_1000;
/// `WHvCapabilityCodeProcessorFeatures` (`WinHvPlatformDefs.h:1399`).
const CODE_PROCESSOR_FEATURES: u32 = 0x0000_1001;
/// `WHvCapabilityCodeProcessorClFlushSize` (`WinHvPlatformDefs.h:1400`).
const CODE_CL_FLUSH_SIZE: u32 = 0x0000_1002;
/// `WHvCapabilityCodeProcessorXsaveFeatures` (`WinHvPlatformDefs.h:1402`, x64 only).
const CODE_XSAVE_FEATURES: u32 = 0x0000_1003;
/// `WHvCapabilityCodeProcessorClockFrequency` (`WinHvPlatformDefs.h:1404`).
const CODE_CLOCK_FREQUENCY: u32 = 0x0000_1004;
/// `WHvCapabilityCodeInterruptClockFrequency` (`WinHvPlatformDefs.h:1406`, x64 only).
const CODE_INTERRUPT_CLOCK_FREQUENCY: u32 = 0x0000_1005;
/// `WHvCapabilityCodeProcessorFeaturesBanks` (`WinHvPlatformDefs.h:1408`).
const CODE_FEATURES_BANKS: u32 = 0x0000_1006;
/// `WHvCapabilityCodeProcessorFrequencyCap` (`WinHvPlatformDefs.h:1409`).
const CODE_FREQUENCY_CAP: u32 = 0x0000_1007;
/// `WHvCapabilityCodePhysicalAddressWidth` (`WinHvPlatformDefs.h:1414`).
const CODE_PHYSICAL_ADDRESS_WIDTH: u32 = 0x0000_100A;

#[repr(C, align(8))]
struct Buf<const N: usize>([u8; N]);

/// Calls `WHvGetCapability` with an exact `N`-byte output buffer.
fn query<const N: usize>(code: u32) -> Result<[u8; N], HResult> {
    let mut buf = Buf([0u8; N]);
    let mut written: u32 = 0;
    let size = u32::try_from(N).map_err(|_| crate::E_INVALIDARG)?;
    // SAFETY: `buf` is a live, 8-byte-aligned buffer of exactly `size` bytes and `written` a live `u32`.
    let hr = unsafe { ffi::WHvGetCapability(code, (&raw mut buf).cast(), size, &raw mut written) };
    if hr < 0 { Err(HResult(hr)) } else { Ok(buf.0) }
}

fn query_u64(code: u32) -> Result<u64, HResult> {
    query::<8>(code).map(u64::from_le_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

macro_rules! bit_set {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $f:ident = $bit:expr),* $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name(pub u64);
        impl $name {
            /// Whether bit `bit` of the raw 64-bit value is set.
            #[must_use]
            pub fn has(self, bit: u32) -> bool {
                bit < 64 && (self.0 >> bit) & 1 == 1
            }
            $($(#[$fm])* #[must_use] pub fn $f(self) -> bool { self.has($bit) })*
        }
    };
}

bit_set! {
    /// `WHV_CAPABILITY_FEATURES` as returned for x64 (`WinHvPlatformDefs.h:1440-1478`). Bit numbers are the x64
    /// layout; the accessors name the fields.
    CapabilityFeatures {
        /// `PartialUnmap` (bit 0).
        partial_unmap = 0,
        /// `LocalApicEmulation` (bit 1).
        local_apic_emulation = 1,
        /// `Xsave` (bit 2).
        xsave = 2,
        /// `DirtyPageTracking` (bit 3).
        dirty_page_tracking = 3,
        /// `SpeculationControl` (bit 4).
        speculation_control = 4,
        /// `ApicRemoteRead` (bit 5).
        apic_remote_read = 5,
        /// `IdleSuspend` (bit 6).
        idle_suspend = 6,
        /// `VirtualPciDeviceSupport` (bit 7).
        virtual_pci_device_support = 7,
        /// `IommuSupport` (bit 8).
        iommu_support = 8,
        /// `VpHotAddRemove` (bit 9).
        vp_hot_add_remove = 9,
        /// `DeviceAccessTracking` (bit 10).
        device_access_tracking = 10,
    }
}

bit_set! {
    /// `WHV_EXTENDED_VM_EXITS` as returned for x64 (`WinHvPlatformDefs.h:1480-1520`): which optional exit kinds the
    /// platform can deliver.
    ExtendedVmExits {
        /// `X64CpuidExit` (bit 0).
        cpuid_exit = 0,
        /// `X64MsrExit` (bit 1).
        msr_exit = 1,
        /// `ExceptionExit` (bit 2).
        exception_exit = 2,
        /// `X64RdtscExit` (bit 3).
        rdtsc_exit = 3,
        /// `X64ApicSmiExitTrap` (bit 4).
        apic_smi_exit_trap = 4,
        /// `HypercallExit` (bit 5).
        hypercall_exit = 5,
        /// `X64ApicInitSipiExitTrap` (bit 6).
        apic_init_sipi_exit_trap = 6,
        /// `X64ApicWriteLint0ExitTrap` (bit 7).
        apic_write_lint0_exit_trap = 7,
        /// `X64ApicWriteLint1ExitTrap` (bit 8).
        apic_write_lint1_exit_trap = 8,
        /// `X64ApicWriteSvrExitTrap` (bit 9).
        apic_write_svr_exit_trap = 9,
        /// `UnknownSynicConnection` (bit 10).
        unknown_synic_connection = 10,
        /// `RetargetUnknownVpciDevice` (bit 11).
        retarget_unknown_vpci_device = 11,
        /// `X64ApicWriteLdrExitTrap` (bit 12).
        apic_write_ldr_exit_trap = 12,
        /// `X64ApicWriteDfrExitTrap` (bit 13).
        apic_write_dfr_exit_trap = 13,
        /// `GpaAccessFaultExit` (bit 14).
        gpa_access_fault_exit = 14,
    }
}

bit_set! {
    /// `WHV_PROCESSOR_XSAVE_FEATURES` (`WinHvPlatformDefs.h:2255-2306`, x64 only). Named accessors cover the
    /// commonly read bits; [`XsaveFeatures::has`] reaches the rest by bit number (header order, 0 to 37).
    XsaveFeatures {
        /// `XsaveSupport` (bit 0).
        xsave = 0,
        /// `XsaveoptSupport` (bit 1).
        xsaveopt = 1,
        /// `AvxSupport` (bit 2).
        avx = 2,
        /// `Avx2Support` (bit 3).
        avx2 = 3,
        /// `FmaSupport` (bit 4).
        fma = 4,
        /// `MpxSupport` (bit 5).
        mpx = 5,
        /// `Avx512Support` (bit 6).
        avx512 = 6,
        /// `XsaveCompSupport` (bit 11).
        xsave_comp = 11,
        /// `XsaveSupervisorSupport` (bit 12).
        xsave_supervisor = 12,
        /// `Xcr1Support` (bit 13).
        xcr1 = 13,
        /// `XfdSupport` (bit 26).
        xfd = 26,
        /// `AmxTileSupport` (bit 27).
        amx_tile = 27,
        /// `Avx10_1_512Support` (bit 36).
        avx10_1_512 = 36,
    }
}

/// `WHV_PROCESSOR_VENDOR` (`WinHvPlatformDefs.h:1525-1533`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessorVendor {
    /// `WHvProcessorVendorAmd` (0).
    Amd,
    /// `WHvProcessorVendorIntel` (1).
    Intel,
    /// `WHvProcessorVendorHygon` (2).
    Hygon,
    /// `WHvProcessorVendorArm` (0x10).
    Arm,
    /// A value the header does not define.
    Other(u32),
}

impl ProcessorVendor {
    /// Decodes the platform's value.
    #[must_use]
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Amd,
            1 => Self::Intel,
            2 => Self::Hygon,
            0x10 => Self::Arm,
            other => Self::Other(other),
        }
    }
}

/// `WHV_PROCESSOR_FEATURES_BANKS` (`WinHvPlatformDefs.h:1869-1887`): a bank count and two 64-bit feature banks.
/// Bank 0 is `WHV_X64_PROCESSOR_FEATURES` (`WinHvPlatformDefs.h:1538-1613`); bank 1 is `WHV_PROCESSOR_FEATURES1`,
/// which the 10.0.26100.0 header defines only for ARM64, so on x64 it is kept raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcessorFeaturesBanks {
    /// `BanksCount`: how many of the banks the platform filled in.
    pub banks_count: u32,
    /// Bank 0 raw bits.
    pub bank0: u64,
    /// Bank 1 raw bits.
    pub bank1: u64,
}

impl ProcessorFeaturesBanks {
    /// Size of `WHV_PROCESSOR_FEATURES_BANKS` (`WinHvPlatformDefs.h:1887`: `8 * (2 + 1)`).
    pub const SIZE: usize = 24;

    /// Decodes the 24-byte structure (`BanksCount`, `Reserved0`, then the banks).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let q = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
        Self {
            banks_count: u32_at(bytes, 0),
            bank0: q(8),
            bank1: q(16),
        }
    }

    /// Whether bit `bit` of bank 0 (the x64 processor features) is set.
    #[must_use]
    pub fn bank0_has(&self, bit: u32) -> bool {
        bit < 64 && (self.bank0 >> bit) & 1 == 1
    }
}

/// `WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP` (`WinHvPlatformDefs.h:2547-2557`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrequencyCap {
    /// `IsSupported` (bit 0 of the first dword).
    pub is_supported: bool,
    /// `HighestFrequencyMhz`.
    pub highest_mhz: u32,
    /// `NominalFrequencyMhz`.
    pub nominal_mhz: u32,
    /// `LowestFrequencyMhz`.
    pub lowest_mhz: u32,
    /// `FrequencyStepMhz`.
    pub step_mhz: u32,
}

impl FrequencyCap {
    /// Size of the structure (`WinHvPlatformDefs.h:2557`).
    pub const SIZE: usize = 20;

    /// Decodes the 20-byte structure.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        Self {
            is_supported: u32_at(bytes, 0) & 1 == 1,
            highest_mhz: u32_at(bytes, 4),
            nominal_mhz: u32_at(bytes, 8),
            lowest_mhz: u32_at(bytes, 12),
            step_mhz: u32_at(bytes, 16),
        }
    }
}

bit_set! {
    /// `WHV_SCHEDULER_FEATURES` (`WinHvPlatformDefs.h:2559-2574`).
    SchedulerFeatures {
        /// `CpuReserve` (bit 0).
        cpu_reserve = 0,
        /// `CpuCap` (bit 1).
        cpu_cap = 1,
        /// `CpuWeight` (bit 2).
        cpu_weight = 2,
        /// `CpuGroupId` (bit 3).
        cpu_group_id = 3,
        /// `DisableSmt` (bit 4).
        disable_smt = 4,
    }
}

/// Read-only queries of `WHvGetCapability`. Each method is one call and needs no partition.
#[derive(Debug, Clone, Copy, Default)]
pub struct Capabilities;

impl Capabilities {
    /// `WHvCapabilityCodeFeatures`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn features() -> Result<CapabilityFeatures, HResult> {
        query_u64(CODE_FEATURES).map(CapabilityFeatures)
    }

    /// `WHvCapabilityCodeExtendedVmExits`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn extended_vm_exits() -> Result<ExtendedVmExits, HResult> {
        query_u64(CODE_EXTENDED_VM_EXITS).map(ExtendedVmExits)
    }

    /// `WHvCapabilityCodeSchedulerFeatures`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn scheduler_features() -> Result<SchedulerFeatures, HResult> {
        query_u64(CODE_SCHEDULER_FEATURES).map(SchedulerFeatures)
    }

    /// `WHvCapabilityCodeProcessorVendor` (a `WHV_PROCESSOR_VENDOR`, 4 bytes).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn processor_vendor() -> Result<ProcessorVendor, HResult> {
        query::<4>(CODE_PROCESSOR_VENDOR).map(|b| ProcessorVendor::from_raw(u32::from_le_bytes(b)))
    }

    /// `WHvCapabilityCodeProcessorFeatures`: the raw `WHV_X64_PROCESSOR_FEATURES` bits
    /// (`WinHvPlatformDefs.h:1538-1613`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn processor_features() -> Result<u64, HResult> {
        query_u64(CODE_PROCESSOR_FEATURES)
    }

    /// `WHvCapabilityCodeProcessorFeaturesBanks`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn processor_features_banks() -> Result<ProcessorFeaturesBanks, HResult> {
        query::<{ ProcessorFeaturesBanks::SIZE }>(CODE_FEATURES_BANKS)
            .map(|b| ProcessorFeaturesBanks::from_bytes(&b))
    }

    /// `WHvCapabilityCodeProcessorClFlushSize` (a `UINT8`; the header states no unit).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn cl_flush_size() -> Result<u8, HResult> {
        query::<1>(CODE_CL_FLUSH_SIZE).map(|b| b[0])
    }

    /// `WHvCapabilityCodeProcessorXsaveFeatures` (x64 only).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn xsave_features() -> Result<XsaveFeatures, HResult> {
        query_u64(CODE_XSAVE_FEATURES).map(XsaveFeatures)
    }

    /// `WHvCapabilityCodeProcessorClockFrequency` (`UINT64`; the header gives no unit).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn processor_clock_frequency() -> Result<u64, HResult> {
        query_u64(CODE_CLOCK_FREQUENCY)
    }

    /// `WHvCapabilityCodeInterruptClockFrequency` (`UINT64`, x64 only; the header gives no unit).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn interrupt_clock_frequency() -> Result<u64, HResult> {
        query_u64(CODE_INTERRUPT_CLOCK_FREQUENCY)
    }

    /// `WHvCapabilityCodeProcessorFrequencyCap`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn frequency_cap() -> Result<FrequencyCap, HResult> {
        query::<{ FrequencyCap::SIZE }>(CODE_FREQUENCY_CAP).map(|b| FrequencyCap::from_bytes(&b))
    }

    /// `WHvCapabilityCodePhysicalAddressWidth` (`UINT32`): the physical address width in bits.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn physical_address_width() -> Result<u32, HResult> {
        query::<4>(CODE_PHYSICAL_ADDRESS_WIDTH).map(u32::from_le_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_codes_match_the_header() {
        assert_eq!(CODE_FEATURES, 0x1);
        assert_eq!(CODE_EXTENDED_VM_EXITS, 0x2);
        assert_eq!(CODE_SCHEDULER_FEATURES, 0x6);
        assert_eq!(CODE_PROCESSOR_VENDOR, 0x1000);
        assert_eq!(CODE_PROCESSOR_FEATURES, 0x1001);
        assert_eq!(CODE_CL_FLUSH_SIZE, 0x1002);
        assert_eq!(CODE_XSAVE_FEATURES, 0x1003);
        assert_eq!(CODE_CLOCK_FREQUENCY, 0x1004);
        assert_eq!(CODE_INTERRUPT_CLOCK_FREQUENCY, 0x1005);
        assert_eq!(CODE_FEATURES_BANKS, 0x1006);
        assert_eq!(CODE_FREQUENCY_CAP, 0x1007);
        assert_eq!(CODE_PHYSICAL_ADDRESS_WIDTH, 0x100A);
    }

    #[test]
    fn struct_sizes_match_the_header_c_asserts() {
        assert_eq!(ProcessorFeaturesBanks::SIZE, 8 * (2 + 1));
        assert_eq!(FrequencyCap::SIZE, 20);
    }

    #[test]
    fn feature_bits_sit_where_the_header_puts_them() {
        let f = CapabilityFeatures((1 << 3) | (1 << 2));
        assert!(f.dirty_page_tracking() && f.xsave());
        assert!(!f.partial_unmap() && !f.local_apic_emulation());
        assert!(!f.has(64));
        let e = ExtendedVmExits((1 << 14) | (1 << 5));
        assert!(e.gpa_access_fault_exit() && e.hypercall_exit() && !e.cpuid_exit());
        let x = XsaveFeatures((1 << 36) | (1 << 11));
        assert!(x.avx10_1_512() && x.xsave_comp() && !x.avx2());
    }

    #[test]
    fn frequency_cap_decodes_the_first_dword_bit_and_four_fields() {
        let mut b = [0u8; FrequencyCap::SIZE];
        b[0] = 1;
        b[4..8].copy_from_slice(&3000u32.to_le_bytes());
        b[8..12].copy_from_slice(&2000u32.to_le_bytes());
        b[12..16].copy_from_slice(&800u32.to_le_bytes());
        b[16..20].copy_from_slice(&100u32.to_le_bytes());
        let c = FrequencyCap::from_bytes(&b);
        assert_eq!(
            c,
            FrequencyCap {
                is_supported: true,
                highest_mhz: 3000,
                nominal_mhz: 2000,
                lowest_mhz: 800,
                step_mhz: 100
            }
        );
    }

    #[test]
    fn banks_decode_count_after_which_come_the_banks() {
        let mut b = [0u8; ProcessorFeaturesBanks::SIZE];
        b[0] = 2;
        b[8..16].copy_from_slice(&5u64.to_le_bytes());
        b[16..24].copy_from_slice(&9u64.to_le_bytes());
        let d = ProcessorFeaturesBanks::from_bytes(&b);
        assert_eq!((d.banks_count, d.bank0, d.bank1), (2, 5, 9));
        assert!(d.bank0_has(0) && d.bank0_has(2) && !d.bank0_has(1));
    }

    #[test]
    fn vendor_decodes_the_header_values() {
        assert_eq!(ProcessorVendor::from_raw(0), ProcessorVendor::Amd);
        assert_eq!(ProcessorVendor::from_raw(1), ProcessorVendor::Intel);
        assert_eq!(ProcessorVendor::from_raw(2), ProcessorVendor::Hygon);
        assert_eq!(ProcessorVendor::from_raw(0x10), ProcessorVendor::Arm);
        assert_eq!(ProcessorVendor::from_raw(7), ProcessorVendor::Other(7));
    }
}
