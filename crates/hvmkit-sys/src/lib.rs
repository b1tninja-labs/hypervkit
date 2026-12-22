//! The Windows Hypervisor Platform layer of `hvworker`: the only crate that may contain `unsafe` (`PLAN.md`, D2).
//!
//! Declarations come from the Windows SDK's `WinHvPlatform.h` and `WinHvPlatformDefs.h` (10.0.26100.0, read from disk:
//! `docs/sources.md`, S9).

/// A failed `HRESULT` from the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HResult(pub i32);

/// `WHvCapabilityCodeHypervisorPresent` (`WHV_CAPABILITY_CODE`, `WinHvPlatformDefs.h`).
const CAPABILITY_HYPERVISOR_PRESENT: u32 = 0;

#[allow(unsafe_code)]
pub(crate) mod ffi {
    #[link(name = "WinHvPlatform")]
    unsafe extern "system" {
        /// `HRESULT WHvGetCapability(WHV_CAPABILITY_CODE, VOID*, UINT32, UINT32*)`.
        pub fn WHvGetCapability(
            code: u32,
            buffer: *mut core::ffi::c_void,
            size: u32,
            written: *mut u32,
        ) -> i32;
        /// `HRESULT WHvCreatePartition(WHV_PARTITION_HANDLE*)`.
        pub fn WHvCreatePartition(partition: *mut *mut core::ffi::c_void) -> i32;
        /// `HRESULT WHvSetupPartition(WHV_PARTITION_HANDLE)`.
        pub fn WHvSetupPartition(partition: *mut core::ffi::c_void) -> i32;
        /// `HRESULT WHvDeletePartition(WHV_PARTITION_HANDLE)`.
        pub fn WHvDeletePartition(partition: *mut core::ffi::c_void) -> i32;
        /// `HRESULT WHvPostVirtualProcessorSynicMessage(HANDLE, UINT32 vp, UINT32 sint, const VOID*, UINT32 size)`.
        pub fn WHvPostVirtualProcessorSynicMessage(
            partition: *mut core::ffi::c_void,
            vp: u32,
            sint: u32,
            message: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
        /// `HRESULT WHvSetPartitionProperty(WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, const VOID*, UINT32)`.
        /// `HRESULT WHvMapGpaRange(HANDLE, VOID*, UINT64 gpa, UINT64 size, UINT32 flags)`.
        pub fn WHvMapGpaRange(
            partition: *mut core::ffi::c_void,
            source: *mut core::ffi::c_void,
            gpa: u64,
            size: u64,
            flags: u32,
        ) -> i32;
        /// `HRESULT WHvCreateVirtualProcessor(HANDLE, UINT32 index, UINT32 flags)`.
        pub fn WHvCreateVirtualProcessor(
            partition: *mut core::ffi::c_void,
            index: u32,
            flags: u32,
        ) -> i32;
        /// `HRESULT WHvDeleteVirtualProcessor(HANDLE, UINT32 index)`.
        pub fn WHvDeleteVirtualProcessor(partition: *mut core::ffi::c_void, index: u32) -> i32;
        /// `HRESULT WHvSetVirtualProcessorRegisters(HANDLE, UINT32, const NAME*, UINT32 count, const VALUE*)`.
        pub fn WHvSetVirtualProcessorRegisters(
            partition: *mut core::ffi::c_void,
            index: u32,
            names: *const u32,
            count: u32,
            values: *const core::ffi::c_void,
        ) -> i32;
        /// `HRESULT WHvGetVirtualProcessorRegisters(HANDLE, UINT32, const NAME*, UINT32 count, VALUE*)`.
        pub fn WHvGetVirtualProcessorRegisters(
            partition: *mut core::ffi::c_void,
            index: u32,
            names: *const u32,
            count: u32,
            values: *mut core::ffi::c_void,
        ) -> i32;
        /// `HRESULT WHvSignalVirtualProcessorSynicEvent(HANDLE, WHV_SYNIC_EVENT_PARAMETERS (8 bytes, by value), BOOL* newly)`.
        pub fn WHvSignalVirtualProcessorSynicEvent(
            partition: *mut core::ffi::c_void,
            event: u64,
            newly_signaled: *mut i32,
        ) -> i32;
        /// `HRESULT WHvRunVirtualProcessor(HANDLE, UINT32, VOID* exit, UINT32 size)`.
        pub fn WHvRunVirtualProcessor(
            partition: *mut core::ffi::c_void,
            index: u32,
            exit: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
        /// `HRESULT WHvCancelRunVirtualProcessor(HANDLE, UINT32, UINT32 flags)`.
        pub fn WHvCancelRunVirtualProcessor(
            partition: *mut core::ffi::c_void,
            index: u32,
            flags: u32,
        ) -> i32;
        /// `HRESULT WHvRequestInterrupt(HANDLE, const WHV_INTERRUPT_CONTROL*, UINT32 size)` (`WinHvPlatform.h:246-252`).
        pub fn WHvRequestInterrupt(
            partition: *mut core::ffi::c_void,
            interrupt: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
        /// `HRESULT WHvGetVirtualProcessorCpuidOutput(HANDLE, UINT32 vp, UINT32 eax, UINT32 ecx, WHV_CPUID_OUTPUT*)`
        /// (`WinHvPlatform.h:642-650`, x64 only).
        pub fn WHvGetVirtualProcessorCpuidOutput(
            partition: *mut core::ffi::c_void,
            vp: u32,
            eax: u32,
            ecx: u32,
            output: *mut u32,
        ) -> i32;
        /// `HRESULT WHvTranslateGva(HANDLE, UINT32 vp, UINT64 gva, WHV_TRANSLATE_GVA_FLAGS, WHV_TRANSLATE_GVA_RESULT*,
        /// UINT64* gpa)` (`WinHvPlatform.h:139-149`).
        pub fn WHvTranslateGva(
            partition: *mut core::ffi::c_void,
            vp: u32,
            gva: u64,
            flags: u32,
            result: *mut u32,
            gpa: *mut u64,
        ) -> i32;
        /// `HRESULT WHvGetVirtualProcessorXsaveState(HANDLE, UINT32 vp, VOID*, UINT32 size, UINT32* written)`
        /// (`WinHvPlatform.h:258-266`, x64 only, deprecated in favour of `WHvGetVirtualProcessorState`).
        pub fn WHvGetVirtualProcessorXsaveState(
            partition: *mut core::ffi::c_void,
            vp: u32,
            buffer: *mut core::ffi::c_void,
            size: u32,
            written: *mut u32,
        ) -> i32;
        /// `HRESULT WHvSetVirtualProcessorXsaveState(HANDLE, UINT32 vp, const VOID*, UINT32 size)`
        /// (`WinHvPlatform.h:274-281`, x64 only, deprecated in favour of `WHvSetVirtualProcessorState`).
        pub fn WHvSetVirtualProcessorXsaveState(
            partition: *mut core::ffi::c_void,
            vp: u32,
            buffer: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
        /// `HRESULT WHvQueryGpaRangeDirtyBitmap(HANDLE, UINT64 gpa, UINT64 size, UINT64* bitmap, UINT32 bitmap_size)`
        /// (`WinHvPlatform.h:285-293`).
        pub fn WHvQueryGpaRangeDirtyBitmap(
            partition: *mut core::ffi::c_void,
            gpa: u64,
            size: u64,
            bitmap: *mut u64,
            bitmap_size: u32,
        ) -> i32;
        pub fn WHvSetPartitionProperty(
            partition: *mut core::ffi::c_void,
            code: u32,
            buffer: *const core::ffi::c_void,
            size: u32,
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

/// `WHvPartitionPropertyCodeProcessorCount` (`WHV_PARTITION_PROPERTY_CODE`, `WinHvPlatformDefs.h`); the buffer is a `UINT32`.
const PROPERTY_PROCESSOR_COUNT: u32 = 0x0000_1fff;

/// A WHP partition handle that deletes the partition when dropped.
///
/// Partitions belong to the creating process: the hypervisor removes them when the process exits, and `Drop` removes
/// them earlier.
#[derive(Debug)]
pub struct Partition {
    pub(crate) handle: *mut core::ffi::c_void,
}

// SAFETY: the partition handle may be used from several threads; the platform serialises calls per virtual processor and
// the callers (one thread per virtual processor) never run the same processor twice at once.
#[allow(unsafe_code)]
unsafe impl Send for Partition {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl Sync for Partition {}

impl Partition {
    /// Creates a partition object (`WHvCreatePartition`). No hypervisor partition exists until [`Partition::setup`].
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn create() -> Result<Self, HResult> {
        let mut handle: *mut core::ffi::c_void = core::ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: `handle` is a live out-pointer for the call.
        let hr = unsafe { ffi::WHvCreatePartition(&raw mut handle) };
        if hr < 0 {
            Err(HResult(hr))
        } else {
            Ok(Self { handle })
        }
    }

    /// Sets the processor count (`WHvSetPartitionProperty`, `ProcessorCount`). Must be called before [`Partition::setup`].
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn set_processor_count(&self, count: u32) -> Result<(), HResult> {
        #[allow(unsafe_code)]
        // SAFETY: `self.handle` came from `WHvCreatePartition` and is not yet deleted; the buffer is a live 4-byte `UINT32`.
        let hr = unsafe {
            ffi::WHvSetPartitionProperty(
                self.handle,
                PROPERTY_PROCESSOR_COUNT,
                core::ptr::addr_of!(count).cast(),
                u32::try_from(size_of::<u32>()).unwrap_or(4),
            )
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Creates the hypervisor partition (`WHvSetupPartition`). No guest memory or virtual processor is created.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn setup(&self) -> Result<(), HResult> {
        #[allow(unsafe_code)]
        // SAFETY: `self.handle` came from `WHvCreatePartition` and is not yet deleted.
        let hr = unsafe { ffi::WHvSetupPartition(self.handle) };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: `self.handle` came from `WHvCreatePartition` and is deleted exactly once, here.
        let _ = unsafe { ffi::WHvDeletePartition(self.handle) };
    }
}

mod capabilities;
mod clock_frequency;
mod console_mode;
mod cpuid;
mod dirty;
mod final_path;
mod interrupt;
mod io;
pub mod mmio;
pub mod mmio_decode;
mod msr;
mod regs;
mod run;
mod timer_resolution;
mod translate;
mod xsave;
pub use capabilities::{
    Capabilities, CapabilityFeatures, ExtendedVmExits, FrequencyCap, ProcessorFeaturesBanks,
    ProcessorVendor, SchedulerFeatures, XsaveFeatures,
};
pub use clock_frequency::{
    MAX_INTERRUPT_CLOCK_HZ, MAX_PROCESSOR_CLOCK_HZ, MIN_INTERRUPT_CLOCK_HZ, MIN_PROCESSOR_CLOCK_HZ,
    PROPERTY_INTERRUPT_CLOCK_FREQUENCY, PROPERTY_PROCESSOR_CLOCK_FREQUENCY,
    interrupt_clock_hz_is_valid, processor_clock_hz_is_valid,
};
pub use console_mode::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_MOUSE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    ENABLE_WINDOW_INPUT, ModeSource, RawConsole, RawMode, RawModeError, StdinConsole,
    StdoutConsole, VtConsole, raw_input_mode, restore_now, stdin_is_console, vt_output_mode,
};
pub use cpuid::{CPUID_RESULT2_SIZE, CpuidOutput, PROPERTY_CPUID_RESULT_LIST2};
pub use dirty::{MAP_EXECUTE, MAP_READ, MAP_TRACK_DIRTY_PAGES, MAP_WRITE, dirty_bitmap_words};
pub use final_path::{final_path_of_file, link_points_to_network, reparse_data_names_network_path};
pub use interrupt::{DestinationMode, InterruptControl, InterruptType, TriggerMode};
pub use io::{IO_CONTEXT_WORDS, IoPortContext, SegmentOverride};
pub use msr::{
    DELIVERABILITY_INTERRUPT_NOTIFICATION, EXIT_MSR_ACCESS, INTERNAL_ACTIVITY_HALT_SUSPEND,
    MSR_ACTION_ENTRY_SIZE, MsrAccess, MsrAction, MsrActionEntry, PROPERTY_MSR_ACTION_LIST,
    PROPERTY_X64_MSR_EXIT_BITMAP, REG_DELIVERABILITY_NOTIFICATIONS, REG_INTERNAL_ACTIVITY_STATE,
    REG_INTERRUPT_STATE, REG_PENDING_EVENT, REG_PENDING_INTERRUPTION, encode_action_list,
    pending_external_interrupt, pending_gp_fault,
};
pub use regs::{
    CODE_SELECTOR, CODE32_ATTRIBUTES, CR0_PROTECTED, DATA_SELECTOR, DATA32_ATTRIBUTES, Entry32,
    FLAT_LIMIT, GDT_LIMIT, RegisterName,
};
pub use run::{
    AccessType, Canceller, EXIT_HALT, EXIT_HYPERCALL, EXIT_INTERRUPT_WINDOW, EXIT_IO_PORT,
    EXIT_MEMORY_ACCESS, ExitContext, GuestMemory, MemoryAccess, RegisterValue, Run, SegmentInfo,
    reg,
};
pub use timer_resolution::TimerResolution;
pub use translate::{TranslateFlags, TranslateResult, Translation};
pub use xsave::XSAVE_MIN_SIZE;

/// `E_INVALIDARG` (`winerror.h`), returned by the wrappers for an argument they reject before calling the platform.
pub(crate) const E_INVALIDARG: HResult = HResult(-2_147_024_809);
