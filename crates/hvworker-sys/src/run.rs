//! Guest memory, one virtual processor, registers and a bounded run.
//!
//! Layouts are from the Windows SDK 10.0.26100.0 headers `WinHvPlatformDefs.h` (`docs/sources.md`, S9): the exit context
//! is 224 bytes (`WHV_RUN_VP_EXIT_CONTEXT`: `ExitReason` u32 at 0, a 40-byte `WHV_VP_EXIT_CONTEXT` at 8 whose `Rip` is
//! at +24, the exit union at 48); an I/O port exit holds its port as a u16 at +24 of the union and `Rax` at +32.

#![allow(unsafe_code)]

use crate::{HResult, Partition, ffi};
use core::ffi::c_void;

/// `WHvX64RegisterRax`, `WHvX64RegisterRip`, `WHvX64RegisterRflags`, `WHvX64RegisterCs` (`WHV_REGISTER_NAME`).
pub mod reg {
    /// `WHvX64RegisterRax`.
    pub const RAX: u32 = 0x0000_0000;
    /// `WHvX64RegisterRip`.
    pub const RIP: u32 = 0x0000_0010;
    /// `WHvX64RegisterRflags`.
    pub const RFLAGS: u32 = 0x0000_0011;
    /// `WHvX64RegisterCs`.
    pub const CS: u32 = 0x0000_0013;
    /// `WHvX64RegisterRsp`.
    pub const RSP: u32 = 0x0000_0004;
    /// `WHvX64RegisterSs`.
    pub const SS: u32 = 0x0000_0014;
    /// `WHvX64RegisterDs`.
    pub const DS: u32 = 0x0000_0015;
    /// `WHvX64RegisterEs`.
    pub const ES: u32 = 0x0000_0012;
    /// `WHvX64RegisterRsi`.
    pub const RSI: u32 = 0x0000_0006;
    /// `WHvX64RegisterGdtr`.
    pub const GDTR: u32 = 0x0000_001B;
    /// `WHvX64RegisterCr0`.
    pub const CR0: u32 = 0x0000_001C;
    /// `WHvX64RegisterCr3`.
    pub const CR3: u32 = 0x0000_001E;
    /// `WHvX64RegisterCr4`.
    pub const CR4: u32 = 0x0000_001F;
    /// `WHvX64RegisterEfer`.
    pub const EFER: u32 = 0x0000_2001;
}

/// `WHvRunVpExitReasonX64IoPortAccess`.
pub const EXIT_IO_PORT: u32 = 0x0000_0002;
/// `WHvRunVpExitReasonX64Halt`.
pub const EXIT_HALT: u32 = 0x0000_0008;
/// `WHvRunVpExitReasonHypercall`.
pub const EXIT_HYPERCALL: u32 = 0x0000_1005;
/// `WHvRunVpExitReasonCanceled`.
const EXIT_CANCELED: u32 = 0x0000_2001;
/// Size of `WHV_RUN_VP_EXIT_CONTEXT` on x64 (header: 8 + 40 + a 22-word union).
const EXIT_CONTEXT_SIZE: usize = 224;

const MEM_COMMIT_RESERVE: u32 = 0x3000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
}

/// Page-aligned host memory that backs guest-physical memory.
#[derive(Debug)]
pub struct GuestMemory {
    base: *mut c_void,
    size: usize,
}

impl GuestMemory {
    /// Allocates `size` zeroed bytes (a multiple of the 4 KiB page size).
    ///
    /// Returns `None` if the allocation fails.
    #[must_use]
    pub fn new(size: usize) -> Option<Self> {
        // SAFETY: a plain allocation request; the result is checked for null.
        let base = unsafe {
            VirtualAlloc(
                core::ptr::null_mut(),
                size,
                MEM_COMMIT_RESERVE,
                PAGE_READWRITE,
            )
        };
        if base.is_null() {
            None
        } else {
            Some(Self { base, size })
        }
    }

    /// Reads `len` bytes from `offset`. Returns `None` if the range does not fit.
    #[must_use]
    pub fn read(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.size {
            return None;
        }
        let mut out = vec![0u8; len];
        // SAFETY: `offset..end` lies inside the allocation; `out` has `len` bytes. The guest is stopped when callers read.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base.cast::<u8>().add(offset),
                out.as_mut_ptr(),
                len,
            );
        };
        Some(out)
    }

    /// Copies `bytes` to `offset` in the memory. Returns `false` if it does not fit.
    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        // SAFETY: `offset..end` lies inside the allocation, which this value owns exclusively.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.base.cast::<u8>().add(offset),
                bytes.len(),
            );
        };
        true
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        // SAFETY: `base` came from `VirtualAlloc` and is released once, here.
        unsafe { VirtualFree(self.base, 0, MEM_RELEASE) };
    }
}

/// A `WHV_REGISTER_VALUE` (16 bytes, 16-byte aligned).
#[derive(Debug, Clone, Copy)]
#[repr(C, align(16))]
pub struct RegisterValue(pub [u8; 16]);

impl RegisterValue {
    /// A 64-bit register value.
    #[must_use]
    pub fn from_u64(value: u64) -> Self {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        Self(bytes)
    }

    /// A descriptor-table register (`WHV_X64_TABLE_REGISTER`: three pad words, limit u16, base u64).
    #[must_use]
    pub fn table(base: u64, limit: u16) -> Self {
        let mut bytes = [0u8; 16];
        bytes[6..8].copy_from_slice(&limit.to_le_bytes());
        bytes[8..16].copy_from_slice(&base.to_le_bytes());
        Self(bytes)
    }

    /// A segment register (`WHV_X64_SEGMENT_REGISTER`: base u64, limit u32, selector u16, attributes u16).
    #[must_use]
    pub fn segment(base: u64, limit: u32, selector: u16, attributes: u16) -> Self {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&base.to_le_bytes());
        bytes[8..12].copy_from_slice(&limit.to_le_bytes());
        bytes[12..14].copy_from_slice(&selector.to_le_bytes());
        bytes[14..16].copy_from_slice(&attributes.to_le_bytes());
        Self(bytes)
    }
}

/// What the virtual processor stopped on, decoded from the exit context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitContext {
    /// `WHV_RUN_VP_EXIT_REASON`.
    pub reason: u32,
    /// The instruction pointer at the exit (`WHV_VP_EXIT_CONTEXT.Rip`).
    pub rip: u64,
    /// For an I/O port exit: the port. Zero otherwise.
    pub port: u16,
    /// For an I/O port exit: `Rax`. Zero otherwise.
    pub rax: u64,
    /// The first eight words of the exit union. For a hypercall exit (`WHV_X64_HYPERCALL_CONTEXT`): `Rax`, `Rbx`, `Rcx`,
    /// `Rdx`, `R8`, `Rsi`, `Rdi`, reserved.
    pub union_words: [u64; 8],
    /// The length of the instruction that caused the exit (`WHV_VP_EXIT_CONTEXT.InstructionLength`, 4 bits).
    pub instruction_length: u8,
}

/// How a bounded run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    /// The processor exited on its own.
    Exited(ExitContext),
    /// The time limit passed and the run was cancelled; the exit reason is the cancel reason.
    TimedOut(u32),
}

impl Partition {
    /// Maps `memory` at guest-physical address `gpa` as readable, writable and executable (`WHvMapGpaRange`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn map_gpa(&self, memory: &mut GuestMemory, gpa: u64) -> Result<(), HResult> {
        // SAFETY: `memory` owns a live page-aligned allocation of `size` bytes that outlives the mapping because the
        // caller drops the partition before the memory (see `tests/vp.rs`); the handle is live.
        let hr =
            unsafe { ffi::WHvMapGpaRange(self.handle, memory.base, gpa, memory.size as u64, 0x7) };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Sets a partition property from raw bytes (`WHvSetPartitionProperty`). Must be called before [`Partition::setup`]
    /// for properties that cannot change after it.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn set_property_raw(&self, code: u32, bytes: &[u8]) -> Result<(), HResult> {
        let size = u32::try_from(bytes.len()).map_err(|_| HResult(-2_147_024_809))?;
        // SAFETY: `bytes` is a live buffer of `size` bytes; the handle is live.
        let hr =
            unsafe { ffi::WHvSetPartitionProperty(self.handle, code, bytes.as_ptr().cast(), size) };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Posts a message into a virtual processor's `SynIC` message slot for `sint` (`WHvPostVirtualProcessorSynicMessage`).
    /// `message` is a 256-byte `HV_MESSAGE` (16-byte header, 240-byte payload).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        let size = u32::try_from(message.len()).map_err(|_| HResult(-2_147_024_809))?;
        // SAFETY: `message` is a live buffer of `size` bytes; the handle is live.
        let hr = unsafe {
            ffi::WHvPostVirtualProcessorSynicMessage(
                self.handle,
                vp,
                sint,
                message.as_ptr().cast(),
                size,
            )
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Creates virtual processor `index` (`WHvCreateVirtualProcessor`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn create_vp(&self, index: u32) -> Result<(), HResult> {
        // SAFETY: the handle is live.
        let hr = unsafe { ffi::WHvCreateVirtualProcessor(self.handle, index, 0) };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Deletes virtual processor `index` (`WHvDeleteVirtualProcessor`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn delete_vp(&self, index: u32) -> Result<(), HResult> {
        // SAFETY: the handle is live.
        let hr = unsafe { ffi::WHvDeleteVirtualProcessor(self.handle, index) };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Sets registers of virtual processor `index` (`WHvSetVirtualProcessorRegisters`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`, or `E_INVALIDARG` if there are more than `u32::MAX` registers.
    pub fn set_registers(
        &self,
        index: u32,
        registers: &[(u32, RegisterValue)],
    ) -> Result<(), HResult> {
        let names: Vec<u32> = registers.iter().map(|r| r.0).collect();
        let values: Vec<RegisterValue> = registers.iter().map(|r| r.1).collect();
        let count = u32::try_from(registers.len()).map_err(|_| HResult(-2_147_024_809))?;
        // SAFETY: `names` and `values` are live arrays of `count` elements; the handle is live.
        let hr = unsafe {
            ffi::WHvSetVirtualProcessorRegisters(
                self.handle,
                index,
                names.as_ptr(),
                count,
                values.as_ptr().cast(),
            )
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(()) }
    }

    /// Sets event flag `flag` in synthetic interrupt source `sint` of virtual processor `vp` and raises the interrupt
    /// (`WHvSignalVirtualProcessorSynicEvent`). Returns whether the flag was newly set.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
        // WHV_SYNIC_EVENT_PARAMETERS: VpIndex u32, TargetSint u8, TargetVtl u8, FlagNumber u16.
        let event = u64::from(vp) | (u64::from(sint) << 32) | (u64::from(flag) << 48);
        let mut newly = 0i32;
        // SAFETY: `newly` is a live out value; the handle is live.
        let hr =
            unsafe { ffi::WHvSignalVirtualProcessorSynicEvent(self.handle, event, &raw mut newly) };
        if hr < 0 {
            Err(HResult(hr))
        } else {
            Ok(newly != 0)
        }
    }

    /// Reads registers of virtual processor `index` (`WHvGetVirtualProcessorRegisters`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`, or `E_INVALIDARG` if there are more than `u32::MAX` names.
    pub fn get_registers(&self, index: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        let count = u32::try_from(names.len()).map_err(|_| HResult(-2_147_024_809))?;
        let mut values = vec![RegisterValue([0; 16]); names.len()];
        // SAFETY: `names` and `values` are live arrays of `count` elements; the handle is live.
        let hr = unsafe {
            ffi::WHvGetVirtualProcessorRegisters(
                self.handle,
                index,
                names.as_ptr(),
                count,
                values.as_mut_ptr().cast(),
            )
        };
        if hr < 0 { Err(HResult(hr)) } else { Ok(values) }
    }

    /// Runs virtual processor `index` until it exits (`WHvRunVirtualProcessor`), with no time limit of its own.
    ///
    /// Pair it with a [`Canceller`] on another thread when the guest may never exit. A cancelled run reports
    /// [`Run::TimedOut`].
    ///
    /// # Errors
    ///
    /// The failed `HRESULT` of the run.
    pub fn run_once(&self, index: u32) -> Result<Run, HResult> {
        let mut context = [0u64; EXIT_CONTEXT_SIZE / 8];
        // SAFETY: `context` is a live, 8-aligned buffer of the size passed; the handle is live.
        let hr = unsafe {
            ffi::WHvRunVirtualProcessor(
                self.handle,
                index,
                context.as_mut_ptr().cast(),
                u32::try_from(EXIT_CONTEXT_SIZE).unwrap_or(224),
            )
        };
        if hr < 0 {
            return Err(HResult(hr));
        }
        Ok(decode(&context))
    }

    /// A handle that can cancel a run from another thread. It must not be used after the partition is dropped.
    #[must_use]
    pub fn canceller(&self) -> Canceller {
        Canceller {
            handle: self.handle as usize,
        }
    }

    /// Runs virtual processor `index` until it exits or `limit` passes, then cancels it (`WHvRunVirtualProcessor`).
    ///
    /// The run never lasts longer than `limit` plus the time the cancel takes, so a guest that never exits cannot hang
    /// the caller. It starts a thread per call; use [`Partition::run_once`] with a [`Canceller`] for many exits.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT` of the run.
    pub fn run_bounded(&self, index: u32, limit: std::time::Duration) -> Result<Run, HResult> {
        let canceller = self.canceller();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let start = std::time::Instant::now();
                while start.elapsed() < limit {
                    if done.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if !done.load(std::sync::atomic::Ordering::Acquire) {
                    canceller.cancel(index);
                }
            });
            let result = self.run_once(index);
            done.store(true, std::sync::atomic::Ordering::Release);
            result
        })
    }
}

/// Cancels a run of a virtual processor from another thread (`WHvCancelRunVirtualProcessor`).
#[derive(Debug, Clone, Copy)]
pub struct Canceller {
    handle: usize,
}

impl Canceller {
    /// Asks the run of virtual processor `index` to return. The caller must keep the partition alive until this thread
    /// has stopped using the canceller.
    pub fn cancel(&self, index: u32) {
        // SAFETY: the handle came from a live partition that the caller keeps alive; cancelling a run is the
        // documented way to stop it.
        unsafe { ffi::WHvCancelRunVirtualProcessor(self.handle as *mut c_void, index, 0) };
    }
}

fn decode(context: &[u64; EXIT_CONTEXT_SIZE / 8]) -> Run {
    let reason = u32::try_from(context[0] & 0xffff_ffff).unwrap_or(0);
    // Words: [0] reason+reserved, [1] ExecutionState..Reserved2, [2..4) Cs, [4] Rip (offset 32), union from word 6.
    let exit = ExitContext {
        reason,
        rip: context[4],
        port: if reason == EXIT_IO_PORT {
            u16::try_from(context[6 + 3] & 0xffff).unwrap_or(0)
        } else {
            0
        },
        rax: if reason == EXIT_IO_PORT {
            context[6 + 4]
        } else {
            0
        },
        union_words: core::array::from_fn(|i| context[6 + i]),
        instruction_length: u8::try_from((context[1] >> 16) & 0xf).unwrap_or(0),
    };
    if reason == EXIT_CANCELED {
        Run::TimedOut(reason)
    } else {
        Run::Exited(exit)
    }
}
