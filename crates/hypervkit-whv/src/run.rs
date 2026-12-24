//! Guest memory, one virtual processor, registers and a bounded run.
//!
//! Layouts are from the Windows SDK 10.0.26100.0 headers `WinHvPlatformDefs.h` (`docs/sources.md`, S9): the exit context
//! is 224 bytes (`WHV_RUN_VP_EXIT_CONTEXT`: `ExitReason` u32 at 0, a 40-byte `WHV_VP_EXIT_CONTEXT` at 8 whose `Rip` is
//! at +24, the exit union at 48); an I/O port exit holds its port as a u16 at +24 of the union and `Rax` at +32.

#![allow(unsafe_code)]

use crate::{HResult, IO_CONTEXT_WORDS, IoPortContext, Partition, ffi};
use core::ffi::c_void;

/// `WHvX64RegisterRax`, `WHvX64RegisterRip`, `WHvX64RegisterRflags`, `WHvX64RegisterCs` (`WHV_REGISTER_NAME`).
pub mod reg {
    /// `WHvX64RegisterRax`.
    pub const RAX: u32 = 0x0000_0000;
    /// `WHvX64RegisterRdx`.
    pub const RDX: u32 = 0x0000_0002;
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
    /// `WHvX64RegisterRcx` (`WinHvPlatformDefs.h:36`).
    pub const RCX: u32 = 0x0000_0001;
    /// `WHvX64RegisterRbx` (`:38`).
    pub const RBX: u32 = 0x0000_0003;
    /// `WHvX64RegisterRbp` (`:40`).
    pub const RBP: u32 = 0x0000_0005;
    /// `WHvX64RegisterRdi` (`:42`).
    pub const RDI: u32 = 0x0000_0007;
    /// `WHvX64RegisterFs` (`:59`).
    pub const FS: u32 = 0x0000_0016;
    /// `WHvX64RegisterGs` (`:60`).
    pub const GS: u32 = 0x0000_0017;
    /// `WHvX64RegisterLdtr` (`:61`).
    pub const LDTR: u32 = 0x0000_0018;
    /// `WHvX64RegisterTr` (`:62`).
    pub const TR: u32 = 0x0000_0019;
    /// `WHvX64RegisterIdtr` (`:65`).
    pub const IDTR: u32 = 0x0000_001A;
    /// `WHvX64RegisterCr2` (`:70`).
    pub const CR2: u32 = 0x0000_001D;
    /// `WHvX64RegisterCr8` (`:73`).
    pub const CR8: u32 = 0x0000_0020;
    /// `WHvX64RegisterEfer`.
    pub const EFER: u32 = 0x0000_2001;
}

/// `WHvRunVpExitReasonX64IoPortAccess`.
pub const EXIT_IO_PORT: u32 = 0x0000_0002;
/// `WHvRunVpExitReasonX64Halt`.
pub const EXIT_HALT: u32 = 0x0000_0008;
/// `WHvRunVpExitReasonX64InterruptWindow` (`WinHvPlatformDefs.h:2815`): the processor can take the interruption the host
/// asked to be told about (`REG_DELIVERABILITY_NOTIFICATIONS`).
pub const EXIT_INTERRUPT_WINDOW: u32 = 0x0000_0007;
/// `WHvRunVpExitReasonHypercall`.
pub const EXIT_HYPERCALL: u32 = 0x0000_1005;
/// `WHvRunVpExitReasonMemoryAccess` (`WinHvPlatformDefs.h:2810`).
pub const EXIT_MEMORY_ACCESS: u32 = 0x0000_0001;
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

    /// The size in bytes, as given to [`GuestMemory::new`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.size
    }

    /// Whether the memory is zero bytes long.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Reads `len` bytes from `offset`. Returns `None` if the range does not fit.
    #[must_use]
    pub fn read(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.size {
            return None;
        }
        let mut out = vec![0u8; len];
        self.read_into(offset, &mut out).then_some(out)
    }

    /// As [`GuestMemory::read`] into the caller's buffer, with no allocation. Returns `false`, leaving `out` as it was,
    /// if the range does not fit.
    #[must_use]
    pub fn read_into(&self, offset: usize, out: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(out.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        // SAFETY: `offset..end` lies inside the allocation and is `out.len()` bytes; `out` is memory of this process, not of the allocation. The guest is NOT necessarily stopped: the monitor reads rings, GPA-direct buffers and the like while the processors run, so these bytes may change under the copy (a torn read, never an out-of-bounds one). Callers that read shared structures must validate what they got and order their accesses (`hypervkit-vmbus` fences around ring indices).
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base.cast::<u8>().add(offset),
                out.as_mut_ptr(),
                out.len(),
            );
        };
        true
    }

    /// Copies `bytes` to `offset` in the memory. Returns `false` if it does not fit.
    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        // SAFETY: `offset..end` lies inside the allocation, which this value owns exclusively. The guest may be running and
        // reading or writing the same bytes (this crate treats them as plain memory, as a device model does); a concurrent
        // guest access can tear the copy but cannot leave the allocation.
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

    /// The low 64 bits of the value (the whole value of a 64-bit general register).
    #[must_use]
    pub fn as_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ])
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
    /// The memory-access detail when `reason` is [`EXIT_MEMORY_ACCESS`]; see [`ExitContext::memory_access`].
    memory: Option<MemoryAccess>,
    /// Union words 8 to 11 (the `Ds` and `Es` registers of an I/O port exit), which `union_words` does not keep; see
    /// [`ExitContext::io_port_access`].
    io_tail: [u64; 4],
    /// `WHV_VP_EXIT_CONTEXT.ExecutionState`.
    execution_state: u16,
    /// `WHV_VP_EXIT_CONTEXT.Cs`.
    vp_cs: SegmentInfo,
}

/// `WHV_MEMORY_ACCESS_TYPE` (`WinHvPlatformDefs.h:2483-2488`), from `WHV_MEMORY_ACCESS_INFO.AccessType` (2 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    /// `WHvMemoryAccessRead` = 0.
    Read,
    /// `WHvMemoryAccessWrite` = 1.
    Write,
    /// `WHvMemoryAccessExecute` = 2.
    Execute,
    /// A value the header does not name (the field is two bits wide, so only 3).
    Unknown(u8),
}

/// A segment register as the exit context reports it (`WHV_X64_SEGMENT_REGISTER`, `WinHvPlatformDefs.h:924`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentInfo {
    /// `Base`.
    pub base: u64,
    /// `Limit`.
    pub limit: u32,
    /// `Selector`.
    pub selector: u16,
    /// The 16 attribute bits (`SegmentType`, `NonSystemSegment`, `DPL`, `Present`, ..., `Long`, `Default`, `Granularity`).
    pub attributes: u16,
}

/// A decoded memory-access exit (`WHV_MEMORY_ACCESS_CONTEXT`, `WinHvPlatformDefs.h:2927-2939`, 40 bytes,
/// `C_ASSERT` at `:2942`; `WHV_MEMORY_ACCESS_INFO` at `:2913-2925`).
///
/// Layout inside the exit union (union at byte 48 of the exit context): `InstructionByteCount` u8 at +0, three
/// reserved bytes, `InstructionBytes[16]` at +4, `AccessInfo` u32 at +20 (`AccessType` bits 0-1, `GpaUnmapped` bit 2,
/// `GvaValid` bit 3), `Gpa` u64 at +24, `Gva` u64 at +32. The code segment and the execution state come from the
/// `WHV_VP_EXIT_CONTEXT` ahead of the union (`WinHvPlatformDefs.h:2886-2896`), not from the memory-access context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryAccess {
    /// `Gpa`: the guest-physical address accessed.
    pub gpa: u64,
    /// `Gva`: the guest-virtual address; meaningful only if [`MemoryAccess::gva_valid`].
    pub gva: u64,
    /// The kind of access.
    pub access_type: AccessType,
    /// `AccessInfo.GpaUnmapped`.
    pub gpa_unmapped: bool,
    /// `AccessInfo.GvaValid`.
    pub gva_valid: bool,
    /// `InstructionByteCount`, as reported (the hypervisor documents at most 16).
    pub instruction_byte_count: u8,
    /// `InstructionBytes`; only the first `instruction_byte_count` are valid.
    pub instruction_bytes: [u8; 16],
    /// `VpContext.Cs`.
    pub cs: SegmentInfo,
    /// `VpContext.ExecutionState` (`WHV_X64_VP_EXECUTION_STATE`, `WinHvPlatformDefs.h:2863-2879`): `Cpl` bits 0-1,
    /// `Cr0Pe` bit 2, `EferLma` bit 4.
    pub execution_state: u16,
}

impl MemoryAccess {
    /// `ExecutionState.Cpl`.
    #[must_use]
    pub fn cpl(&self) -> u8 {
        u8::try_from(self.execution_state & 3).unwrap_or(0)
    }

    /// `ExecutionState.Cr0Pe`: protected mode is on.
    #[must_use]
    pub fn cr0_pe(&self) -> bool {
        self.execution_state & 4 != 0
    }

    /// `ExecutionState.EferLma`: long mode is active.
    #[must_use]
    pub fn efer_lma(&self) -> bool {
        self.execution_state & 0x10 != 0
    }

    /// The valid instruction bytes (at most 16, whatever the reported count).
    #[must_use]
    pub fn instruction(&self) -> &[u8] {
        let n = usize::from(self.instruction_byte_count).min(16);
        &self.instruction_bytes[..n]
    }
}

impl ExitContext {
    /// Decodes a 224-byte exit context (`WHV_RUN_VP_EXIT_CONTEXT`) as the platform wrote it.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; EXIT_CONTEXT_SIZE]) -> Self {
        let mut words = [0u64; EXIT_CONTEXT_SIZE / 8];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
            *word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }
        Self::from_words(&words)
    }

    fn from_words(context: &[u64; EXIT_CONTEXT_SIZE / 8]) -> Self {
        let reason = u32::try_from(context[0] & 0xffff_ffff).unwrap_or(0);
        // Words: [0] reason+reserved, [1] ExecutionState..Reserved2, [2..4) Cs, [4] Rip (offset 32), union from word 6.
        Self {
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
            memory: if reason == EXIT_MEMORY_ACCESS {
                Some(parse_memory_access(context))
            } else {
                None
            },
            io_tail: core::array::from_fn(|i| context[6 + 8 + i]),
            execution_state: u16::try_from(context[1] & 0xffff).unwrap_or(0),
            vp_cs: SegmentInfo {
                base: context[2],
                limit: u32::try_from(context[3] & 0xffff_ffff).unwrap_or(0),
                selector: u16::try_from((context[3] >> 32) & 0xffff).unwrap_or(0),
                attributes: u16::try_from(context[3] >> 48).unwrap_or(0),
            },
        }
    }

    /// The whole I/O port context (string-instruction fields, segments, instruction bytes), if this is an
    /// [`EXIT_IO_PORT`] exit. `port`, `rax` and `union_words` are unchanged for the callers that use them.
    #[must_use]
    pub fn io_port_access(&self) -> Option<IoPortContext> {
        if self.reason != EXIT_IO_PORT {
            return None;
        }
        let mut words = [0u64; IO_CONTEXT_WORDS];
        words[..8].copy_from_slice(&self.union_words);
        words[8..].copy_from_slice(&self.io_tail);
        IoPortContext::decode(&words).map(|io| io.with_vp_context(self.execution_state, self.vp_cs))
    }

    /// The memory-access detail, if this is a [`EXIT_MEMORY_ACCESS`] exit.
    #[must_use]
    pub fn memory_access(&self) -> Option<MemoryAccess> {
        self.memory
    }
}

fn parse_memory_access(raw: &[u64; EXIT_CONTEXT_SIZE / 8]) -> MemoryAccess {
    let byte = |offset: usize| raw[offset / 8].to_le_bytes()[offset % 8];
    {
        // Byte offsets in the exit context: ExecutionState u16 at 8, Cs at 16, union at 48.
        let state = u16::try_from(raw[1] & 0xffff).unwrap_or(0);
        let info = u32::try_from((raw[6 + 2] >> 32) & 0xffff_ffff).unwrap_or(0);
        let mut instruction_bytes = [0u8; 16];
        for (i, b) in instruction_bytes.iter_mut().enumerate() {
            *b = byte(48 + 4 + i);
        }
        let access_type = match info & 3 {
            0 => AccessType::Read,
            1 => AccessType::Write,
            2 => AccessType::Execute,
            n => AccessType::Unknown(u8::try_from(n).unwrap_or(3)),
        };
        MemoryAccess {
            gpa: raw[6 + 3],
            gva: raw[6 + 4],
            access_type,
            gpa_unmapped: info & 4 != 0,
            gva_valid: info & 8 != 0,
            instruction_byte_count: byte(48),
            instruction_bytes,
            cs: SegmentInfo {
                base: raw[2],
                limit: u32::try_from(raw[3] & 0xffff_ffff).unwrap_or(0),
                selector: u16::try_from((raw[3] >> 32) & 0xffff).unwrap_or(0),
                attributes: u16::try_from(raw[3] >> 48).unwrap_or(0),
            },
            execution_state: state,
        }
    }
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
        self.map_gpa_with_flags(memory, gpa, 0x7)
    }

    /// Maps `memory` at guest-physical `gpa` with explicit `WHV_MAP_GPA_RANGE_FLAGS` (`WinHvPlatformDefs.h:2357-2365`;
    /// see [`MAP_READ`](crate::MAP_READ) and friends), for example with
    /// [`MAP_TRACK_DIRTY_PAGES`](crate::MAP_TRACK_DIRTY_PAGES) so that [`Partition::query_dirty_bitmap`] works.
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `flags` has a bit the header does not define or `gpa` is not
    /// 4 KiB aligned; otherwise the failed `HRESULT`.
    pub fn map_gpa_with_flags(
        &self,
        memory: &mut GuestMemory,
        gpa: u64,
        flags: u32,
    ) -> Result<(), HResult> {
        if flags & !crate::dirty::MAP_FLAGS_MASK != 0 || gpa % 4096 != 0 {
            return Err(crate::E_INVALIDARG);
        }
        // SAFETY: `memory` owns a live page-aligned allocation of `size` bytes that outlives the mapping because the
        // caller drops the partition before the memory (see `tests/vp.rs`); the handle is live.
        let hr = unsafe {
            ffi::WHvMapGpaRange(self.handle, memory.base, gpa, memory.size as u64, flags)
        };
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

    /// Reads one 64-bit register of virtual processor `index` (`WHvGetVirtualProcessorRegisters`).
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn get_register_u64(&self, index: u32, name: u32) -> Result<u64, HResult> {
        let values = self.get_registers(index, &[name])?;
        Ok(values[0].as_u64())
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
    let exit = ExitContext::from_words(context);
    if exit.reason == EXIT_CANCELED {
        Run::TimedOut(exit.reason)
    } else {
        Run::Exited(exit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buf: &mut [u8; EXIT_CONTEXT_SIZE], at: usize, bytes: &[u8]) {
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn memory_exit(info: u32) -> [u8; EXIT_CONTEXT_SIZE] {
        let mut b = [0u8; EXIT_CONTEXT_SIZE];
        put(&mut b, 0, &EXIT_MEMORY_ACCESS.to_le_bytes());
        // ExecutionState: Cpl 0, Cr0Pe, EferLma.
        put(&mut b, 8, &0x0014u16.to_le_bytes());
        b[10] = 3; // InstructionLength
        // Cs: base, limit, selector, attributes.
        put(&mut b, 16, &0x1000u64.to_le_bytes());
        put(&mut b, 24, &0xffffu32.to_le_bytes());
        put(&mut b, 28, &0x10u16.to_le_bytes());
        put(&mut b, 30, &0xa09bu16.to_le_bytes());
        put(&mut b, 32, &0xffff_8000_0000_1234u64.to_le_bytes()); // Rip
        // WHV_MEMORY_ACCESS_CONTEXT at 48.
        b[48] = 3;
        put(&mut b, 52, &[0x89, 0x07, 0x90]);
        put(&mut b, 68, &info.to_le_bytes());
        put(&mut b, 72, &0xd000_0010u64.to_le_bytes());
        put(&mut b, 80, &0xffff_c900_0000_0010u64.to_le_bytes());
        b
    }

    #[test]
    fn decodes_a_write_exit() {
        let exit = ExitContext::from_bytes(&memory_exit(1 | 8));
        assert_eq!(exit.rip, 0xffff_8000_0000_1234);
        assert_eq!(exit.instruction_length, 3);
        let m = exit.memory_access().unwrap();
        assert_eq!(m.access_type, AccessType::Write);
        assert_eq!(m.gpa, 0xd000_0010);
        assert_eq!(m.gva, 0xffff_c900_0000_0010);
        assert!(m.gva_valid);
        assert!(!m.gpa_unmapped);
        assert_eq!(m.instruction(), &[0x89, 0x07, 0x90]);
        assert_eq!(m.instruction_bytes[3], 0);
        assert_eq!(m.cs.base, 0x1000);
        assert_eq!(m.cs.limit, 0xffff);
        assert_eq!(m.cs.selector, 0x10);
        assert_eq!(m.cs.attributes, 0xa09b);
        assert_eq!(m.cpl(), 0);
        assert!(m.cr0_pe());
        assert!(m.efer_lma());
    }

    #[test]
    fn decodes_read_execute_and_unmapped() {
        let r = ExitContext::from_bytes(&memory_exit(0))
            .memory_access()
            .unwrap();
        assert_eq!(r.access_type, AccessType::Read);
        assert!(!r.gva_valid);
        let x = ExitContext::from_bytes(&memory_exit(2 | 4))
            .memory_access()
            .unwrap();
        assert_eq!(x.access_type, AccessType::Execute);
        assert!(x.gpa_unmapped);
        let u = ExitContext::from_bytes(&memory_exit(3))
            .memory_access()
            .unwrap();
        assert_eq!(u.access_type, AccessType::Unknown(3));
    }

    #[test]
    fn instruction_count_is_clamped_to_sixteen() {
        let mut b = memory_exit(0);
        b[48] = 200;
        let m = ExitContext::from_bytes(&b).memory_access().unwrap();
        assert_eq!(m.instruction().len(), 16);
    }

    #[test]
    fn other_exits_have_no_memory_access() {
        let mut b = memory_exit(0);
        put(&mut b, 0, &EXIT_IO_PORT.to_le_bytes());
        assert!(ExitContext::from_bytes(&b).memory_access().is_none());
    }

    #[test]
    fn io_port_fields_still_decode() {
        let mut b = [0u8; EXIT_CONTEXT_SIZE];
        put(&mut b, 0, &EXIT_IO_PORT.to_le_bytes());
        put(&mut b, 48 + 24, &0x3f8u16.to_le_bytes());
        put(&mut b, 48 + 32, &0x41u64.to_le_bytes());
        let e = ExitContext::from_bytes(&b);
        assert_eq!((e.port, e.rax), (0x3f8, 0x41));
    }

    #[test]
    fn register_value_u64_round_trips() {
        assert_eq!(
            RegisterValue::from_u64(0xdead_beef_0123_4567).as_u64(),
            0xdead_beef_0123_4567
        );
    }
}
