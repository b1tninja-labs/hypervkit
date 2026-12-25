//! MSR interception: the per-MSR action list and the decoded MSR-access exit.
//!
//! Layouts are from the Windows SDK 10.0.26100.0 header `WinHvPlatformDefs.h` (`docs/sources.md`, S9):
//! `WHvPartitionPropertyCodeMsrActionList` = 0x100F (:2242), `WHV_MSR_ACTION_ENTRY` (:2660-2668, 8 bytes: `Index` u32,
//! `ReadAction` u8, `WriteAction` u8, `Reserved` u16), `WHV_MSR_ACTION` (:2673-2678), `WHvRunVpExitReasonX64MsrAccess`
//! = 0x1000 (:2821) and `WHV_X64_MSR_ACCESS_CONTEXT` (:3000-3009, 24 bytes: `AccessInfo` u32 with `IsWrite` in bit 0,
//! `MsrNumber` u32, `Rax` u64, `Rdx` u64).
//!
//! Only the MSRs named in the list are intercepted; every other MSR keeps the platform's behaviour (a `#GP` for one the
//! hypervisor does not implement). [`Partition::exit_on_unhandled_msrs`] is the catch-all: the monitor then owns the answer for
//! every MSR the platform would have faulted, and must fault the ones it does not answer itself.

use crate::{ExitContext, HResult, Partition};

/// `WHvPartitionPropertyCodeMsrActionList`.
pub const PROPERTY_MSR_ACTION_LIST: u32 = 0x0000_100F;
/// `WHvPartitionPropertyCodeX64MsrExitBitmap` (:2212): a `WHV_X64_MSR_EXIT_BITMAP` (u64, :2330-2344). Bit 0, `UnhandledMsrs`,
/// returns an access to an MSR the platform does not handle as an [`EXIT_MSR_ACCESS`] exit; the monitor must answer it: step
/// over it, or inject the `#GP` the guest would have got. (`WHvPartitionPropertyCodeUnimplementedMsrAction` = `Exit` is
/// refused at setup with `E_INVALIDARG`, observed 2026-12-19; only the default and ignore-write-read-zero are accepted.)
pub const PROPERTY_X64_MSR_EXIT_BITMAP: u32 = 0x0000_0005;
/// `WHvRunVpExitReasonX64MsrAccess`.
pub const EXIT_MSR_ACCESS: u32 = 0x0000_1000;
/// Size of one `WHV_MSR_ACTION_ENTRY`.
pub const MSR_ACTION_ENTRY_SIZE: usize = 8;

/// `WHV_MSR_ACTION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsrAction {
    /// `WHvMsrActionArchitectureDefault` = 0: what the platform does with no list entry.
    ArchitectureDefault,
    /// `WHvMsrActionIgnoreWriteReadZero` = 1.
    IgnoreWriteReadZero,
    /// `WHvMsrActionExit` = 2: the access comes back as an [`EXIT_MSR_ACCESS`] exit.
    Exit,
}

impl MsrAction {
    fn code(self) -> u8 {
        match self {
            Self::ArchitectureDefault => 0,
            Self::IgnoreWriteReadZero => 1,
            Self::Exit => 2,
        }
    }
}

/// One `WHV_MSR_ACTION_ENTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsrActionEntry {
    /// The MSR number.
    pub index: u32,
    /// What a `rdmsr` does.
    pub read: MsrAction,
    /// What a `wrmsr` does.
    pub write: MsrAction,
}

/// The bytes of a `WHvPartitionPropertyCodeMsrActionList` buffer: the entries back to back.
#[must_use]
pub fn encode_action_list(entries: &[MsrActionEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * MSR_ACTION_ENTRY_SIZE);
    for e in entries {
        bytes.extend_from_slice(&e.index.to_le_bytes());
        bytes.push(e.read.code());
        bytes.push(e.write.code());
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes
}

/// `WHvRegisterPendingEvent` on x64 (`WinHvPlatformDefs.h:314`): writing an exception event here injects it at the next
/// entry of the processor.
pub const REG_PENDING_EVENT: u32 = 0x8000_0002;

/// The value of [`REG_PENDING_EVENT`] that injects `#GP(0)` (`WHV_X64_PENDING_EXCEPTION_EVENT`, :1001-1017: `EventPending`
/// bit 0, `EventType` bits 1-3 = 0 for an exception, `DeliverErrorCode` bit 8, `Vector` bits 16-31, then `ErrorCode` u32).
/// A guest `rdmsr` or `wrmsr` of an MSR that does not exist gets exactly this; `Rip` stays on the instruction.
#[must_use]
pub fn pending_gp_fault() -> crate::RegisterValue {
    let mut bytes = [0u8; 16];
    let first: u32 = 1 | (1 << 8) | (13 << 16);
    bytes[..4].copy_from_slice(&first.to_le_bytes());
    crate::RegisterValue(bytes)
}

/// The value of [`REG_PENDING_EVENT`] that injects `#PF` with `error_code` for the linear address `address`: the layout of
/// [`pending_gp_fault`] with vector 14, `ErrorCode` in bytes 4 to 7 and `ExceptionParameter` (the faulting address) in
/// bytes 8 to 15. That `ExceptionParameter` reaches `CR2` is **unconfirmed**, so a caller writes `CR2` as well.
#[must_use]
pub fn pending_page_fault(error_code: u32, address: u64) -> crate::RegisterValue {
    let mut bytes = [0u8; 16];
    let first: u32 = 1 | (1 << 8) | (14 << 16);
    bytes[..4].copy_from_slice(&first.to_le_bytes());
    bytes[4..8].copy_from_slice(&error_code.to_le_bytes());
    bytes[8..].copy_from_slice(&address.to_le_bytes());
    crate::RegisterValue(bytes)
}

/// `WHvRegisterPendingInterruption` on x64 (`WinHvPlatformDefs.h:312`; the layout is `WHV_X64_PENDING_INTERRUPTION_REGISTER`,
/// :974-989): the interruption the processor takes at its next entry. Read it before writing: one already pending is not
/// to be overwritten.
pub const REG_PENDING_INTERRUPTION: u32 = 0x8000_0000;

/// `WHvRegisterInterruptState` on x64 (`WinHvPlatformDefs.h:313`; `WHV_X64_INTERRUPT_STATE_REGISTER`, :960-970): bit 0 is
/// `InterruptShadow` (the instruction after `sti` or `mov ss`), bit 1 `NmiMasked`.
pub const REG_INTERRUPT_STATE: u32 = 0x8000_0001;

/// `WHvX64RegisterDeliverabilityNotifications` (`WinHvPlatformDefs.h:316`; :1192-1208): which interruptions the host wants an
/// exit for once the processor can take them.
pub const REG_DELIVERABILITY_NOTIFICATIONS: u32 = 0x8000_0004;

/// `WHvRegisterInternalActivityState` on x64 (`WinHvPlatformDefs.h:318`; `WHV_INTERNAL_ACTIVITY_REGISTER`, :1212-1223):
/// bit 0 `StartupSuspend`, bit 1 `HaltSuspend`, bit 2 `IdleSuspend`. A processor that executed `hlt` under the emulated
/// local APIC reads back [`INTERNAL_ACTIVITY_HALT_SUSPEND`] here (measured 2026-12-20: the value was 2), and an interruption
/// written to `WHvRegisterPendingInterruption` does not wake it: the host clears the bit with the injection.
pub const REG_INTERNAL_ACTIVITY_STATE: u32 = 0x8000_0005;

/// `HaltSuspend`, bit 1 of [`REG_INTERNAL_ACTIVITY_STATE`].
pub const INTERNAL_ACTIVITY_HALT_SUSPEND: u64 = 1 << 1;

/// The value of [`REG_DELIVERABILITY_NOTIFICATIONS`] that asks for a `WHvRunVpExitReasonX64InterruptWindow` exit
/// (`InterruptNotification`, bit 1, priority 0).
pub const DELIVERABILITY_INTERRUPT_NOTIFICATION: u64 = 1 << 1;

/// The value of [`REG_PENDING_INTERRUPTION`] that injects the external interrupt `vector`: `InterruptionPending` bit 0,
/// `InterruptionType` bits 1-3 = 0 (`WHvX64PendingInterrupt`, :3252), `InterruptionVector` bits 16-31.
#[must_use]
pub const fn pending_external_interrupt(vector: u8) -> u64 {
    1 | ((vector as u64) << 16)
}

/// A decoded MSR-access exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsrAccess {
    /// `MsrNumber`.
    pub msr: u32,
    /// `AccessInfo.IsWrite`: `wrmsr` (true) or `rdmsr` (false).
    pub write: bool,
    /// `Rax` at the exit; for a write, the low half of the value.
    pub rax: u64,
    /// `Rdx` at the exit; for a write, the high half of the value.
    pub rdx: u64,
}

impl MsrAccess {
    /// For a write, `edx:eax` as one 64-bit value.
    #[must_use]
    pub fn value(&self) -> u64 {
        (self.rdx & 0xffff_ffff) << 32 | (self.rax & 0xffff_ffff)
    }
}

impl ExitContext {
    /// The MSR access, if this is an [`EXIT_MSR_ACCESS`] exit (union words: `AccessInfo`|`MsrNumber`, `Rax`, `Rdx`).
    #[must_use]
    pub fn msr_access(&self) -> Option<MsrAccess> {
        if self.reason != EXIT_MSR_ACCESS {
            return None;
        }
        let w = &self.union_words;
        Some(MsrAccess {
            msr: u32::try_from(w[0] >> 32).unwrap_or(0),
            write: w[0] & 1 == 1,
            rax: w[1],
            rdx: w[2],
        })
    }
}

impl Partition {
    /// Asks for every access to an MSR the platform does not handle to come back as an exit
    /// (`X64MsrExitBitmap.UnhandledMsrs`). Must be called before [`Partition::setup`]; the extended exit `X64MsrExit`
    /// (bit 1 of `ExtendedVmExits`) must be set too.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn exit_on_unhandled_msrs(&self) -> Result<(), HResult> {
        self.set_property_raw(PROPERTY_X64_MSR_EXIT_BITMAP, &1u64.to_le_bytes())
    }

    /// Sets the MSR action list. Must be called before [`Partition::setup`]. An empty list is not sent.
    /// A platform-handled MSR can be refused at setup (`0xC0350006`): `0xC001001F` is.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    pub fn set_msr_action_list(&self, entries: &[MsrActionEntry]) -> Result<(), HResult> {
        if entries.is_empty() {
            return Ok(());
        }
        self.set_property_raw(PROPERTY_MSR_ACTION_LIST, &encode_action_list(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_eight_bytes_in_header_order() {
        let bytes = encode_action_list(&[
            MsrActionEntry {
                index: 0xc001_0140,
                read: MsrAction::Exit,
                write: MsrAction::ArchitectureDefault,
            },
            MsrActionEntry {
                index: 0xc001_001f,
                read: MsrAction::ArchitectureDefault,
                write: MsrAction::Exit,
            },
        ]);
        assert_eq!(bytes.len(), 2 * MSR_ACTION_ENTRY_SIZE);
        assert_eq!(bytes[..8], [0x40, 0x01, 0x01, 0xc0, 2, 0, 0, 0]);
        assert_eq!(bytes[8..], [0x1f, 0x00, 0x01, 0xc0, 0, 2, 0, 0]);
    }

    #[test]
    fn the_injected_fault_is_a_general_protection_exception_with_error_code_zero() {
        let v = pending_gp_fault().0;
        let first = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
        assert_eq!(first & 1, 1, "EventPending");
        assert_eq!((first >> 1) & 7, 0, "EventType exception");
        assert_eq!((first >> 8) & 1, 1, "DeliverErrorCode");
        assert_eq!(first >> 16, 13, "vector #GP");
        assert_eq!(v[4..], [0; 12], "error code 0, no parameter");
        assert_eq!(REG_PENDING_EVENT, 0x8000_0002);
    }

    #[test]
    fn the_external_interrupt_value_uses_the_pending_interruption_layout() {
        let v = pending_external_interrupt(0x20);
        assert_eq!(v & 1, 1, "InterruptionPending");
        assert_eq!((v >> 1) & 7, 0, "type: external interrupt");
        assert_eq!((v >> 16) & 0xffff, 0x20, "vector");
        assert_eq!(v >> 32, 0, "no error code");
        assert_eq!(pending_external_interrupt(0xff) >> 16, 0xff);
        assert_eq!(REG_PENDING_INTERRUPTION, 0x8000_0000);
        assert_eq!(REG_INTERRUPT_STATE, 0x8000_0001);
        assert_eq!(REG_DELIVERABILITY_NOTIFICATIONS, 0x8000_0004);
        assert_eq!(DELIVERABILITY_INTERRUPT_NOTIFICATION, 2);
        assert_eq!(REG_INTERNAL_ACTIVITY_STATE, 0x8000_0005);
        assert_eq!(INTERNAL_ACTIVITY_HALT_SUSPEND, 2);
    }

    #[test]
    fn the_exit_decodes_direction_number_and_registers() {
        let mut words = [0u64; 28];
        words[0] = u64::from(EXIT_MSR_ACCESS);
        words[6] = 1 | (0xc001_001fu64 << 32);
        words[7] = 0x1111_2222_0000_0000;
        words[8] = 0x4000;
        let mut bytes = [0u8; 224];
        for (chunk, w) in bytes.chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&w.to_le_bytes());
        }
        let exit = ExitContext::from_bytes(&bytes);
        let m = exit.msr_access().unwrap();
        assert_eq!((m.msr, m.write), (0xc001_001f, true));
        assert_eq!(m.value(), 0x0000_4000_0000_0000);
        let mut other = bytes;
        other[0] = 2;
        assert!(ExitContext::from_bytes(&other).msr_access().is_none());
    }
}
