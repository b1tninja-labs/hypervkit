//! The hypercall status table and the calls the Windows decompile expects that this monitor does not implement.
//!
//! The values are `u16`, the status field of the result word (`hypervkit_hv::hypercall::RESULT_STATUS_MASK`). Every entry
//! carries where it comes from. No TLFS section number is cited here: the repository's notes name the statuses but give
//! only `0` and `0x0002` (`docs/enlightenment-matrix.md` row H09), so a value marked "unconfirmed (from memory)" was not
//! read from any recorded source and must be checked against the TLFS copy before anything relies on it. The dispatcher
//! uses only [`SUCCESS`] and [`INVALID_HYPERCALL_CODE`].

use hypervkit_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE;

/// Success. Source: `docs/enlightenment-matrix.md` row H09 ("success 0"); the monitor has always answered it.
pub const SUCCESS: u16 = 0x0000;
/// Invalid hypercall code. Source: `hypervkit_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE` (HVREQ's stub returns 0x02;
/// its comment says "invalid hypercall code", its prose says `HV_STATUS_NOT_IMPLEMENTED`: unreconciled, matrix H09).
pub const INVALID_HYPERCALL_CODE: u16 = STATUS_INVALID_HYPERCALL_CODE;
/// Invalid hypercall input. Unconfirmed (from memory); unused by the dispatcher.
pub const INVALID_HYPERCALL_INPUT: u16 = 0x0003;
/// Invalid alignment. Unconfirmed (from memory); unused by the dispatcher.
pub const INVALID_ALIGNMENT: u16 = 0x0004;
/// Invalid parameter. Unconfirmed (from memory); unused by the dispatcher.
pub const INVALID_PARAMETER: u16 = 0x0005;

/// One status of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    /// The value.
    pub value: u16,
    /// The name.
    pub name: &'static str,
    /// Where the value was read, or `unconfirmed (from memory)`.
    pub source: &'static str,
}

/// The status table, in value order.
pub const STATUS_TABLE: &[StatusEntry] = &[
    StatusEntry {
        value: SUCCESS,
        name: "SUCCESS",
        source: "docs/enlightenment-matrix.md H09",
    },
    StatusEntry {
        value: INVALID_HYPERCALL_CODE,
        name: "INVALID_HYPERCALL_CODE",
        source: "hypervkit_hv::hypercall (HVREQ stub); matrix H09",
    },
    StatusEntry {
        value: INVALID_HYPERCALL_INPUT,
        name: "INVALID_HYPERCALL_INPUT",
        source: "unconfirmed (from memory)",
    },
    StatusEntry {
        value: INVALID_ALIGNMENT,
        name: "INVALID_ALIGNMENT",
        source: "unconfirmed (from memory)",
    },
    StatusEntry {
        value: INVALID_PARAMETER,
        name: "INVALID_PARAMETER",
        source: "unconfirmed (from memory)",
    },
];

/// The name of a status, if the table has it.
#[must_use]
pub fn status_name(value: u16) -> Option<&'static str> {
    STATUS_TABLE
        .iter()
        .find(|e| e.value == value)
        .map(|e| e.name)
}

/// A call the Windows decompile expects, which this monitor does not implement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedCall {
    /// The call code (low 16 bits of the control word).
    pub code: u16,
    /// The name, each marked as a PDB function name or as a TLFS name unconfirmed from memory.
    pub name: &'static str,
    /// Where the call is recorded.
    pub source: &'static str,
}

/// The calls the Windows kernel, `winhvr.sys` and `vmbus.sys` are recorded to issue, in code order.
///
/// Sources: `docs/ghidra-ntoskrnl-hv-findings.md` and matrix H11 to H13 for the six older entries, and
/// `docs/windows-hypercalls-ghidra-2026-12-20.md` (read from a decompile; no Windows guest has run) for all of them. A
/// name marked "PDB function name" is the Microsoft public symbol of the function that issues the call; a name marked
/// "TLFS name, unconfirmed, from memory" is the specification's name as remembered, not read from a recorded copy. The
/// call code is the low 16 bits of the control word (fast bit 16 and nested bit 31 are not part of it). `0x5c` and `0x5d`
/// are in the list but are **served** by the VMBus path of the handler, never refused ([`served_by_vmbus`]).
pub const WINDOWS_EXPECTED_CALLS: &[ExpectedCall] = &[
    ExpectedCall {
        code: 0x0001,
        name: "HvlSwitchVirtualAddressSpace (PDB function name; TLFS SwitchVirtualAddressSpace, unconfirmed, from memory)",
        source: "matrix H13 (0x10001, fast); docs/windows-hypercalls-ghidra-2026-12-20.md section 2",
    },
    ExpectedCall {
        code: 0x0002,
        name: "HvlpSlowFlushAddressSpaceTb (PDB function name; TLFS FlushVirtualAddressSpace, unconfirmed, from memory)",
        source: "matrix H13 (0x0002 slow, 0x10002 fast-extended); docs/windows-hypercalls-ghidra-2026-12-20.md section 2",
    },
    ExpectedCall {
        code: 0x0003,
        name: "HvlFlushRangeListTb (PDB function name; TLFS FlushVirtualAddressList, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (slow and fast-extended)",
    },
    ExpectedCall {
        code: 0x0008,
        name: "HvlNotifyLongSpinWait (PDB function name; TLFS NotifyLongSpinWait, unconfirmed, from memory)",
        source: "matrix H13 (0x10008, fast); docs/windows-hypercalls-ghidra-2026-12-20.md section 2",
    },
    ExpectedCall {
        code: 0x0009,
        name: "HvlParkedVirtualProcessors (PDB function name; no TLFS name recorded)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (guest use not established)",
    },
    ExpectedCall {
        code: 0x000a,
        name: "HvlInvokeHypervisorDebugger (PDB function name; TLFS InvokeHypervisorDebugger, unconfirmed, from memory)",
        source: "matrix H13 (0x1000a); docs/windows-hypercalls-ghidra-2026-12-20.md section 4",
    },
    ExpectedCall {
        code: 0x000b,
        name: "HvlSendSyntheticClusterIpi (PDB function name; TLFS SendSyntheticClusterIpi, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (0x1000b fast)",
    },
    ExpectedCall {
        code: 0x0013,
        name: "HvlpSlowFlushAddressSpaceTbEx (PDB function name; TLFS FlushVirtualAddressSpaceEx, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (0x13 slow, 0x10013 fast)",
    },
    ExpectedCall {
        code: 0x0014,
        name: "HvlpFastFlushListTbEx (PDB function name; TLFS FlushVirtualAddressListEx, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (0x10014 fast; the slow code is not resolved)",
    },
    ExpectedCall {
        code: 0x0015,
        name: "HvlpSlowSendSyntheticClusterIpiEx (PDB function name; TLFS SendSyntheticClusterIpiEx, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (0x15 slow, 0x10015 fast)",
    },
    ExpectedCall {
        code: 0x0046,
        name: "GetPartitionId (TLFS name, unconfirmed, from memory; HvlpDetermineEnlightenments stores it to HvlPartitionId)",
        source: "ghidra-ntoskrnl-hv-findings K16; matrix H11; docs/windows-hypercalls-ghidra-2026-12-20.md section 2",
    },
    ExpectedCall {
        code: 0x005c,
        name: "WinHvPostMessage2 (PDB function name; TLFS HvPostMessage, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 3 (VMBus; served by the handler, not refused)",
    },
    ExpectedCall {
        code: 0x005d,
        name: "WinHvSignalEvent (PDB function name; TLFS HvSignalEvent, unconfirmed, from memory)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 3 (VMBus, fast word 0x1005d; served by the handler, not refused)",
    },
    ExpectedCall {
        code: 0x8001,
        name: "HvlpQueryExtendedCapabilities (PDB function name; extended-hypercall capability query, TLFS name unconfirmed, from memory)",
        source: "ghidra-ntoskrnl-hv-findings K10; matrix H12; docs/windows-hypercalls-ghidra-2026-12-20.md section 2",
    },
    ExpectedCall {
        code: 0x8005,
        name: "HvlpSetupSchedulerAssist (PDB function name; no TLFS name recorded)",
        source: "docs/windows-hypercalls-ghidra-2026-12-20.md section 2 (slow, input {5,1,gpa}; guest gate not traced)",
    },
];

/// The call codes the handler serves through the VMBus path instead of refusing: HvPostMessage and HvSignalEvent.
pub const VMBUS_SERVED_CODES: &[u16] = &[0x005c, 0x005d];

/// Whether the handler serves this code (answers success and acts on it) rather than refusing it.
#[must_use]
pub fn served_by_vmbus(code: u16) -> bool {
    VMBUS_SERVED_CODES.contains(&code)
}

/// What the Windows guest does with the status of a call, as read from the decompile. Data only: the handler does not
/// consult it, and the refusal status stays [`INVALID_HYPERCALL_CODE`] for every unserved call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestReaction {
    /// The status is not read (void call, or the output is stored whatever the status).
    Ignored,
    /// Status 0, taken as success.
    Success,
    /// A non-zero status is tolerated and leaves the result at its zero default (`0x8001`: the mask stays 0).
    ToleratedMaskStaysZero,
    /// A non-zero status becomes NTSTATUS `0xC0000001` (`STATUS_UNSUCCESSFUL`).
    BecomesUnsuccessful,
    /// The guest stalls and calls again.
    Retried,
    /// The guest calls again unless a state word of its own is 1 (`0x12`; the word is not modelled here).
    RetriedUnlessStateWordIsOne,
    /// The call fails.
    Fails,
}

/// The NTSTATUS base `winhvr` ORs a non-zero hypervisor status into (`0xC0350000 | status`); the IPI calls `0xb` and
/// `0x15` do not use it and answer [`NT_STATUS_UNSUCCESSFUL`].
pub const NT_HV_STATUS_BASE: u32 = 0xC035_0000;
/// The NTSTATUS the IPI calls (`0xb`, `0x15`) answer for any non-zero status.
pub const NT_STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
/// The largest HvPostMessage payload `winhvr` accepts (`0xF0` bytes).
pub const POST_MESSAGE_MAX_PAYLOAD: u32 = 0xF0;
/// Status `0x12`, a VMBus retry status. Unconfirmed (from memory); the decompile gives only the value and the retry.
pub const STATUS_RETRY_UNLESS_STATE: u16 = 0x0012;
/// Status `0x13`, a VMBus retry status. Unconfirmed (from memory); the decompile gives only the value and the retry.
pub const STATUS_RETRY_ALWAYS: u16 = 0x0013;

/// One row of the table of tolerated statuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToleratedStatus {
    /// The call code.
    pub code: u16,
    /// What the guest does with status 0 (`None`: the status is never read, so every status is
    /// [`GuestReaction::Ignored`]).
    pub on_zero: Option<GuestReaction>,
    /// What the guest does with a non-zero status other than `0x12` and `0x13`.
    pub on_error: GuestReaction,
    /// The doc section the row summarises.
    pub source: &'static str,
}

const DOC2: &str = "docs/windows-hypercalls-ghidra-2026-12-20.md section 2";
const DOC3: &str = "docs/windows-hypercalls-ghidra-2026-12-20.md section 3";

/// The statuses the Windows guest tolerates, per call code, in code order. Every code of [`WINDOWS_EXPECTED_CALLS`] has a
/// row. Read from a decompile; no Windows guest has run.
pub const WINDOWS_TOLERATED_STATUS: &[ToleratedStatus] = &[
    ToleratedStatus {
        code: 0x0001,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0002,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0003,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0008,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0009,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x000a,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x000b,
        on_zero: Some(GuestReaction::Success),
        on_error: GuestReaction::BecomesUnsuccessful,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0013,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0014,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0015,
        on_zero: Some(GuestReaction::Success),
        on_error: GuestReaction::BecomesUnsuccessful,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x0046,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x005c,
        on_zero: Some(GuestReaction::Success),
        on_error: GuestReaction::Fails,
        source: DOC3,
    },
    ToleratedStatus {
        code: 0x005d,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC3,
    },
    ToleratedStatus {
        code: 0x8001,
        on_zero: Some(GuestReaction::Success),
        on_error: GuestReaction::ToleratedMaskStaysZero,
        source: DOC2,
    },
    ToleratedStatus {
        code: 0x8005,
        on_zero: None,
        on_error: GuestReaction::Ignored,
        source: DOC2,
    },
];

/// The row for a code.
#[must_use]
pub fn tolerated_status(code: u16) -> Option<&'static ToleratedStatus> {
    WINDOWS_TOLERATED_STATUS.iter().find(|r| r.code == code)
}

/// What the Windows guest does when call `code` returns `status`; `None` for a code with no row. Only `0x5c` treats
/// `0x13` (always retried) and `0x12` (retried unless a state word is 1) specially; every other non-zero status of it
/// fails, and `0x0002` (the status this monitor refuses with) is among them.
#[must_use]
pub fn guest_reaction(code: u16, status: u16) -> Option<GuestReaction> {
    let row = tolerated_status(code)?;
    let Some(on_zero) = row.on_zero else {
        return Some(GuestReaction::Ignored);
    };
    Some(match status {
        0 => on_zero,
        STATUS_RETRY_ALWAYS if code == 0x005c => GuestReaction::Retried,
        STATUS_RETRY_UNLESS_STATE if code == 0x005c => GuestReaction::RetriedUnlessStateWordIsOne,
        _ => row.on_error,
    })
}

/// Whether `winhvr` rejects an HvPostMessage with NTSTATUS `0xC000000D` before the call (nothing is issued):
/// a payload size over [`POST_MESSAGE_MAX_PAYLOAD`] or a non-zero flags field.
#[must_use]
pub fn post_message_rejected_before_call(size: u32, flags: u32) -> bool {
    size > POST_MESSAGE_MAX_PAYLOAD || flags != 0
}

/// The recorded call with this code.
#[must_use]
pub fn expected_call(code: u16) -> Option<&'static ExpectedCall> {
    WINDOWS_EXPECTED_CALLS.iter().find(|c| c.code == code)
}
