//! The hypercall status table and the calls the Windows decompile expects that this monitor does not implement.
//!
//! The values are `u16`, the status field of the result word (`hvworker_hv::hypercall::RESULT_STATUS_MASK`). Every entry
//! carries where it comes from. No TLFS section number is cited here: the repository's notes name the statuses but give
//! only `0` and `0x0002` (`docs/enlightenment-matrix.md` row H09), so a value marked "unconfirmed (from memory)" was not
//! read from any recorded source and must be checked against the TLFS copy before anything relies on it. The dispatcher
//! uses only [`SUCCESS`] and [`INVALID_HYPERCALL_CODE`].

use hvworker_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE;

/// Success. Source: `docs/enlightenment-matrix.md` row H09 ("success 0"); the monitor has always answered it.
pub const SUCCESS: u16 = 0x0000;
/// Invalid hypercall code. Source: `hvworker_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE` (HVREQ's stub returns 0x02;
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
        source: "hvworker_hv::hypercall (HVREQ stub); matrix H09",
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
    /// The name; every name here is from memory except where the source says otherwise.
    pub name: &'static str,
    /// Where the call is recorded.
    pub source: &'static str,
}

/// The calls the Windows kernel is recorded to issue: `0x0046` and `0x8001` during guest initialisation
/// (`docs/ghidra-ntoskrnl-hv-findings.md` section 3, K10 and K16; matrix H11 and H12) and the four codes behind a
/// recommendation bit (matrix H13, whose values `0x10001`, `0x0002`, `0x10002`, `0x10008` and `0x1000a` carry the fast bit
/// 16, so the call code is the low 16 bits). Names are unconfirmed (from memory).
pub const WINDOWS_EXPECTED_CALLS: &[ExpectedCall] = &[
    ExpectedCall {
        code: 0x0001,
        name: "address-space switch (unconfirmed, from memory)",
        source: "matrix H13 (0x10001, fast)",
    },
    ExpectedCall {
        code: 0x0002,
        name: "address-space flush (unconfirmed, from memory)",
        source: "matrix H13 (0x0002 slow, 0x10002 fast-extended)",
    },
    ExpectedCall {
        code: 0x0008,
        name: "long spin wait notify (unconfirmed, from memory)",
        source: "matrix H13 (0x10008, fast)",
    },
    ExpectedCall {
        code: 0x000a,
        name: "identity not established (matrix H13)",
        source: "matrix H13 (0x1000a)",
    },
    ExpectedCall {
        code: 0x0046,
        name: "GetPartitionId (unconfirmed, from memory)",
        source: "ghidra-ntoskrnl-hv-findings K16; matrix H11",
    },
    ExpectedCall {
        code: 0x8001,
        name: "extended-hypercall capability query (unconfirmed, from memory)",
        source: "ghidra-ntoskrnl-hv-findings K10; matrix H12",
    },
];

/// The recorded call with this code.
#[must_use]
pub fn expected_call(code: u16) -> Option<&'static ExpectedCall> {
    WINDOWS_EXPECTED_CALLS.iter().find(|c| c.code == code)
}
