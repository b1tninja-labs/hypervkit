//! Hypercall call codes and result-word layout.

/// `HvPostMessage` call code 0x005C (TLFS 6.0b 11.11, pp.128-132; observed in binary, not catalogue-backed:
/// `winhvr.sys` `WinHvPostMessage2` issues 0x5c).
pub const HV_POST_MESSAGE: u16 = 0x005C;
/// `HvSignalEvent` call code 0x005D (TLFS 6.0b 11.11, pp.128-132; observed in binary, not catalogue-backed:
/// `winhvr.sys` issues it as a fast hypercall).
pub const HV_SIGNAL_EVENT: u16 = 0x005D;
/// `HvCallCreatePort` call code 0x0095 (Learn page per the TLFS notes; observed in binary, not catalogue-backed:
/// `winhvr.sys` `WinHvCreatePort` uses 0x95).
pub const HV_CREATE_PORT: u16 = 0x0095;
/// `HvCallConnectPort` call code 0x0096 (Learn page per the TLFS notes; observed in binary, not catalogue-backed:
/// `winhvr.sys` `WinHvConnectPort` uses 0x96 and 0x0059 is not used in that image). The TLFS 6.0b appendix text
/// extraction also lists an older value 0x0059 that was garbled and is not recorded here.
pub const HV_CONNECT_PORT: u16 = 0x0096;
/// `HvCallPostMessageDirect` call code 0x00C1 (Learn `hvcallpostmessagedirect` per the TLFS notes, not found by name in
/// the 6.0b text; observed in binary, not catalogue-backed: `winhvr.sys` `WinHvPostMessageDirect`).
pub const HV_POST_MESSAGE_DIRECT: u16 = 0x00C1;

/// Hypercall input value, bits 15:0: the call code (TLFS 6.0b 3.7-3.8, pp.18-22).
pub const INPUT_CALL_CODE_MASK: u64 = 0xFFFF;
/// Hypercall input value, bit 16: the fast form (TLFS 6.0b 3.7-3.8, pp.18-22; the same bit was observed in
/// `winhvr.sys`, not catalogue-backed).
pub const INPUT_FAST: u64 = 1 << 16;
/// Hypercall result, bits 15:0: the status (TLFS 6.0b 3.7-3.8, pp.18-22).
pub const RESULT_STATUS_MASK: u64 = 0xFFFF;
/// Hypercall result: reps completed live in bits 43:32 (same source).
pub const RESULT_REPS_COMPLETED_SHIFT: u32 = 32;
/// Width mask of the reps-completed field, bits 43:32, so 12 bits (same source).
pub const RESULT_REPS_COMPLETED_MASK: u64 = 0xFFF;

/// Status 0x02, the value HVREQ's three-instruction stub returns; HVREQ's own comment calls it "invalid hypercall
/// code" while its prose says `HV_STATUS_NOT_IMPLEMENTED` and does not reconcile the names (HVREQ "Hypercall
/// Interface"; notes open question 4).
pub const STATUS_INVALID_HYPERCALL_CODE: u16 = 0x0002;
// TODO(src): the numeric values of INVALID_CONNECTION_ID, INVALID_PARAMETER, INVALID_SYNIC_STATE and NOT_IMPLEMENTED
// (TLFS 6.0b 11.11) are named in the notes but not given; success (0) is not stated either.

/// The call code of a hypercall input value.
#[must_use]
pub fn call_code(input: u64) -> u16 {
    u16::try_from(input & INPUT_CALL_CODE_MASK).unwrap_or(0)
}

/// Whether a hypercall input value is the fast form.
#[must_use]
pub fn is_fast(input: u64) -> bool {
    input & INPUT_FAST != 0
}

/// The status field of a hypercall result.
#[must_use]
pub fn status(result: u64) -> u16 {
    u16::try_from(result & RESULT_STATUS_MASK).unwrap_or(0)
}

/// The reps-completed field of a hypercall result.
#[must_use]
pub fn reps_completed(result: u64) -> u16 {
    u16::try_from((result >> RESULT_REPS_COMPLETED_SHIFT) & RESULT_REPS_COMPLETED_MASK).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_codes_match_the_notes() {
        assert_eq!(HV_POST_MESSAGE, 0x5C);
        assert_eq!(HV_SIGNAL_EVENT, 0x5D);
        assert_eq!(HV_CREATE_PORT, 0x95);
        assert_eq!(HV_CONNECT_PORT, 0x96);
        assert_eq!(HV_POST_MESSAGE_DIRECT, 0xC1);
    }

    #[test]
    fn input_and_result_fields() {
        let input = u64::from(HV_SIGNAL_EVENT) | INPUT_FAST;
        assert_eq!(call_code(input), 0x5D);
        assert!(is_fast(input));
        assert!(!is_fast(u64::from(HV_POST_MESSAGE)));
        let result = (7u64 << 32) | 0x0002;
        assert_eq!(status(result), STATUS_INVALID_HYPERCALL_CODE);
        assert_eq!(reps_completed(result), 7);
    }
}
