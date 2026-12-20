use super::{IcError, IcProfile, IcVersion, MAX_PAYLOAD};

/// Message type.
pub const MESSAGE_TYPE: u16 = 1;
/// Payload size: 40 bytes per the recorded guest reply header. The C# codec says 16; see the module note. This is the
/// [`IcProfile::LinuxObserved`] size.
pub const PAYLOAD_SIZE: usize = 40;
/// Smallest heartbeat payload the Windows guest accepts, and the size of its reply: u64 sequence, u32 application state,
/// four reserved bytes (confirmed by decompile, `docs/ghidra-icsvc-findings.md` section 4). No Windows guest has run.
pub const WINDOWS_PAYLOAD_SIZE: usize = 16;
/// Largest application-state value the Windows guest's validator accepts in a request (+8, findings section 4).
pub const MAX_APP_STATE: u32 = 3;

/// Builds a request payload: the sequence number, then zero bytes ([`PAYLOAD_SIZE`], the Linux-observed form).
#[must_use]
pub fn build_request(seq: u64) -> [u8; PAYLOAD_SIZE] {
    let mut p = [0u8; PAYLOAD_SIZE];
    p[..8].copy_from_slice(&seq.to_le_bytes());
    p
}

/// Builds a request payload for `profile`: 40 bytes for [`IcProfile::LinuxObserved`] (as [`build_request`]), 16 for
/// [`IcProfile::WindowsShaped`] (the size the Windows guest replies with; it accepts 16 or more, findings section 4).
/// The application-state field is zero, which the Windows validator accepts.
#[must_use]
pub fn build_request_for(profile: IcProfile, seq: u64) -> Vec<u8> {
    match profile {
        IcProfile::LinuxObserved => build_request(seq).to_vec(),
        IcProfile::WindowsShaped => {
            let mut p = vec![0u8; WINDOWS_PAYLOAD_SIZE];
            p[..8].copy_from_slice(&seq.to_le_bytes());
            p
        }
    }
}

/// Reads the sequence number of a payload ([`IcProfile::LinuxObserved`]: exactly [`PAYLOAD_SIZE`] bytes).
///
/// # Errors
/// [`IcError::SizeMismatch`] unless the payload is [`PAYLOAD_SIZE`] bytes.
pub fn seq(payload: &[u8]) -> Result<u64, IcError> {
    seq_for(IcProfile::LinuxObserved, payload)
}

/// Reads the sequence number of a payload for `profile`. Linux: exactly [`PAYLOAD_SIZE`] bytes. Windows: at least
/// [`WINDOWS_PAYLOAD_SIZE`] bytes (the guest replies 16; bytes beyond 16 are not examined by the guest).
///
/// # Errors
/// [`IcError::SizeMismatch`] for the wrong Linux size; for Windows [`IcError::Truncated`] under 16 bytes and
/// [`IcError::TooLong`] above [`MAX_PAYLOAD`].
pub fn seq_for(profile: IcProfile, payload: &[u8]) -> Result<u64, IcError> {
    match profile {
        IcProfile::LinuxObserved => {
            if payload.len() != PAYLOAD_SIZE {
                return Err(IcError::SizeMismatch);
            }
        }
        IcProfile::WindowsShaped => {
            if payload.len() > MAX_PAYLOAD {
                return Err(IcError::TooLong);
            }
            if payload.len() < WINDOWS_PAYLOAD_SIZE {
                return Err(IcError::Truncated);
            }
        }
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&payload[..8]);
    Ok(u64::from_le_bytes(b))
}

/// The application-state u32 at +8 of a Windows-shaped heartbeat payload (0 to 3 in a request, findings section 4).
///
/// # Errors
/// [`IcError::Truncated`] under [`WINDOWS_PAYLOAD_SIZE`] bytes.
pub fn app_state(payload: &[u8]) -> Result<u32, IcError> {
    let b = payload.get(8..12).ok_or(IcError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// True when `payload` is a request the guest of `profile` accepts. Linux: [`PAYLOAD_SIZE`] bytes. Windows (the guest's
/// validator, findings section 4): at least 16 bytes, a non-zero sequence and an application state of 0 to
/// [`MAX_APP_STATE`].
#[must_use]
pub fn is_valid_request_for(profile: IcProfile, payload: &[u8]) -> bool {
    match profile {
        IcProfile::LinuxObserved => payload.len() == PAYLOAD_SIZE,
        IcProfile::WindowsShaped => {
            seq_for(profile, payload).is_ok_and(|s| s != 0)
                && app_state(payload).is_ok_and(|a| a <= MAX_APP_STATE)
        }
    }
}

/// The sequence number of the next request after `last` (`None` before the first). Linux: counts 1, 2, 3 (as the
/// monitor's single request does). Windows: 2, 4, 6, ...: the host's counter starts at 0 and **adds 2 before each send**
/// (`ICHeartbeatParent::Run`, from decompile, no Windows guest run: `docs/ic-host-side-ghidra-2026-12-20.md` section 4.1),
/// which the guest's rule accepts (first request 2, then the previous reply plus one; findings section 4). Zero is never
/// valid, so a counter that wraps to zero restarts at 2.
#[must_use]
pub fn next_seq(profile: IcProfile, last: Option<u64>) -> u64 {
    match (profile, last) {
        (IcProfile::LinuxObserved, None) => 1,
        (IcProfile::WindowsShaped, None) => HOST_FIRST_SEQ,
        (IcProfile::LinuxObserved, Some(l)) => l.wrapping_add(1),
        (IcProfile::WindowsShaped, Some(l)) => match l.wrapping_add(2) {
            0 => HOST_FIRST_SEQ,
            n => n,
        },
    }
}

/// The first sequence number of a [`IcProfile::WindowsShaped`] host: 2 (from decompile, no Windows guest run).
pub const HOST_FIRST_SEQ: u64 = 2;
/// Largest reply payload the host's 16-byte reply buffer takes: a longer reply completes the transaction with
/// `0x8007006f` (from decompile, no Windows guest run).
pub const HOST_MAX_REPLY_SIZE: usize = 16;
/// Message versions the host offers for heartbeat: 3.0 and 3.1, never 4.0 (`0x18004c178`; from decompile, no Windows guest
/// run, `docs/ic-host-side-ghidra-2026-12-20.md` section 3).
pub const HOST_OFFERED_MESSAGE_VERSIONS: [IcVersion; 2] =
    [IcVersion::new(3, 0), IcVersion::new(3, 1)];
/// Base of the per-request timeout, in milliseconds: the timeout is this shifted left by the back-off counter
/// ([`timeout_ms`]). A policy value read from the host's decompile, not a wall clock: no codec reads one.
pub const HOST_TIMEOUT_BASE_MS: u64 = 1_000;
/// The host's heartbeat interval, in milliseconds (`WaitForInterval`, from decompile).
pub const HOST_INTERVAL_MS: u64 = 2_000;
/// The host's failure threshold (`+0x94`, from decompile).
pub const HOST_MISS_LIMIT: u32 = 5;

/// The per-request timeout at back-off level `backoff`: [`HOST_TIMEOUT_BASE_MS`] shifted left by `backoff`, so 1, 2, 4, 8
/// and 16 s for levels 0 to 4. The level is clamped to 20 so the shift cannot overflow.
#[must_use]
pub const fn timeout_ms(backoff: u32) -> u64 {
    let level = if backoff > 20 { 20 } else { backoff };
    HOST_TIMEOUT_BASE_MS << level
}

/// The host state the application-state u32 at +8 of a reply maps to: 0, 1 and 2 give 1, 2 and 3; anything else gives 1
/// (`ICHeartbeatParent::Run`, from decompile, no Windows guest run).
///
/// # Errors
/// [`IcError::Truncated`] under 12 bytes.
pub fn reply_state(payload: &[u8]) -> Result<u32, IcError> {
    Ok(match app_state(payload)? {
        n @ 0..=2 => n + 1,
        _ => 1,
    })
}

/// True when `reply` carries `request_seq + 1` (the C# rule; the other bytes are not interpreted). Linux sizes only.
#[must_use]
pub fn is_valid_reply(request_seq: u64, reply: &[u8]) -> bool {
    is_valid_reply_for(IcProfile::LinuxObserved, request_seq, reply)
}

/// As [`is_valid_reply`] for `profile`. Windows: a reply of 16 bytes (at most [`HOST_MAX_REPLY_SIZE`]; the host's reply
/// buffer is 16 bytes and a longer reply fails the transaction) carrying `request_seq + 1`. Linux: unchanged.
#[must_use]
pub fn is_valid_reply_for(profile: IcProfile, request_seq: u64, reply: &[u8]) -> bool {
    if profile == IcProfile::WindowsShaped && reply.len() > HOST_MAX_REPLY_SIZE {
        return false;
    }
    seq_for(profile, reply).is_ok_and(|s| s == request_seq.wrapping_add(1))
}
