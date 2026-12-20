use super::IcError;

/// Message type.
pub const MESSAGE_TYPE: u16 = 1;
/// Payload size: 40 bytes per the recorded guest reply header. The C# codec says 16; see the module note.
pub const PAYLOAD_SIZE: usize = 40;

/// Builds a request payload: the sequence number, then zero bytes.
#[must_use]
pub fn build_request(seq: u64) -> [u8; PAYLOAD_SIZE] {
    let mut p = [0u8; PAYLOAD_SIZE];
    p[..8].copy_from_slice(&seq.to_le_bytes());
    p
}

/// Reads the sequence number of a payload.
///
/// # Errors
/// [`IcError::SizeMismatch`] unless the payload is [`PAYLOAD_SIZE`] bytes.
pub fn seq(payload: &[u8]) -> Result<u64, IcError> {
    if payload.len() != PAYLOAD_SIZE {
        return Err(IcError::SizeMismatch);
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&payload[..8]);
    Ok(u64::from_le_bytes(b))
}

/// True when `reply` carries `request_seq + 1` (the C# rule; the other bytes are not interpreted).
#[must_use]
pub fn is_valid_reply(request_seq: u64, reply: &[u8]) -> bool {
    seq(reply).is_ok_and(|s| s == request_seq.wrapping_add(1))
}
