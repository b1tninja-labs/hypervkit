use super::IcError;

/// Message type of every guest service request.
pub const MESSAGE_TYPE: u16 = 7;
/// Largest data chunk.
pub const MAX_CHUNK: usize = 0x1800;
/// Payload size of a start request.
pub const START_SIZE: usize = 0x440;
/// Payload size of a write request (fixed whatever the chunk length).
pub const WRITE_SIZE: usize = 0x1838;
/// Payload size of operations 2 and 3.
pub const SHORT_SIZE: usize = 0x24;
/// Longest path in UTF-16 units (the field holds 260, one is the terminator).
pub const MAX_PATH_CHARS: usize = 259;

/// Operation codes. 2 and 3 are unnamed in the source ("complete" and "cancel" are guesses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Start a copy (0).
    Start,
    /// Write one chunk (1).
    Write,
    /// Operation 2.
    Op2,
    /// Operation 3.
    Op3,
}

fn write_path(field: &mut [u8], path: &str) -> Result<(), IcError> {
    let units: Vec<u16> = path.encode_utf16().collect();
    if units.len() > MAX_PATH_CHARS {
        return Err(IcError::Invalid);
    }
    for (dst, u) in field.chunks_exact_mut(2).zip(&units) {
        dst.copy_from_slice(&u.to_le_bytes());
    }
    Ok(())
}

/// Builds a start request: job +0x14, paths at +0x24 and +0x22c (520 bytes each), flags +0x434, size +0x438.
///
/// # Errors
/// [`IcError::Invalid`] for a path over [`MAX_PATH_CHARS`] UTF-16 units.
pub fn build_start(
    job: [u8; 16],
    path1: &str,
    path2: &str,
    flags: u32,
    size: u64,
) -> Result<Vec<u8>, IcError> {
    let mut p = vec![0u8; START_SIZE];
    p[0x14..0x24].copy_from_slice(&job);
    write_path(&mut p[0x24..0x24 + 520], path1)?;
    write_path(&mut p[0x22c..0x22c + 520], path2)?;
    p[0x434..0x438].copy_from_slice(&flags.to_le_bytes());
    p[0x438..0x440].copy_from_slice(&size.to_le_bytes());
    Ok(p)
}

/// Builds a write request: job +0x14, offset +0x28, chunk length +0x30, chunk +0x34, padded to [`WRITE_SIZE`].
///
/// # Errors
/// [`IcError::TooLong`] for a chunk over [`MAX_CHUNK`].
pub fn build_write(job: [u8; 16], offset: u64, chunk: &[u8]) -> Result<Vec<u8>, IcError> {
    if chunk.len() > MAX_CHUNK {
        return Err(IcError::TooLong);
    }
    let mut p = vec![0u8; WRITE_SIZE];
    p[0..4].copy_from_slice(&1u32.to_le_bytes());
    p[0x14..0x24].copy_from_slice(&job);
    p[0x28..0x30].copy_from_slice(&offset.to_le_bytes());
    p[0x30..0x34].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
    p[0x34..0x34 + chunk.len()].copy_from_slice(chunk);
    Ok(p)
}

/// Builds operation 2 or 3 (operation, 16 zero bytes, the job id).
///
/// # Errors
/// [`IcError::Invalid`] for any other operation.
pub fn build_short(op: Operation, job: [u8; 16]) -> Result<Vec<u8>, IcError> {
    let code: u32 = match op {
        Operation::Op2 => 2,
        Operation::Op3 => 3,
        _ => return Err(IcError::Invalid),
    };
    let mut p = vec![0u8; SHORT_SIZE];
    p[0..4].copy_from_slice(&code.to_le_bytes());
    p[0x14..0x24].copy_from_slice(&job);
    Ok(p)
}

/// The operation and job of a request payload.
///
/// # Errors
/// [`IcError::Truncated`] under [`SHORT_SIZE`]; [`IcError::Invalid`] for an unknown operation;
/// [`IcError::SizeMismatch`] when the size is not the one that operation uses.
pub fn read_operation(payload: &[u8]) -> Result<(Operation, [u8; 16]), IcError> {
    if payload.len() < SHORT_SIZE {
        return Err(IcError::Truncated);
    }
    let (op, expected) = match u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
    {
        0 => (Operation::Start, START_SIZE),
        1 => (Operation::Write, WRITE_SIZE),
        2 => (Operation::Op2, SHORT_SIZE),
        3 => (Operation::Op3, SHORT_SIZE),
        _ => return Err(IcError::Invalid),
    };
    if payload.len() != expected {
        return Err(IcError::SizeMismatch);
    }
    let mut job = [0u8; 16];
    job.copy_from_slice(&payload[0x14..0x24]);
    Ok((op, job))
}
