use super::{IcError, IcVersion};

/// Framework versions the host was seen to offer.
pub const HOST_FRAME_VERSIONS: [IcVersion; 2] = [IcVersion::new(1, 0), IcVersion::new(3, 0)];
/// Most versions in either list this codec reads or writes.
pub const MAX_VERSIONS: usize = 64;

/// Builds a negotiation payload.
///
/// # Errors
/// [`IcError::Invalid`] when either list is empty or longer than [`MAX_VERSIONS`].
pub fn build(frame: &[IcVersion], message: &[IcVersion]) -> Result<Vec<u8>, IcError> {
    let ok = |l: &[IcVersion]| !l.is_empty() && l.len() <= MAX_VERSIONS;
    if !ok(frame) || !ok(message) {
        return Err(IcError::Invalid);
    }
    let mut out = Vec::with_capacity(8 + 4 * (frame.len() + message.len()));
    // Both lengths are at most 64, so the casts cannot truncate.
    out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
    out.extend_from_slice(&(message.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    for v in frame.iter().chain(message) {
        out.extend_from_slice(&v.to_wire().to_le_bytes());
    }
    Ok(out)
}

/// Parses a negotiation payload into (framework versions, message versions).
///
/// # Errors
/// [`IcError::Truncated`] under 8 bytes; [`IcError::Invalid`] for a zero or oversized count or a length that
/// disagrees with the counts.
pub fn parse(payload: &[u8]) -> Result<(Vec<IcVersion>, Vec<IcVersion>), IcError> {
    if payload.len() < 8 {
        return Err(IcError::Truncated);
    }
    let frames = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
    let messages = usize::from(u16::from_le_bytes([payload[2], payload[3]]));
    if frames == 0
        || frames > MAX_VERSIONS
        || messages == 0
        || messages > MAX_VERSIONS
        || payload.len() != 8 + 4 * (frames + messages)
    {
        return Err(IcError::Invalid);
    }
    let mut all = payload[8..]
        .chunks_exact(4)
        .map(|c| IcVersion::from_wire(u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
    let frame: Vec<_> = all.by_ref().take(frames).collect();
    let message: Vec<_> = all.collect();
    Ok((frame, message))
}

/// Walks `ours` in order; the last entry `theirs` also offers wins (the host code was seen to do this, which gives
/// the highest common version when the list ascends).
#[must_use]
pub fn pick(ours: &[IcVersion], theirs: &[IcVersion]) -> Option<IcVersion> {
    ours.iter().rev().find(|v| theirs.contains(v)).copied()
}

/// The numerically highest version both lists offer, whatever their order.
#[must_use]
pub fn pick_highest(ours: &[IcVersion], theirs: &[IcVersion]) -> Option<IcVersion> {
    ours.iter().filter(|v| theirs.contains(v)).max().copied()
}
