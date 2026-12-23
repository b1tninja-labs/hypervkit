use super::{IcError, IcHeader, IcProfile, IcVersion, NEGOTIATE_TYPE, write_packet};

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

/// Payload size of the reply a guest sends when it found no common version: two zero counts and the four reserved bytes
/// (confirmed by decompile for Windows, `docs/ghidra-icsvc-findings.md` section 3).
pub const FAILURE_REPLY_SIZE: usize = 8;

/// The payload of a "no common version" reply: eight zero bytes, sent with status 0.
#[must_use]
pub const fn failure_reply_payload() -> [u8; FAILURE_REPLY_SIZE] {
    [0; FAILURE_REPLY_SIZE]
}

/// Parses a negotiation **reply**. As [`parse`], except that an all-zero 8-byte payload (both counts zero) is the guest's
/// "no common version" answer and returns [`IcError::NoCommonVersion`] rather than [`IcError::Invalid`]
/// (findings section 3: failure is status 0 with both counts zero, not an error status). A reply with one count zero, or
/// zero counts and more bytes, is still [`IcError::Invalid`].
///
/// # Errors
/// As [`parse`], plus [`IcError::NoCommonVersion`].
pub fn parse_reply(payload: &[u8]) -> Result<(Vec<IcVersion>, Vec<IcVersion>), IcError> {
    if payload.len() == FAILURE_REPLY_SIZE && payload[..4] == [0; 4] {
        return Err(IcError::NoCommonVersion);
    }
    parse(payload)
}

/// As [`parse_reply`] with the host's count rule (opt-in, `IcProfile::WindowsShaped` hosts; from decompile, no Windows guest
/// run, `docs/ic-host-side-ghidra-2026-12-20.md` section 2): `EpIcMsgValidateIcMsgNegotiate` accepts **at most one** version
/// in each list, so a reply with two or more in either list is refused.
///
/// # Errors
/// As [`parse_reply`]; [`IcError::Invalid`] when either list holds more than one version.
pub fn parse_reply_strict(payload: &[u8]) -> Result<(Vec<IcVersion>, Vec<IcVersion>), IcError> {
    let (frame, message) = parse_reply(payload)?;
    if frame.len() > 1 || message.len() > 1 {
        return Err(IcError::Invalid);
    }
    Ok((frame, message))
}

/// The header of a negotiation request for `profile` (type 0, request flags): frame and message versions per
/// [`IcProfile::negotiate_header_versions`].
#[must_use]
pub fn request_header(profile: IcProfile, payload_size: u16, transaction_id: u8) -> IcHeader {
    let (frame, message) = profile.negotiate_header_versions();
    let mut h = IcHeader::request(NEGOTIATE_TYPE, payload_size, transaction_id);
    h.frame = frame;
    h.message = message;
    h
}

/// A whole negotiation request packet (header then payload) offering `frame` and `message` versions.
///
/// # Errors
/// As [`build`].
pub fn request_packet(
    profile: IcProfile,
    frame: &[IcVersion],
    message: &[IcVersion],
    transaction_id: u8,
) -> Result<Vec<u8>, IcError> {
    let payload = build(frame, message)?;
    // `build` caps both lists at 64 versions, so the payload is far under u16::MAX.
    let size = u16::try_from(payload.len()).map_err(|_| IcError::TooLong)?;
    write_packet(&request_header(profile, size, transaction_id), &payload)
}
