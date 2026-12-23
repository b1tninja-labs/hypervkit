//! The messages of the synthetic video channel (`docs/ghidra-synthvideo-input-findings.md` section 3).

/// The one version the guest asks for, `(minor << 16) | major` = 3.5 (findings 3.3).
pub const REQUESTED_VERSION: u32 = 0x0005_0003;

/// The `is_accepted` byte of an accepted version response. See the module notes (unconfirmed).
pub const ACCEPTED: u8 = 2;

/// The largest reply payload: the resolution response (findings 3.2).
pub const MAX_REPLY_LEN: usize = 0x18b;

/// The largest number of resolutions a response carries (findings 3.2).
pub const MAX_RESOLUTIONS: usize = 64;

/// The largest pixel data of one pointer shape chunk (findings 3.2).
pub const MAX_SHAPE_CHUNK: usize = 0x2000;

/// The largest packet-level message accepted: a pointer shape chunk, `0x1a + 0x2000`.
pub const MAX_MESSAGE_LEN: usize = 0x201a;

/// Message type numbers (findings 3.2). The reply numbers other than `VERSION_RESPONSE` are unconfirmed.
pub mod msg {
    /// Guest: version request.
    pub const VERSION_REQUEST: u32 = 1;
    /// Host: version response (the polled path of the guest requires 2).
    pub const VERSION_RESPONSE: u32 = 2;
    /// Guest: VRAM location.
    pub const VRAM_LOCATION: u32 = 3;
    /// Host: VRAM acknowledgement (unconfirmed number).
    pub const VRAM_ACK: u32 = 4;
    /// Guest: situation update.
    pub const SITUATION_UPDATE: u32 = 5;
    /// Host: situation acknowledgement (unconfirmed number).
    pub const SITUATION_ACK: u32 = 6;
    /// Guest: pointer position.
    pub const POINTER_POSITION: u32 = 7;
    /// Guest: pointer shape.
    pub const POINTER_SHAPE: u32 = 8;
    /// Host: feature change.
    pub const FEATURE_CHANGE: u32 = 9;
    /// Guest: dirty rectangles.
    pub const DIRT: u32 = 10;
    /// Guest: the unnamed request (version above 3.3).
    pub const UNNAMED_REQUEST: u32 = 11;
    /// Host: its reply (unconfirmed number).
    pub const UNNAMED_REPLY: u32 = 12;
    /// Guest: resolution request (version above 3.3).
    pub const RESOLUTION_REQUEST: u32 = 13;
    /// Host: resolution response (unconfirmed number).
    pub const RESOLUTION_RESPONSE: u32 = 14;
    /// Guest: capability request (version above 3.4).
    pub const CAPABILITY_REQUEST: u32 = 15;
    /// Host: capability response (unconfirmed number).
    pub const CAPABILITY_RESPONSE: u32 = 16;
}

/// The four flags of FEATURE_CHANGE (findings 3.2).
#[allow(clippy::struct_excessive_bools)] // the wire carries these four flags
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    /// Dirty rectangles needed.
    pub dirt: bool,
    /// Pointer position needed.
    pub pointer_position: bool,
    /// Pointer shape needed.
    pub pointer_shape: bool,
    /// Situation update needed.
    pub situation: bool,
}

/// The `{type, size}` header every video message starts with; `size` includes it.
#[must_use]
pub fn header(kind: u32, size: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(MAX_REPLY_LEN);
    p.extend_from_slice(&kind.to_le_bytes());
    p.extend_from_slice(&size.to_le_bytes());
    p
}

/// The version response (size 0xe).
#[must_use]
pub fn version_response(requested: u32, accepted: u8, max_outputs: u8) -> Vec<u8> {
    let mut p = header(msg::VERSION_RESPONSE, 0xe);
    p.extend_from_slice(&requested.to_le_bytes());
    p.push(accepted);
    p.push(max_outputs);
    p
}

/// The acknowledgement of `kind` (size 0x10): the guest's context echoed.
#[must_use]
pub fn context_ack(kind: u32, context: u64) -> Vec<u8> {
    let mut p = header(kind, 0x10);
    p.extend_from_slice(&context.to_le_bytes());
    p
}

/// The FEATURE_CHANGE message (type 9, size 0xc).
#[must_use]
pub fn feature_change_message(f: Features) -> Vec<u8> {
    let mut p = header(msg::FEATURE_CHANGE, 0xc);
    p.extend_from_slice(&[
        u8::from(f.dirt),
        u8::from(f.pointer_position),
        u8::from(f.pointer_shape),
        u8::from(f.situation),
    ]);
    p
}

/// The reply to the unnamed request (size 0x18, every field zero).
#[must_use]
pub fn unnamed_reply() -> Vec<u8> {
    let mut p = header(msg::UNNAMED_REPLY, 0x18);
    p.resize(0x18, 0);
    p
}

/// The capability response (size 0x48); bit 0 of the byte at 8, lock on disconnect, is not set.
#[must_use]
pub fn capability_response() -> Vec<u8> {
    let mut p = header(msg::CAPABILITY_RESPONSE, 0x48);
    p.resize(0x48, 0);
    p
}

/// The resolution response (size 0x18b): the EDID, the count, `default_index`, `is_standard` 1 (unconfirmed) and each
/// `(width, height)`. `None` when `resolutions` has more than 255 entries.
#[must_use]
pub fn resolution_response(
    edid: &[u8; 128],
    resolutions: &[(u16, u16)],
    default_index: u8,
) -> Option<Vec<u8>> {
    let mut p = header(msg::RESOLUTION_RESPONSE, 0x18b);
    p.extend_from_slice(edid);
    p.push(u8::try_from(resolutions.len()).ok()?);
    p.push(default_index);
    p.push(1);
    for &(w, h) in resolutions {
        p.extend_from_slice(&w.to_le_bytes());
        p.extend_from_slice(&h.to_le_bytes());
    }
    p.resize(0x18b, 0);
    Some(p)
}
