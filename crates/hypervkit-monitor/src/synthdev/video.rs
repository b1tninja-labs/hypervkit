//! The synthetic video protocol (`HyperVideo.sys`, class `DA0A7802-E377-4AAC-8E77-0558EB1073F8`) as a pure host-side
//! responder. Layouts are those of `docs/ghidra-synthvideo-input-findings.md` section 3; every byte it does not settle is
//! marked **unconfirmed** below.
//!
//! Framing: every message is `{u32 type, u32 size}` and `size` **includes** the 8-byte header. A pipe-mode extra
//! 8-byte header (`{u32 1, u32 payload size}`, findings 3.1) is not modelled: whether the video channel is pipe mode is
//! **unconfirmed**, and this responder reads the message from the packet's data offset.
//!
//! | Guest request | Reply (type, size) | State |
//! |---|---|---|
//! | 1 version, exactly 3.5 (`0x0005_0003`) | 2 response, 0xe, accepted | opens the session |
//! | 1 version, anything else | 2 response, 0xe, `is_accepted` 0 | none |
//! | 3 VRAM location | 4, 0x10, the user context | VRAM GPA |
//! | 5 situation update | 6, 0x10, the user context | mode of output 0 |
//! | 11 (name unknown) | 12, 0x18 | none |
//! | 13 resolution request | 14, 0x18b, EDID and mode list | none |
//! | 15 capability request | 16, 0x48 | none |
//! | 7 pointer position, 8 pointer shape, 10 dirty rectangles | an empty completion, only if one was requested | pointer, shape, dirty box |
//!
//! The **reply type numbers other than 2** (4, 6, 12, 14, 16) are **unconfirmed**: the findings give the sizes and
//! fields of the replies but not their type numbers; they follow the request-plus-one pattern of the Linux enums
//! *(memory)*. The answer to 7, 8 and 10 is **unconfirmed** too: the findings list no reply for them, so the guest
//! presumably never waits, and an empty completion is only sent when the guest asked for one.
//!
//! `is_accepted` is sent as [`ACCEPTED`] (2), the value the polled path of the guest requires; the interrupt path
//! accepts any non-zero value, but with 1 it would store minor 0 and then never send types 11, 13 and 15 (findings
//! 3.3, open question U-V2, **unconfirmed**). The version field of the response is the version requested, so an
//! accepted response carries 0x0005_0003 and the stored minor is 5.
//!
//! The host-originated FEATURE_CHANGE (type 9, size 0xc) is built by [`feature_change`] and queued with
//! [`SynthVideo::queue_feature_change`]; it leaves with the next poll ([`ProbeResponder::on_poll`]). The guest assumes
//! all four flags set until told otherwise, so nothing is queued by default. The monitor-description variant (findings
//! U-V4) is not built.
//!
//! # Refusals
//!
//! Every message that is not answered is counted ([`VideoStats`]): a packet that is not in-band, a message whose size
//! field disagrees with the packet or with the layout of its type, an unknown type, a request the guest waits for
//! without a completion request, a request before a version was negotiated, and a well-formed request with a value the
//! host refuses (a situation that does not fit the VRAM, a pointer shape of the wrong total size, ...). A refused
//! request gets **no reply**, so a guest that sends one waits as it would for a silent host; that is the host's choice
//! for hostile input, not an observed behaviour.

use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;

use super::{bump, completion, guest_waits, inband_payload, u32_at, u64_at, unsolicited};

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
/// The largest pointer shape width or height the host accepts (the host's choice, not an observed value).
pub const MAX_SHAPE_DIM: u32 = 256;
/// The largest width or height of a situation update (the host's choice).
pub const MAX_MODE_DIM: u32 = 8192;
/// The most unsolicited packets held for the next poll; further ones are counted and dropped.
pub const MAX_UNSOLICITED: usize = 4;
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

/// Why a [`VideoConfig`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoConfigError {
    /// `vram_len` is 0.
    NoVram,
    /// No resolution, or more than [`MAX_RESOLUTIONS`].
    ResolutionCount,
    /// A resolution below 100 or odd (the guest's registry rule, findings 3.6, applied here to the host's list).
    Resolution,
    /// `default_index` is not an index of the list.
    DefaultIndex,
}

/// What a [`SynthVideo`] offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoConfig {
    /// The size of the VRAM window; a situation update must fit in it.
    pub vram_len: u64,
    /// The modes of the resolution response, `(width, height)`.
    pub resolutions: Vec<(u16, u16)>,
    /// The index of the default mode.
    pub default_index: u8,
}

impl VideoConfig {
    /// A config of 8 MiB of VRAM and 1024x768 (default), 800x600 and 1280x720.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            vram_len: 8 << 20,
            resolutions: vec![(1024, 768), (800, 600), (1280, 720)],
            default_index: 0,
        }
    }

    /// Checks the config.
    ///
    /// # Errors
    /// See [`VideoConfigError`].
    pub fn validate(&self) -> Result<(), VideoConfigError> {
        if self.vram_len == 0 {
            return Err(VideoConfigError::NoVram);
        }
        if self.resolutions.is_empty() || self.resolutions.len() > MAX_RESOLUTIONS {
            return Err(VideoConfigError::ResolutionCount);
        }
        if self
            .resolutions
            .iter()
            .any(|&(w, h)| w < 100 || h < 100 || w % 2 != 0 || h % 2 != 0)
        {
            return Err(VideoConfigError::Resolution);
        }
        if usize::from(self.default_index) >= self.resolutions.len() {
            return Err(VideoConfigError::DefaultIndex);
        }
        Ok(())
    }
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

/// The mode the guest set with a situation update, output 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// Whether the output is active.
    pub active: bool,
    /// Byte offset of the framebuffer in the VRAM.
    pub vram_offset: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per row.
    pub pitch: u32,
}

/// The pointer position the guest last reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerPosition {
    /// Whether the pointer is visible.
    pub visible: bool,
    /// Horizontal position.
    pub x: i32,
    /// Vertical position.
    pub y: i32,
}

/// The header of the last complete pointer shape (the pixels are not kept).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeInfo {
    /// Whether the shape is ARGB (otherwise a monochrome AND and XOR mask).
    pub argb: bool,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Hot spot, horizontal.
    pub hot_x: u32,
    /// Hot spot, vertical.
    pub hot_y: u32,
    /// Total pixel bytes received.
    pub bytes: u32,
}

/// A rectangle, `x1,y1` inclusive of the guest's own convention (**unconfirmed** whether `x2,y2` is exclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Left.
    pub x1: i32,
    /// Top.
    pub y1: i32,
    /// Right.
    pub x2: i32,
    /// Bottom.
    pub y2: i32,
}

/// Counters of a [`SynthVideo`]. Every packet is exactly one of: a reply (`replies`), processed with no reply
/// (`silent`), or dropped (`dropped`), so `replies() + silent + dropped() == packets`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VideoStats {
    /// Packets seen.
    pub packets: u64,
    /// Version requests accepted.
    pub version_accepted: u64,
    /// Version requests refused (answered with `is_accepted` 0).
    pub version_refused: u64,
    /// VRAM locations acknowledged.
    pub vram_acked: u64,
    /// Situation updates acknowledged.
    pub situation_acked: u64,
    /// Type 11 requests answered.
    pub unnamed_answered: u64,
    /// Resolution responses sent.
    pub resolutions_sent: u64,
    /// Capability responses sent.
    pub capabilities_sent: u64,
    /// Empty completions for pointer position, pointer shape and dirty rectangles.
    pub fire_and_forget_acked: u64,
    /// Pointer position, pointer shape and dirty-rectangle messages processed without a reply.
    pub silent: u64,
    /// Packets that were not in-band.
    pub dropped_kind: u64,
    /// Messages whose size or layout is wrong for their type.
    pub dropped_malformed: u64,
    /// Messages of a type the guest does not send.
    pub dropped_unknown_type: u64,
    /// Requests the guest waits for, sent without a completion request or with transaction id 0.
    pub dropped_no_completion: u64,
    /// Requests before a version was negotiated, or a situation update before a VRAM location.
    pub dropped_gated: u64,
    /// Well-formed requests with a value the host refuses.
    pub refused_invalid: u64,
    /// Pointer shapes completed.
    pub shapes_completed: u64,
    /// Dirty rectangles taken into the bounding box.
    pub dirty_rects: u64,
    /// Unsolicited packets refused because [`MAX_UNSOLICITED`] were already queued. Not part of the packet sum.
    pub unsolicited_dropped: u64,
}

impl VideoStats {
    /// Packets answered with a reply.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.version_accepted
            .saturating_add(self.version_refused)
            .saturating_add(self.vram_acked)
            .saturating_add(self.situation_acked)
            .saturating_add(self.unnamed_answered)
            .saturating_add(self.resolutions_sent)
            .saturating_add(self.capabilities_sent)
            .saturating_add(self.fire_and_forget_acked)
    }

    /// Packets dropped for any reason.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped_kind
            .saturating_add(self.dropped_malformed)
            .saturating_add(self.dropped_unknown_type)
            .saturating_add(self.dropped_no_completion)
            .saturating_add(self.dropped_gated)
            .saturating_add(self.refused_invalid)
    }
}

/// A pointer shape being received in chunks.
#[derive(Clone, Copy, Debug)]
struct ShapeAssembly {
    next_part: u8,
    argb: bool,
    width: u32,
    height: u32,
    hot_x: u32,
    hot_y: u32,
    received: usize,
}

/// The expected pixel bytes of a shape (findings 3.2): `2 * h * ((w + 7) >> 3)` mono, `w * 4 * h` ARGB.
fn shape_bytes(argb: bool, width: u32, height: u32) -> u64 {
    let (w, h) = (u64::from(width), u64::from(height));
    if argb {
        w * 4 * h
    } else {
        2 * h * ((w + 7) >> 3)
    }
}

/// A 128-byte EDID base block: a minimal EDID 1.3 with the monitor name `HyperVMonitor` (findings 3.6 name the default),
/// no detailed timing and a valid checksum. Whether the guest parses it is **unconfirmed**; the manufacturer id and
/// product code are chosen here.
#[must_use]
pub fn edid() -> [u8; 128] {
    let mut e = [0u8; 128];
    e[1..7].fill(0xff);
    e[8] = 0x36; // manufacturer "MSF" as three 5-bit letters, big endian
    e[9] = 0x66;
    e[18] = 1; // EDID 1.3
    e[19] = 3;
    e[20] = 0x80; // digital input
    e[23] = 0x78; // gamma 2.2
    e[38..54].fill(0x01); // eight unused standard timings
    e[54..59].copy_from_slice(&[0, 0, 0, 0xfc, 0]); // monitor name descriptor
    e[59..72].copy_from_slice(b"HyperVMonitor");
    for at in [72usize, 90, 108] {
        e[at + 3] = 0x10; // dummy descriptor
    }
    let sum = e[..127].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    e[127] = 0u8.wrapping_sub(sum);
    e
}

/// The FEATURE_CHANGE message (type 9, size 0xc) as a host-originated packet.
#[must_use]
pub fn feature_change(f: Features) -> Reply {
    let mut p = header(msg::FEATURE_CHANGE, 0xc);
    p.extend_from_slice(&[
        u8::from(f.dirt),
        u8::from(f.pointer_position),
        u8::from(f.pointer_shape),
        u8::from(f.situation),
    ]);
    unsolicited(p)
}

fn header(kind: u32, size: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(MAX_REPLY_LEN);
    p.extend_from_slice(&kind.to_le_bytes());
    p.extend_from_slice(&size.to_le_bytes());
    p
}

fn version_response(requested: u32, accepted: u8, max_outputs: u8) -> Vec<u8> {
    let mut p = header(msg::VERSION_RESPONSE, 0xe);
    p.extend_from_slice(&requested.to_le_bytes());
    p.push(accepted);
    p.push(max_outputs);
    p
}

fn context_ack(kind: u32, context: u64) -> Vec<u8> {
    let mut p = header(kind, 0x10);
    p.extend_from_slice(&context.to_le_bytes());
    p
}

/// The synthetic video responder. See the module notes.
#[derive(Debug)]
pub struct SynthVideo {
    config: VideoConfig,
    stats: VideoStats,
    negotiated: bool,
    vram_gpa: Option<u64>,
    mode: Option<Mode>,
    pointer: Option<PointerPosition>,
    shape: Option<ShapeInfo>,
    assembly: Option<ShapeAssembly>,
    dirty: Option<Rect>,
    queued: Vec<Reply>,
}

impl SynthVideo {
    /// A responder for `config`.
    ///
    /// # Errors
    /// [`VideoConfigError`] when the config is refused.
    pub fn new(config: VideoConfig) -> Result<Self, VideoConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            stats: VideoStats::default(),
            negotiated: false,
            vram_gpa: None,
            mode: None,
            pointer: None,
            shape: None,
            assembly: None,
            dirty: None,
            queued: Vec::new(),
        })
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> VideoStats {
        self.stats
    }

    /// Whether a version was accepted.
    #[must_use]
    pub fn negotiated(&self) -> bool {
        self.negotiated
    }

    /// The VRAM GPA the guest set.
    #[must_use]
    pub fn vram_gpa(&self) -> Option<u64> {
        self.vram_gpa
    }

    /// The mode of output 0.
    #[must_use]
    pub fn mode(&self) -> Option<Mode> {
        self.mode
    }

    /// The last pointer position.
    #[must_use]
    pub fn pointer(&self) -> Option<PointerPosition> {
        self.pointer
    }

    /// The last complete pointer shape.
    #[must_use]
    pub fn shape(&self) -> Option<ShapeInfo> {
        self.shape
    }

    /// Takes the bounding box of the dirty rectangles received since the last call.
    pub fn take_dirty(&mut self) -> Option<Rect> {
        self.dirty.take()
    }

    /// Queues a FEATURE_CHANGE for the next poll; counted in `unsolicited_dropped` and not queued when
    /// [`MAX_UNSOLICITED`] are waiting.
    pub fn queue_feature_change(&mut self, f: Features) {
        if self.queued.len() >= MAX_UNSOLICITED {
            bump(&mut self.stats.unsolicited_dropped);
            return;
        }
        self.queued.push(feature_change(f));
    }

    /// Takes the queued unsolicited packets.
    pub fn take_unsolicited(&mut self) -> Vec<Reply> {
        std::mem::take(&mut self.queued)
    }

    fn handle(&mut self, packet: &Packet) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        let Some(raw) = inband_payload(packet) else {
            bump(&mut self.stats.dropped_kind);
            return Vec::new();
        };
        let (Some(kind), Some(size)) = (u32_at(raw, 0), u32_at(raw, 4)) else {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        };
        // The size includes the header; the packet pads the message to 8 bytes.
        let Ok(size) = usize::try_from(size) else {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        };
        if size < 8 || size > raw.len() || raw.len() - size >= 8 || size > MAX_MESSAGE_LEN {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        }
        let m = &raw[..size];
        let waited = matches!(
            kind,
            msg::VERSION_REQUEST
                | msg::VRAM_LOCATION
                | msg::SITUATION_UPDATE
                | msg::UNNAMED_REQUEST
                | msg::RESOLUTION_REQUEST
                | msg::CAPABILITY_REQUEST
        );
        let fire = matches!(kind, msg::POINTER_POSITION | msg::POINTER_SHAPE | msg::DIRT);
        if !waited && !fire {
            bump(&mut self.stats.dropped_unknown_type);
            return Vec::new();
        }
        let exact = match kind {
            msg::VERSION_REQUEST => Some(0xc),
            msg::VRAM_LOCATION => Some(0x19),
            msg::POINTER_POSITION => Some(0x12),
            msg::UNNAMED_REQUEST | msg::CAPABILITY_REQUEST => Some(8),
            msg::RESOLUTION_REQUEST => Some(9),
            _ => None,
        };
        if exact.is_some_and(|n| n != size) {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        }
        if waited && !guest_waits(packet) {
            bump(&mut self.stats.dropped_no_completion);
            return Vec::new();
        }
        if kind != msg::VERSION_REQUEST && !self.negotiated {
            bump(&mut self.stats.dropped_gated);
            return Vec::new();
        }
        let dropped_before = self.stats.dropped();
        let payload = match kind {
            msg::VERSION_REQUEST => Some(self.version(m)),
            msg::VRAM_LOCATION => self.vram(m),
            msg::SITUATION_UPDATE => self.situation(m),
            msg::UNNAMED_REQUEST => {
                bump(&mut self.stats.unnamed_answered);
                let mut p = header(msg::UNNAMED_REPLY, 0x18);
                p.resize(0x18, 0);
                Some(p)
            }
            msg::RESOLUTION_REQUEST => self.resolutions(m),
            msg::CAPABILITY_REQUEST => {
                bump(&mut self.stats.capabilities_sent);
                let mut p = header(msg::CAPABILITY_RESPONSE, 0x48);
                p.resize(0x48, 0); // +8 bit 0 = lock on disconnect: not set
                Some(p)
            }
            msg::POINTER_POSITION => self.pointer_position(m).then(Vec::new),
            msg::POINTER_SHAPE => self.pointer_shape(m).then(Vec::new),
            _ => self.dirt(m).then(Vec::new),
        };
        let Some(payload) = payload else {
            // A handler that gave up without naming a reason (a field it could not read) is a malformed message.
            if self.stats.dropped() == dropped_before {
                bump(&mut self.stats.dropped_malformed);
            }
            return Vec::new();
        };
        if fire {
            // Nothing is waiting for these; an empty completion only if the guest asked for one.
            if guest_waits(packet) {
                bump(&mut self.stats.fire_and_forget_acked);
                return vec![completion(packet, payload)];
            }
            bump(&mut self.stats.silent);
            return Vec::new();
        }
        vec![completion(packet, payload)]
    }

    /// Counts a refusal; `false`, for the handlers that return whether the message was taken.
    fn refuse(&mut self) -> bool {
        bump(&mut self.stats.refused_invalid);
        false
    }

    /// Counts a refusal; `None`, for the handlers that return a reply payload.
    fn invalid<T>(&mut self) -> Option<T> {
        self.refuse();
        None
    }

    fn version(&mut self, m: &[u8]) -> Vec<u8> {
        let requested = u32_at(m, 8).unwrap_or(0);
        if requested == REQUESTED_VERSION {
            bump(&mut self.stats.version_accepted);
            self.negotiated = true;
            self.vram_gpa = None;
            self.mode = None;
            self.pointer = None;
            self.shape = None;
            self.assembly = None;
            self.dirty = None;
            version_response(requested, ACCEPTED, 1)
        } else {
            bump(&mut self.stats.version_refused);
            version_response(requested, 0, 0)
        }
    }

    fn vram(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let context = u64_at(m, 8)?;
        let specified = *m.get(0x10)?;
        let gpa = u64_at(m, 0x11)?;
        match specified {
            0 => {
                self.vram_gpa = None;
                self.mode = None;
            }
            1 => {
                if gpa.checked_add(self.config.vram_len).is_none() {
                    return self.invalid();
                }
                self.vram_gpa = Some(gpa);
            }
            _ => return self.invalid(),
        }
        bump(&mut self.stats.vram_acked);
        Some(context_ack(msg::VRAM_ACK, context))
    }

    fn situation(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let (Some(context), Some(&count)) = (u64_at(m, 8), m.get(0x10)) else {
            return None;
        };
        let count = usize::from(count);
        if m.len() != 0x11 + 18 * count {
            bump(&mut self.stats.dropped_malformed);
            return None;
        }
        if self.vram_gpa.is_none() {
            bump(&mut self.stats.dropped_gated);
            return None;
        }
        if count != 1 {
            return self.invalid(); // one video output is offered
        }
        let e = &m[0x11..];
        let (active, offset, depth) = (e[0], u32_at(e, 1)?, e[5]);
        let (width, height, pitch) = (u32_at(e, 6)?, u32_at(e, 10)?, u32_at(e, 14)?);
        if active > 1 {
            return self.invalid();
        }
        if active == 1 {
            let end = u64::from(offset) + u64::from(pitch) * u64::from(height);
            let fits = (1..=MAX_MODE_DIM).contains(&width)
                && (1..=MAX_MODE_DIM).contains(&height)
                && depth == 0x20
                && u64::from(pitch) >= u64::from(width) * 4
                && end <= self.config.vram_len;
            if !fits {
                return self.invalid();
            }
        }
        self.mode = Some(Mode {
            active: active == 1,
            vram_offset: offset,
            width,
            height,
            pitch,
        });
        bump(&mut self.stats.situation_acked);
        Some(context_ack(msg::SITUATION_ACK, context))
    }

    fn resolutions(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let max = usize::from(*m.get(8)?);
        if max == 0 {
            return self.invalid();
        }
        let list = &self.config.resolutions;
        let count = list.len().min(max);
        let default = usize::from(self.config.default_index);
        let default = if default < count { default } else { 0 };
        let mut p = header(msg::RESOLUTION_RESPONSE, 0x18b);
        p.extend_from_slice(&edid());
        p.push(u8::try_from(count).ok()?);
        p.push(u8::try_from(default).ok()?);
        p.push(1); // is_standard: unconfirmed
        for &(w, h) in &list[..count] {
            p.extend_from_slice(&w.to_le_bytes());
            p.extend_from_slice(&h.to_le_bytes());
        }
        p.resize(0x18b, 0);
        bump(&mut self.stats.resolutions_sent);
        Some(p)
    }

    fn pointer_position(&mut self, m: &[u8]) -> bool {
        let (visible, output) = (m[8], m[9]);
        if visible > 1 || output != 0 {
            return self.refuse();
        }
        let (Some(x), Some(y)) = (u32_at(m, 0xa), u32_at(m, 0xe)) else {
            return false;
        };
        self.pointer = Some(PointerPosition {
            visible: visible == 1,
            x: i32::from_le_bytes(x.to_le_bytes()),
            y: i32::from_le_bytes(y.to_le_bytes()),
        });
        true
    }

    fn pointer_shape(&mut self, m: &[u8]) -> bool {
        const HEADER: usize = 0x1a;
        if m.len() < HEADER {
            bump(&mut self.stats.dropped_malformed);
            return false;
        }
        let data = m.len() - HEADER;
        let (part, is_argb) = (m[8], m[9]);
        let (Some(width), Some(height), Some(hot_x), Some(hot_y)) = (
            u32_at(m, 0xa),
            u32_at(m, 0xe),
            u32_at(m, 0x12),
            u32_at(m, 0x16),
        ) else {
            return false;
        };
        if is_argb > 1 || data > MAX_SHAPE_CHUNK {
            return self.refuse();
        }
        let argb = is_argb == 1;
        // A refused chunk resets the assembly: it was taken here and is put back only when the chunk is accepted.
        let mut a = if let Some(a) = self.assembly.take() {
            let same = a.argb == argb
                && (a.width, a.height, a.hot_x, a.hot_y) == (width, height, hot_x, hot_y);
            if !same || (part != a.next_part && part != 0xff) {
                return self.refuse();
            }
            a
        } else {
            let fits = (1..=MAX_SHAPE_DIM).contains(&width)
                && (1..=MAX_SHAPE_DIM).contains(&height)
                && hot_x < width
                && hot_y < height;
            if !fits || (part != 0 && part != 0xff) {
                return self.refuse();
            }
            ShapeAssembly {
                next_part: 0,
                argb,
                width,
                height,
                hot_x,
                hot_y,
                received: 0,
            }
        };
        let expected = shape_bytes(argb, width, height);
        let total = (a.received as u64).saturating_add(data as u64);
        if total > expected {
            return self.refuse();
        }
        a.received += data;
        if part == 0xff {
            if total != expected {
                return self.refuse();
            }
            self.shape = Some(ShapeInfo {
                argb,
                width,
                height,
                hot_x,
                hot_y,
                bytes: u32::try_from(total).unwrap_or(u32::MAX),
            });
            bump(&mut self.stats.shapes_completed);
        } else if a.next_part >= 0xfe {
            return self.refuse();
        } else {
            a.next_part += 1;
            self.assembly = Some(a);
        }
        true
    }

    fn dirt(&mut self, m: &[u8]) -> bool {
        if m.len() < 0xa {
            bump(&mut self.stats.dropped_malformed);
            return false;
        }
        let (output, count) = (m[8], usize::from(m[9]));
        if m.len() != 0xa + 16 * count {
            bump(&mut self.stats.dropped_malformed);
            return false;
        }
        let mut rects = Vec::with_capacity(count);
        for i in 0..count {
            let at = 0xa + 16 * i;
            let v = |k: usize| u32_at(m, at + 4 * k).map(|x| i32::from_le_bytes(x.to_le_bytes()));
            let (Some(x1), Some(y1), Some(x2), Some(y2)) = (v(0), v(1), v(2), v(3)) else {
                return false;
            };
            if x2 < x1 || y2 < y1 {
                return self.refuse();
            }
            rects.push(Rect { x1, y1, x2, y2 });
        }
        if output != 0 {
            return self.refuse();
        }
        for r in rects {
            bump(&mut self.stats.dirty_rects);
            self.dirty = Some(match self.dirty {
                None => r,
                Some(d) => Rect {
                    x1: d.x1.min(r.x1),
                    y1: d.y1.min(r.y1),
                    x2: d.x2.max(r.x2),
                    y2: d.y2.max(r.y2),
                },
            });
        }
        true
    }
}

impl ProbeResponder for SynthVideo {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        self.handle(packet)
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let _ = memory;
        self.take_unsolicited()
    }
}
