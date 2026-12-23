//! Seeded, deterministic, dependency-free differential fuzz of the synthetic video, HID and keyboard responders
//! (`hypervkit_monitor::synthdev`) through the public API only: `ProbeResponder::on_packet` and the host-side calls
//! (`input_report`, `key_event`, `queue_feature_change`, `take_unsolicited`, `take_dirty`).
//!
//! Each parser gets 20,000 packets (HID: 20,000 for each of the keyboard and the pointer device) generated as
//! mostly well-formed messages of every type with hostile size fields (zero, below the header, off by one, the
//! cap, far over), extra or missing padding, other descriptor types, damaged data offsets and any combination of
//! the completion-requested flag and transaction id. A naive model written from the module notes (the tables and
//! the refusal list) predicts, for every packet, the replies byte for byte, the whole counter block, and the state
//! the accessors show (negotiated, VRAM address, mode, pointer, shape, dirty box, LEDs).
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use hypervkit_monitor::synthdev::hid::{HidKind, InputError, InputStats, SynthHid, SynthKeyboard};
use hypervkit_monitor::synthdev::proto::hid::{
    HID_PROTOCOL_VERSION, HidIds, KBD_PROTOCOL_VERSION, KeyInfo,
};
use hypervkit_monitor::synthdev::proto::video::{
    Features, MAX_MESSAGE_LEN as VIDEO_MAX, MAX_RESOLUTIONS, REQUESTED_VERSION,
};
use hypervkit_monitor::synthdev::video::{
    MAX_UNSOLICITED, Mode, PointerPosition, Rect, ShapeInfo, SynthVideo, VideoConfig,
    VideoConfigError, VideoStats, edid,
};
use hypervkit_vmbus::probe::{ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn u32(&mut self) -> u32 {
        (self.next() >> 20) as u32
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

// ---- packets ----

/// A guest packet around `msg`: mostly in-band with a sane data offset and normal padding, hostile now and then.
fn make_packet(rng: &mut Rng, msg: &[u8]) -> Packet {
    let kind = if rng.below(25) == 0 {
        rng.pick(&[0u16, 1, 7, 9, 0xb, 0x1234])
    } else {
        6
    };
    let flags = match rng.below(20) {
        0..=2 => 0,
        3 => (rng.next() & 0xffff) as u16,
        _ => 1,
    };
    let txid = match rng.below(20) {
        0..=1 => 0,
        2 => rng.next(),
        _ => rng.below(1000) + 1,
    };
    let data_offset: u16 = match rng.below(25) {
        0 => 3,
        1 => 4,
        2 => 40,
        3 => 0xffff,
        _ => 2,
    };
    let body = match rng.below(12) {
        0 => msg.len(),
        1 => msg.len().div_ceil(8) * 8 + 8,
        _ => msg.len().div_ceil(8) * 8,
    };
    let at = usize::from(data_offset) * 8;
    let at = if data_offset <= 4 { at } else { 16 };
    let mut bytes = vec![0u8; at + body];
    for b in &mut bytes[16..at] {
        *b = rng.byte();
    }
    bytes[at..at + msg.len()].copy_from_slice(msg);
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&data_offset.to_le_bytes());
    let units = (bytes.len() / 8) as u16;
    bytes[4..6].copy_from_slice(&units.to_le_bytes());
    bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    Packet::from_bytes(0, bytes).unwrap()
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn is_inband(p: &Packet) -> bool {
    p.packet_type == 6
}

fn waits(p: &Packet) -> bool {
    p.flags & 1 != 0 && p.transaction_id != 0
}

fn completion(p: &Packet, payload: Vec<u8>) -> Reply {
    Reply {
        packet_type: 0xb,
        flags: 0,
        transaction_id: p.transaction_id,
        payload,
    }
}

fn unsolicited(payload: Vec<u8>) -> Reply {
    Reply {
        packet_type: 6,
        flags: 0,
        transaction_id: 0,
        payload,
    }
}

// ================================================================ video

/// The model of `SynthVideo`.
struct VModel {
    cfg: VideoConfig,
    st: VideoStats,
    neg: bool,
    vram: Option<u64>,
    mode: Option<Mode>,
    ptr: Option<PointerPosition>,
    shape: Option<ShapeInfo>,
    asm: Option<Asm>,
    dirty: Option<Rect>,
    queued: Vec<Reply>,
}

#[derive(Clone, Copy)]
struct Asm {
    next: u8,
    argb: bool,
    w: u32,
    h: u32,
    hx: u32,
    hy: u32,
    received: u64,
}

fn shape_bytes(argb: bool, w: u32, h: u32) -> u64 {
    let (w, h) = (u64::from(w), u64::from(h));
    if argb {
        w * 4 * h
    } else {
        2 * h * w.div_ceil(8)
    }
}

fn header(kind: u32, size: u32) -> Vec<u8> {
    let mut v = kind.to_le_bytes().to_vec();
    v.extend_from_slice(&size.to_le_bytes());
    v
}

fn inc(c: &mut u64) {
    *c += 1;
}

impl VModel {
    fn new(cfg: VideoConfig) -> Self {
        Self {
            cfg,
            st: VideoStats::default(),
            neg: false,
            vram: None,
            mode: None,
            ptr: None,
            shape: None,
            asm: None,
            dirty: None,
            queued: Vec::new(),
        }
    }

    fn step(&mut self, p: &Packet) -> Vec<Reply> {
        inc(&mut self.st.packets);
        if !is_inband(p) {
            inc(&mut self.st.dropped_kind);
            return vec![];
        }
        let raw = p.payload();
        let (Some(kind), Some(size)) = (rd32(raw, 0), rd32(raw, 4)) else {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        };
        let size = size as usize;
        if size < 8 || size > raw.len() || raw.len() - size >= 8 || size > VIDEO_MAX {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        }
        let m = &raw[..size];
        let waited = matches!(kind, 1 | 3 | 5 | 11 | 13 | 15);
        let fire = matches!(kind, 7 | 8 | 10);
        if !waited && !fire {
            inc(&mut self.st.dropped_unknown_type);
            return vec![];
        }
        let exact = match kind {
            1 => Some(0xc),
            3 => Some(0x19),
            7 => Some(0x12),
            11 | 15 => Some(8),
            13 => Some(9),
            _ => None,
        };
        if exact.is_some_and(|n| n != size) {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        }
        if waited && !waits(p) {
            inc(&mut self.st.dropped_no_completion);
            return vec![];
        }
        if kind != 1 && !self.neg {
            inc(&mut self.st.dropped_gated);
            return vec![];
        }
        let before = self.st.dropped();
        let payload: Option<Vec<u8>> = match kind {
            1 => Some(self.version(m)),
            3 => self.vram(m),
            5 => self.situation(m),
            11 => {
                inc(&mut self.st.unnamed_answered);
                let mut v = header(12, 0x18);
                v.resize(0x18, 0);
                Some(v)
            }
            13 => self.resolutions(m),
            15 => {
                inc(&mut self.st.capabilities_sent);
                let mut v = header(16, 0x48);
                v.resize(0x48, 0);
                Some(v)
            }
            7 => self.pointer(m).then(Vec::new),
            8 => self.shape_chunk(m).then(Vec::new),
            _ => self.dirt(m).then(Vec::new),
        };
        let Some(payload) = payload else {
            // A handler that gave up without naming a reason (a field it could not read) is a malformed message.
            if self.st.dropped() == before {
                inc(&mut self.st.dropped_malformed);
            }
            return vec![];
        };
        if fire {
            if waits(p) {
                inc(&mut self.st.fire_and_forget_acked);
                return vec![completion(p, payload)];
            }
            inc(&mut self.st.silent);
            return vec![];
        }
        vec![completion(p, payload)]
    }

    fn refuse<T>(&mut self) -> Option<T> {
        inc(&mut self.st.refused_invalid);
        None
    }

    fn version(&mut self, m: &[u8]) -> Vec<u8> {
        let requested = rd32(m, 8).unwrap();
        let mut v = header(2, 0xe);
        v.extend_from_slice(&le32(requested));
        if requested == REQUESTED_VERSION {
            inc(&mut self.st.version_accepted);
            self.neg = true;
            self.vram = None;
            self.mode = None;
            self.ptr = None;
            self.shape = None;
            self.asm = None;
            self.dirty = None;
            v.extend_from_slice(&[2, 1]);
        } else {
            inc(&mut self.st.version_refused);
            v.extend_from_slice(&[0, 0]);
        }
        v
    }

    fn vram(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let ctx = rd64(m, 8)?;
        let specified = m[0x10];
        let gpa = rd64(m, 0x11)?;
        match specified {
            0 => {
                self.vram = None;
                self.mode = None;
            }
            1 => {
                if u128::from(gpa) + u128::from(self.cfg.vram_len) > u128::from(u64::MAX) {
                    return self.refuse();
                }
                self.vram = Some(gpa);
            }
            _ => return self.refuse(),
        }
        inc(&mut self.st.vram_acked);
        let mut v = header(4, 0x10);
        v.extend_from_slice(&ctx.to_le_bytes());
        Some(v)
    }

    fn situation(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        if m.len() < 0x11 {
            // A handler that cannot read its fields: counted by the caller as malformed.
            return None;
        }
        let ctx = rd64(m, 8)?;
        let count = usize::from(m[0x10]);
        if m.len() != 0x11 + 18 * count {
            inc(&mut self.st.dropped_malformed);
            return None;
        }
        if self.vram.is_none() {
            inc(&mut self.st.dropped_gated);
            return None;
        }
        if count != 1 {
            return self.refuse();
        }
        let e = &m[0x11..];
        let (active, offset, depth) = (e[0], rd32(e, 1)?, e[5]);
        let (w, h, pitch) = (rd32(e, 6)?, rd32(e, 10)?, rd32(e, 14)?);
        if active > 1 {
            return self.refuse();
        }
        if active == 1 {
            let end = u64::from(offset) + u64::from(pitch) * u64::from(h);
            let ok = (1..=8192).contains(&w)
                && (1..=8192).contains(&h)
                && depth == 0x20
                && u64::from(pitch) >= u64::from(w) * 4
                && end <= self.cfg.vram_len;
            if !ok {
                return self.refuse();
            }
        }
        self.mode = Some(Mode {
            active: active == 1,
            vram_offset: offset,
            width: w,
            height: h,
            pitch,
        });
        inc(&mut self.st.situation_acked);
        let mut v = header(6, 0x10);
        v.extend_from_slice(&ctx.to_le_bytes());
        Some(v)
    }

    fn resolutions(&mut self, m: &[u8]) -> Option<Vec<u8>> {
        let max = usize::from(m[8]);
        if max == 0 {
            return self.refuse();
        }
        let count = self.cfg.resolutions.len().min(max);
        let default = usize::from(self.cfg.default_index);
        let default = if default < count { default } else { 0 };
        let mut v = header(14, 0x18b);
        v.extend_from_slice(&edid());
        v.extend_from_slice(&[count as u8, default as u8, 1]);
        for &(w, h) in &self.cfg.resolutions[..count] {
            v.extend_from_slice(&w.to_le_bytes());
            v.extend_from_slice(&h.to_le_bytes());
        }
        v.resize(0x18b, 0);
        inc(&mut self.st.resolutions_sent);
        Some(v)
    }

    fn pointer(&mut self, m: &[u8]) -> bool {
        let (visible, output) = (m[8], m[9]);
        if visible > 1 || output != 0 {
            inc(&mut self.st.refused_invalid);
            return false;
        }
        self.ptr = Some(PointerPosition {
            visible: visible == 1,
            x: rd32(m, 0xa).unwrap() as i32,
            y: rd32(m, 0xe).unwrap() as i32,
        });
        true
    }

    fn shape_chunk(&mut self, m: &[u8]) -> bool {
        if m.len() < 0x1a {
            inc(&mut self.st.dropped_malformed);
            return false;
        }
        let data = m.len() - 0x1a;
        let (part, is_argb) = (m[8], m[9]);
        let (w, h, hx, hy) = (
            rd32(m, 0xa).unwrap(),
            rd32(m, 0xe).unwrap(),
            rd32(m, 0x12).unwrap(),
            rd32(m, 0x16).unwrap(),
        );
        if is_argb > 1 || data > 0x2000 {
            inc(&mut self.st.refused_invalid);
            return false;
        }
        let argb = is_argb == 1;
        let prior = self.asm.take();
        let mut a = if let Some(a) = prior {
            let same = a.argb == argb && (a.w, a.h, a.hx, a.hy) == (w, h, hx, hy);
            if !same || (part != a.next && part != 0xff) {
                inc(&mut self.st.refused_invalid);
                return false;
            }
            a
        } else {
            let fits = (1..=256).contains(&w) && (1..=256).contains(&h) && hx < w && hy < h;
            if !fits || (part != 0 && part != 0xff) {
                inc(&mut self.st.refused_invalid);
                return false;
            }
            Asm {
                next: 0,
                argb,
                w,
                h,
                hx,
                hy,
                received: 0,
            }
        };
        let expected = shape_bytes(argb, w, h);
        let total = a.received + data as u64;
        if total > expected {
            inc(&mut self.st.refused_invalid);
            return false;
        }
        a.received = total;
        if part == 0xff {
            if total != expected {
                inc(&mut self.st.refused_invalid);
                return false;
            }
            self.shape = Some(ShapeInfo {
                argb,
                width: w,
                height: h,
                hot_x: hx,
                hot_y: hy,
                bytes: total as u32,
            });
            inc(&mut self.st.shapes_completed);
        } else if a.next >= 0xfe {
            inc(&mut self.st.refused_invalid);
            return false;
        } else {
            a.next += 1;
            self.asm = Some(a);
        }
        true
    }

    fn dirt(&mut self, m: &[u8]) -> bool {
        if m.len() < 0xa {
            inc(&mut self.st.dropped_malformed);
            return false;
        }
        let (output, count) = (m[8], usize::from(m[9]));
        if m.len() != 0xa + 16 * count {
            inc(&mut self.st.dropped_malformed);
            return false;
        }
        let mut rects = Vec::new();
        for i in 0..count {
            let at = 0xa + 16 * i;
            let v = |k: usize| rd32(m, at + 4 * k).unwrap() as i32;
            let r = Rect {
                x1: v(0),
                y1: v(1),
                x2: v(2),
                y2: v(3),
            };
            if r.x2 < r.x1 || r.y2 < r.y1 {
                inc(&mut self.st.refused_invalid);
                return false;
            }
            rects.push(r);
        }
        if output != 0 {
            inc(&mut self.st.refused_invalid);
            return false;
        }
        for r in rects {
            inc(&mut self.st.dirty_rects);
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

/// The shape being sent as chunks by the generator.
struct ShapePlan {
    argb: bool,
    w: u32,
    h: u32,
    hx: u32,
    hy: u32,
    total: u64,
    sent: u64,
    part: u8,
}

fn video_msg(rng: &mut Rng, cfg: &VideoConfig, plan: &mut Option<ShapePlan>, neg: bool) -> Vec<u8> {
    let kind = match rng.below(100) {
        0..=5 => 1,
        6..=15 => 3,
        16..=30 => 5,
        31..=34 => 11,
        35..=40 => 13,
        41..=44 => 15,
        45..=54 => 7,
        55..=74 => 8,
        75..=91 => 10,
        _ => rng.pick(&[0u32, 2, 4, 6, 9, 12, 14, 16, 17, 255, u32::MAX]),
    };
    let kind = if kind == 1 && neg && rng.below(3) != 0 {
        5
    } else {
        kind
    };
    let mut m = header(kind, 0);
    match kind {
        1 => {
            let v = if rng.below(10) < 7 {
                REQUESTED_VERSION
            } else {
                {
                    let r = rng.u32();
                    rng.pick(&[0u32, 0x0003_0003, 0x0005_0004, u32::MAX, r])
                }
            };
            m.extend_from_slice(&le32(v));
        }
        3 => {
            m.extend_from_slice(&rng.next().to_le_bytes());
            m.push(rng.pick(&[1u8, 1, 1, 0, 2, 0xff]));
            let r = rng.next();
            let gpa = rng.pick(&[
                0,
                0x1000_0000,
                r,
                u64::MAX,
                u64::MAX - cfg.vram_len,
                u64::MAX - cfg.vram_len + 1,
                u64::MAX - cfg.vram_len + 2,
            ]);
            m.extend_from_slice(&gpa.to_le_bytes());
        }
        5 => {
            m.extend_from_slice(&rng.next().to_le_bytes());
            let count = rng.pick(&[1u8, 1, 1, 1, 1, 0, 2, 255, 3]);
            m.push(count);
            for _ in 0..count.min(4) {
                let w = rng.pick(&[0u32, 1, 640, 800, 1024, 1024, 1280, 8192, 8193, u32::MAX]);
                let h = rng.pick(&[0u32, 1, 480, 600, 768, 768, 720, 8192, 8193, u32::MAX]);
                let pitch = if rng.below(10) < 7 {
                    w.wrapping_mul(4)
                } else {
                    {
                        let r = rng.u32();
                        rng.pick(&[0u32, 1, w.wrapping_mul(4).wrapping_sub(1), u32::MAX, r])
                    }
                };
                m.push(rng.pick(&[1u8, 1, 1, 0, 2]));
                let r = rng.u32() & 0xff_ffff;
                let off = rng.pick(&[0u32, 0, 0, 4096, 0x40_0000, u32::MAX, r]);
                m.extend_from_slice(&le32(off));
                m.push(rng.pick(&[0x20u8, 0x20, 0x20, 0x10, 0, 0xff]));
                m.extend_from_slice(&le32(w));
                m.extend_from_slice(&le32(h));
                m.extend_from_slice(&le32(pitch));
            }
        }
        7 => {
            m.push(rng.pick(&[0u8, 1, 1, 2]));
            m.push(rng.pick(&[0u8, 0, 0, 1]));
            m.extend_from_slice(&le32(rng.u32()));
            m.extend_from_slice(&le32(rng.u32()));
        }
        8 => {
            if plan.is_none() || rng.below(25) == 0 {
                let argb = rng.below(2) == 0;
                let w = rng.pick(&[1u32, 2, 7, 8, 9, 16, 32, 33, 64, 256, 257, 0]);
                let h = rng.pick(&[1u32, 2, 8, 16, 32, 100, 256, 258, 0]);
                *plan = Some(ShapePlan {
                    argb,
                    w,
                    h,
                    hx: if rng.below(8) == 0 {
                        w
                    } else {
                        rng.below(u64::from(w.max(1))) as u32
                    },
                    hy: if rng.below(8) == 0 {
                        h
                    } else {
                        rng.below(u64::from(h.max(1))) as u32
                    },
                    total: shape_bytes(argb, w, h),
                    sent: 0,
                    part: 0,
                });
            }
            let p = plan.as_mut().unwrap();
            let remaining = p.total - p.sent;
            let chunk = remaining.min(rng.pick(&[1u64, 7, 64, 500, 0x2000, 0x2001, 0x4000]));
            let last = p.sent + chunk == p.total;
            let mut part = if last { 0xff } else { p.part };
            let mut argb = p.argb;
            let mut w = p.w;
            let mut data = chunk;
            match rng.below(30) {
                0 => part = rng.byte(),
                1 => argb = !argb,
                2 => w += 1,
                3 => data += 1,
                4 => data = data.saturating_sub(1),
                _ => {}
            }
            m.push(part);
            m.push(u8::from(argb));
            m.extend_from_slice(&le32(w));
            m.extend_from_slice(&le32(p.h));
            m.extend_from_slice(&le32(p.hx));
            m.extend_from_slice(&le32(p.hy));
            m.resize(m.len() + data as usize, 0x5a);
            p.sent += chunk;
            p.part = p.part.wrapping_add(1);
            if last || p.part == 0xff {
                *plan = None;
            }
        }
        10 => {
            m.push(rng.pick(&[0u8, 0, 0, 0, 1]));
            let count = rng.pick(&[0u8, 1, 1, 2, 3, 8, 255]);
            m.push(count);
            for _ in 0..count.min(8) {
                let x1 = rng.u32() as i32 >> rng.pick(&[0u32, 8, 16, 24]);
                let y1 = rng.u32() as i32 >> rng.pick(&[0u32, 8, 16, 24]);
                let (dx, dy) = if rng.below(12) == 0 {
                    // An inverted rectangle: in x, in y or in both.
                    rng.pick(&[(-1, 0), (0, -1), (-5, -7)])
                } else {
                    (rng.below(2000) as i32, rng.below(2000) as i32)
                };
                for v in [x1, y1, x1.wrapping_add(dx), y1.wrapping_add(dy)] {
                    m.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
        13 => m.push(rng.pick(&[0u8, 1, 2, 3, 4, 64, 255])),
        11 | 15 => {}
        _ => {
            for _ in 0..rng.below(24) {
                m.push(rng.byte());
            }
        }
    }
    let actual = m.len() as u32;
    let size = match rng.below(14) {
        0 => rng.pick(&[
            0u32,
            7,
            8,
            9,
            actual + 1,
            actual.wrapping_sub(1),
            actual + 8,
            u32::MAX,
        ]),
        1 => rng.pick(&[VIDEO_MAX as u32, VIDEO_MAX as u32 + 1, 0x1_0000]),
        _ => actual,
    };
    m[4..8].copy_from_slice(&le32(size));
    m
}

fn random_config(rng: &mut Rng) -> VideoConfig {
    let n = rng.pick(&[0usize, 1, 2, 3, 64, 65, 5]);
    let resolutions = (0..n)
        .map(|_| {
            let f = |rng: &mut Rng| match rng.below(12) {
                0 => rng.below(200) as u16,
                1 => 99,
                2 => 101,
                _ => (100 + rng.below(2000) as u16) & !1,
            };
            (f(rng), f(rng))
        })
        .collect::<Vec<_>>();
    VideoConfig {
        vram_len: rng.pick(&[0u64, 1, 1 << 20, 8 << 20, u64::MAX, 4096]),
        default_index: rng.pick(&[0u8, 0, 1, 2, 63, 64, 255]),
        resolutions,
    }
}

fn model_validate(c: &VideoConfig) -> Result<(), VideoConfigError> {
    if c.vram_len == 0 {
        Err(VideoConfigError::NoVram)
    } else if c.resolutions.is_empty() || c.resolutions.len() > MAX_RESOLUTIONS {
        Err(VideoConfigError::ResolutionCount)
    } else if c
        .resolutions
        .iter()
        .any(|&(w, h)| w < 100 || h < 100 || w & 1 == 1 || h & 1 == 1)
    {
        Err(VideoConfigError::Resolution)
    } else if usize::from(c.default_index) >= c.resolutions.len() {
        Err(VideoConfigError::DefaultIndex)
    } else {
        Ok(())
    }
}

#[test]
fn video_config_validation_equals_the_rules_of_the_notes() {
    let mut rng = Rng::new(0x5D70_0001);
    let (mut ok, mut err) = (0, 0);
    for i in 0..20_000 {
        let c = random_config(&mut rng);
        let want = model_validate(&c);
        assert_eq!(c.validate(), want, "case {i}: {c:?}");
        assert_eq!(SynthVideo::new(c).map(|_| ()), want, "case {i}");
        if want.is_ok() { ok += 1 } else { err += 1 }
    }
    assert!(ok > 200 && err > 5_000, "{ok} {err}");
}

fn video_run(seed: u64, cfg: &VideoConfig, n: u64) -> VideoStats {
    let mut rng = Rng::new(seed);
    let mut real = SynthVideo::new(cfg.clone()).unwrap();
    let mut model = VModel::new(cfg.clone());
    let mut plan = None;
    let mut seen = [0u64; 24];
    for i in 0..n {
        let msg = video_msg(&mut rng, cfg, &mut plan, model.neg);
        seen[(rd32(&msg, 0).unwrap().min(23)) as usize] += 1;
        let p = make_packet(&mut rng, &msg);
        let want = model.step(&p);
        let got = real.on_packet(&p);
        assert_eq!(got, want, "packet {i}: {msg:02x?}");
        let rs = real.stats();
        assert_eq!(rs, model.st, "packet {i}: {msg:02x?}");
        assert_eq!(real.negotiated(), model.neg);
        assert_eq!(real.vram_gpa(), model.vram);
        assert_eq!(real.mode(), model.mode);
        assert_eq!(real.pointer(), model.ptr);
        assert_eq!(real.shape(), model.shape);
        assert_eq!(
            rs.replies() + rs.silent + rs.dropped(),
            rs.packets,
            "packet {i}"
        );
        match rng.below(40) {
            0 => assert_eq!(real.take_dirty(), model.dirty.take(), "packet {i}"),
            1 | 2 => {
                let f = Features {
                    dirt: rng.below(2) == 0,
                    pointer_position: rng.below(2) == 0,
                    pointer_shape: rng.below(2) == 0,
                    situation: rng.below(2) == 0,
                };
                real.queue_feature_change(f);
                if model.queued.len() >= MAX_UNSOLICITED {
                    model.st.unsolicited_dropped += 1;
                } else {
                    model.queued.push(unsolicited(vec![
                        9,
                        0,
                        0,
                        0,
                        0xc,
                        0,
                        0,
                        0,
                        u8::from(f.dirt),
                        u8::from(f.pointer_position),
                        u8::from(f.pointer_shape),
                        u8::from(f.situation),
                    ]));
                }
            }
            3 => {
                assert_eq!(
                    real.take_unsolicited(),
                    std::mem::take(&mut model.queued),
                    "packet {i}"
                );
            }
            _ => {}
        }
    }
    assert!(
        seen.iter().filter(|&&c| c > 0).count() >= 12,
        "every type is generated"
    );
    real.stats()
}

#[test]
fn video_packets_against_the_naive_model_standard_config() {
    let s = video_run(0x5D70_0002, &VideoConfig::standard(), 20_000);
    assert!(s.version_accepted > 100 && s.vram_acked > 100, "{s:?}");
    assert!(
        s.situation_acked > 50 && s.resolutions_sent > 100 && s.capabilities_sent > 100,
        "{s:?}"
    );
    assert!(
        s.shapes_completed > 10 && s.dirty_rects > 100 && s.fire_and_forget_acked > 100,
        "{s:?}"
    );
    assert!(
        s.dropped_malformed > 500 && s.refused_invalid > 500 && s.dropped_gated > 50,
        "{s:?}"
    );
    assert!(
        s.dropped_kind > 100 && s.dropped_unknown_type > 100 && s.dropped_no_completion > 100,
        "{s:?}"
    );
}

#[test]
fn video_packets_against_the_naive_model_small_vram_and_long_resolution_list() {
    let cfg = VideoConfig {
        vram_len: 1 << 20,
        resolutions: (0..64u16).map(|i| (100 + 2 * i, 200 + 2 * i)).collect(),
        default_index: 63,
    };
    let s = video_run(0x5D70_0003, &cfg, 20_000);
    assert!(s.resolutions_sent > 100 && s.situation_acked > 20, "{s:?}");
}

fn add_stats(a: &mut InputStats, b: &InputStats) {
    a.packets += b.packets;
    a.protocol_accepted += b.protocol_accepted;
    a.protocol_refused += b.protocol_refused;
    a.fire_and_forget_acked += b.fire_and_forget_acked;
    a.silent += b.silent;
    a.dropped_kind += b.dropped_kind;
    a.dropped_malformed += b.dropped_malformed;
    a.dropped_unknown_type += b.dropped_unknown_type;
    a.dropped_no_completion += b.dropped_no_completion;
    a.dropped_gated += b.dropped_gated;
    a.reports_sent += b.reports_sent;
    a.reports_refused += b.reports_refused;
}

// ================================================================ HID

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HState {
    Idle,
    InfoSent,
    Ready,
}

struct HModel {
    kind: HidKind,
    ids: HidIds,
    state: HState,
    st: InputStats,
}

fn device_info(ids: HidIds, d: &[u8]) -> Vec<u8> {
    let mut v = header(2, (32 + 9 + d.len()) as u32);
    v.extend_from_slice(&32u32.to_le_bytes());
    v.extend_from_slice(&ids.vendor.to_le_bytes());
    v.extend_from_slice(&ids.product.to_le_bytes());
    v.extend_from_slice(&ids.version.to_le_bytes());
    v.resize(8 + 32, 0);
    v.extend_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22]);
    v.extend_from_slice(&(d.len() as u16).to_le_bytes());
    v.extend_from_slice(d);
    v
}

fn protocol_response(requested: u32, ok: bool) -> Vec<u8> {
    let mut v = header(1, 5);
    v.extend_from_slice(&le32(requested));
    v.push(u8::from(ok));
    v
}

impl HModel {
    fn step(&mut self, p: &Packet) -> Vec<Reply> {
        inc(&mut self.st.packets);
        if !is_inband(p) {
            inc(&mut self.st.dropped_kind);
            return vec![];
        }
        let raw = p.payload();
        let (Some(kind), Some(size)) = (rd32(raw, 0), rd32(raw, 4)) else {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        };
        let total = size as usize + 8;
        if total > 0x240 || total > raw.len() || raw.len() - total >= 8 {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        }
        let m = &raw[..total];
        match kind {
            0 => {
                if total != 0xc {
                    inc(&mut self.st.dropped_malformed);
                    return vec![];
                }
                if !waits(p) {
                    inc(&mut self.st.dropped_no_completion);
                    return vec![];
                }
                let req = rd32(m, 8).unwrap();
                if req != HID_PROTOCOL_VERSION {
                    inc(&mut self.st.protocol_refused);
                    return vec![completion(p, protocol_response(req, false))];
                }
                inc(&mut self.st.protocol_accepted);
                self.state = HState::InfoSent;
                vec![
                    completion(p, protocol_response(req, true)),
                    unsolicited(device_info(self.ids, self.kind.descriptor())),
                ]
            }
            3 => {
                if total != 9 {
                    inc(&mut self.st.dropped_malformed);
                } else if self.state == HState::Idle {
                    inc(&mut self.st.dropped_gated);
                } else {
                    self.state = HState::Ready;
                    inc(&mut self.st.silent);
                }
                vec![]
            }
            _ => {
                inc(&mut self.st.dropped_unknown_type);
                vec![]
            }
        }
    }
}

fn hid_msg(rng: &mut Rng) -> Vec<u8> {
    let kind = match rng.below(100) {
        0..=29 => 0,
        30..=69 => 3,
        _ => rng.pick(&[1u32, 2, 4, 5, 255, u32::MAX]),
    };
    let mut m = header(kind, 0);
    match kind {
        0 => {
            let v = if rng.below(10) < 7 {
                HID_PROTOCOL_VERSION
            } else {
                {
                    let r = rng.u32();
                    rng.pick(&[0u32, 0x0001_0000, 0x0002_0001, u32::MAX, r])
                }
            };
            m.extend_from_slice(&le32(v));
        }
        3 => m.push(rng.pick(&[0u8, 0, 1, 0xff])),
        _ => {
            for _ in 0..rng.below(40) {
                m.push(rng.byte());
            }
        }
    }
    let payload = (m.len() - 8) as u32;
    let size = match rng.below(14) {
        0 => rng.pick(&[
            0u32,
            1,
            3,
            4,
            5,
            8,
            payload + 1,
            payload.wrapping_sub(1),
            payload + 8,
            u32::MAX,
        ]),
        1 => rng.pick(&[0x238u32, 0x239, 0x240, 0x1_0000]),
        _ => payload,
    };
    m[4..8].copy_from_slice(&le32(size));
    // A long message now and then (a size field the packet really backs).
    if size == 0x238 {
        m.resize(0x240, 0);
    }
    m
}

fn hid_run(seed: u64, kind: HidKind, ids: HidIds, n: u64) -> InputStats {
    let mut rng = Rng::new(seed);
    let mut real = SynthHid::new(kind, ids);
    let mut model = HModel {
        kind,
        ids,
        state: HState::Idle,
        st: InputStats::default(),
    };
    let mut total = InputStats::default();
    for i in 0..n {
        if i % 60 == 59 {
            // A new session: the responder and the model start again, so the gates are met often.
            add_stats(&mut total, &real.stats());
            real = SynthHid::new(kind, ids);
            model.state = HState::Idle;
            model.st = InputStats::default();
        }
        let msg = hid_msg(&mut rng);
        let p = make_packet(&mut rng, &msg);
        let want = model.step(&p);
        let got = real.on_packet(&p);
        assert_eq!(got, want, "packet {i}: {msg:02x?}");
        assert_eq!(real.ready(), model.state == HState::Ready, "packet {i}");
        if rng.below(6) == 0 {
            let len = rng.pick(&[
                0usize,
                1,
                kind.report_len(),
                kind.report_len(),
                kind.report_len() + 1,
                0x238,
                0x239,
                0x1000,
            ]);
            let report: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            let got = real.input_report(&report);
            let want = if model.state != HState::Ready {
                inc(&mut model.st.reports_refused);
                Err(InputError::NotReady)
            } else if report.len() != kind.report_len() {
                inc(&mut model.st.reports_refused);
                Err(InputError::ReportLength)
            } else {
                inc(&mut model.st.reports_sent);
                let mut v = header(4, report.len() as u32);
                v.extend_from_slice(&report);
                Ok(unsolicited(v))
            };
            assert_eq!(got, want, "packet {i}");
        }
        let s = real.stats();
        assert_eq!(s, model.st, "packet {i}: {msg:02x?}");
        assert_eq!(
            s.replies() + s.silent + s.dropped(),
            s.packets,
            "packet {i}"
        );
    }
    add_stats(&mut total, &real.stats());
    total
}

#[test]
fn hid_keyboard_packets_against_the_naive_model() {
    let s = hid_run(0x5D70_0004, HidKind::Keyboard, HidIds::default(), 20_000);
    assert!(
        s.protocol_accepted > 500 && s.protocol_refused > 100 && s.silent > 1_000,
        "{s:?}"
    );
    assert!(s.reports_sent > 100 && s.reports_refused > 100, "{s:?}");
    assert!(
        s.dropped_malformed > 500 && s.dropped_no_completion > 100 && s.dropped_gated > 100,
        "{s:?}"
    );
}

#[test]
fn hid_pointer_packets_against_the_naive_model() {
    let ids = HidIds {
        vendor: 0xffff,
        product: 0,
        version: 0x1234,
    };
    let s = hid_run(0x5D70_0005, HidKind::Pointer, ids, 20_000);
    assert!(
        s.protocol_accepted > 500 && s.silent > 1_000 && s.reports_sent > 100,
        "{s:?}"
    );
}

// ================================================================ keyboard channel

struct KModel {
    neg: bool,
    leds: Option<u16>,
    st: InputStats,
}

impl KModel {
    fn step(&mut self, p: &Packet) -> Vec<Reply> {
        inc(&mut self.st.packets);
        if !is_inband(p) {
            inc(&mut self.st.dropped_kind);
            return vec![];
        }
        let raw = p.payload();
        let Some(kind) = rd32(raw, 0) else {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        };
        if !matches!(kind, 1 | 4) {
            inc(&mut self.st.dropped_unknown_type);
            return vec![];
        }
        if raw.len() != 8 {
            inc(&mut self.st.dropped_malformed);
            return vec![];
        }
        if kind == 1 {
            if !waits(p) {
                inc(&mut self.st.dropped_no_completion);
                return vec![];
            }
            let ok = rd32(raw, 4) == Some(KBD_PROTOCOL_VERSION);
            let mut v = header(2, u32::from(ok));
            v.truncate(8);
            if ok {
                self.neg = true;
                self.leds = None;
                inc(&mut self.st.protocol_accepted);
            } else {
                inc(&mut self.st.protocol_refused);
            }
            return vec![completion(p, v)];
        }
        if !self.neg {
            inc(&mut self.st.dropped_gated);
            return vec![];
        }
        self.leds = Some(u16::from_le_bytes([raw[4], raw[5]]));
        if waits(p) {
            inc(&mut self.st.fire_and_forget_acked);
            return vec![completion(p, Vec::new())];
        }
        inc(&mut self.st.silent);
        vec![]
    }
}

fn kbd_msg(rng: &mut Rng) -> Vec<u8> {
    let kind = match rng.below(100) {
        0..=29 => 1,
        30..=79 => 4,
        _ => rng.pick(&[0u32, 2, 3, 5, u32::MAX]),
    };
    let mut m = kind.to_le_bytes().to_vec();
    match kind {
        1 => {
            let v = if rng.below(10) < 7 {
                KBD_PROTOCOL_VERSION
            } else {
                rng.pick(&[0u32, 0x0002_0000, 0x0001_0001, u32::MAX])
            };
            m.extend_from_slice(&le32(v));
        }
        _ => m.extend_from_slice(&le32(rng.u32())),
    }
    match rng.below(14) {
        0 => m.truncate(rng.below(8) as usize),
        1 => m.resize(8 + rng.below(16) as usize, 0),
        _ => {}
    }
    m
}

#[test]
fn keyboard_channel_packets_against_the_naive_model() {
    let mut rng = Rng::new(0x5D70_0006);
    let mut real = SynthKeyboard::new();
    let mut model = KModel {
        neg: false,
        leds: None,
        st: InputStats::default(),
    };
    let mut total = InputStats::default();
    for i in 0..20_000u64 {
        if i % 60 == 59 {
            add_stats(&mut total, &real.stats());
            real = SynthKeyboard::new();
            model = KModel {
                neg: false,
                leds: None,
                st: InputStats::default(),
            };
        }
        let msg = kbd_msg(&mut rng);
        let p = make_packet(&mut rng, &msg);
        let want = model.step(&p);
        let got = real.on_packet(&p);
        assert_eq!(got, want, "packet {i}: {msg:02x?}");
        assert_eq!(real.negotiated(), model.neg, "packet {i}");
        assert_eq!(real.leds(), model.leds, "packet {i}");
        if rng.below(8) == 0 {
            let code = rng.next() as u16;
            let info = KeyInfo {
                unicode: rng.below(2) == 0,
                release: rng.below(2) == 0,
                e0: rng.below(2) == 0,
                e1: rng.below(2) == 0,
            };
            let got = real.key_event(code, info);
            let want = if model.neg {
                inc(&mut model.st.reports_sent);
                let mut v = le32(3).to_vec();
                v.extend_from_slice(&code.to_le_bytes());
                v.extend_from_slice(&[0, 0]);
                let bits = u32::from(info.unicode)
                    | u32::from(info.release) << 1
                    | u32::from(info.e0) << 2
                    | u32::from(info.e1) << 3;
                v.extend_from_slice(&le32(bits));
                Ok(unsolicited(v))
            } else {
                inc(&mut model.st.reports_refused);
                Err(InputError::NotReady)
            };
            assert_eq!(got, want, "packet {i}");
        }
        let s = real.stats();
        assert_eq!(s, model.st, "packet {i}: {msg:02x?}");
        assert_eq!(
            s.replies() + s.silent + s.dropped(),
            s.packets,
            "packet {i}"
        );
    }
    add_stats(&mut total, &real.stats());
    let s = total;
    assert_eq!(s.packets, 20_000);
    assert!(
        s.protocol_accepted > 500 && s.protocol_refused > 100,
        "{s:?}"
    );
    assert!(
        s.silent > 1_000 && s.fire_and_forget_acked > 1_000 && s.dropped_gated > 100,
        "{s:?}"
    );
    assert!(s.reports_sent > 100 && s.reports_refused > 100, "{s:?}");
}
