#![allow(clippy::many_single_char_names)]

use std::collections::BTreeSet;

use hypervkit_vmbus::probe::{ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;

use super::hid::*;
use super::proto::hid::MAX_MESSAGE_LEN;
use super::proto::hid::*;
use super::proto::video::*;
use super::video::*;

/// A guest-style packet: type `kind`, offset 2, length `2 + padded/8`, flags `flags`.
fn packet_flags(kind: u16, txid: u64, flags: u16, payload: &[u8]) -> Packet {
    let padded = payload.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + payload.len()].copy_from_slice(payload);
    Packet::from_bytes(0, bytes).unwrap()
}

/// An in-band request that waits for a completion (flag 1).
fn req(txid: u64, payload: &[u8]) -> Packet {
    packet_flags(6, txid, 1, payload)
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

// ---- A model of the guest's receive side (not a Windows guest) ------------------------------------------------------

/// Pending synchronous requests by id; only a type `0xb` packet with a pending id completes one; in-band packets with
/// transaction id 0 go to the unsolicited callback; anything else, and a payload above `max`, is a fault.
#[derive(Debug)]
struct GuestLib {
    max: usize,
    next_id: u32,
    pending: BTreeSet<u32>,
    completed: Vec<(u32, Vec<u8>)>,
    unsolicited: Vec<Vec<u8>>,
    faults: Vec<String>,
}

impl GuestLib {
    fn new(max: usize) -> Self {
        Self {
            max,
            next_id: 0,
            pending: BTreeSet::new(),
            completed: Vec::new(),
            unsolicited: Vec::new(),
            faults: Vec::new(),
        }
    }

    fn request(&mut self, payload: &[u8]) -> Packet {
        self.next_id += 1;
        self.pending.insert(self.next_id);
        req(u64::from(self.next_id), payload)
    }

    fn deliver(&mut self, replies: &[Reply]) {
        for r in replies {
            if r.payload.len() > self.max {
                self.faults.push("payload above the maximum".into());
                continue;
            }
            match r.packet_type {
                0xb => {
                    let id = u32::try_from(r.transaction_id & 0xffff_ffff).unwrap();
                    if self.pending.remove(&id) {
                        self.completed.push((id, r.payload.clone()));
                    } else {
                        self.faults.push(format!("completion of {id}, not pending"));
                    }
                }
                6 if r.transaction_id == 0 => self.unsolicited.push(r.payload.clone()),
                other => self.faults.push(format!("type {other}")),
            }
        }
    }

    /// Sends `payload`, delivers the replies and returns the completed payload.
    fn exchange(&mut self, r: &mut dyn ProbeResponder, payload: &[u8]) -> Option<Vec<u8>> {
        let p = self.request(payload);
        let out = r.on_packet(&p);
        self.deliver(&out);
        self.completed.pop().map(|(_, b)| b)
    }
}

// ---- Video ----------------------------------------------------------------------------------------------------------

fn video() -> SynthVideo {
    SynthVideo::new(VideoConfig::standard()).unwrap()
}

fn vmsg(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&le32(kind));
    m.extend_from_slice(&le32(u32::try_from(8 + body.len()).unwrap()));
    m.extend_from_slice(body);
    m
}

fn version_req(v: u32) -> Vec<u8> {
    vmsg(1, &le32(v))
}

fn vram_req(context: u64, specified: u8, gpa: u64) -> Vec<u8> {
    let mut b = context.to_le_bytes().to_vec();
    b.push(specified);
    b.extend_from_slice(&gpa.to_le_bytes());
    vmsg(3, &b)
}

fn situation_req(context: u64, e: [u32; 5], active: u8, depth: u8) -> Vec<u8> {
    let mut b = context.to_le_bytes().to_vec();
    b.push(1);
    b.push(active);
    b.extend_from_slice(&le32(e[0])); // offset
    b.push(depth);
    for v in &e[1..4] {
        b.extend_from_slice(&le32(*v)); // width, height, pitch
    }
    vmsg(5, &b)
}

fn mode_req(w: u32, h: u32) -> Vec<u8> {
    situation_req(0, [0, w, h, w * 4, 0], 1, 0x20)
}

fn negotiated_video() -> SynthVideo {
    let mut v = video();
    assert_eq!(v.on_packet(&req(1, &version_req(0x0005_0003))).len(), 1);
    assert!(v.negotiated());
    v
}

#[test]
fn version_3_5_is_accepted_with_the_bytes_of_the_findings() {
    let mut v = video();
    let out = v.on_packet(&req(0x77, &version_req(0x0005_0003)));
    assert_eq!(out.len(), 1);
    assert_eq!(
        (out[0].packet_type, out[0].flags, out[0].transaction_id),
        (0xb, 0, 0x77)
    );
    // type 2, size 0xe, version, is_accepted 2, one output.
    assert_eq!(out[0].payload, hex("02000000 0e000000 03000500 02 01"));
}

#[test]
fn every_other_version_is_refused_with_is_accepted_zero() {
    for ver in [
        0x0000_0000u32,
        0x0004_0003,
        0x0003_0003,
        0x0000_0003,
        0x0005_0004,
        0x0006_0003,
        u32::MAX,
    ] {
        let mut v = video();
        let out = v.on_packet(&req(9, &version_req(ver)));
        assert_eq!(out.len(), 1, "{ver:#x}");
        let mut want = hex("02000000 0e000000");
        want.extend_from_slice(&le32(ver));
        want.extend_from_slice(&[0, 0]);
        assert_eq!(out[0].payload, want, "{ver:#x}");
        assert_eq!(out[0].packet_type, 0xb);
        assert!(!v.negotiated());
        assert_eq!(v.stats().version_refused, 1);
    }
    // A refusal after an acceptance leaves the session as it was.
    let mut v = negotiated_video();
    v.on_packet(&req(2, &version_req(0x0004_0003)));
    assert!(v.negotiated());
}

#[test]
fn acks_and_responses_are_the_bytes_of_the_findings() {
    let mut v = negotiated_video();
    let vram = v.on_packet(&req(2, &vram_req(0x1122_3344_5566_7788, 1, 0xf000_0000)));
    assert_eq!(vram[0].payload, hex("04000000 10000000 8877665544332211"));
    assert_eq!(v.vram_gpa(), Some(0xf000_0000));
    let sit = v.on_packet(&req(
        3,
        &situation_req(0xaa, [0, 1024, 768, 4096, 0], 1, 0x20),
    ));
    assert_eq!(sit[0].payload, hex("06000000 10000000 aa00000000000000"));
    assert_eq!(
        v.mode(),
        Some(Mode {
            active: true,
            vram_offset: 0,
            width: 1024,
            height: 768,
            pitch: 4096
        })
    );
    let unnamed = v.on_packet(&req(4, &vmsg(11, &[])));
    let mut want = hex("0c000000 18000000");
    want.resize(0x18, 0);
    assert_eq!(unnamed[0].payload, want);
    let cap = v.on_packet(&req(5, &vmsg(15, &[])));
    let mut want = hex("10000000 48000000");
    want.resize(0x48, 0);
    assert_eq!(cap[0].payload, want);
    let res = v.on_packet(&req(6, &vmsg(13, &[0x40])));
    let p = &res[0].payload;
    assert_eq!(p.len(), 0x18b);
    assert_eq!(&p[..8], &hex("0e000000 8b010000")[..]);
    assert_eq!(&p[8..8 + 128], &edid()[..]);
    // count 3, default 0, is_standard 1, then {1024,768} {800,600} {1280,720}.
    assert_eq!(&p[0x88..0x8b], &[3, 0, 1]);
    assert_eq!(
        &p[0x8b..0x8b + 12],
        &hex("0004 0003 2003 5802 0005 d002")[..]
    );
    assert!(p[0x8b + 12..].iter().all(|b| *b == 0));
}

#[test]
fn the_edid_is_a_valid_base_block() {
    let e = edid();
    assert_eq!(&e[..8], &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
    assert_eq!(e.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
    assert_eq!(&e[59..72], b"HyperVMonitor");
    assert_eq!((e[18], e[19]), (1, 3));
}

#[test]
fn the_resolution_response_honours_the_guests_maximum() {
    let mut v = negotiated_video();
    let p = &v.on_packet(&req(2, &vmsg(13, &[2])))[0].payload;
    assert_eq!(p[0x88], 2);
    assert!(p[0x8b + 8..].iter().all(|b| *b == 0));
    assert!(v.on_packet(&req(3, &vmsg(13, &[0]))).is_empty());
    assert_eq!(v.stats().refused_invalid, 1);
    // A default index past the shortened list falls back to 0.
    let cfg = VideoConfig {
        default_index: 2,
        ..VideoConfig::standard()
    };
    let mut v = SynthVideo::new(cfg).unwrap();
    v.on_packet(&req(1, &version_req(0x0005_0003)));
    assert_eq!(v.on_packet(&req(2, &vmsg(13, &[2])))[0].payload[0x89], 0);
    assert_eq!(v.on_packet(&req(3, &vmsg(13, &[3])))[0].payload[0x89], 2);
}

#[test]
fn feature_change_is_an_unsolicited_in_band_packet() {
    let r = feature_change(Features {
        dirt: true,
        pointer_position: false,
        pointer_shape: true,
        situation: false,
    });
    assert_eq!((r.packet_type, r.flags, r.transaction_id), (6, 0, 0));
    assert_eq!(r.payload, hex("09000000 0c000000 01000100"));
    let mut v = video();
    let all = Features {
        dirt: true,
        pointer_position: true,
        pointer_shape: true,
        situation: true,
    };
    for _ in 0..MAX_UNSOLICITED + 3 {
        v.queue_feature_change(all);
    }
    assert_eq!(v.stats().unsolicited_dropped, 3);
    assert_eq!(v.take_unsolicited().len(), MAX_UNSOLICITED);
    assert!(v.take_unsolicited().is_empty());
}

#[test]
fn a_request_nobody_waits_for_changes_nothing() {
    for (flags, txid) in [(0u16, 5u64), (1, 0), (0, 0)] {
        let mut v = video();
        assert!(
            v.on_packet(&packet_flags(6, txid, flags, &version_req(0x0005_0003)))
                .is_empty()
        );
        assert!(!v.negotiated());
        assert_eq!(v.stats().dropped_no_completion, 1, "{flags} {txid}");
    }
    let mut v = negotiated_video();
    assert!(
        v.on_packet(&packet_flags(6, 4, 0, &vram_req(1, 1, 0x1000)))
            .is_empty()
    );
    assert_eq!(v.vram_gpa(), None);
}

#[test]
fn nothing_is_served_before_a_version_and_a_situation_needs_a_vram_location() {
    let mut v = video();
    for m in [
        vram_req(1, 1, 0),
        mode_req(800, 600),
        vmsg(11, &[]),
        vmsg(13, &[1]),
        vmsg(15, &[]),
    ] {
        assert!(v.on_packet(&req(3, &m)).is_empty());
    }
    assert_eq!(v.stats().dropped_gated, 5);
    let mut v = negotiated_video();
    assert!(v.on_packet(&req(3, &mode_req(800, 600))).is_empty());
    assert_eq!((v.stats().dropped_gated, v.mode()), (1, None));
}

#[test]
fn a_situation_must_fit_the_vram_and_the_driver_format() {
    let mut v = negotiated_video();
    v.on_packet(&req(2, &vram_req(1, 1, 0x1000)));
    let vram = 8u32 << 20;
    let cases: Vec<Vec<u8>> = vec![
        situation_req(0, [0, 1024, 768, 4096, 0], 1, 0x10), // depth
        situation_req(0, [0, 1024, 768, 4000, 0], 1, 0x20), // pitch under width * 4
        situation_req(0, [vram - 4096, 1024, 768, 4096, 0], 1, 0x20), // past the end
        situation_req(0, [u32::MAX, 1024, 768, u32::MAX, 0], 1, 0x20), // overflowing
        situation_req(0, [0, 0, 768, 4096, 0], 1, 0x20),    // width 0
        situation_req(0, [0, 9000, 768, 40000, 0], 1, 0x20), // too wide
        situation_req(0, [0, 1024, 768, 4096, 0], 2, 0x20), // active flag
    ];
    for (i, c) in cases.iter().enumerate() {
        assert!(v.on_packet(&req(3, c)).is_empty(), "case {i}");
    }
    assert_eq!(v.stats().refused_invalid, cases.len() as u64);
    assert_eq!(v.mode(), None);
    // Two outputs are refused, one inactive output is taken.
    let mut two = situation_req(0, [0, 800, 600, 3200, 0], 1, 0x20);
    two[0x10] = 2;
    two.extend_from_slice(&[0u8; 18]);
    let n = two.len();
    two[4..8].copy_from_slice(&le32(u32::try_from(n).unwrap()));
    assert!(v.on_packet(&req(4, &two)).is_empty());
    assert_eq!(
        v.on_packet(&req(5, &situation_req(7, [0, 0, 0, 0, 0], 0, 0)))
            .len(),
        1
    );
    assert_eq!(v.mode().map(|m| m.active), Some(false));
}

#[test]
fn a_vram_location_can_be_unset_and_a_wrapping_one_is_refused() {
    let mut v = negotiated_video();
    v.on_packet(&req(2, &vram_req(1, 1, 0x1000)));
    v.on_packet(&req(3, &mode_req(800, 600)));
    assert!(v.mode().is_some());
    assert_eq!(v.on_packet(&req(4, &vram_req(2, 0, 0))).len(), 1);
    assert_eq!((v.vram_gpa(), v.mode()), (None, None));
    assert!(
        v.on_packet(&req(5, &vram_req(3, 1, u64::MAX - 10)))
            .is_empty()
    );
    assert!(v.on_packet(&req(6, &vram_req(3, 7, 0x1000))).is_empty());
    assert_eq!(v.stats().refused_invalid, 2);
}

fn shape_chunk(part: u8, argb: u8, w: u32, h: u32, hot: (u32, u32), data: &[u8]) -> Vec<u8> {
    let mut b = vec![part, argb];
    for v in [w, h, hot.0, hot.1] {
        b.extend_from_slice(&le32(v));
    }
    b.extend_from_slice(data);
    vmsg(8, &b)
}

#[test]
fn pointer_shapes_arrive_in_chunks_and_are_checked_against_their_size() {
    let mut v = negotiated_video();
    // Mono 16x2: 2 * 2 * 2 = 8 bytes in one chunk (the findings' blank shape).
    assert!(
        v.on_packet(&packet_flags(
            6,
            0,
            0,
            &shape_chunk(0xff, 0, 16, 2, (0, 0), &[0; 8])
        ))
        .is_empty()
    );
    assert_eq!(
        v.shape(),
        Some(ShapeInfo {
            argb: false,
            width: 16,
            height: 2,
            hot_x: 0,
            hot_y: 0,
            bytes: 8
        })
    );
    assert_eq!(v.stats().silent, 1);
    // ARGB 32x32 = 4096 bytes in two chunks, answered by an empty completion when one was requested.
    let a = v.on_packet(&req(9, &shape_chunk(0, 1, 32, 32, (3, 4), &[1; 2048])));
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0].packet_type, a[0].transaction_id, a[0].payload.len()),
        (0xb, 9, 0)
    );
    v.on_packet(&req(10, &shape_chunk(0xff, 1, 32, 32, (3, 4), &[2; 2048])));
    assert_eq!(
        v.shape().map(|s| (s.argb, s.bytes, s.hot_x, s.hot_y)),
        Some((true, 4096, 3, 4))
    );
    assert_eq!(v.stats().shapes_completed, 2);
    // Refusals, each of which resets the assembly:
    let bad: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("short", vec![shape_chunk(0xff, 0, 16, 2, (0, 0), &[0; 7])]),
        ("long", vec![shape_chunk(0xff, 0, 16, 2, (0, 0), &[0; 9])]),
        (
            "first part 3",
            vec![shape_chunk(3, 0, 16, 2, (0, 0), &[0; 4])],
        ),
        (
            "skipped part",
            vec![
                shape_chunk(0, 0, 16, 2, (0, 0), &[0; 4]),
                shape_chunk(2, 0, 16, 2, (0, 0), &[0; 4]),
            ],
        ),
        (
            "header changed",
            vec![
                shape_chunk(0, 0, 16, 2, (0, 0), &[0; 4]),
                shape_chunk(0xff, 0, 16, 2, (1, 0), &[0; 4]),
            ],
        ),
        (
            "kind changed",
            vec![
                shape_chunk(0, 0, 16, 2, (0, 0), &[0; 4]),
                shape_chunk(0xff, 1, 16, 2, (0, 0), &[0; 4]),
            ],
        ),
        (
            "too big",
            vec![shape_chunk(0xff, 1, 257, 2, (0, 0), &[0; 8])],
        ),
        (
            "hot spot outside",
            vec![shape_chunk(0xff, 0, 16, 2, (16, 0), &[0; 8])],
        ),
        (
            "is_argb 2",
            vec![shape_chunk(0xff, 2, 16, 2, (0, 0), &[0; 8])],
        ),
        (
            "past the end",
            vec![
                shape_chunk(0, 0, 16, 2, (0, 0), &[0; 6]),
                shape_chunk(1, 0, 16, 2, (0, 0), &[0; 6]),
            ],
        ),
    ];
    for (name, chunks) in bad {
        let before = v.shape();
        let refused = v.stats().refused_invalid;
        for c in &chunks {
            v.on_packet(&packet_flags(6, 0, 0, c));
        }
        assert_eq!(v.shape(), before, "{name}");
        assert!(v.stats().refused_invalid > refused, "{name}");
        // The next shape starts clean.
        v.on_packet(&packet_flags(
            6,
            0,
            0,
            &shape_chunk(0xff, 0, 8, 1, (0, 0), &[0; 2]),
        ));
        assert_eq!(v.shape().map(|s| s.width), Some(8), "{name}");
    }
}

#[test]
fn pointer_position_and_dirty_rectangles_are_tracked() {
    let mut v = negotiated_video();
    let mut pos = vec![1u8, 0];
    pos.extend_from_slice(&(-5i32).to_le_bytes());
    pos.extend_from_slice(&77i32.to_le_bytes());
    assert!(
        v.on_packet(&packet_flags(6, 0, 0, &vmsg(7, &pos)))
            .is_empty()
    );
    assert_eq!(
        v.pointer(),
        Some(PointerPosition {
            visible: true,
            x: -5,
            y: 77
        })
    );
    assert_eq!(v.on_packet(&req(3, &vmsg(7, &pos))).len(), 1);
    pos[1] = 1; // output 1 does not exist
    assert!(v.on_packet(&req(4, &vmsg(7, &pos))).is_empty());
    let rect = |r: [i32; 4]| r.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
    let mut d = vec![0u8, 2];
    d.extend(rect([10, 20, 30, 40]));
    d.extend(rect([5, 25, 50, 35]));
    v.on_packet(&packet_flags(6, 0, 0, &vmsg(10, &d)));
    assert_eq!(
        v.take_dirty(),
        Some(Rect {
            x1: 5,
            y1: 20,
            x2: 50,
            y2: 40
        })
    );
    assert_eq!(v.take_dirty(), None);
    let mut inverted = vec![0u8, 1];
    inverted.extend(rect([10, 10, 5, 20]));
    assert!(v.on_packet(&req(5, &vmsg(10, &inverted))).is_empty());
    // A count that disagrees with the size is malformed.
    let mut lie = vec![0u8, 3];
    lie.extend(rect([1, 1, 2, 2]));
    assert!(v.on_packet(&req(6, &vmsg(10, &lie))).is_empty());
    assert_eq!(v.stats().dirty_rects, 2);
}

#[test]
fn malformed_and_foreign_messages_are_dropped_and_counted() {
    let mut v = negotiated_video();
    let mut long_size = version_req(0x0005_0003);
    long_size[4] = 0x20;
    let mut padded = version_req(0x0005_0003);
    padded.extend_from_slice(&[0; 16]); // size says 0xc, 16 bytes of slack
    for m in [
        vec![],
        vec![1, 0, 0, 0],
        long_size,
        padded,
        vmsg(1, &[1, 2]),
        vmsg(99, &[]),
        vmsg(2, &[0; 8]),
    ] {
        assert!(v.on_packet(&req(3, &m)).is_empty());
    }
    assert!(
        v.on_packet(&packet_flags(7, 3, 1, &version_req(0x0005_0003)))
            .is_empty()
    );
    let s = v.stats();
    assert_eq!((s.dropped_kind, s.dropped_unknown_type), (1, 2));
    assert_eq!(s.dropped_malformed, 5);
    assert_eq!(s.replies() + s.silent + s.dropped(), s.packets);
}

#[test]
fn the_video_handshake_completes_every_request_through_the_guest_model() {
    let mut g = GuestLib::new(MAX_REPLY_LEN);
    let mut v = video();
    for m in [
        version_req(0x0005_0003),
        vmsg(11, &[]),
        vmsg(13, &[0x40]),
        vmsg(15, &[]),
        vram_req(0xf000_0000, 1, 0xf000_0000),
        situation_req(0, [0, 1024, 768, 4096, 0], 1, 0x20),
    ] {
        assert!(g.exchange(&mut v, &m).is_some(), "{m:02x?}");
    }
    v.queue_feature_change(Features {
        dirt: true,
        pointer_position: true,
        pointer_shape: true,
        situation: true,
    });
    g.deliver(&v.take_unsolicited());
    assert_eq!(g.unsolicited.len(), 1);
    assert!(
        g.pending.is_empty() && g.faults.is_empty(),
        "{:?}",
        g.faults
    );
    // A refused version still completes the guest's request (it then fails by itself).
    let mut g = GuestLib::new(MAX_REPLY_LEN);
    let mut v = video();
    let p = g.exchange(&mut v, &version_req(0x0004_0003)).unwrap();
    assert_eq!(p[0xc], 0);
    assert!(g.pending.is_empty() && g.faults.is_empty());
}

#[test]
fn the_config_is_checked() {
    let ok = VideoConfig::standard;
    assert_eq!(
        VideoConfig {
            vram_len: 0,
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::NoVram)
    );
    assert_eq!(
        VideoConfig {
            resolutions: vec![],
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::ResolutionCount)
    );
    assert_eq!(
        VideoConfig {
            resolutions: vec![(800, 600); 65],
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::ResolutionCount)
    );
    assert_eq!(
        VideoConfig {
            resolutions: vec![(99, 600)],
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::Resolution)
    );
    assert_eq!(
        VideoConfig {
            resolutions: vec![(801, 600)],
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::Resolution)
    );
    assert_eq!(
        VideoConfig {
            default_index: 3,
            ..ok()
        }
        .validate(),
        Err(VideoConfigError::DefaultIndex)
    );
    assert!(
        VideoConfig {
            resolutions: vec![(800, 600); 64],
            ..ok()
        }
        .validate()
        .is_ok()
    );
    let r = SynthVideo::new(VideoConfig {
        resolutions: vec![(800, 600); 64],
        ..ok()
    })
    .unwrap();
    assert_eq!(r.stats(), VideoStats::default());
}

/// xorshift64.
fn rng(seed: u64) -> impl FnMut() -> u64 {
    let mut s = seed;
    move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    }
}

fn pick(next: &mut impl FnMut() -> u64, n: usize) -> usize {
    usize::try_from(next() % u64::try_from(n).unwrap()).unwrap()
}

/// Perturbs a template: keep it, flip bytes, truncate, extend or rewrite the size field.
fn mutate(next: &mut impl FnMut() -> u64, mut m: Vec<u8>, size_at: Option<usize>) -> Vec<u8> {
    match next() % 8 {
        0..=2 => {}
        3 => {
            let at = pick(next, m.len().max(1));
            if let Some(b) = m.get_mut(at) {
                *b ^= next().to_le_bytes()[0] | 1;
            }
        }
        4 => m.truncate(pick(next, m.len() + 1)),
        5 => m.extend((0..pick(next, 20)).map(|_| next().to_le_bytes()[0])),
        6 => {
            if let Some(at) = size_at {
                if m.len() >= at + 4 {
                    m[at..at + 4].copy_from_slice(&le32(u32::try_from(next() & 0x3ff).unwrap()));
                }
            }
        }
        _ => {
            m = (0..pick(next, 64))
                .map(|_| next().to_le_bytes()[0])
                .collect();
        }
    }
    m
}

fn fuzz_packet(next: &mut impl FnMut() -> u64, m: &[u8]) -> Packet {
    let txid = [0u64, 1, u64::MAX, next()][pick(next, 4)];
    let flags = if next() % 4 == 0 {
        u16::try_from(next() & 0xffff).unwrap()
    } else {
        1
    };
    let kind = if next() % 16 == 0 {
        u16::try_from(next() & 0xf).unwrap()
    } else {
        6
    };
    packet_flags(kind, txid, flags, m)
}

#[test]
fn hostile_video_input_never_panics_and_the_books_balance() {
    let mut next = rng(0x1357_9bdf_2468_ace0);
    let mut v = video();
    let mut g = GuestLib::new(MAX_REPLY_LEN);
    let mut shape = shape_chunk(0xff, 0, 16, 2, (0, 0), &[0; 8]);
    let templates: Vec<Vec<u8>> = vec![
        version_req(0x0005_0003),
        version_req(0x0004_0003),
        vram_req(5, 1, 0x1000_0000),
        mode_req(1024, 768),
        mode_req(800, 600),
        vmsg(11, &[]),
        vmsg(13, &[0x40]),
        vmsg(15, &[]),
        vmsg(7, &[1, 0, 1, 0, 0, 0, 2, 0, 0, 0]),
        vmsg(10, &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        shape.clone(),
        shape_chunk(0, 1, 32, 32, (0, 0), &[0; 2048]),
        shape_chunk(1, 1, 32, 32, (0, 0), &[0; 2048]),
    ];
    shape.clear();
    for _ in 0..6000 {
        let t = templates[pick(&mut next, templates.len())].clone();
        let m = mutate(&mut next, t, Some(4));
        let p = fuzz_packet(&mut next, &m);
        let waits = p.completion_requested() && p.transaction_id != 0;
        let out = v.on_packet(&p);
        assert!(out.len() <= 1);
        for r in &out {
            assert!(waits, "a reply to a request nobody waits for");
            assert_eq!(
                (r.packet_type, r.flags, r.transaction_id),
                (0xb, 0, p.transaction_id)
            );
            assert!(r.payload.len() <= MAX_REPLY_LEN);
        }
        let _ = g.exchange(&mut v, &[]); // the model's own state stays bounded
        if next() % 64 == 0 {
            v.queue_feature_change(Features {
                dirt: true,
                pointer_position: true,
                pointer_shape: true,
                situation: true,
            });
            assert!(v.take_unsolicited().len() <= MAX_UNSOLICITED);
        }
    }
    let s = v.stats();
    // `g.exchange` sent an empty in-band message each round, which is a packet too.
    assert_eq!(s.packets, 12_000);
    assert_eq!(s.replies() + s.silent + s.dropped(), s.packets, "{s:?}");
    assert!(
        s.replies() > 100 && s.dropped() > 100 && s.silent > 5,
        "{s:?}"
    );
    assert!(
        s.dropped_no_completion > 10 && s.refused_invalid > 10 && s.shapes_completed > 0,
        "{s:?}"
    );
}

// ---- HID ------------------------------------------------------------------------------------------------------------

fn hmsg(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&le32(kind));
    m.extend_from_slice(&le32(u32::try_from(body.len()).unwrap()));
    m.extend_from_slice(body);
    m
}

fn hid_request(version: u32) -> Vec<u8> {
    hmsg(0, &le32(version))
}

fn hid_ack() -> Vec<u8> {
    hmsg(3, &[0])
}

fn ready_hid(kind: HidKind) -> SynthHid {
    let mut h = SynthHid::new(kind, HidIds::default());
    h.on_packet(&req(1, &hid_request(0x0002_0000)));
    h.on_packet(&packet_flags(6, 0, 0, &hid_ack()));
    assert!(h.ready());
    h
}

/// Walks the short items of a report descriptor: collections balance, no long items, and returns
/// `(input bits, output bits)`.
fn walk_descriptor(d: &[u8]) -> (usize, usize) {
    assert!(d.len() <= MAX_DESCRIPTOR_LEN && !d.is_empty());
    let (mut size, mut count) = (0usize, 0usize);
    let (mut input, mut output, mut depth) = (0usize, 0usize, 0i32);
    let mut i = 0;
    let mut first = true;
    let mut globals_ok = true;
    while i < d.len() {
        let b = d[i];
        assert_ne!(b, 0xfe, "long item");
        let (tag, ty, n) = (b >> 4, (b >> 2) & 3, [0usize, 1, 2, 4][usize::from(b & 3)]);
        assert!(i + 1 + n <= d.len(), "item runs past the end");
        let mut data = 0usize;
        for k in 0..n {
            data |= usize::from(d[i + 1 + k]) << (8 * k);
        }
        match (ty, tag) {
            (1, 0) => {
                assert!(
                    !first || data == 1,
                    "first item is the Generic Desktop page"
                );
            }
            (1, 7) => size = data,
            (1, 9) => count = data,
            (0, 8) => {
                assert!(size > 0 && count > 0, "an Input item needs size and count");
                input += size * count;
            }
            (0, 9) => output += size * count,
            (0, 10) => depth += 1,
            (0, 12) => depth -= 1,
            _ => {}
        }
        assert!(depth >= 0);
        first = false;
        globals_ok &= (1..=32).contains(&size) || size == 0;
        i += 1 + n;
    }
    assert!(globals_ok);
    assert_eq!(depth, 0, "unbalanced collections");
    (input, output)
}

#[test]
fn the_report_descriptors_are_valid_and_match_their_report_lengths() {
    let (i, o) = walk_descriptor(&KEYBOARD_DESCRIPTOR);
    assert_eq!((i / 8, i % 8, o), (KEYBOARD_REPORT_LEN, 0, 8));
    let (i, o) = walk_descriptor(&POINTER_DESCRIPTOR);
    assert_eq!((i / 8, i % 8, o), (POINTER_REPORT_LEN, 0, 0));
    assert!(KEYBOARD_DESCRIPTOR.len() <= 128 && POINTER_DESCRIPTOR.len() <= 128);
    assert_eq!(HidKind::Keyboard.descriptor().len(), 63);
    assert_eq!(&KEYBOARD_DESCRIPTOR[..6], &hex("05 01 09 06 a1 01")[..]);
    assert_eq!(&POINTER_DESCRIPTOR[..6], &hex("05 01 09 02 a1 01")[..]);
}

#[test]
fn the_hid_protocol_response_and_device_info_are_the_goldens() {
    let mut h = SynthHid::new(HidKind::Pointer, HidIds::default());
    let out = h.on_packet(&req(0x42, &hid_request(0x0002_0000)));
    assert_eq!(out.len(), 2);
    assert_eq!(
        (out[0].packet_type, out[0].flags, out[0].transaction_id),
        (0xb, 0, 0x42)
    );
    assert_eq!(out[0].payload, hex("01000000 05000000 00000200 01"));
    assert_eq!(
        (out[1].packet_type, out[1].flags, out[1].transaction_id),
        (6, 0, 0)
    );
    let n = POINTER_DESCRIPTOR.len();
    let mut want = hex("02000000");
    want.extend_from_slice(&le32(u32::try_from(32 + 9 + n).unwrap()));
    // info block: size 32, vendor 0x045e, product 0x0621, version 1, 22 zero bytes.
    want.extend(hex("20000000 5e04 2106 0100"));
    want.resize(8 + 32, 0);
    // HID descriptor: 9, 0x21, bcdHID 0x0111, country 0, 1 descriptor, 0x22, length.
    want.extend(hex("09 21 1101 00 01 22"));
    want.extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
    want.extend_from_slice(&POINTER_DESCRIPTOR);
    assert_eq!(out[1].payload, want);
    assert_eq!(
        want[8 + 32 + 7],
        u8::try_from(n).unwrap(),
        "descriptor length at descriptor + 7"
    );
    assert!(want.len() <= MAX_MESSAGE_LEN);
    assert_eq!(
        hid_device_info(HidIds::default(), &KEYBOARD_DESCRIPTOR).len(),
        8 + 32 + 9 + 63
    );
    // A refused version: approved 0 and no device info.
    let mut h = SynthHid::new(HidKind::Pointer, HidIds::default());
    let out = h.on_packet(&req(3, &hid_request(0x0001_0000)));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload, hex("01000000 05000000 00000100 00"));
    assert_eq!(h.stats().protocol_refused, 1);
    assert!(!h.ready());
}

#[test]
fn the_hid_sequence_is_enforced_and_a_second_request_starts_over() {
    let mut h = SynthHid::new(HidKind::Keyboard, HidIds::default());
    assert_eq!(h.input_report(&[0; 8]), Err(InputError::NotReady));
    // An ack before any request is out of sequence.
    assert!(h.on_packet(&packet_flags(6, 0, 0, &hid_ack())).is_empty());
    assert_eq!(h.stats().dropped_gated, 1);
    // A request nobody waits for is dropped.
    assert!(
        h.on_packet(&packet_flags(6, 1, 0, &hid_request(0x0002_0000)))
            .is_empty()
    );
    assert!(
        h.on_packet(&packet_flags(6, 0, 1, &hid_request(0x0002_0000)))
            .is_empty()
    );
    assert_eq!(h.stats().dropped_no_completion, 2);
    h.on_packet(&req(1, &hid_request(0x0002_0000)));
    assert_eq!(
        h.input_report(&[0; 8]),
        Err(InputError::NotReady),
        "device info not acknowledged yet"
    );
    h.on_packet(&packet_flags(6, 0, 0, &hid_ack()));
    assert!(h.ready());
    // Reports: exact length only, framing {4, length} + report.
    let r = h
        .input_report(&keyboard_report(2, [4, 0, 0, 0, 0, 0]))
        .unwrap();
    assert_eq!((r.packet_type, r.flags, r.transaction_id), (6, 0, 0));
    assert_eq!(r.payload, hex("04000000 08000000 02 00 04 00 00 00 00 00"));
    assert_eq!(h.input_report(&[0; 7]), Err(InputError::ReportLength));
    assert_eq!(h.input_report(&[0; 9]), Err(InputError::ReportLength));
    assert_eq!((h.stats().reports_sent, h.stats().reports_refused), (1, 4));
    // A second request starts over: the device is not ready until it acknowledges again.
    h.on_packet(&req(2, &hid_request(0x0002_0000)));
    assert!(!h.ready());
}

#[test]
fn pointer_reports_are_framed_and_clamped() {
    let mut h = ready_hid(HidKind::Pointer);
    let r = h
        .input_report(&pointer_report(0xff, 0x1234, 0xffff, -1))
        .unwrap();
    assert_eq!(r.payload, hex("04000000 06000000 07 3412 ff7f ff"));
    assert_eq!(pointer_report(1, 0, 0, 0), [1, 0, 0, 0, 0, 0]);
    // The free builder takes any length that fits a message, and no other.
    assert_eq!(hid_input_report(&[]).unwrap_err(), InputError::ReportLength);
    assert!(hid_input_report(&vec![0; MAX_REPORT_LEN]).is_ok());
    assert_eq!(
        hid_input_report(&vec![0; MAX_REPORT_LEN + 1]).unwrap_err(),
        InputError::ReportLength
    );
    assert_eq!(
        h.input_report(&keyboard_report(0, [0; 6])),
        Err(InputError::ReportLength)
    );
}

#[test]
fn hid_messages_with_the_wrong_framing_are_dropped() {
    let mut h = SynthHid::new(HidKind::Pointer, HidIds::default());
    let mut oversize = hid_request(0x0002_0000);
    oversize[4..8].copy_from_slice(&le32(0x238)); // total 0x240 but the packet holds 0xc
    let mut includes_header = hid_request(0x0002_0000);
    includes_header[4] = 0xc; // the video convention: size counts the header
    let mut wrong_len = hmsg(0, &[0; 8]); // size 8, not 4
    wrong_len.truncate(16);
    for m in [
        vec![],
        vec![0; 4],
        oversize,
        includes_header,
        wrong_len,
        hmsg(1, &[0; 5]),
        hmsg(2, &[0; 4]),
        hmsg(4, &[1]),
        hmsg(9, &[]),
    ] {
        assert!(h.on_packet(&req(3, &m)).is_empty());
    }
    assert!(
        h.on_packet(&packet_flags(9, 3, 1, &hid_request(0x0002_0000)))
            .is_empty()
    );
    let s = h.stats();
    assert_eq!((s.dropped_kind, s.dropped_unknown_type), (1, 4));
    assert_eq!(s.dropped_malformed, 5);
    assert_eq!(s.replies() + s.silent + s.dropped(), s.packets);
}

#[test]
fn the_hid_handshake_completes_through_the_guest_model() {
    let mut g = GuestLib::new(MAX_MESSAGE_LEN);
    let mut h = SynthHid::new(HidKind::Pointer, HidIds::default());
    let p = g.request(&hid_request(0x0002_0000));
    let out = h.on_packet(&p);
    g.deliver(&out);
    assert_eq!((g.completed.len(), g.unsolicited.len()), (1, 1));
    assert_eq!(
        g.unsolicited[0][0], 2,
        "the device info arrives as a host-initiated message"
    );
    assert!(g.pending.is_empty() && g.faults.is_empty());
    h.on_packet(&packet_flags(6, 0, 0, &hid_ack()));
    g.deliver(&[h.input_report(&pointer_report(1, 10, 20, 0)).unwrap()]);
    assert_eq!(g.unsolicited.len(), 2);
    assert!(g.faults.is_empty());
}

#[test]
fn hostile_hid_input_never_panics_and_the_books_balance() {
    let mut next = rng(0x2468_ace0_1357_9bdf);
    let templates: Vec<Vec<u8>> = vec![
        hid_request(0x0002_0000),
        hid_request(0x0001_0000),
        hid_ack(),
        hmsg(2, &[0; 40]),
        hmsg(4, &[0; 6]),
        hmsg(1, &[0; 5]),
    ];
    for kind in [HidKind::Keyboard, HidKind::Pointer] {
        let mut h = SynthHid::new(kind, HidIds::default());
        for _ in 0..6000 {
            let t = templates[pick(&mut next, templates.len())].clone();
            let m = mutate(&mut next, t, Some(4));
            let p = fuzz_packet(&mut next, &m);
            let waits = p.completion_requested() && p.transaction_id != 0;
            let out = h.on_packet(&p);
            assert!(out.len() <= 2);
            for r in &out {
                assert!(r.payload.len() <= MAX_MESSAGE_LEN);
                if r.packet_type == 0xb {
                    assert!(waits);
                    assert_eq!((r.flags, r.transaction_id), (0, p.transaction_id));
                } else {
                    assert_eq!((r.packet_type, r.flags, r.transaction_id), (6, 0, 0));
                }
            }
            if next() % 32 == 0 {
                let len = pick(&mut next, 12);
                let report: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
                if let Ok(r) = h.input_report(&report) {
                    assert_eq!(r.payload.len(), 8 + kind.report_len());
                }
            }
        }
        let s = h.stats();
        assert_eq!(s.packets, 6000);
        assert_eq!(s.replies() + s.silent + s.dropped(), s.packets, "{s:?}");
        assert!(
            s.protocol_accepted > 50 && s.dropped() > 100 && s.silent > 5,
            "{s:?}"
        );
        assert!(s.dropped_no_completion > 10, "{s:?}");
    }
}

// ---- Keyboard channel -----------------------------------------------------------------------------------------------

fn kbd_request(version: u32) -> Vec<u8> {
    [le32(1), le32(version)].concat()
}

fn led(flags: u16) -> Vec<u8> {
    let mut m = le32(4).to_vec();
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&[0, 0]);
    m
}

#[test]
fn the_keyboard_protocol_response_and_key_events_are_the_goldens() {
    let mut k = SynthKeyboard::new();
    let out = k.on_packet(&req(0x31, &kbd_request(0x0001_0000)));
    assert_eq!(out.len(), 1);
    assert_eq!(
        (out[0].packet_type, out[0].flags, out[0].transaction_id),
        (0xb, 0, 0x31)
    );
    assert_eq!(out[0].payload, hex("02000000 01000000"));
    assert!(k.negotiated());
    let e = k
        .key_event(
            0x1e,
            KeyInfo {
                release: true,
                e0: true,
                ..KeyInfo::default()
            },
        )
        .unwrap();
    assert_eq!((e.packet_type, e.flags, e.transaction_id), (6, 0, 0));
    assert_eq!(e.payload, hex("03000000 1e00 0000 06000000"));
    assert_eq!(
        KeyInfo {
            unicode: true,
            release: false,
            e0: false,
            e1: true
        }
        .bits(),
        9
    );
    // The LED message: recorded, answered only when asked.
    assert!(k.on_packet(&packet_flags(6, 0, 0, &led(0x5))).is_empty());
    assert_eq!(k.leds(), Some(5));
    let a = k.on_packet(&req(7, &led(0x2)));
    assert_eq!((a.len(), a[0].packet_type, a[0].payload.len()), (1, 0xb, 0));
    assert_eq!(k.leds(), Some(2));
    // A refused version: status 0, session not opened.
    let mut k = SynthKeyboard::new();
    let out = k.on_packet(&req(1, &kbd_request(0x0002_0000)));
    assert_eq!(out[0].payload, hex("02000000 00000000"));
    assert!(!k.negotiated());
    assert_eq!(
        k.key_event(1, KeyInfo::default()),
        Err(InputError::NotReady)
    );
    // An LED message before a session is out of sequence; a request nobody waits for is dropped.
    assert!(k.on_packet(&req(2, &led(1))).is_empty());
    assert!(
        k.on_packet(&packet_flags(6, 0, 0, &kbd_request(0x0001_0000)))
            .is_empty()
    );
    let s = k.stats();
    assert_eq!(
        (s.dropped_gated, s.dropped_no_completion, s.protocol_refused),
        (1, 1, 1)
    );
    // Wrong lengths and foreign types.
    for m in [
        vec![],
        [kbd_request(0x0001_0000), vec![0; 8]].concat(),
        [le32(3), le32(0)].concat(),
    ] {
        assert!(k.on_packet(&req(3, &m)).is_empty());
    }
    let s = k.stats();
    assert_eq!((s.dropped_malformed, s.dropped_unknown_type), (2, 1));
    assert_eq!(s.replies() + s.silent + s.dropped(), s.packets);
}

#[test]
fn the_keyboard_handshake_completes_through_the_guest_model() {
    let mut g = GuestLib::new(MAX_MESSAGE_LEN);
    let mut k = SynthKeyboard::new();
    assert!(g.exchange(&mut k, &kbd_request(0x0001_0000)).is_some());
    g.deliver(&[k.key_event(0x1c, KeyInfo::default()).unwrap()]);
    assert_eq!(g.unsolicited.len(), 1);
    assert!(g.pending.is_empty() && g.faults.is_empty());
}

#[test]
fn hostile_keyboard_input_never_panics_and_the_books_balance() {
    let mut next = rng(0x0f0f_1234_dead_beef);
    let templates = [
        kbd_request(0x0001_0000),
        kbd_request(7),
        led(3),
        [le32(3), le32(0)].concat(),
    ];
    let mut k = SynthKeyboard::new();
    for _ in 0..6000 {
        let t = templates[pick(&mut next, templates.len())].clone();
        let m = mutate(&mut next, t, None);
        let p = fuzz_packet(&mut next, &m);
        let waits = p.completion_requested() && p.transaction_id != 0;
        let out = k.on_packet(&p);
        assert!(out.len() <= 1);
        for r in &out {
            assert!(waits);
            assert_eq!(
                (r.packet_type, r.flags, r.transaction_id),
                (0xb, 0, p.transaction_id)
            );
            assert!(r.payload.len() <= 8);
        }
    }
    let s = k.stats();
    assert_eq!(s.packets, 6000);
    assert_eq!(s.replies() + s.silent + s.dropped(), s.packets, "{s:?}");
    assert!(
        s.protocol_accepted > 50 && s.dropped() > 100 && s.silent > 5,
        "{s:?}"
    );
}
