//! The bytes of every message the synthetic video, HID and keyboard responders send, pinned as one transcript so that
//! moving the layouts (refactor step 8) cannot change one of them. It uses the responders only, with literal numbers.

use hypervkit_monitor::synthdev::hid::{
    HidKind, SynthHid, SynthKeyboard, keyboard_report, pointer_report,
};
use hypervkit_monitor::synthdev::proto::hid::{HidIds, KeyInfo};
use hypervkit_monitor::synthdev::proto::video::Features;
use hypervkit_monitor::synthdev::video::{SynthVideo, VideoConfig};
use hypervkit_vmbus::probe::{ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;
use std::fmt::Write as _;

/// An in-band request with transaction id 7 that waits for a completion.
fn request(payload: &[u8]) -> Packet {
    let padded = payload.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&6u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&7u64.to_le_bytes());
    bytes[16..16 + payload.len()].copy_from_slice(payload);
    Packet::from_bytes(0, bytes).unwrap()
}

fn message(kind: u32, size: u32, body: &[u8]) -> Vec<u8> {
    let mut m = kind.to_le_bytes().to_vec();
    m.extend_from_slice(&size.to_le_bytes());
    m.extend_from_slice(body);
    m
}

fn record(out: &mut String, name: &str, replies: &[Reply]) {
    assert!(!replies.is_empty(), "{name} got no reply");
    for r in replies {
        write!(
            out,
            "{name} {} {} {} ",
            r.packet_type, r.flags, r.transaction_id
        )
        .unwrap();
        // Trailing zeros are a count, so the long video messages stay readable.
        let end = r.payload.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        for b in &r.payload[..end] {
            write!(out, "{b:02x}").unwrap();
        }
        writeln!(out, " +{}", r.payload.len() - end).unwrap();
    }
}

fn transcript() -> String {
    let mut out = String::new();

    let mut video = SynthVideo::new(VideoConfig::standard()).unwrap();
    let ask = |out: &mut String, video: &mut SynthVideo, name: &str, m: Vec<u8>| {
        record(out, name, &video.on_packet(&request(&m)));
    };
    let refused = 0x0004_0000u32.to_le_bytes();
    ask(&mut out, &mut video, "refused", message(1, 0xc, &refused));
    let version = 0x0005_0003u32.to_le_bytes();
    ask(&mut out, &mut video, "version", message(1, 0xc, &version));
    let mut vram = 0x1122u64.to_le_bytes().to_vec();
    vram.push(1);
    vram.extend_from_slice(&0x4000_0000u64.to_le_bytes());
    ask(&mut out, &mut video, "vram", message(3, 0x19, &vram));
    let mut situation = 0x3344u64.to_le_bytes().to_vec();
    situation.extend_from_slice(&[1, 1]);
    situation.extend_from_slice(&0u32.to_le_bytes());
    situation.push(0x20);
    for field in [1024u32, 768, 4096] {
        situation.extend_from_slice(&field.to_le_bytes());
    }
    ask(
        &mut out,
        &mut video,
        "situation",
        message(5, 0x23, &situation),
    );
    ask(&mut out, &mut video, "unnamed", message(11, 8, &[]));
    ask(&mut out, &mut video, "resolutions", message(13, 9, &[64]));
    ask(&mut out, &mut video, "capability", message(15, 8, &[]));
    video.queue_feature_change(Features {
        dirt: true,
        pointer_position: false,
        pointer_shape: true,
        situation: true,
    });
    record(&mut out, "feature", &video.take_unsolicited());

    for (kind, name) in [(HidKind::Keyboard, "hidkbd"), (HidKind::Pointer, "hidptr")] {
        let mut hid = SynthHid::new(kind, HidIds::default());
        let protocol = message(0, 4, &0x0002_0000u32.to_le_bytes());
        record(&mut out, name, &hid.on_packet(&request(&protocol)));
        let ack = message(3, 1, &[0]);
        let acked = hid.on_packet(&request(&ack)).len();
        writeln!(out, "{name} ack {acked}").unwrap();
        let report: Vec<u8> = match kind {
            HidKind::Keyboard => keyboard_report(2, [4, 5, 0, 0, 0, 0]).to_vec(),
            HidKind::Pointer => pointer_report(1, 0x1234, 0x9000, -3).to_vec(),
        };
        record(&mut out, name, &[hid.input_report(&report).unwrap()]);
    }

    let mut keyboard = SynthKeyboard::new();
    let mut protocol = 1u32.to_le_bytes().to_vec();
    protocol.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    record(&mut out, "kbd", &keyboard.on_packet(&request(&protocol)));
    let info = KeyInfo {
        unicode: false,
        release: true,
        e0: true,
        e1: false,
    };
    record(&mut out, "key", &[keyboard.key_event(0x1e, info).unwrap()]);
    out
}

/// FNV-1a, so the pin is one number; on a failure the transcript is printed.
fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[test]
fn the_messages_of_the_synthetic_devices_are_these_bytes() {
    let text = transcript();
    assert_eq!(
        fnv(&text),
        1_305_721_754_606_048_965,
        "the transcript is now:\n{text}"
    );
}
