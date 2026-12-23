#![allow(clippy::cast_possible_truncation)]

use super::*;

#[test]
fn hello_frame_bytes_match_hyperwards_encoder() {
    // Protocol.cs: u32 length (5 + payload) | type | u32 channel | payload, all little-endian.
    let payload = br#"{"agent":"a","version":2,"os":"o"}"#;
    let f = encode(TYPE_HELLO, 0, payload).unwrap();
    assert_eq!(&f[..4], &(5 + payload.len() as u32).to_le_bytes());
    assert_eq!(f[4], 0x01);
    assert_eq!(&f[5..9], &[0, 0, 0, 0]);
    assert_eq!(&f[9..], payload);
}

#[test]
fn channel_is_little_endian() {
    let f = encode(TYPE_STDOUT, 0x0102_0304, b"x").unwrap();
    assert_eq!(&f[5..9], &[4, 3, 2, 1]);
}

#[test]
fn reader_reassembles_one_byte_at_a_time() {
    let wire = [
        encode(TYPE_START, 7, b"abc").unwrap(),
        encode(TYPE_STDIN, 7, b"").unwrap(),
    ]
    .concat();
    let mut r = FrameReader::new();
    let mut got = Vec::new();
    for b in &wire {
        r.push(&[*b]).unwrap();
        while let Some(f) = r.next_frame().unwrap() {
            got.push(f);
        }
    }
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].payload, b"abc");
    assert_eq!(got[1].kind, TYPE_STDIN);
    assert_eq!(got[1].payload, b"");
    assert_eq!(r.pending(), 0);
}

#[test]
fn reader_returns_two_frames_from_one_push() {
    let wire = [
        encode(TYPE_STARTED, 1, b"1").unwrap(),
        encode(TYPE_EXIT, 1, b"2").unwrap(),
    ]
    .concat();
    let mut r = FrameReader::new();
    r.push(&wire).unwrap();
    assert_eq!(r.next_frame().unwrap().unwrap().kind, TYPE_STARTED);
    assert_eq!(r.next_frame().unwrap().unwrap().kind, TYPE_EXIT);
    assert_eq!(r.next_frame().unwrap(), None);
}

#[test]
fn a_maximum_payload_is_accepted_and_one_more_is_not() {
    let big = vec![9u8; MAX_PAYLOAD];
    let f = encode(TYPE_STDOUT, 1, &big).unwrap();
    let mut r = FrameReader::new();
    r.push(&f).unwrap();
    assert_eq!(r.next_frame().unwrap().unwrap().payload.len(), MAX_PAYLOAD);
    assert_eq!(
        encode(TYPE_STDOUT, 1, &vec![0u8; MAX_PAYLOAD + 1]),
        Err(FrameError::TooLarge(MAX_PAYLOAD + 1))
    );
}

#[test]
fn hostile_lengths_fail_and_stay_failed() {
    for bad in [0u32, 4, (MAX_PAYLOAD as u32) + 6, u32::MAX] {
        let mut r = FrameReader::new();
        let mut wire = bad.to_le_bytes().to_vec();
        wire.extend_from_slice(&[0u8; 5]);
        r.push(&wire).unwrap();
        assert_eq!(r.next_frame(), Err(FrameError::BadLength(bad)));
        assert_eq!(r.push(b"more"), Err(FrameError::BadLength(bad)));
        assert_eq!(r.next_frame(), Err(FrameError::BadLength(bad)));
        assert_eq!(r.pending(), 0, "a failed reader drops its bytes");
    }
}

#[test]
fn length_five_is_an_empty_payload() {
    let mut r = FrameReader::new();
    r.push(&encode(TYPE_KILL, 3, b"").unwrap()).unwrap();
    let f = r.next_frame().unwrap().unwrap();
    assert_eq!((f.kind, f.channel, f.payload.len()), (TYPE_KILL, 3, 0));
}
