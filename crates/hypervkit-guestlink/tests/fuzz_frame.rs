//! Seeded, deterministic, dependency-free fuzz of the guest frame codec (`hypervkit_guestlink::frame`).
//!
//! The guest's byte stream is untrusted. These tests drive the public `encode`, `FrameReader::push` and
//! `FrameReader::next_frame` with random frames, random chunking, random bytes and hostile length fields, and
//! check: no panic, the reader never holds more than `MAX_BUFFERED`, no frame carries more than `MAX_PAYLOAD`,
//! accepted frames round-trip, chunking never changes the result, and a failed reader stays failed.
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

use hypervkit_guestlink::frame::{
    Frame, FrameError, FrameReader, HEADER_LEN, MAX_BUFFERED, MAX_PAYLOAD, encode,
};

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
    fn len(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn drain(r: &mut FrameReader, out: &mut Vec<Frame>) -> Result<(), FrameError> {
    loop {
        match r.next_frame()? {
            Some(f) => {
                assert!(f.payload.len() <= MAX_PAYLOAD);
                out.push(f);
            }
            None => return Ok(()),
        }
    }
}

#[test]
fn random_frames_round_trip_through_any_chunking() {
    let mut rng = Rng::new(0xF2A3_0001);
    for _ in 0..20_000 {
        let n = 1 + rng.len(4);
        let mut frames = Vec::new();
        let mut stream = Vec::new();
        for _ in 0..n {
            let plen = if rng.below(8) == 0 { 0 } else { rng.len(300) };
            let f = Frame {
                kind: rng.byte(),
                channel: rng.next() as u32,
                payload: rng.bytes(plen),
            };
            let enc = encode(f.kind, f.channel, &f.payload).expect("small payload encodes");
            assert_eq!(enc.len(), HEADER_LEN + f.payload.len());
            let declared = u32::from_le_bytes(enc[..4].try_into().unwrap());
            assert_eq!(declared as usize, 5 + f.payload.len());
            stream.extend_from_slice(&enc);
            frames.push(f);
        }
        let mut r = FrameReader::new();
        let mut got = Vec::new();
        let mut at = 0;
        while at < stream.len() {
            let take = (1 + rng.len(40)).min(stream.len() - at);
            r.push(&stream[at..at + take]).expect("push within cap");
            at += take;
            drain(&mut r, &mut got).expect("valid stream");
            assert!(r.pending() <= MAX_BUFFERED);
        }
        assert_eq!(got, frames);
        assert_eq!(
            r.pending(),
            0,
            "a whole number of frames leaves nothing held"
        );
    }
}

#[test]
fn random_bytes_never_panic_stay_bounded_and_failure_is_sticky() {
    let mut rng = Rng::new(0xF2A3_0002);
    let mut failures = 0u32;
    let mut frames_seen = 0u32;
    for _ in 0..20_000 {
        let mut r = FrameReader::new();
        let mut failed: Option<FrameError> = None;
        for _ in 0..=rng.len(6) {
            // Mostly small chunks; a length field is only plausible when the first bytes are tame, so bias
            // the first four bytes of a chunk toward small lengths half the time.
            let clen = rng.len(48);
            let mut chunk = rng.bytes(clen);
            if chunk.len() >= 4 && rng.below(2) == 0 {
                chunk[0] = 5 + (rng.byte() & 15);
                chunk[1] = 0;
                chunk[2] = 0;
                chunk[3] = 0;
            }
            let pushed = r.push(&chunk);
            assert!(r.pending() <= MAX_BUFFERED);
            if let Some(e) = failed {
                assert_eq!(pushed, Err(e), "a failed reader repeats its error");
                assert_eq!(r.next_frame(), Err(e));
                assert_eq!(r.pending(), 0);
                continue;
            }
            assert!(pushed.is_ok(), "chunks this small never fill the buffer");
            let mut out = Vec::new();
            match drain(&mut r, &mut out) {
                Ok(()) => {}
                Err(e) => {
                    assert!(matches!(e, FrameError::BadLength(_)), "{e:?}");
                    failed = Some(e);
                    failures += 1;
                    assert_eq!(r.pending(), 0, "the buffer is dropped on failure");
                }
            }
            frames_seen += u32::try_from(out.len()).unwrap();
        }
    }
    assert!(
        failures > 100,
        "only {failures} failures: the generator is too tame"
    );
    assert!(frames_seen > 100, "only {frames_seen} frames decoded");
}

#[test]
fn hostile_length_fields_are_refused_or_waited_for_exactly_at_the_cap() {
    let mut rng = Rng::new(0xF2A3_0003);
    let edge = [
        0u32,
        1,
        4,
        5,
        6,
        (5 + MAX_PAYLOAD) as u32,
        (5 + MAX_PAYLOAD + 1) as u32,
        u32::MAX,
        u32::MAX - 1,
        0x8000_0000,
    ];
    for i in 0..20_000usize {
        let length = if i % 2 == 0 {
            edge[(i / 2) % edge.len()]
        } else {
            rng.next() as u32
        };
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&length.to_le_bytes());
        hdr.push(rng.byte());
        hdr.extend_from_slice(&(rng.next() as u32).to_le_bytes());
        let mut r = FrameReader::new();
        r.push(&hdr).unwrap();
        let res = r.next_frame();
        let valid = length >= 5 && (length as usize - 5) <= MAX_PAYLOAD;
        if valid {
            let plen = length as usize - 5;
            if plen == 0 {
                let f = res.unwrap().expect("an empty payload is a whole frame");
                assert_eq!(f.payload, Vec::<u8>::new());
                assert_eq!(r.pending(), 0);
            } else {
                assert_eq!(
                    res,
                    Ok(None),
                    "waits for the payload, allocates nothing for it"
                );
                assert_eq!(r.pending(), HEADER_LEN);
            }
        } else {
            assert_eq!(res, Err(FrameError::BadLength(length)));
            assert_eq!(r.pending(), 0);
            assert_eq!(r.push(&[1]), Err(FrameError::BadLength(length)));
        }
    }
}

#[test]
fn the_buffer_cap_and_the_payload_cap_are_exact() {
    assert!(encode(1, 0, &vec![0u8; MAX_PAYLOAD]).is_ok());
    assert_eq!(
        encode(1, 0, &vec![0u8; MAX_PAYLOAD + 1]),
        Err(FrameError::TooLarge(MAX_PAYLOAD + 1))
    );
    // Many random pushes of a held-back partial frame: the reader refuses exactly past MAX_BUFFERED.
    let mut rng = Rng::new(0xF2A3_0004);
    for _ in 0..200 {
        let mut r = FrameReader::new();
        // A header that promises a full payload, so nothing is ever returned.
        let mut hdr = ((5 + MAX_PAYLOAD) as u32).to_le_bytes().to_vec();
        hdr.extend_from_slice(&[7, 0, 0, 0, 0]);
        r.push(&hdr).unwrap();
        assert_eq!(r.next_frame(), Ok(None));
        let mut held = hdr.len();
        loop {
            let step = 1 + rng.len(MAX_PAYLOAD / 2);
            let res = r.push(&vec![0u8; step]);
            if held + step > MAX_BUFFERED {
                assert_eq!(res, Err(FrameError::BufferFull(held + step)));
                assert_eq!(r.pending(), 0);
                assert_eq!(r.next_frame(), Err(FrameError::BufferFull(held + step)));
                break;
            }
            assert!(res.is_ok());
            held += step;
            assert_eq!(r.pending(), held);
            if held == MAX_BUFFERED {
                // exactly the cap is accepted; one more byte is not
                assert_eq!(r.push(&[0]), Err(FrameError::BufferFull(MAX_BUFFERED + 1)));
                break;
            }
        }
    }
}
