//! The P2 frame codec: round trips, the cap, the length and channel rules, truncation and chunking.

use hypervkit_protocol::frame::{
    Channel, Frame, FrameError, FrameReader, HEADER_LEN, MAX_BUFFERED, MAX_PAYLOAD, encode,
};

fn drain(reader: &mut FrameReader, bytes: &[u8]) -> Vec<Result<Frame, FrameError>> {
    let mut out = Vec::new();
    if let Err(e) = reader.push(bytes) {
        out.push(Err(e));
        return out;
    }
    loop {
        match reader.next_frame() {
            Ok(Some(f)) => out.push(Ok(f)),
            Ok(None) => return out,
            Err(e) => {
                out.push(Err(e));
                return out;
            }
        }
    }
}

#[test]
fn every_channel_round_trips_with_its_payload() {
    for channel in Channel::ALL {
        for payload in [
            &b""[..],
            b"x",
            b"{\"op\":\"stats\"}",
            &[0u8, 255, 10, 13][..],
        ] {
            let bytes = encode(channel, payload).unwrap();
            assert_eq!(bytes.len(), HEADER_LEN + payload.len());
            let frames = drain(&mut FrameReader::new(), &bytes);
            assert_eq!(
                frames,
                vec![Ok(Frame {
                    channel,
                    payload: payload.to_vec()
                })]
            );
        }
    }
}

#[test]
fn the_layout_is_length_then_channel_then_payload() {
    // length counts the channel byte and the payload, little-endian.
    assert_eq!(
        encode(Channel::ConsoleOut, b"ab").unwrap(),
        vec![3, 0, 0, 0, 1, b'a', b'b']
    );
    assert_eq!(encode(Channel::Guest, b"").unwrap(), vec![1, 0, 0, 0, 5]);
    assert_eq!(Channel::from_u8(6), None);
    for (i, c) in Channel::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(c.number()), i);
        assert_eq!(Channel::from_u8(c.number()), Some(c));
    }
}

#[test]
fn a_payload_at_the_cap_passes_and_one_over_is_refused() {
    let at = vec![7u8; MAX_PAYLOAD];
    let bytes = encode(Channel::Control, &at).unwrap();
    let frames = drain(&mut FrameReader::new(), &bytes);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].as_ref().unwrap().payload.len(), MAX_PAYLOAD);

    assert_eq!(
        encode(Channel::Control, &vec![0u8; MAX_PAYLOAD + 1]),
        Err(FrameError::TooLarge(MAX_PAYLOAD + 1))
    );
}

#[test]
fn a_length_that_is_zero_or_over_the_cap_is_refused_before_the_payload_arrives() {
    let mut r = FrameReader::new();
    assert_eq!(
        drain(&mut r, &[0, 0, 0, 0]),
        vec![Err(FrameError::BadLength(0))]
    );
    // Sticky: later bytes and later reads give the same error.
    assert_eq!(r.push(b"more"), Err(FrameError::BadLength(0)));
    assert_eq!(r.next_frame(), Err(FrameError::BadLength(0)));
    assert_eq!(r.finish(), Err(FrameError::BadLength(0)));

    let too_big = u32::try_from(MAX_PAYLOAD + 2).unwrap();
    let mut r = FrameReader::new();
    assert_eq!(
        drain(&mut r, &too_big.to_le_bytes()),
        vec![Err(FrameError::BadLength(too_big))]
    );
    // The largest legal length is accepted, and waits for its payload.
    let ok = u32::try_from(MAX_PAYLOAD + 1).unwrap();
    let mut r = FrameReader::new();
    let mut head = ok.to_le_bytes().to_vec();
    head.push(0);
    assert_eq!(drain(&mut r, &head), vec![]);
    assert_eq!(r.pending(), 5);
    let huge = u32::MAX;
    assert_eq!(
        drain(&mut FrameReader::new(), &huge.to_le_bytes()),
        vec![Err(FrameError::BadLength(huge))]
    );
}

#[test]
fn an_unknown_channel_is_refused_as_soon_as_its_byte_arrives() {
    for n in 6..=255u8 {
        let mut r = FrameReader::new();
        assert_eq!(
            drain(&mut r, &[2, 0, 0, 0, n]),
            vec![Err(FrameError::UnknownChannel(n))],
            "channel {n}"
        );
        assert_eq!(r.next_frame(), Err(FrameError::UnknownChannel(n)));
    }
}

#[test]
fn every_proper_prefix_of_a_frame_waits_and_then_ends_truncated() {
    let bytes = encode(Channel::Control, b"{\"id\":1}").unwrap();
    for end in 0..bytes.len() {
        let mut r = FrameReader::new();
        assert_eq!(drain(&mut r, &bytes[..end]), vec![], "prefix {end}");
        if end == 0 {
            assert_eq!(r.finish(), Ok(()));
        } else {
            assert_eq!(r.finish(), Err(FrameError::Truncated), "prefix {end}");
            // The held bytes were dropped.
            assert_eq!(r.finish(), Ok(()));
        }
    }
    let mut r = FrameReader::new();
    assert_eq!(drain(&mut r, &bytes).len(), 1);
    assert_eq!(r.finish(), Ok(()));
}

#[test]
fn every_split_of_a_stream_gives_the_same_frames() {
    let mut stream = Vec::new();
    stream.extend(encode(Channel::Control, b"one").unwrap());
    stream.extend(encode(Channel::ConsoleOut, b"").unwrap());
    stream.extend(encode(Channel::Guest, b"three").unwrap());
    let whole = drain(&mut FrameReader::new(), &stream);
    assert_eq!(whole.len(), 3);
    for at in 0..=stream.len() {
        let mut r = FrameReader::new();
        let mut frames = drain(&mut r, &stream[..at]);
        frames.extend(drain(&mut r, &stream[at..]));
        assert_eq!(frames, whole, "split at {at}");
    }
    let mut r = FrameReader::new();
    let bytewise: Vec<_> = stream.iter().flat_map(|b| drain(&mut r, &[*b])).collect();
    assert_eq!(bytewise, whole);
}

#[test]
fn the_buffer_is_bounded_and_exactly_the_bound_is_accepted() {
    let mut r = FrameReader::new();
    // A header that promises a full frame, then payload up to exactly the bound.
    let mut first = u32::try_from(MAX_PAYLOAD + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    first.push(0);
    r.push(&first).unwrap();
    r.push(&vec![0u8; MAX_BUFFERED - first.len()]).unwrap();
    assert_eq!(r.pending(), MAX_BUFFERED);
    assert_eq!(r.push(&[0]), Err(FrameError::BufferFull(MAX_BUFFERED + 1)));
    assert_eq!(
        r.next_frame(),
        Err(FrameError::BufferFull(MAX_BUFFERED + 1))
    );
    assert_eq!(r.pending(), 0);
}

#[test]
fn many_small_frames_in_one_push_are_all_returned() {
    let mut stream = Vec::new();
    for i in 0..1000u32 {
        stream.extend(encode(Channel::ConsoleIn, &i.to_le_bytes()).unwrap());
    }
    let mut r = FrameReader::new();
    let mut seen = 0u32;
    // The buffer holds two maximum frames, so feed in slices that fit.
    for chunk in stream.chunks(4096) {
        for f in drain(&mut r, chunk) {
            let f = f.unwrap();
            assert_eq!(f.payload, seen.to_le_bytes());
            seen += 1;
        }
    }
    assert_eq!(seen, 1000);
}
