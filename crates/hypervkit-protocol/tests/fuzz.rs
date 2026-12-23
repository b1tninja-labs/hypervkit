//! Seeded fuzz in the house style: a fixed-seed generator mutates valid inputs (byte flips, cuts, splices, inserted
//! structure) and feeds the decoders. Nothing may panic, an accepted input must round-trip, and the frame reader must
//! give the same answer however the stream is cut. The seeds are fixed so a failure repeats; the counts are the
//! host's choice.

use hypervkit_protocol::capabilities::capabilities_text;
use hypervkit_protocol::frame::{Channel, Frame, FrameError, FrameReader, encode};
use hypervkit_protocol::json::parse;
use hypervkit_protocol::message::{
    Capability, Ending, Event, Message, OnTimeout, Reply, ReplyBody, Request, StartSpec, State,
    Stats, StopMode, Token,
};
use hypervkit_protocol::ops::OPS;
use hypervkit_protocol::request::{parse_reply, parse_request};

const ROUNDS: usize = 20_000;

/// xorshift64*, seeded.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }
}

const SNIPPETS: &[&[u8]] = &[
    b"\"",
    b"\\",
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"null",
    b"-1",
    b"\\u00",
    b"\\ud800",
    b"\xff",
    b"\n",
    b"{\"a\":1,\"a\":2}",
    b"18446744073709551616",
    b"1.5",
    b"\"id\":1,",
    b"\"op\":\"stats\",",
];

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    for _ in 0..rng.below(4) {
        if v.is_empty() {
            v.push(b'{');
        }
        let at = rng.below(v.len());
        match rng.below(6) {
            0 => v[at] ^= 1 << rng.below(8),
            1 => v[at] = u8::try_from(rng.below(256)).unwrap(),
            2 => v.truncate(at),
            3 => {
                v.remove(at);
            }
            4 => {
                let s = SNIPPETS[rng.below(SNIPPETS.len())];
                v.splice(at..at, s.iter().copied());
            }
            _ => {
                let end = (at + rng.below(32)).min(v.len());
                let copy = v[at..end].to_vec();
                let to = rng.below(v.len());
                v.splice(to..to, copy);
            }
        }
    }
    v
}

fn token() -> Token {
    Token::new("0123456789abcdef0123456789abcdef").unwrap()
}

fn corpus() -> Vec<Vec<u8>> {
    let mut texts: Vec<String> = [
        Message::Request {
            id: 1,
            request: Request::Hello {
                proto: 1,
                token: token(),
            },
        },
        Message::Request {
            id: 2,
            request: Request::Start(StartSpec {
                kernel: "wsl".into(),
                initrd: Some("i".into()),
                cmdline_append: Some("q".into()),
                cpus: 2,
                mem_mib: 256,
            }),
        },
        Message::Request {
            id: 3,
            request: Request::Stop(StopMode::Graceful {
                grace_ms: Some(10),
                then: OnTimeout::Report,
            }),
        },
        Message::Request {
            id: 4,
            request: Request::ConsoleAttach {
                replay: true,
                max_replay_bytes: 9,
            },
        },
        Message::Reply(Reply::ok(
            Some(1),
            ReplyBody::Hello {
                proto: 1,
                caps: vec![Capability::Kvp],
            },
        )),
        Message::Reply(Reply::ok(Some(2), ReplyBody::Stats(Stats::default()))),
        Message::Reply(Reply::error(
            None,
            hypervkit_protocol::ErrorCode::NotFound,
            "gone",
        )),
        Message::Event(Event::State {
            state: State::Running,
            reason: Some("r".into()),
        }),
        Message::Event(Event::Ended {
            ending: Ending::Halt,
            exit_code: 0,
        }),
        Message::Event(Event::Hello {
            proto: vec![1],
            worker: "w".into(),
            build: "b".into(),
            caps: vec![Capability::Shutdown],
            channels: vec![Channel::Control, Channel::Guest],
        }),
    ]
    .iter()
    .map(Message::to_text)
    .collect();
    texts.push(capabilities_text());
    texts.push(
        r#"{"op":"guest_start","session":"s","argv":["ls","-l"],"pty":{"cols":80,"rows":24}}"#
            .into(),
    );
    texts.push(r#"{"op":"vm_power","vm":"v","action":"start","expect_state":"Off","id":7}"#.into());
    for o in OPS {
        texts.push(format!(r#"{{"op":"{}"}}"#, o.op));
    }
    texts.into_iter().map(String::into_bytes).collect()
}

#[test]
fn mutated_texts_never_panic_and_what_is_accepted_round_trips() {
    let corpus = corpus();
    let mut rng = Rng(0x00C0_FFEE_D00D_0001);
    let (mut accepted_msg, mut accepted_req, mut accepted_json) = (0usize, 0usize, 0usize);
    for _ in 0..ROUNDS {
        let base = &corpus[rng.below(corpus.len())];
        let bytes = mutate(&mut rng, base);
        if let Ok(m) = Message::decode(&bytes) {
            accepted_msg += 1;
            assert_eq!(Message::decode(m.to_text().as_bytes()), Ok(m));
        }
        if let Ok(r) = parse_request(&bytes) {
            accepted_req += 1;
            assert_eq!(parse_request(r.to_text().as_bytes()), Ok(r));
        }
        if let Ok(v) = parse(&bytes) {
            accepted_json += 1;
            assert_eq!(parse(v.to_text().as_bytes()), Ok(v));
        }
        let _ = parse_reply(&bytes);
    }
    // The generator must be reaching both outcomes, or the test checks nothing.
    assert!(accepted_msg > 100, "{accepted_msg}");
    assert!(accepted_req > 100, "{accepted_req}");
    assert!(accepted_json > 1000, "{accepted_json}");
    assert!(accepted_msg < ROUNDS && accepted_req < ROUNDS);
}

fn read_all(chunks: &[&[u8]]) -> (Vec<Frame>, Option<FrameError>) {
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    for chunk in chunks {
        if let Err(e) = reader.push(chunk) {
            return (frames, Some(e));
        }
        loop {
            match reader.next_frame() {
                Ok(Some(f)) => frames.push(f),
                Ok(None) => break,
                Err(e) => return (frames, Some(e)),
            }
        }
    }
    (frames, reader.finish().err())
}

#[test]
fn the_frame_reader_gives_one_answer_however_the_stream_is_cut() {
    let mut rng = Rng(0x00C0_FFEE_D00D_0002);
    let mut stream = Vec::new();
    for i in 0..8usize {
        let payload = vec![u8::try_from(i).unwrap(); rng.below(300)];
        stream.extend(encode(Channel::ALL[rng.below(6)], &payload).unwrap());
    }
    let (whole, end) = read_all(&[&stream]);
    assert_eq!((whole.len(), end), (8, None));

    let mut errors = 0usize;
    for _ in 0..ROUNDS {
        let bytes = mutate(&mut rng, &stream);
        let reference = read_all(&[&bytes]);
        // Cut the same bytes at random places.
        let mut cuts: Vec<usize> = (0..rng.below(6))
            .map(|_| rng.below(bytes.len() + 1))
            .collect();
        cuts.sort_unstable();
        let mut pieces: Vec<&[u8]> = Vec::new();
        let mut from = 0;
        for c in cuts {
            pieces.push(&bytes[from..c]);
            from = c;
        }
        pieces.push(&bytes[from..]);
        let cut = read_all(&pieces);
        // Frames before the first error are the same; the error is the same kind.
        assert_eq!(cut.0, reference.0);
        assert_eq!(cut.1, reference.1);
        errors += usize::from(reference.1.is_some());
    }
    assert!(errors > 1000 && errors < ROUNDS, "{errors}");
}

#[test]
fn random_bytes_into_the_frame_reader_end_in_a_frame_a_wait_or_a_sticky_error() {
    let mut rng = Rng(0x00C0_FFEE_D00D_0003);
    for _ in 0..2000 {
        let len = rng.below(600);
        let bytes: Vec<u8> = (0..len)
            .map(|_| u8::try_from(rng.below(256)).unwrap())
            .collect();
        let mut reader = FrameReader::new();
        let first = reader.push(&bytes).and_then(|()| reader.next_frame());
        if let Err(e) = first {
            assert_eq!(reader.next_frame(), Err(e));
            assert_eq!(reader.push(b"x"), Err(e));
            assert_eq!(reader.pending(), 0);
        }
    }
}
