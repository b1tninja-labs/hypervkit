//! Hostile bytes against the line reader, the codec and the request reader.

use hypervkit_protocol::ndjson::frame::{FrameError, LineReader};
use hypervkit_protocol::ndjson::json::{JsonError, Value, parse};
use hypervkit_protocol::ndjson::limits::{MAX_DEPTH, MAX_ECHO, MAX_LINE, MAX_VALUES};
use hypervkit_protocol::ndjson::message::{ErrorCode, OnTimeout, StartSpec, StopMode};
use hypervkit_protocol::ndjson::{Grant, Op, Request};

fn drain(reader: &mut LineReader, mut bytes: &[u8]) -> Vec<Result<Vec<u8>, FrameError>> {
    let mut lines = Vec::new();
    while !bytes.is_empty() {
        lines.extend(reader.next_line(&mut bytes));
    }
    lines
}

#[test]
fn every_split_of_a_stream_gives_the_same_lines() {
    let stream = b"{\"a\":1}\n\n\"\xc3\xa9\"\n";
    let whole = drain(&mut LineReader::new(), stream);
    assert_eq!(whole.len(), 3);
    for at in 0..=stream.len() {
        let mut r = LineReader::new();
        let mut lines = drain(&mut r, &stream[..at]);
        lines.extend(drain(&mut r, &stream[at..]));
        assert_eq!(lines, whole, "split at {at}");
        assert_eq!(r.finish(), Ok(()));
    }
    let mut r = LineReader::new();
    let bytes: Vec<_> = stream.iter().flat_map(|b| drain(&mut r, &[*b])).collect();
    assert_eq!(bytes, whole);
}

#[test]
fn a_line_at_the_bound_passes_and_a_longer_one_is_reported_once_then_skipped() {
    let mut r = LineReader::new();
    let mut at_bound = vec![b'a'; MAX_LINE];
    at_bound.push(b'\n');
    let lines = drain(&mut r, &at_bound);
    assert_eq!(lines[0].as_ref().map(Vec::len), Ok(MAX_LINE));

    let mut over = vec![b'a'; MAX_LINE + 1];
    over.extend_from_slice(b"\nok\n");
    assert_eq!(
        drain(&mut r, &over),
        vec![Err(FrameError::TooLong), Ok(b"ok".to_vec())]
    );

    // Arriving in pieces, with no newline for a long time.
    let chunk = vec![b'a'; MAX_LINE / 3 + 1];
    let mut seen = Vec::new();
    for _ in 0..30 {
        seen.extend(drain(&mut r, &chunk));
    }
    assert_eq!(seen, vec![Err(FrameError::TooLong)]);
    assert_eq!(drain(&mut r, b"tail\nnext\n"), vec![Ok(b"next".to_vec())]);
}

#[test]
fn a_stream_that_ends_inside_a_line_is_truncated() {
    let mut r = LineReader::new();
    assert_eq!(drain(&mut r, b"{\"id\":1"), Vec::new());
    assert_eq!(r.finish(), Err(FrameError::Truncated));
    assert_eq!(r.finish(), Ok(()));
}

#[test]
fn every_proper_prefix_of_a_value_is_refused() {
    let text = r#"{"a":[true,false,null,-12,"x\u00e9\ud83d\ude00"],"b":{}}"#;
    assert!(parse(text.as_bytes()).is_ok());
    for end in 0..text.len() {
        assert!(parse(&text.as_bytes()[..end]).is_err(), "prefix {end}");
    }
}

#[test]
fn nesting_and_value_counts_are_bounded() {
    let nest = |n: usize| "[".repeat(n) + &"]".repeat(n);
    assert!(parse(nest(MAX_DEPTH).as_bytes()).is_ok());
    assert_eq!(
        parse(nest(MAX_DEPTH + 1).as_bytes()),
        Err(JsonError::TooDeep)
    );
    assert_eq!(
        parse("[".repeat(MAX_LINE).as_bytes()),
        Err(JsonError::TooDeep)
    );
    assert_eq!(
        parse("{\"a\":".repeat(10_000).as_bytes()),
        Err(JsonError::TooDeep)
    );
    let list = |n: usize| format!("[{}0]", "0,".repeat(n - 1));
    assert!(parse(list(MAX_VALUES - 1).as_bytes()).is_ok());
    assert_eq!(
        parse(list(MAX_VALUES).as_bytes()),
        Err(JsonError::TooManyValues)
    );
    assert_eq!(parse(&vec![b' '; MAX_LINE + 1]), Err(JsonError::TooLong));
}

#[test]
fn malformed_texts_are_refused_by_name() {
    for (text, error) in [
        (&b"\xff"[..], JsonError::NotUtf8),
        (b"1.5", JsonError::Number),
        (b"1e9", JsonError::Number),
        (b"18446744073709551616", JsonError::Number),
        (b"-9223372036854775809", JsonError::Number),
        (
            b"999999999999999999999999999999999999999999",
            JsonError::Number,
        ),
        (b"01", JsonError::Syntax),
        (b"-", JsonError::Truncated),
        (b"-x", JsonError::Syntax),
        (b"[1,]", JsonError::Syntax),
        (b"{a:1}", JsonError::Syntax),
        (b"{\"a\":1,}", JsonError::Syntax),
        (b"{\"a\":1,\"a\":2}", JsonError::DuplicateKey),
        (b"\"\x01\"", JsonError::Syntax),
        (br#""\x""#, JsonError::Syntax),
        (br#""\u12g4""#, JsonError::Syntax),
        (br#""\udc00""#, JsonError::Syntax),
        (br#""\ud800a""#, JsonError::Syntax),
        (br#""\ud800\u0041""#, JsonError::Syntax),
        (b"{} {}", JsonError::Trailing),
        (b"nul!", JsonError::Syntax),
    ] {
        assert_eq!(parse(text), Err(error), "{}", text.escape_ascii());
    }
}

#[test]
fn what_is_written_is_one_line_and_reads_back() {
    let all: String = (0..=0xA0u32).filter_map(char::from_u32).collect();
    let value = Value::object(vec![
        ("text", Value::Str(all + "\u{2028}\u{1F600}")),
        ("low", Value::Int(i64::MIN.into())),
        ("high", Value::uint(u64::MAX)),
    ]);
    let text = value.to_text();
    assert!(!text.chars().any(char::is_control));
    assert_eq!(parse(text.as_bytes()), Ok(value));
}

#[test]
fn mangled_bytes_never_panic_the_readers() {
    let seed = br#"{"id":1,"op":"start","vm":{"kernel":"k\u00e9","cpus":2,"mem_mib":256}}"#;
    // A fixed xorshift sequence, so a failure repeats.
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |bound: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x % bound as u64).unwrap()
    };
    for _ in 0..20_000 {
        let mut bytes = seed.to_vec();
        for _ in 0..=next(4) {
            let at = next(bytes.len());
            match next(3) {
                0 => bytes[at] = u8::try_from(next(256)).unwrap(),
                1 => bytes.insert(at, b"{}[]\",:\\\n0-u"[next(12)]),
                _ => {
                    bytes.remove(at);
                }
            }
        }
        let _ = Request::parse(&bytes);
        let cut = next(bytes.len() + 1);
        let mut r = LineReader::new();
        drain(&mut r, &bytes[..cut]);
        drain(&mut r, &bytes[cut..]);
    }
}

fn ops() -> Vec<Op> {
    vec![
        Op::Hello {
            proto: 1,
            token: "t\n\"".into(),
        },
        Op::Start(StartSpec {
            kernel: "wsl".into(),
            initrd: Some("builtin-kvp-daemon".into()),
            cmdline_append: Some("a b".into()),
            cpus: 2,
            mem_mib: 256,
        }),
        Op::Start(StartSpec::default()),
        Op::Status,
        Op::Stop(StopMode::Force),
        Op::Stop(StopMode::Graceful {
            grace_ms: Some(5),
            then: OnTimeout::Report,
        }),
        Op::Stop(StopMode::Graceful {
            grace_ms: None,
            then: OnTimeout::PowerOff,
        }),
        Op::Stats,
        Op::ConsoleAttach {
            replay: true,
            max_replay_bytes: Some(10),
        },
        Op::ConsoleDetach { viewer: 3 },
        Op::Reserved("pause"),
    ]
}

#[test]
fn every_request_reads_back_and_refuses_an_extra_member() {
    for (id, op) in ops().into_iter().enumerate() {
        let reserved = matches!(op, Op::Reserved(_));
        let request = Request { id: id as u64, op };
        let line = request.to_line();
        assert_eq!(Request::parse(line.as_bytes()), Ok(request), "{line}");
        if !reserved {
            let extra = format!("{},\"surprise\":1}}", &line[..line.len() - 1]);
            let e = Request::parse(extra.as_bytes()).unwrap_err();
            assert_eq!(e.message, "unknown member surprise", "{extra}");
        }
    }
}

#[test]
fn bad_requests_are_refused_and_keep_their_id_when_it_was_read() {
    for (line, id) in [
        (r"[]", None),
        (r#"{"op":"status"}"#, None),
        (r#"{"id":-1,"op":"status"}"#, None),
        (r#"{"id":"1","op":"status"}"#, None),
        (r#"{"id":7}"#, Some(7)),
        (r#"{"id":7,"op":"reboot"}"#, Some(7)),
        (r#"{"id":7,"op":"start"}"#, Some(7)),
        (
            r#"{"id":7,"op":"start","vm":{"kernel":"k","cpus":4294967296,"mem_mib":1}}"#,
            Some(7),
        ),
        (
            r#"{"id":7,"op":"start","vm":{"kernel":"k","cpus":1,"mem_mib":1,"profile":"linux"}}"#,
            Some(7),
        ),
        (
            r#"{"id":7,"op":"stop","mode":"force","grace_ms":1}"#,
            Some(7),
        ),
        (r#"{"id":7,"op":"stop","mode":"now"}"#, Some(7)),
        (r#"{"id":7,"op":"console_attach","replay":1}"#, Some(7)),
    ] {
        let e = Request::parse(line.as_bytes()).unwrap_err();
        assert_eq!((e.id, e.code), (id, ErrorCode::InvalidArgument), "{line}");
    }
    let long = format!(r#"{{"id":7,"op":"{}"}}"#, "z".repeat(60_000));
    let e = Request::parse(long.as_bytes()).unwrap_err();
    assert_eq!(e.message.len(), "unknown op ".len() + MAX_ECHO);
}

#[test]
fn starting_and_forcing_need_their_own_grants() {
    for op in ops() {
        let want: &[Grant] = match &op {
            Op::Hello { .. } | Op::Reserved(_) => &[],
            Op::Start(_) => &[Grant::StartVm],
            Op::Stop(StopMode::Force) => &[Grant::Destructive],
            Op::Stop(StopMode::Graceful {
                then: OnTimeout::Report,
                ..
            }) => &[Grant::Operate],
            Op::Stop(_) => &[Grant::Operate, Grant::Destructive],
            _ => &[Grant::Read],
        };
        assert_eq!(op.grants(), want, "{op:?}");
    }
}
