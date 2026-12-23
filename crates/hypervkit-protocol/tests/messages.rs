//! P2 messages: a round trip of every message, the rules a text must meet, the handshake.

use hypervkit_protocol::error::{ErrorCode, ProtoError};
use hypervkit_protocol::frame::{Channel, Frame, FrameError, FrameReader, encode};
use hypervkit_protocol::handshake::{WorkerHandshake, choose_version, hello_event};
use hypervkit_protocol::json::JsonError;
use hypervkit_protocol::message::{
    Capability, Ending, Event, Message, OnTimeout, P2_VERSIONS, Reply, ReplyBody, Request,
    StartSpec, State, Stats, StopMode, Token,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn token() -> Token {
    Token::new(TOKEN).unwrap()
}

fn req(id: u64, request: Request) -> Message {
    Message::Request { id, request }
}

/// One tag per variant, with no wildcard: adding a variant stops this compiling until `ALL_TAGS` and `samples` follow.
fn tag(m: &Message) -> &'static str {
    match m {
        Message::Request { request, .. } => match request {
            Request::Hello { .. } => "req.hello",
            Request::Start(_) => "req.start",
            Request::Stop(StopMode::Graceful { .. }) => "req.stop.graceful",
            Request::Stop(StopMode::Force) => "req.stop.force",
            Request::Pause => "req.pause",
            Request::Resume => "req.resume",
            Request::Stats => "req.stats",
            Request::ConsoleAttach { .. } => "req.console_attach",
            Request::ConsoleDetach => "req.console_detach",
            Request::KvpGet { .. } => "req.kvp_get",
            Request::KvpEnumerate { .. } => "req.kvp_enumerate",
            Request::ProbeReport => "req.probe_report",
            Request::BalloonTarget { .. } => "req.balloon_target",
        },
        Message::Reply(Reply { outcome, .. }) => match outcome {
            Ok(ReplyBody::Ack) => "reply.ack",
            Ok(ReplyBody::Hello { .. }) => "reply.hello",
            Ok(ReplyBody::State(_)) => "reply.state",
            Ok(ReplyBody::Stats(_)) => "reply.stats",
            Ok(ReplyBody::ConsoleAttached { .. }) => "reply.console_attached",
            Ok(ReplyBody::Kvp { .. }) => "reply.kvp",
            Ok(ReplyBody::Report { .. }) => "reply.report",
            Err(_) => "reply.error",
        },
        Message::Event(e) => match e {
            Event::Hello { .. } => "event.hello",
            Event::State { .. } => "event.state",
            Event::Stats(_) => "event.stats",
            Event::Ended { .. } => "event.ended",
        },
    }
}

const ALL_TAGS: &[&str] = &[
    "req.hello",
    "req.start",
    "req.stop.graceful",
    "req.stop.force",
    "req.pause",
    "req.resume",
    "req.stats",
    "req.console_attach",
    "req.console_detach",
    "req.kvp_get",
    "req.kvp_enumerate",
    "req.probe_report",
    "req.balloon_target",
    "reply.ack",
    "reply.hello",
    "reply.state",
    "reply.stats",
    "reply.console_attached",
    "reply.kvp",
    "reply.report",
    "reply.error",
    "event.hello",
    "event.state",
    "event.stats",
    "event.ended",
];

fn stats() -> Stats {
    Stats {
        exits: 1,
        serial_dropped: 2,
        vmbus_log_dropped: 3,
        post_refusals: 4,
        outbox_dropped: 5,
        console_dropped: u64::MAX,
    }
}

#[allow(clippy::too_many_lines)]
fn samples() -> Vec<Message> {
    let start = StartSpec {
        kernel: "wsl".into(),
        initrd: Some("builtin-kvp-daemon".into()),
        cmdline_append: Some("quiet \"x\" \\ é".into()),
        cpus: 2,
        mem_mib: 256,
    };
    vec![
        req(
            1,
            Request::Hello {
                proto: 1,
                token: token(),
            },
        ),
        req(2, Request::Start(start)),
        req(
            3,
            Request::Stop(StopMode::Graceful {
                grace_ms: Some(30_000),
                then: OnTimeout::Report,
            }),
        ),
        req(
            3,
            Request::Stop(StopMode::Graceful {
                grace_ms: None,
                then: OnTimeout::PowerOff,
            }),
        ),
        req(4, Request::Stop(StopMode::Force)),
        req(5, Request::Pause),
        req(6, Request::Resume),
        req(7, Request::Stats),
        req(
            8,
            Request::ConsoleAttach {
                replay: true,
                max_replay_bytes: 1 << 20,
            },
        ),
        req(9, Request::ConsoleDetach),
        req(
            10,
            Request::KvpGet {
                pool: 0,
                key: "HostName".into(),
            },
        ),
        req(
            11,
            Request::KvpEnumerate {
                pool: 3,
                index: u32::MAX,
            },
        ),
        req(12, Request::ProbeReport),
        req(u64::MAX, Request::BalloonTarget { pages: 4096 }),
        Message::Reply(Reply::ok(Some(1), ReplyBody::Ack)),
        Message::Reply(Reply::ok(
            Some(1),
            ReplyBody::Hello {
                proto: 1,
                caps: vec![Capability::Shutdown, Capability::Console],
            },
        )),
        Message::Reply(Reply::ok(Some(2), ReplyBody::State(State::Starting))),
        Message::Reply(Reply::ok(Some(7), ReplyBody::Stats(stats()))),
        Message::Reply(Reply::ok(
            Some(8),
            ReplyBody::ConsoleAttached {
                replayed: 10,
                dropped_before: 0,
            },
        )),
        Message::Reply(Reply::ok(
            Some(10),
            ReplyBody::Kvp {
                value: "v\nline".into(),
            },
        )),
        Message::Reply(Reply::ok(
            Some(12),
            ReplyBody::Report {
                text: "a\tb".into(),
            },
        )),
        Message::Reply(Reply::error(
            Some(13),
            ErrorCode::InvalidState,
            "not running",
        )),
        Message::Reply(Reply::error(
            None,
            ErrorCode::InvalidArgument,
            "unreadable line",
        )),
        hello_event(
            "dev",
            &[Capability::Shutdown, Capability::Console, Capability::Kvp],
            &[Channel::Control, Channel::ConsoleOut, Channel::ConsoleIn],
        ),
        Message::Event(Event::State {
            state: State::Stopping,
            reason: Some("shutdown_requested".into()),
        }),
        Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        Message::Event(Event::Stats(stats())),
        Message::Event(Event::Ended {
            ending: Ending::GuestPoweredOff,
            exit_code: 0,
        }),
    ]
}

#[test]
fn every_variant_has_a_sample_and_every_sample_round_trips() {
    let samples = samples();
    let mut tags: Vec<_> = samples.iter().map(tag).collect();
    tags.sort_unstable();
    tags.dedup();
    let mut all: Vec<_> = ALL_TAGS.to_vec();
    all.sort_unstable();
    assert_eq!(tags, all, "a variant has no sample, or a tag is not listed");

    for m in &samples {
        let text = m.to_text();
        assert!(!text.contains('\n'), "{text}");
        assert_eq!(&Message::decode(text.as_bytes()).unwrap(), m, "{text}");
        // And through a frame, however the pipe cuts it.
        let frame = m.to_frame().unwrap();
        let mut reader = FrameReader::new();
        reader.push(&frame).unwrap();
        let got = reader.next_frame().unwrap().unwrap();
        assert_eq!(got.channel, Channel::Control);
        assert_eq!(&Message::from_frame(&got).unwrap(), m);
    }
}

#[test]
fn every_enum_name_round_trips() {
    for c in Capability::ALL {
        assert_eq!(Capability::from_name(c.name()), Some(*c));
    }
    for s in State::ALL {
        assert_eq!(State::from_name(s.name()), Some(*s));
    }
    for e in Ending::ALL {
        assert_eq!(Ending::from_name(e.name()), Some(*e));
    }
    for c in ErrorCode::ALL {
        assert_eq!(ErrorCode::from_name(c.name()), Some(c));
        assert_eq!(ErrorCode::from_number(u64::from(c.number())), Some(c));
    }
    assert_eq!(ErrorCode::from_number(99), None);
    assert_eq!(State::from_name("Running"), None);
}

#[test]
fn error_numbers_are_hyperwards() {
    let numbers: Vec<_> = ErrorCode::ALL.iter().map(|c| c.number()).collect();
    assert_eq!(numbers, (0..=11).collect::<Vec<u8>>());
    assert_eq!(ErrorCode::InvalidState.number(), 9);
    assert_eq!(ErrorCode::ApprovalRequired.number(), 11);
}

fn dec(text: &str) -> Result<Message, ProtoError> {
    Message::decode(text.as_bytes())
}

#[test]
fn an_unknown_member_is_refused_in_every_kind_of_message_and_at_every_level() {
    for text in [
        r#"{"id":1,"op":"stats","extra":1}"#,
        r#"{"id":1,"op":"stop","mode":"force","grace_ms":5}"#,
        r#"{"id":1,"ok":true,"kind":"ack","extra":null}"#,
        r#"{"id":1,"ok":false,"error":{"code":"NOT_FOUND","message":"m","extra":1}}"#,
        r#"{"event":"state","state":"idle","extra":1}"#,
        r#"{"event":"stats","stats":{"exits":0,"serial_dropped":0,"vmbus_log_dropped":0,"post_refusals":0,"outbox_dropped":0,"console_dropped":0,"x":0}}"#,
    ] {
        assert!(
            matches!(dec(text), Err(ProtoError::UnknownMember(_))),
            "{text}"
        );
    }
    // The name is cut before it is repeated.
    let long = format!(r#"{{"id":1,"op":"stats","{}":1}}"#, "k".repeat(60));
    let Err(ProtoError::UnknownMember(name)) = dec(&long) else {
        panic!("not refused")
    };
    assert_eq!(name.len(), 60);
    let long_op = format!(r#"{{"id":1,"op":"{}"}}"#, "o".repeat(600));
    let Err(ProtoError::UnknownOp(name)) = dec(&long_op) else {
        panic!("not refused")
    };
    assert_eq!(name.chars().count(), hypervkit_protocol::limits::MAX_ECHO);
}

#[test]
fn a_duplicate_member_is_refused() {
    assert_eq!(
        dec(r#"{"id":1,"op":"stats","id":2}"#),
        Err(ProtoError::Json(JsonError::DuplicateKey))
    );
    assert_eq!(
        dec(r#"{"id":1,"op":"stop","mode":"force","mode":"graceful"}"#),
        Err(ProtoError::Json(JsonError::DuplicateKey))
    );
}

#[test]
fn missing_and_mistyped_members_and_values_out_of_range_are_refused() {
    assert_eq!(dec(r#"{"op":"stats"}"#), Err(ProtoError::Missing("id")));
    assert_eq!(
        dec(r#"{"id":1,"op":"kvp_get","pool":0}"#),
        Err(ProtoError::Missing("key"))
    );
    assert!(matches!(
        dec(r#"{"id":"1","op":"stats"}"#),
        Err(ProtoError::WrongType(_))
    ));
    assert!(matches!(
        dec(r#"{"id":-1,"op":"stats"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"op":"balloon_target","pages":4294967296}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"op":"stop","mode":"graceful","grace_ms":30001}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"op":"stop","mode":"halt"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"op":"stop","mode":"graceful","then":"later"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"event":"state","state":"Running"}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"ok":false,"error":{"code":"OK","message":""}}"#),
        Err(ProtoError::OutOfRange(_))
    ));
    let long = "m".repeat(hypervkit_protocol::limits::MAX_MESSAGE + 1);
    assert!(matches!(
        dec(&format!(
            r#"{{"id":1,"ok":false,"error":{{"code":"TIMEOUT","message":"{long}"}}}}"#
        )),
        Err(ProtoError::OutOfRange(_))
    ));
    assert!(matches!(
        dec(r#"{"id":1,"op":"start","kernel":"k","cpus":2,"mem_mib":"256"}"#),
        Err(ProtoError::WrongType(_))
    ));
    assert!(matches!(dec("[1]"), Err(ProtoError::NotObject)));
    assert!(matches!(
        dec(r#"{"id":1,"op":"nope"}"#),
        Err(ProtoError::UnknownOp(_))
    ));
}

#[test]
fn exactly_one_of_op_ok_and_event_must_be_present() {
    for text in [
        r#"{"id":1}"#,
        r#"{"id":1,"op":"stats","ok":true}"#,
        r#"{"op":"stats","event":"hello","id":1}"#,
        r#"{"ok":true,"event":"state"}"#,
        r"{}",
    ] {
        assert_eq!(dec(text), Err(ProtoError::UnknownKind), "{text}");
    }
}

#[test]
fn the_reply_to_an_unreadable_line_carries_a_null_id() {
    let m = Message::Reply(Reply::error(None, ErrorCode::InvalidArgument, "x"));
    assert!(m.to_text().starts_with(r#"{"id":null,"ok":false"#));
    assert_eq!(dec(&m.to_text()), Ok(m));
}

#[test]
fn an_error_text_is_cut_on_a_character_boundary() {
    let text = format!("a{}", "é".repeat(hypervkit_protocol::limits::MAX_MESSAGE));
    let Message::Reply(Reply {
        outcome: Err((_, cut)),
        ..
    }) = Message::Reply(Reply::error(Some(1), ErrorCode::Timeout, &text))
    else {
        panic!()
    };
    assert_eq!(cut.len(), hypervkit_protocol::limits::MAX_MESSAGE - 1);
    assert!(text.starts_with(&cut));
}

#[test]
fn a_frame_on_another_channel_is_not_a_message() {
    let frame = Frame {
        channel: Channel::ConsoleOut,
        payload: samples()[0].to_text().into_bytes(),
    };
    assert_eq!(Message::from_frame(&frame), Err(ProtoError::WrongChannel));
}

#[test]
fn a_message_too_big_for_a_frame_cannot_be_framed() {
    let m = Message::Reply(Reply::ok(
        Some(1),
        ReplyBody::Report {
            text: "x".repeat(2000),
        },
    ));
    assert!(m.to_frame().is_ok());
    assert_eq!(
        encode(
            Channel::Control,
            &vec![b' '; hypervkit_protocol::frame::MAX_PAYLOAD + 1]
        ),
        Err(FrameError::TooLarge(
            hypervkit_protocol::frame::MAX_PAYLOAD + 1
        ))
    );
}

#[test]
fn the_token_is_never_printed() {
    let hello = req(
        1,
        Request::Hello {
            proto: 1,
            token: token(),
        },
    );
    assert!(!format!("{hello:?}").contains(TOKEN));
    assert!(!format!("{:?}", token()).contains(TOKEN));
    let hs = WorkerHandshake::new(token(), P2_VERSIONS, vec![]);
    assert!(!format!("{hs:?}").contains(TOKEN));
    // No reply and no event has a member that could hold it.
    for m in samples()
        .iter()
        .filter(|m| !matches!(m, Message::Request { .. }))
    {
        assert!(!m.to_text().contains(TOKEN));
    }
}

#[test]
fn a_token_must_be_printable_ascii_of_16_to_128_bytes() {
    assert!(Token::new(&"a".repeat(16)).is_ok());
    assert!(Token::new(&"a".repeat(128)).is_ok());
    for bad in [
        String::new(),
        "a".repeat(15),
        "a".repeat(129),
        format!("{} ", "a".repeat(20)),
        "é".repeat(16),
        format!("{}\n", "a".repeat(20)),
    ] {
        assert_eq!(Token::new(&bad), Err(ProtoError::BadToken), "{bad:?}");
    }
    let a = token();
    assert!(a.matches(&token()));
    assert!(!a.matches(&Token::new("0123456789abcdef0123456789abcdeg").unwrap()));
    assert!(!a.matches(&Token::new("0123456789abcdef0123456789abcde").unwrap()));
    assert!(!a.matches(&Token::new("0123456789abcdef0123456789abcdef0").unwrap()));
}

fn handshake() -> WorkerHandshake {
    WorkerHandshake::new(token(), P2_VERSIONS, vec![Capability::Shutdown])
}

#[test]
fn the_handshake_accepts_the_right_token_and_version_and_replies_with_the_capabilities() {
    let mut hs = handshake();
    assert_eq!(hs.version(), None);
    let reply = hs
        .accept(&req(
            7,
            Request::Hello {
                proto: 1,
                token: token(),
            },
        ))
        .unwrap();
    assert_eq!(
        reply,
        Message::Reply(Reply::ok(
            Some(7),
            ReplyBody::Hello {
                proto: 1,
                caps: vec![Capability::Shutdown]
            }
        ))
    );
    assert_eq!(hs.version(), Some(1));
    assert!(!hs.failed());
    // A second hello is out of order, and the handshake is then failed.
    assert_eq!(
        hs.accept(&req(
            8,
            Request::Hello {
                proto: 1,
                token: token()
            }
        )),
        Err(ProtoError::OutOfOrder)
    );
    assert!(hs.failed());
    assert_eq!(hs.version(), None);
}

#[test]
fn the_handshake_refuses_a_wrong_version() {
    for proto in [0, 2, u64::MAX] {
        let mut hs = handshake();
        assert_eq!(
            hs.accept(&req(
                1,
                Request::Hello {
                    proto,
                    token: token()
                }
            )),
            Err(ProtoError::WrongVersion(proto))
        );
        assert!(hs.failed());
    }
}

#[test]
fn the_handshake_refuses_a_bad_token_before_it_looks_at_the_version() {
    let wrong = Token::new("ffffffffffffffffffffffffffffffff").unwrap();
    let mut hs = handshake();
    assert_eq!(
        hs.accept(&req(
            1,
            Request::Hello {
                proto: 1,
                token: wrong.clone()
            }
        )),
        Err(ProtoError::BadToken)
    );
    assert!(hs.failed());
    let mut hs = handshake();
    assert_eq!(
        hs.accept(&req(
            1,
            Request::Hello {
                proto: 99,
                token: wrong
            }
        )),
        Err(ProtoError::BadToken)
    );
    // A malformed token never reaches the handshake: it is refused when the message is read.
    assert_eq!(
        dec(r#"{"id":1,"op":"hello","proto":1,"token":"short"}"#),
        Err(ProtoError::BadToken)
    );
    assert_eq!(ProtoError::BadToken.code(), ErrorCode::PolicyDenied);
}

#[test]
fn the_first_message_must_be_a_hello_request() {
    for first in [
        req(1, Request::Stats),
        req(1, Request::Start(StartSpec::default())),
        Message::Reply(Reply::ok(Some(1), ReplyBody::Ack)),
        Message::Event(Event::State {
            state: State::Idle,
            reason: None,
        }),
    ] {
        let mut hs = handshake();
        assert_eq!(hs.accept(&first), Err(ProtoError::OutOfOrder));
        assert!(hs.failed());
        // And it does not recover when the right message follows.
        assert_eq!(
            hs.accept(&req(
                2,
                Request::Hello {
                    proto: 1,
                    token: token()
                }
            )),
            Err(ProtoError::OutOfOrder)
        );
    }
}

#[test]
fn the_supervisor_chooses_the_highest_common_version() {
    let hello = |proto: Vec<u64>| {
        Message::Event(Event::Hello {
            proto,
            worker: "w".into(),
            build: "b".into(),
            caps: vec![],
            channels: vec![Channel::Control],
        })
    };
    assert_eq!(choose_version(&hello(vec![1]), P2_VERSIONS), Ok(1));
    assert_eq!(choose_version(&hello(vec![3, 1, 2]), &[1, 2]), Ok(2));
    assert_eq!(
        choose_version(&hello(vec![2, 3]), P2_VERSIONS),
        Err(ProtoError::WrongVersion(3))
    );
    assert_eq!(
        choose_version(&hello(vec![]), P2_VERSIONS),
        Err(ProtoError::WrongVersion(0))
    );
    assert_eq!(
        choose_version(&req(1, Request::Stats), P2_VERSIONS),
        Err(ProtoError::OutOfOrder)
    );
}

#[test]
fn a_hello_event_names_only_channels_that_exist() {
    let ok = r#"{"event":"hello","proto":[1],"worker":"w","build":"b","caps":[],"channels":[0,1,2,3,4,5]}"#;
    assert!(dec(ok).is_ok());
    let bad = ok.replace("5]", "6]");
    assert!(matches!(dec(&bad), Err(ProtoError::OutOfRange(_))));
    let bad_cap = ok.replace(r#""caps":[]"#, r#""caps":["warp"]"#);
    assert!(matches!(dec(&bad_cap), Err(ProtoError::OutOfRange(_))));
}
