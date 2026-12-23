//! A scripted guest agent over `HvSockLink`, in the style of hyperward's `GuestLoopbackTests`
//! (`tests/HyperWard.Core.Tests/GuestLoopbackTests.cs`, read-only): the agent says Hello on connect, then answers
//! each frame the host sends from a script. The agent here only speaks the frame protocol; it is not the real
//! agent, and the client is shaped like `GuestClient` (reads a Hello, sends Start, collects output until Exit), not
//! `GuestClient` itself. Everything runs in one thread, in process: no partition, no socket, no process.

#![allow(clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;

use super::*;
use crate::hvsock::{Event, HV_GUID_PARENT, HvConfig, ServiceId};
use hypervkit_agent_protocol::{
    self as frame, Frame, FrameReader, TYPE_ERROR, TYPE_EXIT, TYPE_HELLO, TYPE_KILL, TYPE_START,
    TYPE_STARTED, TYPE_STDERR, TYPE_STDIN, TYPE_STDOUT,
};

const PORT: u32 = 0x4857;
const HELLO: &[u8] = br#"{"agent":"scripted-agent","version":2,"os":"scripted-os"}"#;

fn service() -> ServiceId {
    ServiceId::parse("91546693-5ed0-457d-a6fb-eb9646751e08").unwrap()
}

fn link_with(cfg: HvConfig, max: usize) -> HvSockLink {
    let l = HvSockLink::new(cfg, max);
    l.allow(PORT, service());
    l
}

fn small() -> HvConfig {
    HvConfig::new(4096, 4096, 1024).unwrap()
}

struct AgentConn {
    reader: FrameReader,
    out: VecDeque<u8>,
}

/// The scripted agent: accepts every connect request, says Hello, then answers frames.
struct Agent {
    peer: HvSockPeer,
    conns: BTreeMap<ConnId, AgentConn>,
    /// When set, the agent sends only this many bytes of its first reply to a Start and then closes abruptly.
    die_inside_reply: Option<usize>,
    seen: Vec<Frame>,
}

impl Agent {
    fn new(link: &HvSockLink) -> Self {
        Self {
            peer: link.peer(),
            conns: BTreeMap::new(),
            die_inside_reply: None,
            seen: Vec::new(),
        }
    }

    fn queue(&mut self, id: ConnId, kind: u8, channel: u32, payload: &[u8]) {
        let f = frame::encode(kind, channel, payload).unwrap();
        self.conns.get_mut(&id).unwrap().out.extend(f);
    }

    fn answer(&mut self, id: ConnId, f: &Frame) {
        match f.kind {
            TYPE_START => {
                let text = String::from_utf8_lossy(&f.payload).into_owned();
                if text.contains(r#""file":"bad""#) {
                    self.queue(
                        id,
                        TYPE_ERROR,
                        f.channel,
                        br#"{"message":"no such program: bad"}"#,
                    );
                } else {
                    self.queue(id, TYPE_STARTED, f.channel, br#"{"pid":4242}"#);
                    self.queue(id, TYPE_STDOUT, f.channel, b"hi there");
                    self.queue(id, TYPE_STDERR, f.channel, b"warn");
                    self.queue(id, TYPE_EXIT, f.channel, br#"{"exit_code":7}"#);
                }
            }
            TYPE_STDIN => {
                let p = f.payload.clone();
                self.queue(id, TYPE_STDOUT, f.channel, &p);
            }
            TYPE_KILL => self.queue(id, TYPE_EXIT, f.channel, br#"{"exit_code":137}"#),
            _ => {}
        }
    }

    /// One pass. Returns true when anything moved.
    fn pump(&mut self) -> bool {
        let mut moved = false;
        while let Some(ev) = self.peer.next_event() {
            moved = true;
            match ev {
                PeerEvent::ConnectRequest { id, service: s, .. } => {
                    assert_eq!(s, service());
                    self.peer.accept(id).unwrap();
                    self.conns.insert(
                        id,
                        AgentConn {
                            reader: FrameReader::new(),
                            out: VecDeque::new(),
                        },
                    );
                    self.queue(id, TYPE_HELLO, 0, HELLO);
                }
                PeerEvent::Closed { id, .. } => {
                    self.conns.remove(&id);
                }
            }
        }
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for id in ids {
            let Ok(chunk) = self.peer.recv(id, 4096) else {
                continue;
            };
            if !chunk.is_empty() {
                moved = true;
                self.conns
                    .get_mut(&id)
                    .unwrap()
                    .reader
                    .push(&chunk)
                    .unwrap();
            }
            while let Some(f) = self
                .conns
                .get_mut(&id)
                .unwrap()
                .reader
                .next_frame()
                .unwrap()
            {
                moved = true;
                self.seen.push(f.clone());
                self.answer(id, &f);
            }
            // flush under the host's receive budget
            loop {
                let c = self.conns.get_mut(&id).unwrap();
                if c.out.is_empty() {
                    break;
                }
                let want = c.out.make_contiguous();
                let want = match self.die_inside_reply {
                    Some(n) => &want[..n.min(want.len())],
                    None => want,
                };
                let n = self.peer.send_some(id, want).unwrap();
                if n == 0 {
                    break;
                }
                moved = true;
                self.conns.get_mut(&id).unwrap().out.drain(..n);
                if let Some(left) = self.die_inside_reply.as_mut() {
                    *left -= n;
                    if *left == 0 {
                        self.peer.close(id, false).unwrap();
                        self.conns.remove(&id);
                        self.die_inside_reply = None;
                        break;
                    }
                }
            }
        }
        moved
    }
}

/// A `GuestClient`-shaped reader/writer over a channel, pumping the agent whenever it would block.
struct Client {
    ch: Box<dyn GuestChannel>,
    reader: FrameReader,
    stalls: u32,
}

impl Client {
    fn new(link: &HvSockLink) -> Self {
        Self {
            ch: link.open(PORT).unwrap(),
            reader: FrameReader::new(),
            stalls: 0,
        }
    }

    fn write_all(&mut self, agent: &mut Agent, data: &[u8], piece: usize) {
        let mut off = 0;
        let mut idle = 0;
        while off < data.len() {
            let end = (off + piece).min(data.len());
            let n = self.ch.write(&data[off..end]).unwrap();
            if n < end - off {
                self.stalls += 1;
            }
            off += n;
            if agent.pump() || n > 0 {
                idle = 0;
            } else {
                idle += 1;
                assert!(idle < 10, "write stalled: agent made no progress");
            }
        }
    }

    fn next_frame(&mut self, agent: &mut Agent) -> std::io::Result<Option<Frame>> {
        let mut idle = 0;
        loop {
            if let Some(f) = self.reader.next_frame().unwrap() {
                return Ok(Some(f));
            }
            let moved = agent.pump();
            match self.ch.read(64 * 1024)? {
                None => return Ok(None),
                Some(v) if v.is_empty() => {
                    if moved {
                        idle = 0;
                    } else {
                        idle += 1;
                        assert!(idle < 10, "read stalled: nothing arrives");
                    }
                }
                Some(v) => {
                    idle = 0;
                    self.reader.push(&v).unwrap();
                }
            }
        }
    }

    fn send(&mut self, agent: &mut Agent, kind: u8, channel: u32, payload: &[u8], piece: usize) {
        let f = frame::encode(kind, channel, payload).unwrap();
        self.write_all(agent, &f, piece);
    }
}

// ---- the Hello exchange ----

#[test]
fn hello_round_trip() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    assert_eq!(c.ch.state(), ChannelState::Connecting);
    let hello = c.next_frame(&mut agent).unwrap().unwrap();
    assert_eq!((hello.kind, hello.channel), (TYPE_HELLO, 0));
    assert_eq!(hello.payload, HELLO);
    assert_eq!(c.ch.state(), ChannelState::Established);
}

#[test]
fn hello_bytes_on_the_link_are_the_frame_bytes() {
    // The first bytes the host reads are exactly hyperward's encoding of the Hello.
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut ch = link.open(PORT).unwrap();
    agent.pump();
    let got = ch.read(1000).unwrap().unwrap();
    assert_eq!(got, frame::encode(0x01, 0, HELLO).unwrap());
    assert_eq!(&got[..4], &(5 + HELLO.len() as u32).to_le_bytes());
}

#[test]
fn start_runs_the_canned_program() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    let start =
        br#"{"file":"echo","args":null,"cwd":null,"pty":null,"argv":["echo","hi","there"]}"#;
    c.send(&mut agent, TYPE_START, 1, start, 1024);
    let mut kinds = Vec::new();
    let mut exit = None;
    while let Some(f) = c.next_frame(&mut agent).unwrap() {
        assert_eq!(f.channel, 1);
        kinds.push(f.kind);
        if f.kind == TYPE_EXIT {
            exit = Some(f.payload);
            break;
        }
    }
    assert_eq!(kinds, [TYPE_STARTED, TYPE_STDOUT, TYPE_STDERR, TYPE_EXIT]);
    assert_eq!(exit.unwrap(), br#"{"exit_code":7}"#);
    assert_eq!(agent.seen.len(), 1);
}

#[test]
fn a_refused_program_is_an_error_frame() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    c.send(&mut agent, TYPE_START, 5, br#"{"file":"bad"}"#, 1024);
    let f = c.next_frame(&mut agent).unwrap().unwrap();
    assert_eq!((f.kind, f.channel), (TYPE_ERROR, 5));
}

#[test]
fn a_one_mebibyte_frame_echoes_through_a_small_ring() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    let data: Vec<u8> = (0..frame::MAX_PAYLOAD).map(|i| (i % 251) as u8).collect();
    c.send(&mut agent, TYPE_STDIN, 2, &data, 8192);
    let f = c.next_frame(&mut agent).unwrap().unwrap();
    assert_eq!((f.kind, f.channel), (TYPE_STDOUT, 2));
    assert_eq!(f.payload.len(), frame::MAX_PAYLOAD);
    assert!(f.payload == data, "the echo is byte for byte");
    assert!(c.stalls > 0, "a 4 KiB ring must have pushed back");
}

#[test]
fn a_frame_written_one_byte_at_a_time_is_reassembled_by_the_agent() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    let payload = vec![0xAB; 3000];
    c.send(&mut agent, TYPE_STDIN, 9, &payload, 1);
    let f = c.next_frame(&mut agent).unwrap().unwrap();
    assert_eq!(f.payload, payload);
    assert_eq!(agent.seen.len(), 1);
}

#[test]
fn two_frames_in_flight_come_back_in_order() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    c.send(&mut agent, TYPE_STDIN, 1, b"first", 3);
    c.send(&mut agent, TYPE_STDIN, 1, b"second", 3);
    assert_eq!(c.next_frame(&mut agent).unwrap().unwrap().payload, b"first");
    assert_eq!(
        c.next_frame(&mut agent).unwrap().unwrap().payload,
        b"second"
    );
}

// ---- closing ----

#[test]
fn an_abrupt_close_inside_a_frame_fails_the_channel_and_is_not_a_hang() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    agent.die_inside_reply = Some(HELLO.len() / 2);
    let mut c = Client::new(&link);
    let e = c.next_frame(&mut agent).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionReset);
    assert_eq!(
        c.ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Reset))
    );
    assert!(!c.ch.state().eq(&ChannelState::Established));
    // the reset dropped the half frame with the buffers: the caller sees the failure, never a short frame
    assert_eq!(c.reader.pending(), 0);
    assert_eq!(
        c.ch.write(b"x").unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
}

#[test]
fn a_clean_close_differs_from_an_abrupt_one() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    let peer = link.peer();
    let id = *agent.conns.keys().next().unwrap();
    peer.send_some(id, b"tail").unwrap();
    peer.close(id, true).unwrap();
    assert_eq!(c.ch.read(100).unwrap().unwrap(), b"tail");
    assert_eq!(c.ch.read(100).unwrap(), None, "end of stream, not an error");
    assert_eq!(
        c.ch.write(b"x").unwrap(),
        1,
        "the host may still send after the peer's half close"
    );
    c.ch.shutdown().unwrap();
    assert_eq!(
        c.ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Clean))
    );
    assert_ne!(
        c.ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Reset))
    );
    assert_eq!(c.ch.read(100).unwrap(), None);
    assert_eq!(peer.recv(id, 10).unwrap(), b"x");
}

#[test]
fn half_close_from_the_host_keeps_the_reply_flowing() {
    let link = link_with(small(), 4);
    let mut agent = Agent::new(&link);
    let mut c = Client::new(&link);
    c.next_frame(&mut agent).unwrap().unwrap();
    let id = *agent.conns.keys().next().unwrap();
    let peer = link.peer();
    assert_eq!(c.ch.write(b"request").unwrap(), 7);
    c.ch.shutdown().unwrap();
    assert_eq!(
        c.ch.write(b"more").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(peer.recv(id, 100).unwrap(), b"request");
    peer.send_some(id, b"reply").unwrap();
    assert_eq!(c.ch.read(100).unwrap().unwrap(), b"reply");
    assert_eq!(
        c.ch.read(100).unwrap().unwrap(),
        b"",
        "nothing yet, not the end"
    );
    peer.close(id, true).unwrap();
    assert_eq!(c.ch.read(100).unwrap(), None);
}

#[test]
fn shutdown_while_connecting_is_applied_on_accept() {
    let link = link_with(small(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    assert_eq!(ch.write(b"req").unwrap(), 3);
    ch.shutdown().unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!("no connect request")
    };
    peer.accept(id).unwrap();
    assert_eq!(peer.state(id).unwrap(), State::HalfClosed(Half::LocalDone));
    assert_eq!(peer.recv(id, 10).unwrap(), b"req");
    assert_eq!(ch.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[test]
fn dropping_a_channel_cancels_it_and_frees_the_slot() {
    let link = link_with(small(), 1);
    let peer = link.peer();
    let ch = link.open(PORT).unwrap();
    assert_eq!(link.live_connections(), 1);
    assert_eq!(link.open(PORT).err().unwrap().kind(), ErrorKind::WouldBlock);
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    peer.accept(id).unwrap();
    drop(ch);
    assert_eq!(link.live_connections(), 0);
    assert_eq!(
        peer.next_event(),
        Some(PeerEvent::Closed {
            id,
            cause: Cause::Cancelled
        })
    );
    assert_eq!(peer.recv(id, 1), Err(HvSockError::UnknownConn(id)));
    assert!(link.open(PORT).is_ok());
    assert_eq!(link.stats().refused_at_cap, 1);
}

// ---- refusals, counters, timeouts ----

#[test]
fn an_id_not_on_the_allow_list_is_refused_and_counted() {
    let link = HvSockLink::new(small(), 4);
    assert_eq!(
        link.open(PORT).err().unwrap().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(link.stats().refused_not_allowed, 1);
    assert_eq!(link.stats().opened, 0);
    assert!(
        link.peer().next_event().is_none(),
        "nothing reached the peer"
    );
    link.allow(PORT, service());
    assert!(link.open(PORT).is_ok());
    link.disallow(PORT);
    assert_eq!(
        link.open(PORT).err().unwrap().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(link.stats().refused_not_allowed, 2);
}

#[test]
fn the_allow_list_maps_ports_to_caller_supplied_ids() {
    let link = HvSockLink::new(small(), 4);
    link.allow(1, HV_GUID_PARENT);
    link.allow_template(3389);
    assert_eq!(link.allowed(1), Some(HV_GUID_PARENT));
    assert_eq!(
        link.allowed(3389).unwrap().to_string(),
        "00000d3d-facb-11e6-bd58-64006a7986d3"
    );
    assert_eq!(link.allowed(2), None);
    let _ch = link.open(3389).unwrap();
    let Some(PeerEvent::ConnectRequest { port, service, .. }) = link.peer().next_event() else {
        panic!()
    };
    assert_eq!(port, 3389);
    assert_eq!(service, link.allowed(3389).unwrap());
}

#[test]
fn a_refusing_peer_gives_connection_refused() {
    let link = link_with(small(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    peer.refuse(id).unwrap();
    assert_eq!(
        ch.read(10).unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    assert_eq!(
        ch.write(b"x").unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Refused))
    );
    drop(ch);
    assert!(
        peer.next_event().is_none(),
        "a refusal is not announced twice"
    );
}

#[test]
fn a_connect_timeout_fails_the_channel_and_a_late_result_is_refused() {
    let link = link_with(small(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    assert_eq!(link.time_out_connecting(), 1);
    assert_eq!(link.time_out_connecting(), 0, "already over");
    assert_eq!(ch.read(1).unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    assert_eq!(
        peer.accept(id),
        Err(HvSockError::Conn(HvError::AlreadyClosed(
            crate::hvsock::EventKind::ConnectResult
        )))
    );
    assert_eq!(link.stats().timed_out, 1);
}

#[test]
fn the_peer_event_queue_is_bounded() {
    let link = link_with(small(), 1);
    // nobody polls the peer: each open adds a request and each drop a closed event
    for _ in 0..2 {
        drop(link.open(PORT).unwrap());
    }
    assert_eq!(link.open(PORT).err().unwrap().kind(), ErrorKind::WouldBlock);
    assert_eq!(link.stats().refused_queue_full, 1);
    let peer = link.peer();
    while peer.next_event().is_some() {}
    assert!(link.open(PORT).is_ok());
}

// ---- a hostile peer ----

#[test]
fn an_oversize_data_event_resets_the_channel_with_a_protocol_cause() {
    let link = link_with(small(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    peer.accept(id).unwrap();
    let err = peer.send_raw(id, &vec![0u8; 1025]).unwrap_err();
    assert!(matches!(err, HvSockError::Conn(HvError::Oversize { .. })));
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Violation))
    );
    assert_eq!(ch.read(10).unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert_eq!(link.stats().violations, 1);
}

#[test]
fn a_flood_past_the_receive_budget_resets_and_never_buffers_more() {
    let link = link_with(HvConfig::new(1024, 4096, 1024).unwrap(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    peer.accept(id).unwrap();
    let mut sent = 0;
    loop {
        match peer.send_raw(id, &[1u8; 1024]) {
            Ok(()) => sent += 1024,
            Err(e) => {
                assert!(matches!(e, HvSockError::Conn(HvError::Overrun { .. })));
                break;
            }
        }
        assert!(sent <= 4096);
    }
    assert_eq!(sent, 4096);
    assert_eq!(ch.read(10).unwrap_err().kind(), ErrorKind::ConnectionReset);
}

#[test]
fn data_before_the_result_and_events_for_unknown_connections_are_refused() {
    let link = link_with(small(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    assert!(matches!(
        peer.send_raw(id, b"early"),
        Err(HvSockError::Conn(HvError::OutOfOrder { .. }))
    ));
    assert_eq!(ch.read(1).unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert_eq!(
        peer.accept(id + 100),
        Err(HvSockError::UnknownConn(id + 100))
    );
    assert!(peer.event(id, Event::Offer).is_err());
}

#[test]
fn a_peer_that_never_reads_cannot_make_the_host_buffer_more_than_the_ring() {
    let link = link_with(HvConfig::new(100, 100, 100).unwrap(), 4);
    let peer = link.peer();
    let mut ch = link.open(PORT).unwrap();
    let Some(PeerEvent::ConnectRequest { id, .. }) = peer.next_event() else {
        panic!()
    };
    peer.accept(id).unwrap();
    let mut total = 0;
    for _ in 0..1000 {
        total += ch.write(&[0u8; 37]).unwrap();
    }
    assert_eq!(total, 100);
    assert_eq!(peer.recv(id, 1000).unwrap().len(), 100);
}
