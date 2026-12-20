//! The adapter against a scripted `VMBus`-side peer that only speaks the wire messages: it decodes what the link's
//! adapter emits with the real codecs, answers with real type-23 messages, and moves data through the link's peer
//! end. No channel is opened and no partition started.

#![allow(clippy::cast_possible_truncation)]

use std::io::ErrorKind;

use super::*;
use crate::channel::{CarrierEnd, ChannelState, CloseCause, GuestChannel, GuestLink};
use crate::hvsock::{HvConfig, HvConn, HvError, State};
use crate::hvsock_link::HvSockLink;
use hvworker_vmbus::message::kind;

const PORT: u32 = 0x4857;
const V51: u32 = 5 << 16 | 1;
const V52: u32 = 5 << 16 | 2;

fn id(text: &str) -> ServiceId {
    ServiceId::parse(text).unwrap()
}

fn service() -> ServiceId {
    id("91546693-5ed0-457d-a6fb-eb9646751e08")
}

fn endpoint() -> ServiceId {
    id("11111111-2222-3333-4444-555555555555")
}

fn third() -> ServiceId {
    id("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
}

fn small() -> HvConfig {
    HvConfig::new(4096, 4096, 1024).unwrap()
}

fn rig(version: u32) -> (HvSockLink, HvSockWire) {
    let link = HvSockLink::new(small(), 8);
    link.allow(PORT, service());
    let wire = HvSockWire::new(link.peer(), version, endpoint()).with_third(third());
    (link, wire)
}

fn request_of(o: Outbound) -> (ConnId, Vec<u8>) {
    match o {
        Outbound::Request { id, message } => (id, message),
        other @ Outbound::Closed { .. } => panic!("expected a request, got {other:?}"),
    }
}

/// The scripted `VMBus` side: reads a request with the real codec and answers it.
fn answer(msg: &[u8], version: u32, status: u32) -> Vec<u8> {
    let (ids, ev) = decode_connect_request(msg, version).unwrap();
    assert_eq!(ev, Event::ConnectRequest);
    encode_connect_result(&ids, status)
}

// ---- pure codecs ----

#[test]
fn request_round_trips_with_the_third_guid_only_above_5_1() {
    let ids = WireIds {
        endpoint: endpoint(),
        service: service(),
        third: third(),
    };
    let m = encode_connect_request(&ids, V52);
    assert_eq!(m.len(), 0x38);
    assert_eq!(&m[..4], &kind::HVSOCK_CONNECT_REQUEST.to_le_bytes());
    assert_eq!(
        decode_connect_request(&m, V52),
        Ok((ids, Event::ConnectRequest))
    );

    let m = encode_connect_request(&ids, V51);
    assert_eq!(m.len(), 0x38);
    assert_eq!(&m[0x28..0x38], &[0u8; 16], "5.1 writes a zero third GUID");
    let (back, _) = decode_connect_request(&m, V51).unwrap();
    assert_eq!(back.third, ServiceId::ZERO);
    assert_eq!((back.endpoint, back.service), (ids.endpoint, ids.service));
}

#[test]
fn a_nonzero_third_guid_is_refused_at_5_1_and_read_at_5_2() {
    let ids = WireIds {
        endpoint: endpoint(),
        service: service(),
        third: third(),
    };
    let m = encode_connect_request(&ids, V52);
    assert_eq!(
        decode_connect_request(&m, V51),
        Err(WireError::Codec(HvsockError::ThirdGuidNotZero))
    );
    assert_eq!(decode_connect_request(&m, V52).unwrap().0.third, third());
    // A request shorter than 0x38 is enough at 5.1 and not above it.
    assert!(decode_connect_request(&encode_connect_request(&ids, V51)[..0x30], V51).is_ok());
    assert!(matches!(
        decode_connect_request(&m[..0x30], V52),
        Err(WireError::Codec(HvsockError::TooShort {
            need: 0x38,
            got: 0x30
        }))
    ));
}

#[test]
fn result_round_trips_and_status_zero_alone_accepts() {
    let ids = WireIds {
        endpoint: endpoint(),
        service: service(),
        third: ServiceId::ZERO,
    };
    let ok = encode_connect_result(&ids, 0);
    assert_eq!(ok.len(), 0x2c);
    assert_eq!(&ok[..4], &kind::HVSOCK_CONNECT_RESULT.to_le_bytes());
    assert_eq!(
        decode_connect_result(&ok),
        Ok((ids, Event::ConnectResult { accepted: true }))
    );
    for status in [1, STATUS_REFUSED, 0xC000_0001, u32::MAX] {
        let m = encode_connect_result(&ids, status);
        assert_eq!(
            decode_connect_result(&m).unwrap().1,
            Event::ConnectResult { accepted: false },
            "status {status:#x}"
        );
    }
}

#[test]
fn the_decoded_events_drive_a_real_connection() {
    let ids = WireIds {
        endpoint: endpoint(),
        service: service(),
        third: ServiceId::ZERO,
    };
    let mut c = HvConn::new(small());
    c.on_event(Event::Offer).unwrap();
    let (_, ev) = decode_connect_request(&encode_connect_request(&ids, V52), V52).unwrap();
    c.on_event(ev).unwrap();
    assert_eq!(c.state(), State::Connecting);
    let (_, ev) = decode_connect_result(&encode_connect_result(&ids, 0)).unwrap();
    c.on_event(ev).unwrap();
    assert_eq!(c.state(), State::Open);
}

// ---- a scripted peer behind the adapter ----

#[test]
fn connect_hello_data_and_half_close_through_the_wire() {
    for version in [V51, V52] {
        let (link, mut wire) = rig(version);
        let mut ch = link.open(PORT).unwrap();
        assert_eq!(ch.state(), ChannelState::Connecting);
        let (cid, req) = request_of(wire.next_outbound().unwrap());
        assert!(wire.next_outbound().is_none());
        let (ids, _) = decode_connect_request(&req, version).unwrap();
        assert_eq!((ids.endpoint, ids.service), (endpoint(), service()));
        assert_eq!(
            ids.third,
            if version > V51 {
                third()
            } else {
                ServiceId::ZERO
            }
        );
        assert_eq!(wire.pending(), 1);

        // Bytes written while connecting wait.
        assert_eq!(ch.write(b"early").unwrap(), 5);
        assert_eq!(link.peer().recv(cid, 100).unwrap(), b"");

        assert_eq!(wire.on_message(&answer(&req, version, 0)), Ok((cid, true)));
        assert_eq!(wire.pending(), 0);
        assert_eq!(ch.state(), ChannelState::Established);

        // Hello from the guest, request data to the guest, the guest's reply, half close both ways.
        let peer = link.peer();
        assert_eq!(peer.send_some(cid, b"hello").unwrap(), 5);
        assert_eq!(ch.read(100).unwrap().unwrap(), b"hello");
        assert_eq!(ch.write(b"ping").unwrap(), 4);
        ch.shutdown().unwrap();
        assert_eq!(peer.recv(cid, 100).unwrap(), b"earlyping");
        assert_eq!(peer.send_some(cid, b"pong").unwrap(), 4);
        peer.close(cid, true).unwrap();
        assert_eq!(ch.read(100).unwrap().unwrap(), b"pong");
        assert_eq!(ch.read(100).unwrap(), None);
        assert_eq!(
            ch.state(),
            ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Clean))
        );
        assert!(CloseCause::Carrier(CarrierEnd::Clean).is_clean());
        drop(ch);
        assert!(matches!(
            wire.next_outbound(),
            Some(Outbound::Closed { id, .. }) if id == cid
        ));
        assert_eq!(wire.stats().accepted, 1);
        assert_eq!(wire.stats().requests, 1);
    }
}

#[test]
fn a_refusal_status_reaches_the_channel_as_a_refusal() {
    let (link, mut wire) = rig(V52);
    let mut ch = link.open(PORT).unwrap();
    let (cid, req) = request_of(wire.next_outbound().unwrap());
    assert_eq!(
        wire.on_message(&answer(&req, V52, STATUS_REFUSED)),
        Ok((cid, false))
    );
    assert_eq!(
        ch.state(),
        ChannelState::Closed(CloseCause::Carrier(CarrierEnd::Refused))
    );
    assert_eq!(ch.read(1).unwrap_err().kind(), ErrorKind::ConnectionRefused);
    assert_eq!(
        ch.write(b"x").unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    assert!(!CloseCause::Carrier(CarrierEnd::Refused).is_clean());
    assert_eq!(wire.stats().refused, 1);
    // A refused connection sends no release event.
    drop(ch);
    assert!(wire.next_outbound().is_none());
}

#[test]
fn a_result_that_comes_after_the_connect_timeout_is_late_and_changes_nothing() {
    let (link, mut wire) = rig(V52);
    let ch = link.open(PORT).unwrap();
    let (_, req) = request_of(wire.next_outbound().unwrap());
    assert_eq!(link.time_out_connecting(), 1);
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    let r = wire.on_message(&answer(&req, V52, 0));
    assert!(matches!(
        r,
        Err(WireError::Peer(HvSockError::Conn(HvError::AlreadyClosed(
            _
        ))))
    ));
    assert_eq!(ch.state(), ChannelState::Closed(CloseCause::Timeout));
    assert_eq!(wire.stats().late, 1);
    assert_eq!(wire.pending(), 0);
}

#[test]
fn a_result_for_a_released_connection_is_late_not_a_panic() {
    let (link, mut wire) = rig(V52);
    let ch = link.open(PORT).unwrap();
    let (_, req) = request_of(wire.next_outbound().unwrap());
    drop(ch);
    let r = wire.on_message(&answer(&req, V52, 0));
    assert!(matches!(
        r,
        Err(WireError::Peer(HvSockError::UnknownConn(_)))
    ));
    assert_eq!(wire.stats().late, 1);
}

#[test]
fn two_connections_to_one_service_are_answered_in_order() {
    let (link, mut wire) = rig(V52);
    let mut a = link.open(PORT).unwrap();
    let mut b = link.open(PORT).unwrap();
    let (ia, ra) = request_of(wire.next_outbound().unwrap());
    let (ib, rb) = request_of(wire.next_outbound().unwrap());
    assert_ne!(ia, ib);
    assert_eq!(ra, rb, "identical pair, identical message");
    // First result: the older connection; second: the younger.
    assert_eq!(wire.on_message(&answer(&ra, V52, 0)), Ok((ia, true)));
    assert_eq!(a.state(), ChannelState::Established);
    assert_eq!(b.state(), ChannelState::Connecting);
    assert_eq!(wire.on_message(&answer(&rb, V52, 1)), Ok((ib, false)));
    assert_eq!(a.read(1).unwrap().unwrap(), b"");
    assert!(b.read(1).is_err());
}

#[test]
fn a_result_for_an_unknown_pair_is_counted_and_changes_nothing() {
    let (link, mut wire) = rig(V52);
    let ch = link.open(PORT).unwrap();
    let _ = wire.next_outbound().unwrap();
    let other = WireIds {
        endpoint: endpoint(),
        service: id("00000000-0000-0000-0000-000000000042"),
        third: ServiceId::ZERO,
    };
    assert_eq!(
        wire.on_message(&encode_connect_result(&other, 0)),
        Err(WireError::Unmatched)
    );
    assert_eq!(ch.state(), ChannelState::Connecting);
    assert_eq!(wire.pending(), 1);
    assert_eq!(wire.stats().unmatched, 1);
}

#[test]
fn a_duplicate_result_is_unmatched() {
    let (link, mut wire) = rig(V52);
    let _ch = link.open(PORT).unwrap();
    let (_, req) = request_of(wire.next_outbound().unwrap());
    let reply = answer(&req, V52, 0);
    assert!(wire.on_message(&reply).is_ok());
    assert_eq!(wire.on_message(&reply), Err(WireError::Unmatched));
}

#[test]
fn a_release_event_removes_the_pending_entry() {
    let (link, mut wire) = rig(V52);
    let ch = link.open(PORT).unwrap();
    let (cid, _) = request_of(wire.next_outbound().unwrap());
    assert_eq!(wire.pending(), 1);
    drop(ch);
    assert_eq!(
        wire.next_outbound(),
        Some(Outbound::Closed {
            id: cid,
            cause: Cause::Cancelled
        })
    );
    assert_eq!(wire.pending(), 0);
}

#[test]
fn the_pending_table_prunes_entries_whose_release_event_was_dropped() {
    // Two connections allowed, so the link keeps 8 events. Fill the queue so that the release of the first
    // connection is dropped (events_dropped), leaving a stale pending entry.
    // The overflow set is switched off (capacity 0, the behaviour before F6 was closed) so the release really is lost.
    let link = HvSockLink::new(small(), 2).with_overflow_cap(0);
    link.allow(PORT, service());
    let mut wire = HvSockWire::new(link.peer(), V52, endpoint()).with_pending_cap(2);
    let first = link.open(PORT).unwrap();
    let (first_id, _) = request_of(wire.next_outbound().unwrap());
    for _ in 0..3 {
        drop(link.open(PORT).unwrap());
    }
    let last = link.open(PORT).unwrap();
    drop(last);
    assert_eq!(link.stats().events_dropped, 0, "queue not yet full");
    drop(first);
    assert_eq!(link.stats().events_dropped, 1, "the queue overflowed");
    // Drain everything the link has; the dropped release leaves the first entry behind.
    while wire.next_outbound().is_some() {}
    assert_eq!(wire.pending(), 1);
    assert!(wire.pending.contains_key(&first_id));
    // Two more requests: the second finds the table at its cap and prunes the dead entry.
    let _n1 = link.open(PORT).unwrap();
    let _n2 = link.open(PORT).unwrap();
    assert!(matches!(
        wire.next_outbound(),
        Some(Outbound::Request { .. })
    ));
    assert!(matches!(
        wire.next_outbound(),
        Some(Outbound::Request { .. })
    ));
    assert_eq!(wire.pending(), 2);
    assert!(!wire.pending.contains_key(&first_id));
    assert_eq!(wire.stats().pruned, 1);
}

#[test]
fn a_cap_below_the_live_connections_evicts_the_oldest_entry() {
    let (link, wire) = rig(V52);
    let mut wire = wire.with_pending_cap(1);
    let _a = link.open(PORT).unwrap();
    let _b = link.open(PORT).unwrap();
    let (ia, ra) = request_of(wire.next_outbound().unwrap());
    let (ib, rb) = request_of(wire.next_outbound().unwrap());
    assert_eq!(wire.pending(), 1);
    assert_eq!(wire.stats().pruned, 1);
    // The older connection lost its entry; the first result lands on the younger one (same pair).
    assert_eq!(wire.on_message(&answer(&ra, V52, 0)), Ok((ib, true)));
    assert_ne!(ia, ib);
    assert_eq!(
        wire.on_message(&answer(&rb, V52, 0)),
        Err(WireError::Unmatched)
    );
}

// ---- malformed, short, oversized ----

fn valid_result() -> Vec<u8> {
    encode_connect_result(
        &WireIds {
            endpoint: endpoint(),
            service: service(),
            third: ServiceId::ZERO,
        },
        0,
    )
}

fn valid_request(version: u32) -> Vec<u8> {
    encode_connect_request(
        &WireIds {
            endpoint: endpoint(),
            service: service(),
            third: third(),
        },
        version,
    )
}

#[test]
fn every_truncation_of_a_valid_message_is_an_error_and_never_a_panic() {
    let res = valid_result();
    for n in 0..res.len() {
        assert!(
            decode_connect_result(&res[..n]).is_err(),
            "result prefix {n}"
        );
    }
    let req = valid_request(V52);
    for n in 0..req.len() {
        assert!(
            decode_connect_request(&req[..n], V52).is_err(),
            "request prefix {n}"
        );
    }
    let req = valid_request(V51);
    for n in 0..HVSOCK_MIN {
        assert!(
            decode_connect_request(&req[..n], V51).is_err(),
            "5.1 prefix {n}"
        );
    }
}

const HVSOCK_MIN: usize = 0x28 + 8;

#[test]
fn the_wrong_message_type_is_refused_in_both_directions() {
    assert!(matches!(
        decode_connect_result(&valid_request(V52)),
        Err(WireError::Codec(HvsockError::WrongType { found: 21 }))
    ));
    assert!(matches!(
        decode_connect_request(&valid_result(), V52),
        Err(WireError::Codec(HvsockError::WrongType { found: 23 }))
    ));
    let (link, mut wire) = rig(V52);
    let _ch = link.open(PORT).unwrap();
    let _ = wire.next_outbound().unwrap();
    assert!(matches!(
        wire.on_message(&valid_request(V52)),
        Err(WireError::Codec(_))
    ));
    assert_eq!(wire.stats().malformed, 1);
    assert_eq!(wire.pending(), 1);
}

#[test]
fn an_oversize_message_is_refused_before_it_is_read() {
    assert_eq!(MAX_WIRE_MESSAGE, 240);
    let mut big = valid_result();
    big.resize(MAX_WIRE_MESSAGE, 0xAA);
    assert!(
        decode_connect_result(&big).is_ok(),
        "a full SynIC payload is the limit, not an error"
    );
    big.push(0);
    assert_eq!(
        decode_connect_result(&big),
        Err(WireError::Oversize {
            len: MAX_WIRE_MESSAGE + 1
        })
    );
    let mut req = valid_request(V52);
    req.resize(1 << 20, 0);
    assert_eq!(
        decode_connect_request(&req, V52),
        Err(WireError::Oversize { len: 1 << 20 })
    );
}

#[test]
fn trailing_bytes_within_the_cap_are_ignored() {
    let mut m = valid_result();
    m.extend_from_slice(&[0xEE; 40]);
    assert_eq!(
        decode_connect_result(&m).unwrap().1,
        Event::ConnectResult { accepted: true }
    );
}

#[test]
fn wire_error_displays_something_for_every_variant() {
    for e in [
        WireError::Oversize { len: 9 },
        WireError::Codec(HvsockError::ThirdGuidNotZero),
        WireError::Unmatched,
        WireError::Peer(HvSockError::UnknownConn(3)),
    ] {
        assert_ne!(e.to_string(), "");
    }
}

// ---- deterministic fuzz ----

struct Rng(u64);
impl Rng {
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
}

#[test]
fn seeded_fuzz_of_the_decoders_never_panics_and_stays_bounded() {
    for seed in [1u64, 0xDEAD_BEEF, 0x0123_4567_89AB, 77] {
        let mut rng = Rng(seed | 1);
        for round in 0..4000u32 {
            let mut m = match rng.below(4) {
                0 => valid_result(),
                1 => valid_request(V52),
                2 => valid_request(V51),
                _ => Vec::new(),
            };
            match rng.below(4) {
                0 => {
                    let n = rng.below(400) as usize;
                    m = (0..n).map(|_| rng.next() as u8).collect();
                }
                1 => {
                    for _ in 0..=rng.below(4) {
                        if !m.is_empty() {
                            let at = rng.below(m.len() as u64) as usize;
                            m[at] ^= 1 << rng.below(8);
                        }
                    }
                }
                2 => m.truncate(rng.below(m.len() as u64 + 1) as usize),
                _ => {}
            }
            let version = [0, V51, V52, u32::MAX][rng.below(4) as usize];
            let req = decode_connect_request(&m, version);
            let res = decode_connect_result(&m);
            if m.len() > MAX_WIRE_MESSAGE {
                assert_eq!(
                    req,
                    Err(WireError::Oversize { len: m.len() }),
                    "{seed} {round}"
                );
                assert_eq!(
                    res,
                    Err(WireError::Oversize { len: m.len() }),
                    "{seed} {round}"
                );
            }
            // A message is at most one of the two types.
            assert!(req.is_err() || res.is_err(), "{seed} {round}");
            // What decodes re-encodes to the same prefix the codec reads.
            if let Ok((ids, _)) = res {
                let again = encode_connect_result(
                    &ids,
                    u32::from_le_bytes(m[0x28..0x2c].try_into().unwrap()),
                );
                assert_eq!(again[8..0x2c], m[8..0x2c], "{seed} {round}");
            }
        }
    }
}

#[test]
fn seeded_fuzz_of_the_adapter_against_a_live_link_keeps_every_table_bounded() {
    for seed in [3u64, 0xFEED_FACE, 424_242] {
        let mut rng = Rng(seed | 1);
        let link = HvSockLink::new(small(), 4);
        link.allow(PORT, service());
        let mut wire = HvSockWire::new(link.peer(), V52, endpoint()).with_pending_cap(3);
        let mut chans: Vec<Box<dyn GuestChannel>> = Vec::new();
        let mut sent: Vec<Vec<u8>> = Vec::new();
        for _ in 0..3000 {
            match rng.below(6) {
                0 => {
                    if let Ok(c) = link.open(PORT) {
                        chans.push(c);
                    }
                }
                1 => {
                    if let Some(Outbound::Request { message, .. }) = wire.next_outbound() {
                        sent.push(message);
                    }
                }
                2 => {
                    if !sent.is_empty() {
                        let m = sent.remove(rng.below(sent.len() as u64) as usize);
                        let status = [0, 0, STATUS_REFUSED][rng.below(3) as usize];
                        let _ = wire.on_message(&answer(&m, V52, status));
                    }
                }
                3 => {
                    if !chans.is_empty() {
                        chans.remove(rng.below(chans.len() as u64) as usize);
                    }
                }
                4 => {
                    let n = rng.below(300) as usize;
                    let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    let _ = wire.on_message(&junk);
                }
                _ => {
                    let _ = link.time_out_connecting();
                }
            }
            assert!(wire.pending() <= 3);
            assert!(link.live_connections() <= 4);
            let s = wire.stats();
            assert!(s.accepted + s.refused <= s.requests);
        }
    }
}
