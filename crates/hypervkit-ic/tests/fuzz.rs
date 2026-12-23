//! Property and mutation fuzz tests for the integration-component codecs, written after `hardening.rs` and
//! `hardening2.rs`. Those two feed random bytes and check sizes and caps; this file adds the properties they do not
//! state: header bytes are a bijection, every single-bit flip of every valid packet is survivable and answered within
//! the stated bounds, builders and parsers round-trip over random *valid* values, and the KVP store behind
//! `handle_packet` equals a plain `BTreeMap` model.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts (the whole file runs
//! in well under five seconds in debug). There is no time-synchronisation module in this crate (`ic` holds negotiate,
//! heartbeat, kvp, shutdown and guest_service), so nothing here exercises one.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::missing_panics_doc,
    clippy::unreadable_literal
)]

use std::collections::BTreeMap;

use hypervkit_ic::proto::{
    self as ic, HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, MAX_PACKET, REPLY_FLAGS,
    guest_service, heartbeat, kvp, negotiate, shutdown,
};
use hypervkit_ic::{KvpStore, MAX_ITEMS_PER_POOL};

type KvpModel = BTreeMap<Vec<u8>, (u32, Vec<u8>)>;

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
        self.next() % n.max(1)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

/// A key as UTF-16LE with its NUL: one to 255 non-zero code units (any value, surrogates included, since the
/// validator checks only the NUL placement).
fn random_key(rng: &mut Rng, small_alphabet: bool) -> Vec<u8> {
    let n = 1 + rng.below(if small_alphabet { 3 } else { 255 }) as usize;
    let mut k = Vec::with_capacity(2 * n + 2);
    for _ in 0..n {
        let u = if small_alphabet {
            0x61 + rng.below(3) as u16
        } else {
            1 + rng.below(0xffff) as u16
        };
        k.extend_from_slice(&u.to_le_bytes());
    }
    k.extend_from_slice(&[0, 0]);
    k
}

/// A (type, value) pair the validator accepts.
fn random_value(rng: &mut Rng) -> (u32, Vec<u8>) {
    match rng.below(4) {
        0 => (kvp::TYPE_DWORD, rng.bytes(4)),
        1 => (kvp::TYPE_QWORD, rng.bytes(8)),
        t => {
            let n = rng.below(0x3ff) as usize;
            let mut v = Vec::with_capacity(2 * n + 2);
            for _ in 0..n {
                v.extend_from_slice(&(1 + rng.below(0xffff) as u16).to_le_bytes());
            }
            v.extend_from_slice(&[0, 0]);
            (
                if t == 2 {
                    kvp::TYPE_STRING
                } else {
                    kvp::TYPE_EXPAND_STRING
                },
                v,
            )
        }
    }
}

fn kvp_packet(payload: &[u8], tid: u8) -> Vec<u8> {
    ic::write_packet(
        &IcHeader::request(kvp::MESSAGE_TYPE, kvp::PAYLOAD_SIZE as u16, tid),
        payload,
    )
    .unwrap()
}

/// Every 20 bytes that parse are rewritten byte for byte, and a whole packet that parses and has a payload is
/// rewritten byte for byte by `write_packet`: the header codec is a bijection, with no hidden state or normalisation.
#[test]
fn header_and_packet_codecs_are_byte_exact_bijections() {
    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15);
    let mut headers = 0;
    let mut packets = 0;
    for _ in 0..20_000 {
        let extra = rng.below(40) as usize;
        let raw = rng.bytes(HEADER_SIZE + extra);
        let h = IcHeader::parse_prefix(&raw).unwrap();
        assert_eq!(h.to_bytes()[..], raw[..HEADER_SIZE]);
        assert_eq!(IcHeader::parse_prefix(&h.to_bytes()), Ok(h));
        headers += 1;

        // Make the size field agree with the bytes present so the whole-packet parser accepts it.
        let mut p = raw.clone();
        let payload_len = (p.len() - HEADER_SIZE) as u16;
        p[10..12].copy_from_slice(&payload_len.to_le_bytes());
        let (h2, payload) = ic::parse_packet(&p, None).expect("size field was made consistent");
        assert_eq!(payload.len(), usize::from(h2.payload_size));
        if payload.is_empty() {
            assert_eq!(ic::write_packet(&h2, payload), Err(IcError::Invalid));
        } else {
            assert_eq!(ic::write_packet(&h2, payload).unwrap(), p);
            packets += 1;
        }
    }
    assert!(headers == 20_000 && packets > 15_000);
    // The prefix of every shorter input is Truncated, never anything else.
    for n in 0..HEADER_SIZE {
        assert_eq!(
            IcHeader::parse_prefix(&vec![0xAA; n]),
            Err(IcError::Truncated)
        );
    }
}

/// The reply header derived from any header keeps versions, type and transaction id, carries the reply flags and the
/// given status, and is itself recognised as a reply; the request header is never one.
#[test]
fn reply_header_keeps_identity_and_is_always_a_reply() {
    let mut rng = Rng::new(7);
    for _ in 0..5_000 {
        let raw = rng.bytes(HEADER_SIZE);
        let h = IcHeader::parse_prefix(&raw).unwrap();
        let size = rng.below(0x10000) as u16;
        let status = rng.next() as u32;
        let r = h.reply(size, status);
        assert_eq!(
            (r.frame, r.message, r.msg_type),
            (h.frame, h.message, h.msg_type)
        );
        assert_eq!(
            (r.transaction_id, r.status, r.payload_size),
            (h.transaction_id, status, size)
        );
        assert_eq!(r.flags, REPLY_FLAGS);
        assert!(r.is_reply());
        let q = IcHeader::request(h.msg_type, size, h.transaction_id);
        assert!(!q.is_reply());
    }
}

/// Flips every single bit of one valid packet per protocol (header and payload) and feeds each variant to the packet
/// parser and to the matching handler. A flip may be accepted or refused, but never panics; an accepted KVP request
/// is answered with exactly one fixed-size reply packet that echoes the transaction id and carries the reply flags,
/// and the store never exceeds its per-pool bound.
#[test]
#[allow(clippy::vec_init_then_push)]
fn every_single_bit_flip_of_a_valid_packet_is_survived_and_answered_within_bounds() {
    let versions = IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(4, 0),
    };
    let key = kvp::utf16z("alpha");
    let mut seeds: Vec<(&str, Vec<u8>)> = Vec::new();
    seeds.push((
        "set",
        kvp_packet(
            &kvp::build_set(0, kvp::TYPE_STRING, &key, &kvp::utf16z("v")).unwrap(),
            9,
        ),
    ));
    seeds.push((
        "delete",
        kvp_packet(&kvp::build_delete(3, &key).unwrap(), 10),
    ));
    seeds.push((
        "enumerate",
        kvp_packet(&kvp::build_enumerate(0, 0).unwrap(), 11),
    ));
    seeds.push(("get", kvp_packet(&kvp::build_get(0, &key).unwrap(), 12)));
    let nego = negotiate::build(&negotiate::HOST_FRAME_VERSIONS, &[IcVersion::new(4, 0)]).unwrap();
    seeds.push((
        "negotiate",
        ic::write_packet(
            &IcHeader::request(ic::NEGOTIATE_TYPE, nego.len() as u16, 1),
            &nego,
        )
        .unwrap(),
    ));
    seeds.push((
        "heartbeat",
        ic::write_packet(
            &IcHeader::request(heartbeat::MESSAGE_TYPE, heartbeat::PAYLOAD_SIZE as u16, 2),
            &heartbeat::build_request(77),
        )
        .unwrap(),
    ));
    seeds.push((
        "shutdown",
        shutdown::ShutdownRequest {
            reason_code: 1,
            timeout_seconds: 30,
            flags: 1,
            message: "bye".into(),
        }
        .to_packet(3)
        .unwrap(),
    ));
    let mut flips = 0usize;
    for (name, packet) in &seeds {
        for bit in 0..packet.len() * 8 {
            let mut m = packet.clone();
            m[bit / 8] ^= 1 << (bit % 8);
            flips += 1;
            for nego in [None, Some(&versions)] {
                let parsed = ic::parse_packet(&m, nego);
                if let Ok((h, payload)) = parsed {
                    assert_eq!(
                        payload.len(),
                        usize::from(h.payload_size),
                        "{name} bit {bit}"
                    );
                    assert!(m.len() <= MAX_PACKET);
                }
            }
            let _ = shutdown::ShutdownReply::from_packet(&m);
            let _ = shutdown::ShutdownReply::accepted().to_packet(&m);
            if let Ok((_, p)) = ic::parse_packet(&m, None) {
                let _ = negotiate::parse(p);
                let _ = heartbeat::seq(p);
                let _ = guest_service::read_operation(p);
                let _ = shutdown::ShutdownRequest::from_payload(p);
            }
            let mut store = KvpStore::new();
            if let Ok(reply) = store.handle_packet(&m, None) {
                let (h, payload) = ic::parse_packet(&reply, None).expect("a reply must parse");
                let (req, _) = ic::parse_packet(&m, None).unwrap();
                assert_eq!(
                    reply.len(),
                    HEADER_SIZE + kvp::PAYLOAD_SIZE,
                    "{name} bit {bit}"
                );
                assert_eq!(payload.len(), kvp::PAYLOAD_SIZE);
                assert_eq!(h.transaction_id, req.transaction_id);
                assert_eq!(h.flags, REPLY_FLAGS);
                assert_eq!(h.msg_type, kvp::MESSAGE_TYPE);
            }
            for pool in 0..kvp::POOL_COUNT {
                assert!(store.len(pool) <= MAX_ITEMS_PER_POOL);
            }
        }
    }
    assert!(flips > 10_000, "flips {flips}");
}

/// Random valid KVP values round-trip through every builder and parser, byte for byte, and what the parsers return
/// is inside the documented caps whatever the input was.
#[test]
fn kvp_builders_and_parsers_round_trip_over_random_valid_values() {
    let mut rng = Rng::new(0xC0FF_EE00);
    for i in 0..3_000u32 {
        let key = random_key(&mut rng, false);
        let (t, v) = random_value(&mut rng);
        assert!(kvp::is_valid_key(&key) && kvp::is_valid_value(t, &v));
        let pool = if rng.below(2) == 0 { 0 } else { 3 };

        let set = kvp::build_set(pool, t, &key, &v).unwrap();
        assert_eq!(set.len(), kvp::PAYLOAD_SIZE);
        let parsed = kvp::parse_set(&set).unwrap();
        assert_eq!((parsed.pool, parsed.value_type), (pool, t));
        assert_eq!(
            (parsed.key.as_slice(), parsed.value.as_slice()),
            (key.as_slice(), v.as_slice())
        );
        assert!(parsed.key.len() <= kvp::KEY_BYTES && parsed.value.len() <= kvp::VALUE_BYTES);

        let del = kvp::build_delete(pool, &key).unwrap();
        assert_eq!(
            kvp::parse_key_only(&del, kvp::Operation::Delete),
            Ok((pool, key.clone()))
        );
        // The wrong expected operation is refused, not misread.
        assert_eq!(
            kvp::parse_key_only(&del, kvp::Operation::Get),
            Err(IcError::Invalid)
        );
        assert_eq!(kvp::parse_set(&del), Err(IcError::Invalid));

        let get = kvp::build_get(pool, &key).unwrap();
        assert_eq!(
            kvp::parse_key_only(&get, kvp::Operation::Get),
            Ok((pool, key.clone()))
        );

        let index = rng.next() as u32;
        let er = kvp::build_enumerate_reply(index, t, &key, &v).unwrap();
        let back = kvp::parse_enumerate_reply(&er).unwrap();
        assert_eq!((back.index, back.value_type), (index, t));
        assert_eq!(
            (back.key.as_slice(), back.value.as_slice()),
            (key.as_slice(), v.as_slice())
        );

        let enumerate = kvp::build_enumerate(pool, index).unwrap();
        assert_eq!(
            kvp::read_request_header(&enumerate),
            Ok((kvp::Operation::Enumerate, pool))
        );
        // Bytes the builders never write stay zero (no stale data in a reply to a guest).
        assert!(
            set[0x10 + key.len()..0x210].iter().all(|&b| b == 0),
            "iteration {i}"
        );
        assert!(
            set[0x210 + v.len()..].iter().all(|&b| b == 0),
            "iteration {i}"
        );
    }
}

/// The store reached through whole packets agrees with a `BTreeMap` model for set, delete, get and enumerate over a
/// small key alphabet (so keys collide), with the status of every reply predicted by the model.
#[test]
fn kvp_store_behind_packets_equals_a_btreemap_model() {
    let mut rng = Rng::new(0xDEAD_BEEF_1234);
    let mut store = KvpStore::new();
    let mut model: [KvpModel; 4] = Default::default();
    for step in 0..8_000u32 {
        let tid = rng.next() as u8;
        let key = random_key(&mut rng, true);
        let pool = rng.below(4) as u8;
        let (payload, expect): (Vec<u8>, u32) = match rng.below(5) {
            0 | 1 => {
                let (t, v) = random_value(&mut rng);
                let v = if v.len() > 40 { v[..40].to_vec() } else { v };
                let (t, v) = if t == kvp::TYPE_DWORD || t == kvp::TYPE_QWORD {
                    (t, v)
                } else {
                    // Re-terminate the truncated string: an even length ending in NUL, no earlier NUL.
                    let mut w: Vec<u8> = v.chunks_exact(2).take(10).flatten().copied().collect();
                    if w.len() < 2 || w[w.len() - 2..] != [0, 0] {
                        w.truncate(w.len() & !1);
                        w.extend_from_slice(&[0, 0]);
                    }
                    (t, w)
                };
                if !kvp::is_valid_value(t, &v) {
                    continue;
                }
                let Ok(p) = kvp::build_set(if pool == 0 { 0 } else { 3 }, t, &key, &v) else {
                    continue;
                };
                let eff = p[1];
                model[usize::from(eff)].insert(key.clone(), (t, v));
                (p, kvp::STATUS_OK)
            }
            2 => {
                let eff = if pool == 0 { 0 } else { 3 };
                let p = kvp::build_delete(eff, &key).unwrap();
                let s = if model[usize::from(eff)].remove(&key).is_some() {
                    kvp::STATUS_OK
                } else {
                    kvp::STATUS_NOT_FOUND
                };
                (p, s)
            }
            3 => {
                let p = kvp::build_get(pool, &key).unwrap();
                let s = if model[usize::from(pool)].contains_key(&key) {
                    kvp::STATUS_OK
                } else {
                    kvp::STATUS_NOT_FOUND
                };
                (p, s)
            }
            _ => {
                let index = rng.below(6) as u32;
                let p = kvp::build_enumerate(pool, index).unwrap();
                let s = if (index as usize) < model[usize::from(pool)].len() {
                    kvp::STATUS_OK
                } else {
                    kvp::STATUS_NO_MORE_ITEMS
                };
                (p, s)
            }
        };
        let reply = store
            .handle_packet(&kvp_packet(&payload, tid), None)
            .unwrap();
        let (h, body) = ic::parse_packet(&reply, None).unwrap();
        assert_eq!((h.status, h.transaction_id), (expect, tid), "step {step}");
        if payload[0] == 3 && expect == kvp::STATUS_OK {
            let r = kvp::parse_enumerate_reply(body).unwrap();
            let (mk, (mt, mv)) = model[usize::from(payload[1])]
                .iter()
                .nth(r.index as usize)
                .unwrap();
            assert_eq!(
                (&r.key, r.value_type, &r.value),
                (mk, *mt, mv),
                "step {step}"
            );
        }
        for p in 0..4u8 {
            assert_eq!(
                store.len(p),
                model[usize::from(p)].len(),
                "step {step} pool {p}"
            );
        }
    }
}

/// Negotiation: random lists round-trip, a parse of any prefix or extension of a valid payload is refused, and the
/// two pick functions return only a version both sides offered, `pick_highest` the maximum of the intersection.
#[test]
fn negotiation_round_trips_and_pick_returns_a_common_maximum() {
    let mut rng = Rng::new(0x1357_9BDF);
    let ver = |rng: &mut Rng| IcVersion::new(rng.below(5) as u16, rng.below(3) as u16);
    for _ in 0..3_000 {
        let f: Vec<_> = (0..=rng.below(8)).map(|_| ver(&mut rng)).collect();
        let m: Vec<_> = (0..=rng.below(8)).map(|_| ver(&mut rng)).collect();
        let p = negotiate::build(&f, &m).unwrap();
        assert_eq!(p.len(), 8 + 4 * (f.len() + m.len()));
        assert_eq!(negotiate::parse(&p), Ok((f.clone(), m.clone())));
        assert!(negotiate::parse(&p[..p.len() - 1]).is_err());
        let mut longer = p.clone();
        longer.push(0);
        assert!(negotiate::parse(&longer).is_err());

        let theirs: Vec<_> = (0..rng.below(8)).map(|_| ver(&mut rng)).collect();
        let common: Vec<_> = f.iter().filter(|v| theirs.contains(v)).collect();
        match (
            negotiate::pick(&f, &theirs),
            negotiate::pick_highest(&f, &theirs),
        ) {
            (None, None) => assert!(common.is_empty()),
            (Some(a), Some(b)) => {
                assert!(f.contains(&a) && theirs.contains(&a));
                assert_eq!(Some(&b), common.iter().copied().max());
            }
            other => panic!("pick and pick_highest disagree on existence: {other:?}"),
        }
    }
    // Oversized lists are refused by the builder rather than truncated.
    let many = vec![IcVersion::new(1, 0); negotiate::MAX_VERSIONS + 1];
    assert_eq!(
        negotiate::build(&many, &[IcVersion::new(1, 0)]),
        Err(IcError::Invalid)
    );
    assert_eq!(
        negotiate::build(&[], &[IcVersion::new(1, 0)]),
        Err(IcError::Invalid)
    );
}

/// Guest-service and shutdown payloads built from random valid fields read back unchanged; the reader never accepts a
/// payload whose length it did not build for that operation.
#[test]
fn guest_service_and_shutdown_round_trip_over_random_fields() {
    let mut rng = Rng::new(0xABCD_EF01);
    for _ in 0..1_500 {
        let mut job = [0u8; 16];
        job.copy_from_slice(&rng.bytes(16));
        let clen = rng.below(guest_service::MAX_CHUNK as u64 + 1) as usize;
        let chunk = rng.bytes(clen);
        let w = guest_service::build_write(job, rng.next(), &chunk).unwrap();
        assert_eq!(w.len(), guest_service::WRITE_SIZE);
        assert_eq!(
            guest_service::read_operation(&w),
            Ok((guest_service::Operation::Write, job))
        );
        assert_eq!(
            guest_service::read_operation(&w[..w.len() - 1]),
            Err(IcError::SizeMismatch)
        );
        let path: String = (0..rng.below(100))
            .map(|_| char::from(b'a' + rng.below(26) as u8))
            .collect();
        let s =
            guest_service::build_start(job, &path, &path, rng.next() as u32, rng.next()).unwrap();
        assert_eq!(
            guest_service::read_operation(&s),
            Ok((guest_service::Operation::Start, job))
        );
        for op in [guest_service::Operation::Op2, guest_service::Operation::Op3] {
            let sh = guest_service::build_short(op, job).unwrap();
            assert_eq!(guest_service::read_operation(&sh), Ok((op, job)));
        }

        let n = rng.below(shutdown::MESSAGE_BYTES as u64) as usize;
        let message: String = (0..n)
            .map(|_| char::from(b' ' + rng.below(94) as u8))
            .collect();
        let req = shutdown::ShutdownRequest {
            reason_code: rng.next() as u32,
            timeout_seconds: rng.next() as u32,
            flags: rng.next() as u32,
            message,
        };
        let packet = req.to_packet(rng.next() as u8).unwrap();
        let (_, payload) = ic::parse_packet(&packet, None).unwrap();
        assert_eq!(
            shutdown::ShutdownRequest::from_payload(payload).as_ref(),
            Ok(&req)
        );
        let reply = shutdown::ShutdownReply {
            status: rng.next() as u32,
        }
        .to_packet(&packet)
        .unwrap();
        let (rh, _) = shutdown::ShutdownReply::from_packet(&reply).unwrap();
        assert_eq!(
            rh.transaction_id,
            ic::parse_packet(&packet, None).unwrap().0.transaction_id
        );
    }
}
