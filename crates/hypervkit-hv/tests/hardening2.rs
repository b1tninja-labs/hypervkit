//! Second round of seeded hostile-guest tests for `hypervkit-hv`. Round one (`hardening.rs`) fuzzed the parsers for
//! panics; this round states invariants and checks them against oracles: exact-length acceptance of every IC payload,
//! every truncation of a valid packet, the negotiation counts and version arrays, the oversized and odd-length KVP
//! fields, the per-pool and total-memory caps under set and delete floods (against a model), hostile SynIC pages,
//! hypercall control words, the CPUID override table and the MSR index helpers.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts. Every scenario is
//! run twice and the digests compared, so a result that depends on anything but the seed fails.
//!
//! The crate has no time-synchronisation codec (`ic.rs` holds negotiation, heartbeat, KVP, shutdown and guest
//! service), so there is nothing of that kind to test here.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::similar_names, clippy::too_many_lines)]
#![allow(clippy::many_single_char_names, clippy::type_complexity)]

use std::collections::BTreeMap;

use hypervkit_hv::cpuid::{self, CpuidResult2, RESULT2_SIZE};
use hypervkit_hv::hypercall;
use hypervkit_hv::ic::{
    self, HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, MAX_PACKET, MAX_PAYLOAD,
    guest_service, heartbeat, kvp, negotiate, shutdown,
};
use hypervkit_hv::msr;
use hypervkit_hv::synic::{
    self, DeliverError, Delivery, EVENT_FLAGS_BYTES_PER_SINT, EVENT_FLAGS_PAGE_SIZE,
    EventFlagsPage, MESSAGE_PAGE_SIZE, MESSAGE_PAYLOAD_MAX, MESSAGE_SLOT_SIZE, MessagePage,
    SINT_COUNT,
};

/// xorshift64*: small, fixed-seed, good enough to wander the input space.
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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn edge32(&mut self) -> u32 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u32::MAX,
            3 => 0x7fff_ffff,
            4 => 0x8000_0000,
            5 => self.below(1100) as u32,
            _ => self.next() as u32,
        }
    }
    fn edge64(&mut self) -> u64 {
        match self.below(6) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::MAX - self.below(5000),
            3 => self.below(5000),
            4 => u64::from(self.edge32()),
            _ => self.next(),
        }
    }
}

/// FNV-1a over everything a scenario observed, for the run-twice determinism check.
#[derive(Clone, Copy)]
struct Digest(u64);

impl Digest {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn eat(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    fn eat_u64(&mut self, v: u64) {
        self.eat(&v.to_le_bytes());
    }
}

/// Runs a scenario twice and demands the same digest.
fn deterministic(scenario: impl Fn() -> u64) {
    assert_eq!(
        scenario(),
        scenario(),
        "the scenario is not a function of its seed"
    );
}

fn code(r: &Result<impl Sized, IcError>) -> u64 {
    match r {
        Ok(_) => 100,
        Err(e) => *e as u64,
    }
}

/// A valid request packet of `msg_type` around `payload`.
fn packet(msg_type: u16, payload: &[u8], txn: u8) -> Vec<u8> {
    ic::write_packet(
        &IcHeader::request(msg_type, payload.len() as u16, txn),
        payload,
    )
    .unwrap()
}

// ---- IC framing and every payload at every length ----------------------------------------------------------------

#[test]
fn every_ic_payload_parser_accepts_exactly_its_sizes_for_lengths_0_to_4096() {
    deterministic(|| {
        let mut rng = Rng::new(0x1c_2026);
        let mut d = Digest::new();
        for len in 0..=4096usize {
            let p = rng.bytes(len);
            // Heartbeat: exactly 40 bytes.
            let hb = heartbeat::seq(&p);
            assert_eq!(
                hb.is_ok(),
                len == heartbeat::PAYLOAD_SIZE,
                "heartbeat {len}"
            );
            d.eat_u64(code(&hb));
            // KVP: exactly the fixed size reaches the field parsers, whatever the content.
            let hdr = kvp::read_request_header(&p);
            if len != kvp::PAYLOAD_SIZE {
                assert_eq!(hdr, Err(IcError::SizeMismatch), "kvp header {len}");
                assert_eq!(
                    kvp::parse_enumerate_reply(&p),
                    Err(IcError::SizeMismatch),
                    "{len}"
                );
                assert_eq!(kvp::parse_set(&p).unwrap_err(), IcError::SizeMismatch);
                assert_eq!(
                    kvp::parse_key_only(&p, kvp::Operation::Get).unwrap_err(),
                    IcError::SizeMismatch
                );
                // A hostile length never makes the store panic and always yields a fixed-size reply.
                let mut store = kvp::KvpStore::new();
                let r = store.handle_request(&p);
                assert_eq!(r.status, kvp::STATUS_INVALID);
                assert_eq!(r.payload.len(), kvp::PAYLOAD_SIZE);
            }
            d.eat_u64(code(&hdr));
            // Shutdown: exactly the fixed size, then a NUL-terminated UTF-8 message.
            let sd = shutdown::ShutdownRequest::from_payload(&p);
            if len != shutdown::PAYLOAD_SIZE {
                assert_eq!(
                    *sd.as_ref().unwrap_err(),
                    IcError::SizeMismatch,
                    "shutdown {len}"
                );
            }
            d.eat_u64(code(&sd));
            // Guest service: the size must be the one the operation uses.
            let gs = guest_service::read_operation(&p);
            if len < guest_service::SHORT_SIZE {
                assert_eq!(gs.unwrap_err(), IcError::Truncated);
            } else if let Ok((op, _)) = gs {
                let want = match op {
                    guest_service::Operation::Start => guest_service::START_SIZE,
                    guest_service::Operation::Write => guest_service::WRITE_SIZE,
                    _ => guest_service::SHORT_SIZE,
                };
                assert_eq!(len, want);
            }
            d.eat_u64(code(&gs));
            // Negotiation: the length must agree with the counts, which the content decides.
            let ng = negotiate::parse(&p);
            if len < 8 {
                assert_eq!(*ng.as_ref().unwrap_err(), IcError::Truncated);
            }
            d.eat_u64(code(&ng));
            // The packet writer and reader: payload sizes up to the cap are framed.
            if len <= MAX_PAYLOAD && len > 0 {
                let w = ic::write_packet(&IcHeader::request(5, len as u16, 1), &p).unwrap();
                assert_eq!(w.len(), HEADER_SIZE + len);
                let (h, body) = ic::parse_packet(&w, None).unwrap();
                assert_eq!((usize::from(h.payload_size), body), (len, &p[..]));
            }
        }
        d.0
    });
}

#[test]
fn every_truncation_of_a_valid_packet_is_refused_and_never_panics() {
    let mut rng = Rng::new(0x7242);
    let job = [9u8; 16];
    let key = kvp::utf16z("key");
    let valid: Vec<(u16, Vec<u8>)> = vec![
        (
            heartbeat::MESSAGE_TYPE,
            heartbeat::build_request(7).to_vec(),
        ),
        (
            kvp::MESSAGE_TYPE,
            kvp::build_set(0, kvp::TYPE_STRING, &key, &kvp::utf16z("v")).unwrap(),
        ),
        (
            shutdown::MESSAGE_TYPE,
            shutdown::ShutdownRequest {
                reason_code: 1,
                timeout_seconds: 2,
                flags: 1,
                message: "bye".into(),
            }
            .to_payload()
            .unwrap(),
        ),
        (
            guest_service::MESSAGE_TYPE,
            guest_service::build_write(job, 1, b"data").unwrap(),
        ),
        (
            ic::NEGOTIATE_TYPE,
            negotiate::build(&negotiate::HOST_FRAME_VERSIONS, &[IcVersion::new(4, 0)]).unwrap(),
        ),
    ];
    for (ty, payload) in &valid {
        let full = packet(*ty, payload, 3);
        for cut in 0..full.len() {
            let r = ic::parse_packet(&full[..cut], None);
            // Never accepted: the declared payload size no longer matches (or the header is short).
            assert!(r.is_err(), "type {ty} cut {cut}");
            if cut < HEADER_SIZE {
                assert_eq!(r.unwrap_err(), IcError::Truncated);
                assert_eq!(
                    IcHeader::parse_prefix(&full[..cut]).unwrap_err(),
                    IcError::Truncated
                );
            } else {
                assert_eq!(r.unwrap_err(), IcError::SizeMismatch);
                // The prefix reader still decodes a header from a partial capture.
                assert!(IcHeader::parse_prefix(&full[..cut]).is_ok());
            }
            // Handlers that take a packet refuse it too.
            assert!(
                kvp::KvpStore::new()
                    .handle_packet(&full[..cut], None)
                    .is_err()
            );
            assert!(shutdown::ShutdownReply::from_packet(&full[..cut]).is_err());
            assert!(
                shutdown::ShutdownReply::accepted()
                    .to_packet(&full[..cut])
                    .is_err()
            );
        }
        // Trailing bytes are refused the same way.
        for extra in 1..=8usize {
            let mut longer = full.clone();
            longer.extend(rng.bytes(extra));
            assert_eq!(
                ic::parse_packet(&longer, None).unwrap_err(),
                IcError::SizeMismatch
            );
        }
        assert!(ic::parse_packet(&full, None).is_ok());
    }
    // Over MAX_PACKET is refused as too long before any field is looked at.
    for n in [MAX_PACKET + 1, MAX_PACKET + 100, 0x1_0000, 0x2_0000] {
        assert_eq!(
            ic::parse_packet(&vec![0u8; n], None).unwrap_err(),
            IcError::TooLong
        );
    }
}

#[test]
fn framework_and_message_versions_are_checked_against_the_agreed_pair() {
    deterministic(|| {
        let mut rng = Rng::new(0xf4a3);
        let mut d = Digest::new();
        for _ in 0..20_000 {
            let agreed = IcVersions {
                frame: IcVersion::new(rng.below(6) as u16, rng.below(3) as u16),
                message: IcVersion::new(rng.below(6) as u16, rng.below(3) as u16),
            };
            let mut h = IcHeader::request(rng.below(4) as u16, 4, rng.byte());
            match rng.below(4) {
                0 => {}
                1 => {
                    h.frame = agreed.frame;
                    h.message = agreed.message;
                }
                2 => {
                    h.frame = IcVersion::new(rng.next() as u16, rng.next() as u16);
                    h.message = IcVersion::new(rng.next() as u16, rng.next() as u16);
                }
                _ => {
                    h.frame = IcVersion::new(rng.below(6) as u16, rng.below(3) as u16);
                    h.message = IcVersion::new(rng.below(6) as u16, rng.below(3) as u16);
                }
            }
            let p = ic::write_packet(&h, &[1, 2, 3, 4]).unwrap();
            let zero = h.frame == IcVersion::new(0, 0) && h.message == IcVersion::new(0, 0);
            let matches = h.frame == agreed.frame && h.message == agreed.message;
            let r = ic::parse_packet(&p, Some(&agreed));
            // The documented rule: negotiation messages (type 0) are never checked; others need zero or the pair.
            let ok = h.msg_type == ic::NEGOTIATE_TYPE || zero || matches;
            assert_eq!(r.is_ok(), ok, "{h:?} vs {agreed:?}");
            if !ok {
                assert_eq!(r.unwrap_err(), IcError::VersionMismatch);
            }
            // Without an agreement nothing is checked.
            assert!(ic::parse_packet(&p, None).is_ok());
            d.eat_u64(code(&r));
        }
        d.0
    });
}

#[test]
fn negotiation_with_huge_counts_never_allocates_more_than_the_cap() {
    deterministic(|| {
        let mut rng = Rng::new(0x9e90);
        let mut d = Digest::new();
        let counts = [
            0u16, 1, 2, 63, 64, 65, 255, 256, 1000, 0x7fff, 0x8000, 0xffff,
        ];
        for _ in 0..40_000 {
            let f = if rng.below(2) == 0 {
                counts[rng.below(counts.len() as u64) as usize]
            } else {
                rng.next() as u16
            };
            let m = if rng.below(2) == 0 {
                counts[rng.below(counts.len() as u64) as usize]
            } else {
                rng.next() as u16
            };
            // Body size: the honest one, off by a little, or arbitrary; never more than 4 KiB so the test, not the
            // codec, bounds the input.
            let honest = 8 + 4 * (usize::from(f) + usize::from(m));
            let len = match rng.below(4) {
                0 => honest.min(4096),
                1 => (honest + rng.below(9) as usize).saturating_sub(4).min(4096),
                2 => rng.below(4097) as usize,
                _ => 8,
            };
            let mut p = rng.bytes(len);
            if len >= 4 {
                p[0..2].copy_from_slice(&f.to_le_bytes());
                p[2..4].copy_from_slice(&m.to_le_bytes());
            }
            let r = negotiate::parse(&p);
            let valid = len >= 8
                && (1..=negotiate::MAX_VERSIONS).contains(&usize::from(f))
                && (1..=negotiate::MAX_VERSIONS).contains(&usize::from(m))
                && len == honest;
            assert_eq!(r.is_ok(), valid, "f={f} m={m} len={len}");
            if let Ok((fv, mv)) = &r {
                assert_eq!((fv.len(), mv.len()), (usize::from(f), usize::from(m)));
                // Documented cap on what a hostile guest can make the host hold.
                assert!(fv.capacity() <= negotiate::MAX_VERSIONS);
                assert!(mv.capacity() <= negotiate::MAX_VERSIONS);
                let built = negotiate::build(fv, mv).unwrap();
                assert_eq!(built.len(), len);
                assert_eq!(negotiate::parse(&built).unwrap(), (fv.clone(), mv.clone()));
                let a = negotiate::pick(fv, mv);
                let b = negotiate::pick_highest(fv, mv);
                if let (Some(a), Some(b)) = (a, b) {
                    assert!(a <= b);
                }
                assert_eq!(a.is_some(), b.is_some());
            }
            d.eat_u64(code(&r));
        }
        // Lists of every length round trip.
        for n in 1..=negotiate::MAX_VERSIONS {
            let list: Vec<IcVersion> = (0..n)
                .map(|i| IcVersion::new(i as u16, (i * 3) as u16))
                .collect();
            let body = negotiate::build(&list, &list).unwrap();
            assert_eq!(negotiate::parse(&body).unwrap(), (list.clone(), list));
        }
        d.0
    });
}

#[test]
fn version_words_round_trip_for_random_values() {
    let mut rng = Rng::new(0x7e7);
    for _ in 0..10_000 {
        let w = rng.next() as u32;
        let v = IcVersion::from_wire(w);
        assert_eq!(v.to_wire(), w);
        assert_eq!(u32::from(v.major), w & 0xffff);
        assert_eq!(u32::from(v.minor), w >> 16);
    }
}

// ---- heartbeat -------------------------------------------------------------------------------------------------

#[test]
fn heartbeat_reply_validity_is_exactly_seq_plus_one_at_every_wrap() {
    let mut rng = Rng::new(0x4842);
    for _ in 0..10_000 {
        let s = rng.edge64();
        let mut reply = rng.bytes(heartbeat::PAYLOAD_SIZE);
        reply[..8].copy_from_slice(&s.wrapping_add(1).to_le_bytes());
        assert!(heartbeat::is_valid_reply(s, &reply));
        assert_eq!(heartbeat::seq(&heartbeat::build_request(s)).unwrap(), s);
        let off = s ^ (1 << rng.below(64));
        assert_eq!(heartbeat::is_valid_reply(off, &reply), off == s);
        // Any other length is never valid.
        let n = rng.below(130) as usize;
        if n != heartbeat::PAYLOAD_SIZE {
            assert!(!heartbeat::is_valid_reply(s, &rng.bytes(n)));
        }
    }
}

// ---- KVP: oversized and odd lengths ------------------------------------------------------------------------------

/// A set request whose fields are written verbatim, so sizes the builders refuse can be sent.
fn raw_set(pool: u8, ty: u32, key_size: u32, value_size: u32, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; kvp::PAYLOAD_SIZE];
    p[0] = 1;
    p[1] = pool;
    p[4..8].copy_from_slice(&ty.to_le_bytes());
    p[8..12].copy_from_slice(&key_size.to_le_bytes());
    p[12..16].copy_from_slice(&value_size.to_le_bytes());
    let k = key.len().min(0x200);
    p[0x10..0x10 + k].copy_from_slice(&key[..k]);
    let v = value.len().min(0x800);
    p[0x210..0x210 + v].copy_from_slice(&value[..v]);
    p
}

/// `n` bytes of non-NUL UTF-16 units with a NUL unit at the end (an odd `n` leaves a stray byte last).
fn utf16_filled(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    for c in v.chunks_exact_mut(2) {
        c.copy_from_slice(&0x0041u16.to_le_bytes());
    }
    if n >= 2 {
        let z = n - n % 2;
        v[z - 2] = 0;
        v[z - 1] = 0;
    }
    v
}

#[test]
fn kvp_set_accepts_exactly_the_documented_key_and_value_sizes() {
    // Key sizes: every size from 0 to 0x210 and the huge edges; the key text is well formed for its size, so the size is
    // the only reason to refuse.
    let value = kvp::utf16z("v");
    for key_size in (0u32..=0x210).chain([0x7fff_ffff, 0x8000_0000, u32::MAX, u32::MAX - 1]) {
        let key = utf16_filled(key_size.min(0x200) as usize);
        let p = raw_set(
            0,
            kvp::TYPE_STRING,
            key_size,
            value.len() as u32,
            &key,
            &value,
        );
        let want = (4..=0x200).contains(&key_size) && key_size % 2 == 0;
        assert_eq!(kvp::parse_set(&p).is_ok(), want, "key size {key_size:#x}");
        let r = kvp::KvpStore::new().handle_request(&p);
        assert_eq!(
            r.status == kvp::STATUS_OK,
            want,
            "key size {key_size:#x} via the store"
        );
        assert_eq!(r.payload.len(), kvp::PAYLOAD_SIZE);
    }
    // Value sizes per type: strings 2..=0x800 and even; dword exactly 4; qword exactly 8; anything else refused.
    let key = kvp::utf16z("k");
    for ty in [0u32, 1, 2, 3, 4, 5, 11, 12, 0x8000_0001, u32::MAX] {
        for vs in (0u32..=0x810).chain([0x7fff_ffff, 0x8000_0000, u32::MAX]) {
            let val = if matches!(ty, 1 | 2) {
                utf16_filled(vs.min(0x800) as usize)
            } else {
                vec![0xa5u8; vs.min(0x800) as usize]
            };
            let p = raw_set(1, ty, 4, vs, &key, &val);
            let want = match ty {
                1 | 2 => (2..=0x800).contains(&vs) && vs % 2 == 0,
                4 => vs == 4,
                11 => vs == 8,
                _ => false,
            };
            assert_eq!(kvp::parse_set(&p).is_ok(), want, "type {ty} size {vs:#x}");
        }
    }
}

#[test]
fn kvp_key_only_and_enumerate_reply_refuse_oversized_and_odd_sizes() {
    for size in (0u32..=0x210).chain([u32::MAX, 0x8000_0000, 0x7fff_ffff]) {
        let key = utf16_filled(size.min(0x200) as usize);
        let want = (4..=0x200).contains(&size) && size % 2 == 0;
        for (op, byte) in [(kvp::Operation::Delete, 2u8), (kvp::Operation::Get, 0)] {
            let mut p = vec![0u8; kvp::PAYLOAD_SIZE];
            p[0] = byte;
            p[1] = 2;
            p[4..8].copy_from_slice(&size.to_le_bytes());
            p[8..8 + key.len()].copy_from_slice(&key);
            assert_eq!(
                kvp::parse_key_only(&p, op).is_ok(),
                want,
                "{op:?} size {size:#x}"
            );
        }
        // The enumerate reply carries the key size at 0xc and the value size at 0x10.
        let mut q = vec![0u8; kvp::PAYLOAD_SIZE];
        q[8..12].copy_from_slice(&kvp::TYPE_STRING.to_le_bytes());
        q[0xc..0x10].copy_from_slice(&size.to_le_bytes());
        q[0x10..0x14].copy_from_slice(&2u32.to_le_bytes());
        q[0x14..0x14 + key.len()].copy_from_slice(&key);
        assert_eq!(kvp::parse_enumerate_reply(&q).is_ok(), want, "{size:#x}");
    }
}

#[test]
fn kvp_odd_length_and_unterminated_utf16_is_refused_by_the_validators() {
    let mut rng = Rng::new(0x0dd);
    for _ in 0..30_000 {
        let n = rng.below(0x820) as usize;
        let mut b = rng.bytes(n);
        // Mostly non-NUL bytes so a stray terminator does not decide the outcome.
        for x in &mut b {
            if *x == 0 && rng.below(8) != 0 {
                *x = 1;
            }
        }
        if rng.below(2) == 0 && n >= 2 {
            b[n - 2] = 0;
            b[n - 1] = 0;
        }
        let units_ok = n % 2 == 0
            && n >= 2
            && b[n - 2..] == [0, 0]
            && b[..n - 2].chunks_exact(2).all(|c| c != [0, 0]);
        assert_eq!(
            kvp::is_valid_value(kvp::TYPE_STRING, &b),
            units_ok && n <= 0x800
        );
        assert_eq!(
            kvp::is_valid_value(kvp::TYPE_EXPAND_STRING, &b),
            units_ok && n <= 0x800
        );
        assert_eq!(kvp::is_valid_key(&b), units_ok && (4..=0x200).contains(&n));
        if n % 2 == 1 {
            assert!(!kvp::is_valid_key(&b) && !kvp::is_valid_value(1, &b));
        }
    }
}

#[test]
fn kvp_enumerate_at_index_u32_max_and_around_the_end_of_a_pool() {
    let mut store = kvp::KvpStore::new();
    for i in 0..10u32 {
        store
            .set(
                2,
                kvp::TYPE_DWORD,
                &kvp::utf16z(&format!("k{i}")),
                &i.to_le_bytes(),
            )
            .unwrap();
    }
    for pool in 0..kvp::POOL_COUNT {
        let len = store.len(pool) as u32;
        for index in [
            0,
            1,
            len.saturating_sub(1),
            len,
            len + 1,
            0xffff,
            0x1_0000,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX - 1,
            u32::MAX,
        ] {
            let r = store.handle_request(&kvp::build_enumerate(pool, index).unwrap());
            assert_eq!(r.payload.len(), kvp::PAYLOAD_SIZE);
            if index < len {
                assert_eq!(r.status, kvp::STATUS_OK, "pool {pool} index {index}");
                let e = kvp::parse_enumerate_reply(&r.payload).unwrap();
                assert_eq!(e.index, index);
            } else {
                assert_eq!(
                    r.status,
                    kvp::STATUS_NO_MORE_ITEMS,
                    "pool {pool} index {index}"
                );
            }
            assert_eq!(store.enumerate(pool, index).is_some(), index < len);
        }
    }
    // A full pool is walked with a u32::MAX index without growing.
    for i in 0..kvp::MAX_ITEMS_PER_POOL {
        store
            .set(
                0,
                kvp::TYPE_DWORD,
                &kvp::utf16z(&format!("f{i:05}")),
                &[0; 4],
            )
            .unwrap();
    }
    assert!(store.enumerate(0, u32::MAX).is_none());
    assert!(
        store
            .enumerate(0, kvp::MAX_ITEMS_PER_POOL as u32 - 1)
            .is_some()
    );
    assert!(store.enumerate(0, kvp::MAX_ITEMS_PER_POOL as u32).is_none());
    assert_eq!(store.len(0), kvp::MAX_ITEMS_PER_POOL);
}

/// Everything a store holds, by walking `enumerate`: item count and the bytes of keys and values.
fn store_footprint(store: &kvp::KvpStore) -> (usize, usize) {
    let (mut items, mut bytes) = (0usize, 0usize);
    for pool in 0..kvp::POOL_COUNT {
        let mut i = 0u32;
        while let Some((k, _, v)) = store.enumerate(pool, i) {
            items += 1;
            bytes += k.len() + v.len();
            i += 1;
        }
        assert_eq!(i as usize, store.len(pool));
    }
    (items, bytes)
}

/// A request with its pool written verbatim, for pools the builders refuse (1 and 2).
fn with_pool(mut req: Vec<u8>, pool: u8) -> Vec<u8> {
    req[1] = pool;
    req
}

#[test]
fn kvp_set_and_delete_floods_follow_a_model_and_stay_inside_the_caps() {
    // The most the store can ever hold: every pool full of maximum-size keys and values.
    let max_items = usize::from(kvp::POOL_COUNT) * kvp::MAX_ITEMS_PER_POOL;
    let max_bytes = max_items * (kvp::KEY_BYTES + kvp::VALUE_BYTES);
    deterministic(|| {
        let mut rng = Rng::new(0xf100d);
        let mut store = kvp::KvpStore::new();
        // The model: what each pool should hold, by key.
        let mut model: [BTreeMap<Vec<u8>, (u32, Vec<u8>)>; 4] = Default::default();
        let mut d = Digest::new();
        let mut refused_at_cap = 0u32;
        // More distinct keys than one pool may hold, so the cap is hit and passed.
        let key_space = kvp::MAX_ITEMS_PER_POOL as u64 * 3;
        let big = kvp::utf16z(&"v".repeat(1023));
        for step in 0..24_000u32 {
            let pool = rng.below(4) as u8;
            let kn = rng.below(key_space);
            let key = kvp::utf16z(&format!("{kn:06}{}", "k".repeat(249)));
            assert!(kvp::is_valid_key(&key));
            // A flood of sets in the first two thirds, a flood of deletes after.
            let delete = if step < 16_000 {
                rng.below(10) == 0
            } else {
                rng.below(10) != 0
            };
            let req = if delete {
                kvp::build_delete(0, &key).unwrap()
            } else if rng.below(4) == 0 {
                kvp::build_set(0, kvp::TYPE_QWORD, &key, &rng.next().to_le_bytes()).unwrap()
            } else {
                kvp::build_set(0, kvp::TYPE_STRING, &key, &big).unwrap()
            };
            let req = with_pool(req, pool);
            let reply = store.handle_request(&req);
            assert_eq!(reply.payload.len(), kvp::PAYLOAD_SIZE);
            let m = &mut model[usize::from(pool)];
            let expect = if delete {
                if m.remove(&key).is_some() {
                    kvp::STATUS_OK
                } else {
                    kvp::STATUS_NOT_FOUND
                }
            } else {
                let s = kvp::parse_set(&req).unwrap();
                if m.len() >= kvp::MAX_ITEMS_PER_POOL && !m.contains_key(&s.key) {
                    refused_at_cap += 1;
                    kvp::STATUS_INVALID
                } else {
                    m.insert(s.key, (s.value_type, s.value));
                    kvp::STATUS_OK
                }
            };
            assert_eq!(reply.status, expect, "step {step}");
            for p in 0..kvp::POOL_COUNT {
                assert_eq!(store.len(p), model[usize::from(p)].len());
                assert!(store.len(p) <= kvp::MAX_ITEMS_PER_POOL);
            }
            d.eat_u64(u64::from(reply.status));
        }
        let (items, bytes) = store_footprint(&store);
        assert!(items <= max_items && bytes <= max_bytes, "{items} {bytes}");
        // The flood did reach the cap, so the checks above were not vacuous.
        assert!(refused_at_cap > 0);
        // Contents match the model, key for key and in key order.
        for p in 0..kvp::POOL_COUNT {
            let got: Vec<_> = (0..store.len(p) as u32)
                .map(|i| {
                    let (k, t, v) = store.enumerate(p, i).unwrap();
                    (k.to_vec(), (t, v.to_vec()))
                })
                .collect();
            let want: Vec<_> = model[usize::from(p)].clone().into_iter().collect();
            assert_eq!(got, want);
        }
        d.eat_u64(items as u64);
        d.0
    });
}

#[test]
fn kvp_store_set_api_flood_in_every_pool_holds_the_total_memory_bound() {
    let mut store = kvp::KvpStore::new();
    let value = kvp::utf16z(&"v".repeat(0x3ff));
    assert_eq!(value.len(), kvp::VALUE_BYTES);
    for pool in 0..kvp::POOL_COUNT {
        for i in 0..kvp::MAX_ITEMS_PER_POOL * 2 {
            let key = kvp::utf16z(&format!("{i:08}{}", "k".repeat(247)));
            assert_eq!(key.len(), kvp::KEY_BYTES);
            let r = store.set(pool, kvp::TYPE_STRING, &key, &value);
            assert_eq!(
                r.is_ok(),
                i < kvp::MAX_ITEMS_PER_POOL,
                "pool {pool} item {i}"
            );
        }
        assert_eq!(store.len(pool), kvp::MAX_ITEMS_PER_POOL);
    }
    let (items, bytes) = store_footprint(&store);
    assert_eq!(items, 4 * kvp::MAX_ITEMS_PER_POOL);
    assert_eq!(
        bytes,
        4 * kvp::MAX_ITEMS_PER_POOL * (kvp::KEY_BYTES + kvp::VALUE_BYTES)
    );
    // Replacing at the cap does not grow anything.
    let first = store.enumerate(0, 0).unwrap().0.to_vec();
    assert_eq!(store.set(0, kvp::TYPE_DWORD, &first, &[1; 4]), Ok(false));
    assert_eq!(store_footprint(&store).0, items);
    // Deleting a missing key never changes the store; deleting every key empties it.
    assert!(!store.delete(0, &kvp::utf16z("missing")));
    assert!(!store.delete(9, &first));
    for pool in 0..kvp::POOL_COUNT {
        while let Some((k, _, _)) = store.enumerate(pool, 0) {
            let k = k.to_vec();
            assert!(store.delete(pool, &k));
        }
    }
    assert!(store.is_empty());
}

#[test]
fn kvp_store_survives_random_requests_with_every_header_word_hostile() {
    deterministic(|| {
        let mut rng = Rng::new(0xbad_cafe);
        let mut store = kvp::KvpStore::new();
        let mut d = Digest::new();
        for _ in 0..30_000 {
            let mut p = rng.bytes(kvp::PAYLOAD_SIZE);
            p[0] = rng.byte() % 6;
            p[1] = rng.byte() % 6;
            for at in [4usize, 8, 0xc, 0x10] {
                if rng.below(2) == 0 {
                    p[at..at + 4].copy_from_slice(&rng.edge32().to_le_bytes());
                }
            }
            let r = store.handle_request(&p);
            assert_eq!(r.payload.len(), kvp::PAYLOAD_SIZE);
            d.eat_u64(u64::from(r.status));
            d.eat(&r.payload);
            for pool in 0..kvp::POOL_COUNT {
                assert!(store.len(pool) <= kvp::MAX_ITEMS_PER_POOL);
            }
        }
        d.0
    });
}

// ---- shutdown and guest service ---------------------------------------------------------------------------------

#[test]
fn shutdown_message_field_edges_and_reply_round_trips() {
    // A multi-byte character that straddles the 2047-byte limit is refused whole, never cut.
    for lead in 2040..=2050usize {
        let msg = format!("{}é", "a".repeat(lead));
        let r = shutdown::ShutdownRequest {
            reason_code: 0,
            timeout_seconds: 0,
            flags: 0,
            message: msg.clone(),
        };
        let ok = msg.len() < shutdown::MESSAGE_BYTES;
        assert_eq!(r.to_payload().is_ok(), ok, "lead {lead}");
        if let Ok(p) = r.to_payload() {
            assert_eq!(shutdown::ShutdownRequest::from_payload(&p).unwrap(), r);
        }
    }
    let mut rng = Rng::new(0x5d2);
    for _ in 0..8000 {
        let mut p = rng.bytes(shutdown::PAYLOAD_SIZE);
        // Terminate somewhere, or nowhere.
        match rng.below(3) {
            0 => p[12..].fill(0x41),
            _ => p[12 + rng.below(2048) as usize] = 0,
        }
        let r = shutdown::ShutdownRequest::from_payload(&p);
        let text = &p[12..];
        let nul = text.iter().position(|&b| b == 0);
        let valid = nul.is_some_and(|n| std::str::from_utf8(&text[..n]).is_ok());
        assert_eq!(r.is_ok(), valid);
        if let Ok(req) = r {
            assert!(req.message.len() < shutdown::MESSAGE_BYTES);
            assert_eq!(req.is_forced(), req.flags & 1 != 0);
            let again =
                shutdown::ShutdownRequest::from_payload(&req.to_payload().unwrap()).unwrap();
            assert_eq!(again, req);
            let pkt = req.to_packet(rng.byte()).unwrap();
            let status = rng.edge32();
            let reply = shutdown::ShutdownReply { status }.to_packet(&pkt).unwrap();
            let (h, rep) = shutdown::ShutdownReply::from_packet(&reply).unwrap();
            assert_eq!((rep.status, h.status), (status, status));
            assert_eq!(rep.is_accepted(), status == 0);
            // A reply is not a request, and a request is not a reply.
            assert!(
                shutdown::ShutdownReply::accepted()
                    .to_packet(&reply)
                    .is_err()
            );
            assert!(shutdown::ShutdownReply::from_packet(&pkt).is_err());
        }
    }
}

#[test]
fn guest_service_builders_and_reader_round_trip_and_hold_their_caps() {
    let mut rng = Rng::new(0x6565);
    for _ in 0..3000 {
        let mut job = [0u8; 16];
        job.copy_from_slice(&rng.bytes(16));
        let n = rng.below(guest_service::MAX_CHUNK as u64 + 40) as usize;
        let chunk = rng.bytes(n);
        match guest_service::build_write(job, rng.edge64(), &chunk) {
            Ok(p) => {
                assert!(n <= guest_service::MAX_CHUNK);
                assert_eq!(p.len(), guest_service::WRITE_SIZE);
                let (op, j) = guest_service::read_operation(&p).unwrap();
                assert_eq!((op, j), (guest_service::Operation::Write, job));
                assert_eq!(
                    u32::from_le_bytes([p[0x30], p[0x31], p[0x32], p[0x33]]) as usize,
                    n
                );
                assert_eq!(&p[0x34..0x34 + n], &chunk[..]);
                assert!(p[0x34 + n..].iter().all(|&b| b == 0));
            }
            Err(e) => {
                assert!(n > guest_service::MAX_CHUNK);
                assert_eq!(e, IcError::TooLong);
            }
        }
        // Paths: the limit is in UTF-16 units, not bytes or chars.
        let units = rng.below(guest_service::MAX_PATH_CHARS as u64 + 5) as usize;
        let path: String = (0..units)
            .map(|_| if rng.below(3) == 0 { '\u{1F600}' } else { 'p' })
            .collect();
        let wide = path.encode_utf16().count();
        let r = guest_service::build_start(job, &path, "", rng.edge32(), rng.edge64());
        assert_eq!(r.is_ok(), wide <= guest_service::MAX_PATH_CHARS);
        if let Ok(p) = r {
            assert_eq!(p.len(), guest_service::START_SIZE);
            assert_eq!(
                guest_service::read_operation(&p).unwrap(),
                (guest_service::Operation::Start, job)
            );
        }
        for op in [guest_service::Operation::Op2, guest_service::Operation::Op3] {
            let p = guest_service::build_short(op, job).unwrap();
            assert_eq!(guest_service::read_operation(&p).unwrap(), (op, job));
        }
    }
}

// ---- SynIC pages ------------------------------------------------------------------------------------------------

/// A page the guest filled with arbitrary bytes, as it may: the guest owns the SIMP and SIEFP pages.
fn hostile_page(rng: &mut Rng) -> Vec<u8> {
    let mut page = rng.bytes(MESSAGE_PAGE_SIZE);
    for sint in 0..SINT_COUNT {
        let s = sint * MESSAGE_SLOT_SIZE;
        match rng.below(4) {
            0 => page[s..s + 4].copy_from_slice(&0u32.to_le_bytes()),
            1 => page[s..s + 4].copy_from_slice(&u32::MAX.to_le_bytes()),
            2 => page[s..s + 4].copy_from_slice(&0x8000_0010u32.to_le_bytes()),
            _ => {}
        }
        if rng.below(2) == 0 {
            page[s + 7] = 0xff; // a payload size over the 240 the area holds
        }
    }
    page
}

#[test]
fn message_page_accessors_never_trust_the_guest_written_header() {
    deterministic(|| {
        let mut rng = Rng::new(0x519c);
        let mut d = Digest::new();
        for _ in 0..3000 {
            let mut bytes = hostile_page(&mut rng);
            let before = bytes.clone();
            {
                let page = MessagePage::new(&mut bytes).unwrap();
                for sint in 0..SINT_COUNT {
                    let s = sint * MESSAGE_SLOT_SIZE;
                    let ty = page.message_type(sint).unwrap();
                    assert_eq!(ty.to_le_bytes(), before[s..s + 4]);
                    assert_eq!(page.is_empty(sint), ty == 0);
                    assert_eq!(page.flags(sint).unwrap(), before[s + 6]);
                    assert_eq!(page.message_pending(sint).unwrap(), before[s + 6] & 1 != 0);
                    // The size byte is reported as written (up to 255); the payload area is always exactly 240 bytes,
                    // so a caller must clamp the size to it.
                    assert_eq!(page.payload_size(sint).unwrap(), before[s + 7]);
                    let payload = page.payload(sint).unwrap();
                    assert_eq!(payload.len(), MESSAGE_PAYLOAD_MAX);
                    let n = usize::from(page.payload_size(sint).unwrap()).min(payload.len());
                    assert_eq!(&payload[..n], &before[s + 16..s + 16 + n]);
                    d.eat_u64(page.origination_id(sint).unwrap());
                }
            }
            // Reading never changes the page.
            assert_eq!(bytes, before);
        }
        d.0
    });
}

#[test]
fn deliver_writes_one_slot_only_and_leaves_an_occupied_slot_untouched() {
    deterministic(|| {
        let mut rng = Rng::new(0xde11);
        let mut d = Digest::new();
        for _ in 0..20_000 {
            let mut bytes = hostile_page(&mut rng);
            let before = bytes.clone();
            let sint = match rng.below(4) {
                0 => rng.below(SINT_COUNT as u64) as usize,
                1 => SINT_COUNT + rng.below(3) as usize,
                2 => usize::MAX - rng.below(3) as usize,
                _ => rng.next() as usize,
            };
            let n = match rng.below(4) {
                0 => MESSAGE_PAYLOAD_MAX,
                1 => MESSAGE_PAYLOAD_MAX + 1,
                2 => 256 + rng.below(100) as usize,
                _ => rng.below(MESSAGE_PAYLOAD_MAX as u64 + 1) as usize,
            };
            let payload = rng.bytes(n);
            let ty = match rng.below(5) {
                0 => 0,
                1 => u32::MAX,
                2 => 0x8000_0000,
                3 => synic::MESSAGE_TYPE_TIMER_EXPIRED,
                _ => rng.edge32(),
            };
            let origin = rng.edge64();
            let mut page = MessagePage::new(&mut bytes).unwrap();
            let r = page.deliver(sint, ty, origin, &payload);
            // The error order follows the checks: payload size, then type, then SINT.
            let expect_err = if n > MESSAGE_PAYLOAD_MAX {
                Some(DeliverError::PayloadTooLarge)
            } else if ty == 0 {
                Some(DeliverError::TypeNone)
            } else if sint >= SINT_COUNT {
                Some(DeliverError::NoSuchSint)
            } else {
                None
            };
            match (r, expect_err) {
                (Err(e), Some(x)) => {
                    assert_eq!(e, x);
                    assert_eq!(bytes, before, "a refused delivery wrote");
                }
                (Ok(Delivery::SlotOccupied), None) => {
                    let s = sint * MESSAGE_SLOT_SIZE;
                    assert_ne!(u32::from_le_bytes(before[s..s + 4].try_into().unwrap()), 0);
                    assert_eq!(bytes, before, "an occupied slot was written");
                }
                (Ok(Delivery::Delivered), None) => {
                    let s = sint * MESSAGE_SLOT_SIZE;
                    assert_eq!(u32::from_le_bytes(before[s..s + 4].try_into().unwrap()), 0);
                    let slot = &bytes[s..s + MESSAGE_SLOT_SIZE];
                    assert_eq!(slot[..4], ty.to_le_bytes());
                    assert_eq!(slot[4..6], [0, 0], "reserved");
                    assert_eq!(slot[6], 0, "pending is left clear");
                    assert_eq!(usize::from(slot[7]), n);
                    assert_eq!(slot[8..16], origin.to_le_bytes());
                    assert_eq!(&slot[16..16 + n], &payload[..]);
                    assert!(slot[16 + n..].iter().all(|&b| b == 0), "stale bytes");
                    // No other slot moved.
                    assert_eq!(bytes[..s], before[..s]);
                    assert_eq!(
                        bytes[s + MESSAGE_SLOT_SIZE..],
                        before[s + MESSAGE_SLOT_SIZE..]
                    );
                }
                (got, want) => panic!("{got:?} vs {want:?} (sint {sint:#x}, n {n}, ty {ty:#x})"),
            }
            d.eat(&bytes);
        }
        d.0
    });
}

#[test]
fn consume_and_pending_touch_only_their_own_fields() {
    let mut rng = Rng::new(0xc005);
    for _ in 0..3000 {
        let mut bytes = hostile_page(&mut rng);
        let before = bytes.clone();
        let sint = rng.below(SINT_COUNT as u64) as usize;
        let s = sint * MESSAGE_SLOT_SIZE;
        let mut page = MessagePage::new(&mut bytes).unwrap();
        let want = rng.below(2) == 0;
        assert!(page.set_message_pending(sint, want));
        assert_eq!(page.message_pending(sint), Some(want));
        assert_eq!(page.consume(sint), Some(want));
        assert!(page.is_empty(sint));
        // Out of range: refused, nothing written.
        assert_eq!(page.consume(SINT_COUNT + rng.below(1000) as usize), None);
        assert!(!page.set_message_pending(usize::MAX, true));
        let mut expect = before.clone();
        expect[s..s + 4].fill(0);
        expect[s + 6] = if want {
            before[s + 6] | 1
        } else {
            before[s + 6] & !1
        };
        assert_eq!(bytes, expect);
    }
}

#[test]
fn event_flags_arrays_are_disjoint_256_byte_windows() {
    let mut rng = Rng::new(0xe5e5);
    let mut bytes = vec![0u8; EVENT_FLAGS_PAGE_SIZE];
    let mut page = EventFlagsPage::new(&mut bytes).unwrap();
    for sint in 0..SINT_COUNT {
        let w = page.flags_mut(sint).unwrap();
        assert_eq!(w.len(), EVENT_FLAGS_BYTES_PER_SINT);
        w.fill(sint as u8 + 1);
    }
    for _ in 0..2000 {
        let sint = rng.below(SINT_COUNT as u64 + 4) as usize;
        let hostile = [
            sint,
            usize::MAX - sint,
            usize::MAX / EVENT_FLAGS_BYTES_PER_SINT + sint,
        ];
        for s in hostile {
            let ok = s < SINT_COUNT;
            assert_eq!(page.flags(s).is_some(), ok);
            assert_eq!(page.flags_mut(s).is_some(), ok);
            if ok {
                assert!(page.flags(s).unwrap().iter().all(|&b| b == s as u8 + 1));
            }
        }
    }
    assert!(EventFlagsPage::new(&mut vec![0u8; EVENT_FLAGS_PAGE_SIZE - 1]).is_err());
    assert!(MessagePage::new(&mut vec![0u8; MESSAGE_PAGE_SIZE + 1]).is_err());
}

// ---- hypercall control words, MSRs and CPUID -----------------------------------------------------------------

#[test]
fn hypercall_control_words_decode_each_field_from_its_own_bits_only() {
    deterministic(|| {
        let mut rng = Rng::new(0x4c43);
        let mut d = Digest::new();
        for _ in 0..100_000 {
            let w = rng.edge64();
            // Input: call code is bits 15:0, fast is bit 16; the reserved bits and the rep fields (count 43:32,
            // start 59:48) and the top bits do not move either.
            let flipped =
                w ^ (rng.next() & !(hypercall::INPUT_CALL_CODE_MASK | hypercall::INPUT_FAST));
            assert_eq!(hypercall::call_code(w), hypercall::call_code(flipped));
            assert_eq!(hypercall::is_fast(w), hypercall::is_fast(flipped));
            assert_eq!(hypercall::call_code(w), (w & 0xffff) as u16);
            assert_eq!(hypercall::is_fast(w), (w >> 16) & 1 == 1);
            // Result: status 15:0, reps completed 43:32 (12 bits), nothing from the bits between or above.
            let other = w ^ (rng.next() & !(0xffff | (0xfff << 32)));
            assert_eq!(hypercall::status(w), hypercall::status(other));
            assert_eq!(
                hypercall::reps_completed(w),
                hypercall::reps_completed(other)
            );
            assert_eq!(u64::from(hypercall::reps_completed(w)), (w >> 32) & 0xfff);
            assert_eq!(hypercall::status(w), (w & 0xffff) as u16);
            d.eat_u64(
                u64::from(hypercall::call_code(w))
                    ^ (u64::from(hypercall::status(w)) << 16)
                    ^ (u64::from(hypercall::reps_completed(w)) << 32),
            );
        }
        d.0
    });
}

#[test]
fn msr_index_helpers_match_the_documented_ranges_for_random_and_extreme_indices() {
    let mut rng = Rng::new(0x4d52);
    let mut all: Vec<u32> = (0..=300).collect();
    all.extend([
        u32::MAX,
        u32::MAX - 1,
        0x4000_0000,
        0x4000_0090,
        0x4000_00b0,
    ]);
    all.extend((0..20_000).map(|_| rng.edge32()));
    for n in all {
        match msr::sint(n) {
            Some(i) => {
                assert!(n < msr::SINT_COUNT);
                assert_eq!(i, msr::SINT0 + n);
                assert!((0x4000_0090..=0x4000_009f).contains(&i));
            }
            None => assert!(n >= msr::SINT_COUNT),
        }
        match (msr::stimer_config(n), msr::stimer_count(n)) {
            (Some(c), Some(k)) => {
                assert!(n < 4);
                assert_eq!(k, c + 1);
                assert_eq!(c, msr::STIMER0_CONFIG + 2 * n);
                assert!((0x4000_00b0..=0x4000_00b7).contains(&c));
            }
            (None, None) => assert!(n >= 4),
            other => panic!("config and count disagree for {n}: {other:?}"),
        }
    }
    // Every documented synthetic MSR index is distinct from the others.
    let mut seen = vec![
        msr::GUEST_OS_ID,
        msr::HYPERCALL,
        msr::VP_INDEX,
        msr::TIME_REF_COUNT,
        msr::SCONTROL,
        msr::SVERSION,
        msr::SIEFP,
        msr::SIMP,
        msr::EOM,
    ];
    seen.extend((0..16).filter_map(msr::sint));
    seen.extend((0..4).filter_map(msr::stimer_config));
    seen.extend((0..4).filter_map(msr::stimer_count));
    let n = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), n, "two synthetic MSRs share an index");
    // The page base keeps bits 63:12 and drops the flag bits, whatever the value.
    for v in [0u64, 1, u64::MAX, 0xfff, 0x1000, 0xdead_beef_cafe_f00d] {
        let base = v & msr::bits::PAGE_BASE_MASK;
        assert_eq!(base & 0xfff, 0);
        assert_eq!(base >> 12, v >> 12);
    }
}

#[test]
fn cpuid_overrides_never_set_a_bit_outside_their_mask() {
    deterministic(|| {
        let mut rng = Rng::new(0xc91d);
        let mut counts: Vec<u32> = (0..=600).collect();
        counts.extend([
            1023,
            1024,
            1025,
            4096,
            32_767,
            32_768,
            32_769,
            65_535,
            65_536,
            1 << 20,
            1 << 30,
            (1 << 31) - 1,
            1 << 31,
            (1 << 31) + 1,
            u32::MAX - 1,
            u32::MAX,
        ]);
        counts.extend((0..20_000).map(|_| rng.edge32()));
        let mut d = Digest::new();
        for cpus in counts {
            let list = cpuid::topology_overrides(cpus);
            assert_eq!(list.is_empty(), cpus < 2);
            for r in &list {
                let (o, m) = (r.output, r.mask);
                // The mask says which bits of the output are meant to replace WHP's; a bit set outside it is an
                // override the platform will ignore or misapply.
                assert_eq!(o.eax & !m.eax, 0, "cpus {cpus} fn {:#x} eax", r.function);
                assert_eq!(o.ebx & !m.ebx, 0, "cpus {cpus} fn {:#x} ebx", r.function);
                assert_eq!(o.ecx & !m.ecx, 0, "cpus {cpus} fn {:#x} ecx", r.function);
                assert_eq!(o.edx & !m.edx, 0, "cpus {cpus} fn {:#x} edx", r.function);
                // Not VP-specific and not sub-leaf specific: the same on every processor.
                assert_eq!((r.index, r.vp_index, r.flags), (0, 0, 0));
                assert_eq!(r.to_bytes().len(), RESULT2_SIZE);
                d.eat(&r.to_bytes());
            }
            if cpus >= 2 {
                assert_eq!(
                    list.iter().map(|r| r.function).collect::<Vec<_>>(),
                    [1, 0x8000_0008]
                );
                // The logical processor count, rounded up to a power of two, when it fits the 8-bit field.
                let ebx_count = list[0].output.ebx >> 16;
                if cpus <= 128 {
                    assert!(ebx_count >= cpus && ebx_count < 2 * cpus);
                }
                // NC is cpus - 1, saturating at the field's 255.
                assert_eq!(list[1].output.ecx & 0xff, (cpus - 1).min(255));
                let id_bits = (list[1].output.ecx >> 12) & 0xf;
                if cpus <= 1 << 15 {
                    assert!(1u64 << id_bits >= u64::from(cpus));
                }
            }
        }
        d.0
    });
}

#[test]
fn cpuid_leaf_lookup_matches_its_documented_range_for_random_leaves_and_privileges() {
    let mut rng = Rng::new(0xc92e);
    let mut leaves: Vec<u32> = (0x3fff_fff0..=0x4000_0010).collect();
    leaves.extend([0, 1, 0x8000_0000, 0x8000_001e, u32::MAX]);
    leaves.extend((0..20_000).map(|_| rng.edge32()));
    for leaf in leaves {
        let privileges = rng.edge64();
        let r = cpuid::minimal_leaf(leaf, privileges);
        let in_range = (cpuid::LEAF_MAX_AND_VENDOR..=cpuid::MINIMAL_MAX_LEAF).contains(&leaf);
        assert_eq!(r.is_some(), in_range, "leaf {leaf:#x}");
        if leaf == cpuid::LEAF_FEATURES {
            let r = r.unwrap();
            // The 64-bit privilege mask comes back whole, EAX low half and EBX high half.
            assert_eq!(u64::from(r.eax) | (u64::from(r.ebx) << 32), privileges);
            assert_eq!((r.ecx, r.edx), (0, 0));
        }
    }
    // The result entry encodes every field at its 4-byte position, whatever the values.
    for _ in 0..1000 {
        let w: Vec<u32> = (0..12).map(|_| rng.next() as u32).collect();
        let r = CpuidResult2 {
            function: w[0],
            index: w[1],
            vp_index: w[2],
            flags: w[3],
            output: cpuid::CpuidResult {
                eax: w[4],
                ebx: w[5],
                ecx: w[6],
                edx: w[7],
            },
            mask: cpuid::CpuidResult {
                eax: w[8],
                ebx: w[9],
                ecx: w[10],
                edx: w[11],
            },
        };
        let b = r.to_bytes();
        for (i, word) in w.iter().enumerate() {
            assert_eq!(b[i * 4..i * 4 + 4], word.to_le_bytes());
        }
    }
}
