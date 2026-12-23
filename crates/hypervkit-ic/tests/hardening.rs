//! Seeded hostile-guest tests for the synthetic-interface codecs: the integration-component packets (negotiation,
//! heartbeat, KVP, shutdown, guest service), the SynIC pages, and the hypercall, MSR and CPUID helpers. Everything a
//! guest sends may be any bytes; none of it may panic, hang or make the host allocate without bound.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::similar_names)]

use hypervkit_hv::cpuid::{self, CpuidResult2, RESULT2_SIZE};
use hypervkit_hv::hypercall;
use hypervkit_hv::msr;
use hypervkit_hv::synic::{
    DeliverError, EVENT_FLAGS_PAGE_SIZE, EventFlagsPage, MESSAGE_PAGE_SIZE, MessagePage, SINT_COUNT,
};
use hypervkit_ic::proto::{
    self as ic, HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, MAX_PACKET, MAX_PAYLOAD,
    guest_service, heartbeat, kvp, negotiate, shutdown,
};
use hypervkit_ic::{KvpStore, MAX_ITEMS_PER_POOL};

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
    fn blob(&mut self, max: u64) -> Vec<u8> {
        let n = self.below(max) as usize;
        self.bytes(n)
    }
    fn edge32(&mut self) -> u32 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u32::MAX,
            3 => 0x7fff_ffff,
            4 => 0x8000_0000,
            5 => self.below(16) as u32,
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
    fn edge_usize(&mut self) -> usize {
        self.edge64() as usize
    }
}

/// A KVP-sized payload whose size fields are sometimes in range (so the parsers get past them) and sometimes hostile.
fn kvp_payload(rng: &mut Rng) -> Vec<u8> {
    let mut p = rng.bytes(kvp::PAYLOAD_SIZE);
    // Operation and pool: mostly the real ones.
    if rng.below(4) != 0 {
        p[0] = rng.below(5) as u8;
        p[1] = rng.below(5) as u8;
    }
    for at in [4usize, 8, 0xc, 0x10] {
        match rng.below(4) {
            0 => p[at..at + 4].copy_from_slice(&rng.edge32().to_le_bytes()),
            1 => p[at..at + 4].copy_from_slice(&(rng.below(0x900) as u32).to_le_bytes()),
            _ => {}
        }
    }
    // Often plant a valid UTF-16 key at one of the two key offsets.
    if rng.below(2) == 0 {
        let key = kvp::utf16z(&format!("key{}", rng.below(40)));
        let at = [8usize, 0x10, 0x14][rng.below(3) as usize];
        p[at..at + key.len()].copy_from_slice(&key);
    }
    p
}

fn reply_is_well_formed(r: &kvp::KvpReply) {
    assert_eq!(r.payload.len(), kvp::PAYLOAD_SIZE);
}

// ---- IC framing ------------------------------------------------------------------------------------------------

#[test]
fn parse_packet_on_random_and_mutated_packets() {
    let mut rng = Rng::new(0x1c1c);
    let agreed = IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(4, 0),
    };
    for i in 0..30_000 {
        let len = match rng.below(4) {
            0 => rng.below(HEADER_SIZE as u64 + 2) as usize,
            1 => MAX_PACKET - 4 + rng.below(8) as usize,
            _ => rng.below(200) as usize,
        };
        let mut pkt = rng.bytes(len);
        if pkt.len() >= HEADER_SIZE && i % 2 == 0 {
            // A header that claims the right payload size, so the later checks run.
            let size = (pkt.len() - HEADER_SIZE) as u16;
            pkt[10..12].copy_from_slice(&size.to_le_bytes());
        }
        for neg in [None, Some(&agreed)] {
            match ic::parse_packet(&pkt, neg) {
                Ok((h, payload)) => {
                    assert_eq!(payload.len(), usize::from(h.payload_size));
                    assert_eq!(payload.len() + HEADER_SIZE, pkt.len());
                    // A parsed header serialises back to the same bytes (reserved included).
                    assert_eq!(h.to_bytes()[..], pkt[..HEADER_SIZE]);
                    // A reply built from it is always writable when the payload is not empty.
                    if !payload.is_empty() && payload.len() <= MAX_PAYLOAD {
                        let r = h.reply(h.payload_size, 0);
                        assert!(ic::write_packet(&r, payload).is_ok());
                    }
                }
                Err(e) => {
                    assert!(matches!(
                        e,
                        IcError::Truncated
                            | IcError::TooLong
                            | IcError::SizeMismatch
                            | IcError::VersionMismatch
                    ));
                }
            }
        }
        let _ = IcHeader::parse_prefix(&pkt);
    }
}

#[test]
fn write_packet_refuses_every_inconsistent_header() {
    let mut rng = Rng::new(3);
    for _ in 0..5000 {
        let payload = rng.blob(MAX_PAYLOAD as u64 + 64);
        let size = if rng.below(2) == 0 {
            payload.len() as u16
        } else {
            rng.next() as u16
        };
        let h = IcHeader::request(rng.next() as u16, size, rng.byte());
        match ic::write_packet(&h, &payload) {
            Ok(p) => {
                assert_eq!(p.len(), HEADER_SIZE + payload.len());
                assert!(ic::parse_packet(&p, None).is_ok());
            }
            Err(e) => assert!(
                matches!(
                    e,
                    IcError::Invalid | IcError::TooLong | IcError::SizeMismatch
                ),
                "{e:?}"
            ),
        }
    }
}

#[test]
fn negotiate_parse_on_hostile_counts_and_lengths() {
    let mut rng = Rng::new(11);
    for _ in 0..20_000 {
        let mut p = rng.blob(400);
        if p.len() >= 8 && rng.below(2) == 0 {
            // Counts that agree with the length, or nearly so.
            let f = rng.below(70) as u16;
            let m = rng.below(70) as u16;
            p[0..2].copy_from_slice(&f.to_le_bytes());
            p[2..4].copy_from_slice(&m.to_le_bytes());
            p.resize(
                8 + 4 * (usize::from(f) + usize::from(m)) + rng.below(3) as usize,
                0,
            );
        }
        if let Ok((frame, message)) = negotiate::parse(&p) {
            assert!(!frame.is_empty() && frame.len() <= negotiate::MAX_VERSIONS);
            assert!(!message.is_empty() && message.len() <= negotiate::MAX_VERSIONS);
            // What parsed can be built again, and picked from.
            let again = negotiate::build(&frame, &message).unwrap();
            assert_eq!(again[8..], p[8..8 + again.len() - 8]);
            let _ = negotiate::pick(&frame, &message);
            let _ = negotiate::pick_highest(&message, &frame);
        }
    }
    // Lists beyond the cap are refused, not truncated.
    let v = vec![IcVersion::new(1, 0); negotiate::MAX_VERSIONS + 1];
    assert!(negotiate::build(&v, &v[..1]).is_err());
    assert!(negotiate::build(&[], &v[..1]).is_err());
}

#[test]
fn ic_version_wire_form_round_trips_for_every_edge() {
    for w in [0u32, 1, 0xffff, 0x1_0000, u32::MAX, 0x8000_0001] {
        assert_eq!(IcVersion::from_wire(w).to_wire(), w);
    }
}

#[test]
fn heartbeat_on_random_payloads() {
    let mut rng = Rng::new(21);
    for _ in 0..5000 {
        let p = rng.blob(120);
        let s = heartbeat::seq(&p);
        assert_eq!(s.is_ok(), p.len() == heartbeat::PAYLOAD_SIZE);
        let _ = heartbeat::is_valid_reply(rng.edge64(), &p);
    }
    assert!(heartbeat::is_valid_reply(
        u64::MAX,
        &heartbeat::build_request(0)
    ));
}

// ---- KVP -------------------------------------------------------------------------------------------------------

#[test]
fn kvp_parsers_on_random_fixed_size_payloads() {
    let mut rng = Rng::new(0x4b56_5021);
    for _ in 0..40_000 {
        let p = if rng.below(8) == 0 {
            rng.blob(0xb00)
        } else {
            kvp_payload(&mut rng)
        };
        let _ = kvp::read_request_header(&p);
        if let Ok(s) = kvp::parse_set(&p) {
            assert!(kvp::is_valid_key(&s.key) && kvp::is_valid_value(s.value_type, &s.value));
            assert!(s.pool < kvp::POOL_COUNT);
        }
        for op in [
            kvp::Operation::Get,
            kvp::Operation::Delete,
            kvp::Operation::Set,
            kvp::Operation::Enumerate,
            kvp::Operation::Other(9),
        ] {
            if let Ok((pool, key)) = kvp::parse_key_only(&p, op) {
                assert!(pool < kvp::POOL_COUNT && kvp::is_valid_key(&key));
            }
        }
        if let Ok(r) = kvp::parse_enumerate_reply(&p) {
            assert!(kvp::is_valid_key(&r.key) && kvp::is_valid_value(r.value_type, &r.value));
        }
    }
}

#[test]
fn kvp_validators_on_random_strings() {
    let mut rng = Rng::new(0x75);
    for _ in 0..20_000 {
        let b = rng.blob(0x900);
        let t = rng.edge32() % 14;
        let _ = kvp::is_valid_value(t, &b);
        let _ = kvp::is_valid_key(&b);
        // Round trip when valid.
        if kvp::is_valid_key(&b) && kvp::is_valid_value(1, &b) {
            let _ = kvp::build_enumerate_reply(0, 1, &b, &b);
        }
    }
    for n in 0..=0x40usize {
        let _ = kvp::is_valid_key(&vec![b'a'; n]);
        let _ = kvp::is_valid_value(kvp::TYPE_STRING, &vec![0u8; n]);
    }
}

#[test]
fn kvp_store_handles_every_request_without_panicking() {
    let mut rng = Rng::new(0x5702e);
    let mut store = KvpStore::new();
    // Seed a few items so get, delete and enumerate have something to find.
    for i in 0..20u32 {
        store
            .set(
                (i % 4) as u8,
                kvp::TYPE_DWORD,
                &kvp::utf16z(&format!("key{i}")),
                &i.to_le_bytes(),
            )
            .unwrap();
    }
    for _ in 0..30_000 {
        let p = if rng.below(10) == 0 {
            rng.blob(0xb00)
        } else {
            kvp_payload(&mut rng)
        };
        let r = store.handle_request(&p);
        reply_is_well_formed(&r);
        for pool in 0..kvp::POOL_COUNT {
            assert!(store.len(pool) <= MAX_ITEMS_PER_POOL);
        }
    }
    // Whatever the guest did, the store still enumerates cleanly.
    for pool in 0..=5u8 {
        let mut i = 0u32;
        while let Some((k, t, v)) = store.enumerate(pool, i) {
            assert!(kvp::is_valid_key(k) && kvp::is_valid_value(t, v));
            i += 1;
            assert!(i as usize <= MAX_ITEMS_PER_POOL);
        }
        let _ = store.enumerate(pool, u32::MAX);
        let _ = store.get(pool, &[0, 0]);
        let _ = store.delete(pool, &[]);
    }
}

#[test]
fn kvp_store_stays_bounded_when_a_guest_sets_distinct_keys_for_ever() {
    let mut store = KvpStore::new();
    let value = kvp::utf16z(&"v".repeat(1000));
    for i in 0..(MAX_ITEMS_PER_POOL * 4) {
        let key = kvp::utf16z(&format!("k{i}"));
        let req = kvp::build_set(0, kvp::TYPE_STRING, &key, &value).unwrap();
        let r = store.handle_request(&req);
        if i < MAX_ITEMS_PER_POOL {
            assert_eq!(r.status, kvp::STATUS_OK);
        } else {
            assert_eq!(r.status, kvp::STATUS_INVALID, "item {i} is beyond the cap");
        }
    }
    assert_eq!(store.len(0), MAX_ITEMS_PER_POOL);
    // An existing key can still be replaced and deleted at the cap; deleting makes room.
    let key = kvp::utf16z("k5");
    let req = kvp::build_set(0, kvp::TYPE_DWORD, &key, &[1, 2, 3, 4]).unwrap();
    assert_eq!(store.handle_request(&req).status, kvp::STATUS_OK);
    assert_eq!(store.get(0, &key).unwrap().0, kvp::TYPE_DWORD);
    let del = kvp::build_delete(0, &key).unwrap();
    assert_eq!(store.handle_request(&del).status, kvp::STATUS_OK);
    let fresh = kvp::build_set(0, kvp::TYPE_DWORD, &kvp::utf16z("fresh"), &[0; 4]).unwrap();
    assert_eq!(store.handle_request(&fresh).status, kvp::STATUS_OK);
    // Another pool is counted separately.
    let other = kvp::build_set(3, kvp::TYPE_DWORD, &kvp::utf16z("fresh"), &[0; 4]).unwrap();
    assert_eq!(store.handle_request(&other).status, kvp::STATUS_OK);
}

#[test]
fn kvp_handle_packet_on_random_and_mutated_packets() {
    let mut rng = Rng::new(0x9ac4);
    let mut store = KvpStore::new();
    let agreed = IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(4, 0),
    };
    for i in 0..15_000 {
        let payload = if rng.below(6) == 0 {
            rng.blob(0xb00)
        } else {
            kvp_payload(&mut rng)
        };
        let mut h = IcHeader::request(kvp::MESSAGE_TYPE, payload.len() as u16, rng.byte());
        match rng.below(5) {
            0 => h.msg_type = rng.next() as u16,
            1 => h.flags = rng.byte(),
            2 => h.frame = IcVersion::new(rng.next() as u16, rng.next() as u16),
            _ => {}
        }
        let mut pkt = h.to_bytes().to_vec();
        pkt.extend_from_slice(&payload);
        if i % 5 == 0 && !pkt.is_empty() {
            let at = rng.below(pkt.len() as u64) as usize;
            pkt[at] ^= 1 << rng.below(8);
        }
        if i % 7 == 0 {
            pkt.truncate(rng.below(pkt.len() as u64 + 1) as usize);
        }
        for neg in [None, Some(&agreed)] {
            if let Ok(reply) = store.handle_packet(&pkt, neg) {
                let (rh, rp) = ic::parse_packet(&reply, None).unwrap();
                assert!(rh.is_reply());
                assert_eq!(rp.len(), kvp::PAYLOAD_SIZE);
            }
        }
    }
}

// ---- shutdown and guest service ---------------------------------------------------------------------------------

#[test]
fn shutdown_on_random_payloads_and_packets() {
    let mut rng = Rng::new(0x5d);
    for _ in 0..8000 {
        let mut p = if rng.below(3) == 0 {
            rng.blob(shutdown::PAYLOAD_SIZE as u64 + 64)
        } else {
            rng.bytes(shutdown::PAYLOAD_SIZE)
        };
        if p.len() == shutdown::PAYLOAD_SIZE && rng.below(2) == 0 {
            // A text that ends: truncate at a random point with a NUL, sometimes in the middle of a UTF-8 sequence.
            let at = 12 + rng.below(2048) as usize;
            let last = p.len() - 1;
            p[at.min(last)] = 0;
        }
        if let Ok(r) = shutdown::ShutdownRequest::from_payload(&p) {
            assert!(r.message.len() < shutdown::MESSAGE_BYTES);
            let again = r.to_payload().unwrap();
            assert_eq!(again.len(), shutdown::PAYLOAD_SIZE);
            let _ = r.is_forced();
        }
        let mut h = IcHeader::request(rng.next() as u16, p.len() as u16, rng.byte());
        h.flags = rng.byte();
        let mut pkt = h.to_bytes().to_vec();
        pkt.extend_from_slice(&p);
        let _ = shutdown::ShutdownReply::from_packet(&pkt);
        let _ = shutdown::ShutdownReply::accepted().to_packet(&pkt);
        let _ = shutdown::ShutdownReply {
            status: rng.edge32(),
        }
        .to_packet(&pkt[..rng.below(pkt.len() as u64 + 1) as usize]);
    }
    // Messages at and beyond the field size are refused.
    for n in [2046usize, 2047, 2048, 2049, 100_000] {
        let r = shutdown::ShutdownRequest {
            reason_code: u32::MAX,
            timeout_seconds: u32::MAX,
            flags: u32::MAX,
            message: "x".repeat(n),
        };
        assert_eq!(r.to_payload().is_ok(), n < shutdown::MESSAGE_BYTES);
        assert_eq!(r.to_packet(255).is_ok(), n < shutdown::MESSAGE_BYTES);
    }
}

#[test]
fn guest_service_on_random_payloads() {
    let mut rng = Rng::new(0x65);
    for _ in 0..8000 {
        let mut p = match rng.below(4) {
            0 => rng.bytes(guest_service::START_SIZE),
            1 => rng.bytes(guest_service::WRITE_SIZE),
            2 => rng.bytes(guest_service::SHORT_SIZE),
            _ => rng.blob(0x1900),
        };
        if p.len() >= 4 && rng.below(2) == 0 {
            p[..4].copy_from_slice(&(rng.below(5) as u32).to_le_bytes());
        }
        if let Ok((op, _job)) = guest_service::read_operation(&p) {
            let expected = match op {
                guest_service::Operation::Start => guest_service::START_SIZE,
                guest_service::Operation::Write => guest_service::WRITE_SIZE,
                _ => guest_service::SHORT_SIZE,
            };
            assert_eq!(p.len(), expected);
        }
    }
    // The builders refuse what does not fit instead of slicing out of range.
    let job = [7u8; 16];
    assert!(guest_service::build_write(job, u64::MAX, &vec![1; guest_service::MAX_CHUNK]).is_ok());
    assert!(guest_service::build_write(job, 0, &vec![1; guest_service::MAX_CHUNK + 1]).is_err());
    let long = "é".repeat(guest_service::MAX_PATH_CHARS + 1);
    assert!(guest_service::build_start(job, &long, "", 0, 0).is_err());
    assert!(
        guest_service::build_start(
            job,
            &"a".repeat(guest_service::MAX_PATH_CHARS),
            "",
            u32::MAX,
            u64::MAX
        )
        .is_ok()
    );
    assert!(guest_service::build_short(guest_service::Operation::Start, job).is_err());
}

// ---- SynIC pages -----------------------------------------------------------------------------------------------

#[test]
fn message_page_on_every_sint_edge_and_random_operations() {
    let mut rng = Rng::new(0x51c);
    let mut bytes = vec![0u8; MESSAGE_PAGE_SIZE];
    // Wrong-sized buffers are refused, not wrapped.
    assert!(MessagePage::new(&mut [0u8; 0]).is_err());
    assert!(MessagePage::new(&mut vec![0u8; MESSAGE_PAGE_SIZE + 1]).is_err());
    let mut page = MessagePage::new(&mut bytes).unwrap();
    for _ in 0..20_000 {
        // usize::MAX / 256 is the last SINT whose slot offset fits in a usize; the slot end then overflows.
        let sint = match rng.below(5) {
            0 => rng.below(20) as usize,
            1 => usize::MAX >> 8,
            2 => (usize::MAX >> 8) + 1,
            3 => usize::MAX - rng.below(3) as usize,
            _ => rng.edge_usize(),
        };
        let valid = sint < SINT_COUNT;
        assert_eq!(page.message_type(sint).is_some(), valid);
        assert_eq!(page.flags(sint).is_some(), valid);
        assert_eq!(page.message_pending(sint).is_some(), valid);
        assert_eq!(page.payload_size(sint).is_some(), valid);
        assert_eq!(page.origination_id(sint).is_some(), valid);
        assert_eq!(page.payload(sint).is_some(), valid);
        assert_eq!(page.set_message_pending(sint, rng.below(2) == 0), valid);
        assert_eq!(page.consume(sint).is_some(), valid);
        assert!(!page.is_empty(sint) || valid);
        let payload = rng.blob(300);
        let ty = rng.edge32();
        match page.deliver(sint, ty, rng.next(), &payload) {
            Ok(_) => assert!(valid && ty != 0 && payload.len() <= 240),
            Err(DeliverError::NoSuchSint) => assert!(!valid),
            Err(DeliverError::PayloadTooLarge) => assert!(payload.len() > 240),
            Err(DeliverError::TypeNone) => assert_eq!(ty, 0),
        }
    }
}

#[test]
fn event_flags_page_on_every_sint_edge() {
    let mut bytes = vec![0u8; EVENT_FLAGS_PAGE_SIZE];
    assert!(EventFlagsPage::new(&mut [0u8; 7]).is_err());
    let mut page = EventFlagsPage::new(&mut bytes).unwrap();
    for sint in [
        0usize,
        15,
        16,
        usize::MAX,
        usize::MAX >> 8,
        (usize::MAX >> 8) + 1,
        usize::MAX >> 4,
        (usize::MAX >> 4) + 1,
        usize::MAX / 256 + 1,
    ] {
        let ok = sint < SINT_COUNT;
        assert_eq!(page.flags(sint).is_some(), ok, "{sint:#x}");
        assert_eq!(page.flags_mut(sint).is_some(), ok, "{sint:#x}");
    }
}

// ---- hypercall, MSR and CPUID helpers --------------------------------------------------------------------------

#[test]
fn hypercall_field_extractors_on_every_u64() {
    let mut rng = Rng::new(0x7c);
    for _ in 0..20_000 {
        let v = rng.edge64();
        let _ = hypercall::call_code(v);
        let _ = hypercall::is_fast(v);
        let _ = hypercall::status(v);
        assert!(hypercall::reps_completed(v) <= 0xfff);
    }
}

#[test]
fn msr_helpers_on_every_index_edge() {
    for n in [
        0u32,
        1,
        3,
        4,
        15,
        16,
        17,
        u32::MAX,
        u32::MAX - 1,
        0x4000_0000,
    ] {
        assert_eq!(msr::sint(n).is_some(), n < 16);
        assert_eq!(msr::stimer_config(n).is_some(), n < 4);
        assert_eq!(msr::stimer_count(n).is_some(), n < 4);
    }
}

#[test]
fn cpuid_helpers_on_extreme_leaves_and_cpu_counts() {
    let mut rng = Rng::new(0xc9);
    for _ in 0..5000 {
        let leaf = rng.edge32();
        let privileges = rng.edge64();
        if let Some(r) = cpuid::minimal_leaf(leaf, privileges) {
            assert!((cpuid::LEAF_MAX_AND_VENDOR..=cpuid::MINIMAL_MAX_LEAF).contains(&leaf));
            let _ = r;
        }
    }
    // Every count a u32 can hold, at the boundaries that matter for rounding to a power of two.
    let mut counts = vec![0u32, 1, 2, 3, 255, 256, 257, 4096, 65_535, 65_536, u32::MAX];
    for shift in 1..32 {
        let p = 1u32 << shift;
        counts.extend([p - 1, p, p.saturating_add(1)]);
    }
    for cpus in counts {
        let list = cpuid::topology_overrides(cpus);
        assert_eq!(list.is_empty(), cpus < 2);
        assert!(list.len() <= 2);
        for r in &list {
            assert_eq!(r.to_bytes().len(), RESULT2_SIZE);
            let _: &CpuidResult2 = r;
        }
    }
}
