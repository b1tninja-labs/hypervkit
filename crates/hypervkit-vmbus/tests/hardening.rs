//! Seeded hostile-guest tests for the VMBus model: everything the guest writes (channel messages, GPADL ranges, ring
//! indices and packet headers) is untrusted, and none of it may panic, hang or make the host allocate without bound.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::similar_names)]
#![allow(clippy::range_plus_one, clippy::many_single_char_names)]

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::Host;
use hypervkit_vmbus::host::{MAX_CHANNELS, MAX_GPADLS};
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Open, gpadl_messages};
use hypervkit_vmbus_protocol::message::{GPADL_FAILED, OPEN_REFUSED, SUPPORTED_VERSIONS};
use hypervkit_vmbus_protocol::ring::split_gpadl;
use hypervkit_vmbus_protocol::{GuestMessage, HostMessage, HvMessage, Ring, SparseMemory};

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
    /// Up to `max - 1` random bytes.
    fn blob(&mut self, max: u64) -> Vec<u8> {
        let n = self.below(max) as usize;
        self.bytes(n)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    /// A u32 that is often an interesting boundary rather than uniform.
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
}

const CLASS: [u8; 16] = [
    0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42, 0x2d,
];

fn host() -> Host {
    Host::new(vec![message::Offer::new(CLASS, [0x11; 16], 1)])
}

/// Every reply the host posts must be a well-formed SynIC message that the guest-facing wrapper can carry.
fn check_replies(out: &[HvMessage]) {
    for m in out {
        assert!(m.payload.len() <= 240);
        assert_eq!(HvMessage::from_bytes(&m.to_bytes()).as_ref(), Some(m));
        assert!(HostMessage::parse(&m.payload).is_some());
    }
}

#[test]
fn random_bytes_never_panic_the_host() {
    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    let mut h = host();
    for _ in 0..20_000 {
        let len = rng.below(300) as usize;
        let mut m = rng.bytes(len);
        // Steer a good share of messages onto real message types so the parsers get past the first check.
        if len >= 4 && rng.below(4) != 0 {
            m[..4].copy_from_slice(&(rng.below(20) as u32).to_le_bytes());
        }
        check_replies(&h.handle(&m));
    }
}

#[test]
fn every_message_type_at_every_length_is_survivable() {
    // Exhaustive over (type, length) with random filler: truncation at every byte of every layout.
    let mut rng = Rng::new(7);
    for kind in 0..24u32 {
        for len in 0..260usize {
            let mut m = rng.bytes(len.max(4));
            m.truncate(len.max(4));
            m[..4].copy_from_slice(&kind.to_le_bytes());
            m.truncate(len);
            let mut h = host();
            check_replies(&h.handle(&m));
            // The parse alone must also agree with the host: a message the parser refuses produces nothing.
            if GuestMessage::parse(&m).is_none() {
                assert!(h.handle(&m).is_empty());
            }
        }
    }
}

/// A valid session as a list of guest messages: contact, offers, a GPADL, open, close, teardown, unload.
fn session(rng: &mut Rng) -> Vec<Vec<u8>> {
    let pfns: Vec<u64> = (0x5000..0x5000 + 2 + rng.below(40)).collect();
    let gpadl = 0xe000_0000 | rng.below(8) as u32;
    let mut v = vec![
        InitiateContact {
            version: SUPPORTED_VERSIONS[rng.below(11) as usize],
            ..InitiateContact::default()
        }
        .to_message(),
        message::request_offers(),
    ];
    v.extend(gpadl_messages(1, gpadl, &pfns).unwrap());
    v.push(
        Open {
            relid: 1,
            open_id: 9,
            ring_gpadl: gpadl,
            target_vcpu: 0,
            downstream_offset: 1 + rng.below(pfns.len() as u64 - 1) as u32,
            user_data: rng.blob(130),
        }
        .to_message(),
    );
    v.push(message::close(1));
    v.push(message::gpadl_teardown(1, gpadl));
    v.push(message::unload());
    v
}

/// One random edit of a message: flip bytes, set a field to an edge value, truncate, extend or zero a run.
fn mutate(rng: &mut Rng, m: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        match rng.below(6) {
            0 if !m.is_empty() => {
                let i = rng.below(m.len() as u64) as usize;
                m[i] ^= 1 << rng.below(8);
            }
            1 if m.len() >= 4 => {
                let i = rng.below(m.len() as u64 - 3) as usize;
                m[i..i + 4].copy_from_slice(&rng.edge32().to_le_bytes());
            }
            2 => m.truncate(rng.below(m.len() as u64 + 1) as usize),
            3 => m.extend(rng.blob(64)),
            4 if !m.is_empty() => {
                let i = rng.below(m.len() as u64) as usize;
                let n = rng.below(16) as usize;
                for b in m.iter_mut().skip(i).take(n) {
                    *b = 0;
                }
            }
            _ => {}
        }
    }
}

/// Maps a random subset of the pages the guest named, then drives the host's own rings view over them.
fn exercise_rings(h: &Host, rng: &mut Rng, mem: &mut SparseMemory) {
    for ch in h.channels() {
        if let Some((send, recv)) = h.rings(ch.open.relid) {
            for p in send.pages().iter().chain(recv.pages()) {
                if rng.below(3) != 0 {
                    mem.map_page(*p);
                }
            }
            // Hostile header bytes: arbitrary indices, arbitrary packet bytes in the first data page.
            for ring in [&send, &recv] {
                let head = ring.pages()[0] << 12;
                let _ = mem.write(head, &rng.bytes(8));
                let _ = mem.write(ring.byte_gpa(0), &rng.bytes(64));
                let packets = ring.read(mem);
                assert!(packets.len() <= ring.data_size() / 24);
                let _ = ring.write(mem, &rng.blob(100));
            }
        }
    }
}

#[test]
fn mutated_sessions_never_panic_and_keep_state_bounded() {
    let mut rng = Rng::new(0xdead_beef_cafe_f00d);
    for _ in 0..1500 {
        let mut h = host();
        let mut mem = SparseMemory::new();
        let mut msgs = session(&mut rng);
        // Reorder, duplicate and drop whole messages as well as editing bytes inside them.
        for _ in 0..rng.below(4) {
            let n = msgs.len() as u64;
            match rng.below(3) {
                0 => {
                    let (a, b) = (rng.below(n) as usize, rng.below(n) as usize);
                    msgs.swap(a, b);
                }
                1 => {
                    let i = rng.below(n) as usize;
                    msgs.insert(i, msgs[rng.below(n) as usize].clone());
                }
                _ => {
                    msgs.remove(rng.below(n) as usize);
                }
            }
        }
        for m in &mut msgs {
            if rng.below(2) == 0 {
                mutate(&mut rng, m);
            }
        }
        for m in &msgs {
            check_replies(&h.handle(m));
            assert!(h.channels().len() <= MAX_CHANNELS);
            exercise_rings(&h, &mut rng, &mut mem);
        }
    }
}

#[test]
fn out_of_order_and_repeated_messages_are_harmless() {
    let pfns: Vec<u64> = (0x2000..0x2000 + 60).collect();
    let msgs = gpadl_messages(1, 0xe0002, &pfns).unwrap();
    assert_eq!(msgs.len(), 3);

    // Bodies before the header, then the header, then the same body twice more.
    let mut h = Host::new(vec![
        message::Offer::new(CLASS, [0x11; 16], 1),
        message::Offer::new(CLASS, [0x55; 16], 5),
    ]);
    assert!(h.handle(&msgs[2]).is_empty());
    assert!(h.handle(&msgs[1]).is_empty());
    assert!(h.handle(&msgs[0]).is_empty());
    assert!(
        h.gpadl_pfns(0xe0002).is_none(),
        "incomplete: bodies came first"
    );
    check_replies(&h.handle(&msgs[1]));
    check_replies(&h.handle(&msgs[2]));
    assert_eq!(h.gpadl_pfns(0xe0002), Some(&pfns[..]));
    assert!(h.handle(&msgs[2]).is_empty());

    // A header again for a finished handle restarts it; a teardown for an unknown handle is still answered.
    check_replies(&h.handle(&msgs[0]));
    assert!(h.gpadl_pfns(0xe0002).is_none());
    assert_eq!(h.handle(&message::gpadl_teardown(9, 0x4242)).len(), 1);
    assert_eq!(h.handle(&message::gpadl_teardown(9, 0x4242)).len(), 1);

    // OPEN naming a GPADL that does not exist, one that is incomplete, and one that is complete but too small.
    for gpadl in [0u32, 0xe0002, 0xdead] {
        let open = Open {
            relid: 3,
            open_id: 1,
            ring_gpadl: gpadl,
            target_vcpu: u32::MAX,
            downstream_offset: u32::MAX,
            user_data: vec![],
        };
        check_replies(&h.handle(&open.to_message()));
        assert!(h.rings(3).is_none());
    }
    // OPEN twice, CLOSE twice, CLOSE of a relid never opened, UNLOAD with channels open, then everything again. (Relid 5
    // is offered by this host; relid 3 is not, and none of the three OPENs above named a usable GPADL.)
    let one = gpadl_messages(5, 7, &[0x10, 0x11, 0x12, 0x13]).unwrap();
    h.handle(&one[0]);
    let open = Open {
        relid: 5,
        open_id: 2,
        ring_gpadl: 7,
        target_vcpu: 0,
        downstream_offset: 2,
        user_data: vec![0xaa; 500],
    };
    h.handle(&open.to_message());
    h.handle(&open.to_message());
    assert_eq!(
        h.channels().len(),
        1,
        "relid 5 once; the OPENs of relid 3 were refused"
    );
    h.handle(&message::close(5));
    h.handle(&message::close(5));
    h.handle(&message::close(0xffff_ffff));
    h.handle(&open.to_message());
    h.handle(&message::unload());
    assert!(h.channels().is_empty());
    assert_eq!(h.version(), None);
    assert!(h.gpadl_pfns(7).is_none());
    h.handle(&message::unload());
}

#[test]
fn initiate_contact_with_every_version_and_a_short_body() {
    let mut h = host();
    for v in [0u32, 1, 13, u32::MAX, 6 << 16, (6 << 16) + 1, 0xffff_0000] {
        let out = h.handle(
            &InitiateContact {
                version: v,
                target_vcpu: u32::MAX,
                interrupt_page: u32::MAX,
                monitor_page1: u64::MAX,
                monitor_page2: u64::MAX,
                ..InitiateContact::default()
            }
            .to_message(),
        );
        assert_eq!(out.len(), 1);
        let accepted = SUPPORTED_VERSIONS.contains(&v);
        assert_eq!(
            out[0].payload,
            message::VersionResponse::new(accepted).to_message()
        );
    }
    let full = InitiateContact::default().to_message();
    for cut in 0..full.len() {
        let _ = h.handle(&full[..cut]);
    }
}

#[test]
fn a_guest_cannot_make_the_host_track_unbounded_gpadls_or_channels() {
    // An OPEN must name an offered relid, so the host offers more channels than it will track open at once.
    let offers = (1..=MAX_CHANNELS as u32 * 4)
        .map(|relid| message::Offer::new(CLASS, [0x11; 16], relid))
        .collect();
    let mut h = Host::new(offers);
    let total = MAX_GPADLS as u32 * 4;
    for id in 0..total {
        // Largest header the wire allows: range_len 0xffff but only one SynIC slot of it sent, so it stays pending
        // (the worst case for memory: the host waits for bodies that never come).
        let m = message::gpadl_header(1, id, u16::MAX, 1, &[0u8; 100]);
        let out = h.handle(&m);
        if id as usize >= MAX_GPADLS {
            assert_eq!(
                out.len(),
                1,
                "handle {id} beyond the cap is refused, not stored"
            );
            assert_eq!(out[0].payload, message::gpadl_created(1, id, GPADL_FAILED));
        }
    }
    // A complete GPADL for the same handle as an existing one is still accepted (replacement does not grow it).
    let done = gpadl_messages(1, 0, &[0x10, 0x11, 0x12, 0x13]).unwrap();
    assert_eq!(
        h.handle(&done[0])[0].payload,
        message::gpadl_created(1, 0, 0)
    );
    assert!(h.gpadl_pfns(0).is_some());
    // Tearing one down makes room again.
    h.handle(&message::gpadl_teardown(1, 1));
    let fresh = gpadl_messages(1, 0x7777_7777, &[0x20, 0x21]).unwrap();
    assert_eq!(
        h.handle(&fresh[0])[0].payload,
        message::gpadl_created(1, 0x7777_7777, 0)
    );

    for relid in 1..=MAX_CHANNELS as u32 * 4 {
        let open = Open {
            relid,
            open_id: relid,
            ring_gpadl: 0,
            target_vcpu: 0,
            downstream_offset: 2,
            user_data: vec![0; 120],
        };
        let out = h.handle(&open.to_message());
        assert_eq!(out.len(), 1);
        assert!(h.channels().len() <= MAX_CHANNELS);
        if relid as usize > MAX_CHANNELS {
            assert_eq!(
                out[0].payload,
                message::open_result(relid, relid, OPEN_REFUSED)
            );
        }
    }
    // Re-opening an open relid and closing one still work at the cap.
    let again = Open {
        relid: 1,
        open_id: 77,
        ring_gpadl: 0,
        target_vcpu: 0,
        downstream_offset: 2,
        user_data: vec![],
    };
    assert_eq!(
        h.handle(&again.to_message())[0].payload,
        message::open_result(1, 77, 0)
    );
    h.handle(&message::close(2));
    assert_eq!(h.channels().len(), MAX_CHANNELS - 1);
}

#[test]
fn gpadl_ranges_with_hostile_counts_and_offsets() {
    let mut rng = Rng::new(99);
    for _ in 0..4000 {
        let mut h = host();
        let range_count = rng.edge32() as u16;
        let data_len = rng.below(220) as usize;
        let mut data = rng.bytes(data_len);
        // Make the byte count / byte offset fields hostile in the first range most of the time.
        if data.len() >= 8 && rng.below(4) != 0 {
            data[..4].copy_from_slice(&rng.edge32().to_le_bytes());
            data[4..8].copy_from_slice(&rng.edge32().to_le_bytes());
        }
        let range_len = if rng.below(2) == 0 {
            data_len as u16
        } else {
            rng.next() as u16
        };
        let out = h.handle(&message::gpadl_header(1, 5, range_len, range_count, &data));
        check_replies(&out);
        if let Some(pfns) = h.gpadl_pfns(5) {
            assert!(pfns.len() <= usize::from(u16::MAX) / 8);
        }
        // A follow-up body of random length.
        for _ in 0..3 {
            let body = rng.blob(240);
            check_replies(&h.handle(&message::gpadl_body(rng.edge32(), 5, &body)));
        }
    }
}

// ---- rings ---------------------------------------------------------------------------------------------------

fn mapped_ring(pages: u64, base: u64) -> (Ring, SparseMemory) {
    let mut mem = SparseMemory::new();
    let pfns: Vec<u64> = (0..pages).map(|i| base + i).collect();
    for p in &pfns {
        mem.map_page(*p);
    }
    (Ring::new(pfns).unwrap(), mem)
}

fn set_indices(mem: &mut SparseMemory, ring: &Ring, write: u32, read: u32) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&write.to_le_bytes());
    h[4..].copy_from_slice(&read.to_le_bytes());
    assert!(mem.write(ring.pages()[0] << 12, &h));
}

#[test]
fn a_write_index_the_read_index_can_never_reach_does_not_hang_the_reader() {
    // Packets of the minimum length (16 header bytes + 8 trailer) step the read index by 24; with a write index of 1
    // the read index only ever lands on multiples of 8 and used to circle the ring for ever, pushing a packet per turn.
    let (ring, mut mem) = mapped_ring(2, 0x100);
    let mut data = vec![0u8; 4096];
    for p in data.chunks_exact_mut(8) {
        p[2..4].copy_from_slice(&2u16.to_le_bytes()); // data offset 16
        p[4..6].copy_from_slice(&2u16.to_le_bytes()); // length 16
    }
    assert!(mem.write(0x101 << 12, &data));
    set_indices(&mut mem, &ring, 1, 0);
    let packets = ring.read(&mut mem);
    assert!(
        packets.len() <= 4096 / 24 + 1,
        "got {} packets",
        packets.len()
    );
}

#[test]
fn hostile_indices_and_packet_headers_stay_inside_the_ring() {
    let mut rng = Rng::new(0xfeed);
    for pages in [2u64, 3, 5, 17] {
        let (ring, mut mem) = mapped_ring(pages, 0x200);
        let size = ring.data_size() as u32;
        for round in 0..1500 {
            // Fill the data area with noise or with plausible small packets, then pick hostile indices.
            let noise = if round % 2 == 0 {
                rng.bytes(ring.data_size())
            } else {
                let mut d = vec![0u8; ring.data_size()];
                for c in d.chunks_exact_mut(8) {
                    c[0] = 6;
                    c[2] = 2;
                    c[4] = 2 + rng.below(6) as u8;
                    c[5] = u8::from(rng.below(40) == 0);
                }
                d
            };
            for (i, page) in noise.chunks(4096).enumerate() {
                assert!(mem.write(ring.pages()[1 + i] << 12, page));
            }
            let pick = |rng: &mut Rng| match rng.below(5) {
                0 => rng.below(u64::from(size)) as u32,
                1 => size,
                2 => size.wrapping_add(rng.below(16) as u32),
                3 => u32::MAX - rng.below(4) as u32,
                _ => rng.below(u64::from(size)) as u32 & !7,
            };
            let (w, r) = (pick(&mut rng), pick(&mut rng));
            set_indices(&mut mem, &ring, w, r);
            let packets = ring.read(&mut mem);
            assert!(
                packets.len() <= ring.data_size() / 24,
                "{} packets",
                packets.len()
            );
            for p in &packets {
                assert!(p.len() >= 16 && p.len() <= ring.data_size());
            }
            // Whatever reading left behind, writing must also be safe, and a refused write changes nothing.
            set_indices(&mut mem, &ring, w, r);
            let before = mem.read(ring.pages()[0] << 12, 8).unwrap();
            let payload = rng.blob(5000);
            if !ring.write(&mut mem, &payload) {
                assert_eq!(mem.read(ring.pages()[0] << 12, 8).unwrap(), before);
            }
            let _ = ring.write_packet(
                &mut mem,
                rng.next() as u16,
                rng.next(),
                rng.next() as u16,
                &payload,
            );
        }
    }
}

#[test]
fn rings_over_unmapped_duplicated_and_extreme_pages() {
    let mut rng = Rng::new(31337);
    for _ in 0..800 {
        let n = 2 + rng.below(6) as usize;
        let pfns: Vec<u64> = (0..n)
            .map(|_| match rng.below(6) {
                0 => u64::MAX,
                1 => 0xF_FFFF_FFFF_FFFF, // the highest frame a 64-bit address holds
                2 => 0,
                3 => 0x40,
                4 => 0x41,
                _ => rng.next(),
            })
            .collect();
        // A frame number of 2^52 or more is not an address (`pfn << 12` would wrap): the ring is refused. This test used
        // to `unwrap` here and so pinned the silent truncation; it now pins the refusal, and goes on only with rings
        // whose every frame is an address.
        let Some(ring) = Ring::new(pfns.clone()) else {
            assert!(pfns.iter().any(|p| *p >> 52 != 0), "{pfns:x?}");
            continue;
        };
        assert!(pfns.iter().all(|p| *p >> 52 == 0));
        let mut mem = SparseMemory::new();
        for p in &pfns {
            if rng.below(4) != 0 {
                mem.map_page(*p);
            }
        }
        let _ = mem.write(ring.pages()[0] << 12, &rng.bytes(8));
        let _ = mem.write(ring.byte_gpa(0), &rng.bytes(256));
        let _ = ring.read(&mut mem);
        let _ = ring.write(&mut mem, &rng.blob(300));
        let _ = ring.read(&mut mem);
        // byte_gpa is defined for every offset inside the data area.
        let _ = ring.byte_gpa(ring.data_size() - 1);
    }
}

#[test]
fn sparse_memory_at_the_top_of_the_address_space() {
    let mut mem = SparseMemory::new();
    mem.map_page(0xF_FFFF_FFFF_FFFF);
    // A read or write that ends exactly at 2^64 is complete; one that runs past it fails instead of wrapping.
    assert!(mem.write(0xFFFF_FFFF_FFFF_F000, &[1; 4096]));
    assert_eq!(
        mem.read(0xFFFF_FFFF_FFFF_F000, 4096).unwrap(),
        vec![1; 4096]
    );
    assert!(mem.read(0xFFFF_FFFF_FFFF_FFF0, 17).is_none());
    assert!(!mem.write(0xFFFF_FFFF_FFFF_FFF0, &[2; 17]));
    mem.map_page(0);
    assert!(
        mem.read(0xFFFF_FFFF_FFFF_FFF0, 17).is_none(),
        "no wrap to page 0"
    );
    assert!(mem.read(0, 0).is_some());
}

#[test]
fn split_gpadl_with_every_edge_offset() {
    let pfns: Vec<u64> = (0..8).collect();
    for off in [0u32, 1, 2, 7, 8, 9, u32::MAX, 0x8000_0000] {
        let r = split_gpadl(&pfns, off);
        if let Some((a, b)) = r {
            assert!(a.pages().len() >= 2 && b.pages().len() >= 2);
            assert_eq!(a.pages().len() + b.pages().len(), pfns.len());
        }
    }
    assert!(split_gpadl(&[], 1).is_none());
}

#[test]
fn synic_slot_images_round_trip_or_refuse() {
    let mut rng = Rng::new(5);
    for _ in 0..5000 {
        let len = rng.below(300) as usize;
        let slot = rng.bytes(len);
        if let Some(m) = HvMessage::from_bytes(&slot) {
            assert!(m.payload.len() <= 255);
            let _ = m.to_bytes();
        }
        let _ = HvMessage::channel(rng.blob(300));
    }
}
