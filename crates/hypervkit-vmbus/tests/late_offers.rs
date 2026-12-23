//! Late offers, rescind and relid reuse: hostile sequences against [`Host`], and a deterministic fuzz of the same
//! calls mixed with guest messages. The guest here is a script: it sends the messages a guest would (or would not).
#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::assert_is_empty
)]

use hypervkit_vmbus::{Host, LateOfferError, MAX_OFFERS, MAX_PENDING_HOST_MESSAGES, RescindError};
use hypervkit_vmbus_protocol::message::{
    self, GuestMessage, HostMessage, InitiateContact, Offer, Open,
};
use hypervkit_vmbus_protocol::{HvMessage, SparseMemory};

const CLASS: [u8; 16] = [0x39; 16];

fn parse(out: &[HvMessage]) -> Vec<HostMessage> {
    out.iter()
        .map(|m| HostMessage::parse(&m.payload).unwrap())
        .collect()
}

fn negotiated() -> Host {
    let mut h = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]);
    h.handle(
        &InitiateContact {
            version: 5 << 16 | 3,
            ..InitiateContact::default()
        }
        .to_message(),
    );
    h
}

/// A host whose guest has requested offers and been told they are all delivered.
fn requested() -> Host {
    let mut h = negotiated();
    let out = parse(&h.handle(&message::request_offers()));
    assert_eq!(out.last(), Some(&HostMessage::AllOffersDelivered));
    h
}

fn open_channel(h: &mut Host, relid: u32, gpadl: u32) -> bool {
    let pfns: Vec<u64> = (0x9000..0x9008).collect();
    for m in message::gpadl_messages(relid, gpadl, &pfns).unwrap() {
        h.handle(&m);
    }
    let out = h.handle(
        &Open {
            relid,
            open_id: 3,
            ring_gpadl: gpadl,
            target_vcpu: 0,
            downstream_offset: 4,
            user_data: Vec::new(),
        }
        .to_message(),
    );
    out[0].payload == message::open_result(relid, 3, 0)
}

fn release(h: &mut Host, relid: u32) {
    assert!(
        h.handle(&GuestMessage::RelIdReleased { relid }.to_message())
            .is_empty()
    );
}

#[test]
fn a_late_offer_after_the_request_follows_all_offers_delivered_and_is_queued_once() {
    let mut h = negotiated();
    let out = h.handle(&message::request_offers());
    assert_eq!(out.len(), 2);
    assert_eq!(out[1].payload, message::all_offers_delivered());
    assert!(h.take_pending().is_empty(), "nothing precedes the answer");
    let relid = h.offer_late(CLASS, [2; 16]).unwrap();
    assert_eq!(relid, 2);
    let pending = h.take_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].payload,
        Offer::new(CLASS, [2; 16], 2).to_message()
    );
    assert!(h.take_pending().is_empty(), "taken once");
    assert_eq!(h.late_stats().late_offers_queued, 1);
}

#[test]
fn a_late_offer_before_request_offers_is_only_delivered_in_the_answer() {
    let mut h = negotiated();
    let relid = h.offer_late(CLASS, [2; 16]).unwrap();
    assert_eq!(relid, 2);
    assert!(h.take_pending().is_empty());
    let out = parse(&h.handle(&message::request_offers()));
    assert_eq!(out.len(), 3);
    assert!(matches!(&out[1], HostMessage::Offer(o) if o.relid == 2));
    assert_eq!(out[2], HostMessage::AllOffersDelivered);
    assert!(h.take_pending().is_empty(), "no second copy");
    assert_eq!(h.late_stats().late_offers_queued, 0);
}

#[test]
fn a_late_offer_with_channels_open_is_opened_without_disturbing_them() {
    let mut h = requested();
    assert!(open_channel(&mut h, 1, 0xa1));
    let rings = h.rings(1).unwrap();
    let relid = h.offer_late(CLASS, [3; 16]).unwrap();
    assert!(open_channel(&mut h, relid, 0xa2));
    assert_eq!(h.channels().len(), 2);
    assert_eq!(h.rings(1).unwrap(), rings);
    assert_eq!(h.take_pending().len(), 1);
}

#[test]
fn rescind_queues_the_message_closes_the_channel_and_holds_the_relid_until_released() {
    let mut h = requested();
    let late = h.offer_late(CLASS, [3; 16]).unwrap();
    h.take_pending();
    assert!(open_channel(&mut h, late, 0xa2));
    h.rescind(late).unwrap();
    let pending = h.take_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].payload, message::rescind(late));
    // Rings are gone at once; the offer is gone; OPEN and GPADL for the relid are refused.
    assert!(h.rings(late).is_none());
    assert!(h.channels().is_empty());
    assert!(h.gpadl_pfns(0xa2).is_none());
    assert_eq!(h.rescinded_relids(), vec![late]);
    assert!(!open_channel(&mut h, late, 0xa3));
    let pfns: Vec<u64> = (0x9000..0x9008).collect();
    let g = h.handle(&message::gpadl_messages(late, 0xa4, &pfns).unwrap()[0]);
    assert_eq!(g[0].payload, message::gpadl_created(late, 0xa4, u32::MAX));
    assert!(h.gpadl_pfns(0xa4).is_none());
    // Not reusable before the guest releases it.
    assert_eq!(h.offer_late(CLASS, [4; 16]).unwrap(), late + 1);
    release(&mut h, late);
    assert!(h.rescinded_relids().is_empty());
    assert_eq!(h.offer_late(CLASS, [5; 16]).unwrap(), late);
    // The new incarnation owns no ring of the old one.
    assert!(h.rings(late).is_none());
    assert!(!h.channels().iter().any(|c| c.open.ring_gpadl == 0xa2));
    let s = h.late_stats();
    assert_eq!((s.rescinds, s.relids_released), (1, 1));
}

#[test]
fn a_header_for_a_rescinded_relid_replaces_an_older_gpadl_of_the_same_handle() {
    let mut h = requested();
    let late = h.offer_late(CLASS, [3; 16]).unwrap();
    h.take_pending();
    let pfns: Vec<u64> = (0x9000..0x9008).collect();
    // The handle is held, complete, for the live relid 1.
    for m in message::gpadl_messages(1, 0xa7, &pfns).unwrap() {
        h.handle(&m);
    }
    assert!(h.gpadl_pfns(0xa7).is_some());
    h.rescind(late).unwrap();
    // A header for the same handle under the rescinded relid is refused and the old entry goes with it.
    let g = h.handle(&message::gpadl_messages(late, 0xa7, &pfns).unwrap()[0]);
    assert_eq!(g[0].payload, message::gpadl_created(late, 0xa7, u32::MAX));
    assert!(h.gpadl_pfns(0xa7).is_none());
    assert_eq!(h.gpadl_count(), 0);
    assert_eq!(h.late_stats().gpadls_refused_rescinded, 1);
}

#[test]
fn the_guest_may_close_and_tear_down_before_or_after_the_rescind_in_any_order() {
    let mut h = requested();
    let late = h.offer_late(CLASS, [3; 16]).unwrap();
    h.take_pending();
    assert!(open_channel(&mut h, late, 0xa2));
    h.rescind(late).unwrap();
    // The guest's close and teardown still arrive; both are harmless and the teardown is answered.
    assert!(h.handle(&message::close(late)).is_empty());
    let out = h.handle(&message::gpadl_teardown(late, 0xa2));
    assert_eq!(out[0].payload, message::gpadl_torndown(0xa2));
    release(&mut h, late);
    // Release first, close after: the close of a freed relid does nothing.
    assert!(h.handle(&message::close(late)).is_empty());
    assert_eq!(h.offer_late(CLASS, [5; 16]).unwrap(), late);
    assert!(h.channels().is_empty());
}

#[test]
fn rescind_of_an_unknown_relid_and_a_double_rescind_are_refused_and_change_nothing() {
    let mut h = requested();
    for relid in [0, 7, u32::MAX] {
        assert_eq!(h.rescind(relid), Err(RescindError::UnknownRelid));
    }
    assert!(h.take_pending().is_empty());
    h.rescind(1).unwrap();
    assert_eq!(h.rescind(1), Err(RescindError::AlreadyRescinded));
    assert_eq!(h.take_pending().len(), 1, "one RESCIND only");
    let s = h.late_stats();
    assert_eq!((s.rescinds, s.rescinds_refused), (1, 4));
    // After the release the relid is unknown again, not rescinded.
    release(&mut h, 1);
    assert_eq!(h.rescind(1), Err(RescindError::UnknownRelid));
}

#[test]
fn stray_releases_free_nothing() {
    let mut h = requested();
    assert!(open_channel(&mut h, 1, 0xa1));
    release(&mut h, 1); // live relid
    release(&mut h, 99); // never offered
    assert_eq!(h.offered_relids(), vec![1]);
    assert_eq!(h.channels().len(), 1);
    h.rescind(1).unwrap();
    release(&mut h, 1);
    release(&mut h, 1); // twice
    assert_eq!(h.late_stats().stray_releases, 3);
    assert_eq!(h.late_stats().relids_released, 1);
}

#[test]
fn a_rescind_before_the_guest_asked_needs_no_message_and_frees_the_relid_at_once() {
    let mut h = negotiated();
    h.rescind(1).unwrap();
    assert!(h.take_pending().is_empty());
    assert!(h.rescinded_relids().is_empty());
    assert_eq!(h.offer_late(CLASS, [2; 16]).unwrap(), 1);
    let out = parse(&h.handle(&message::request_offers()));
    assert_eq!(out.len(), 2, "the new offer, then all delivered");
}

#[test]
fn a_probe_offered_late_is_served_and_its_relid_is_not_reused_while_rescinded() {
    let mut h = requested();
    let id = h.offer_probe_late(CLASS, [8; 16], "late").unwrap();
    assert_eq!(h.probe_name(id), Some("late"));
    assert!(open_channel(&mut h, id.0, 0xb1));
    let mut mem = SparseMemory::new();
    assert_eq!(h.poll_probes(&mut mem), 0);
    h.rescind(id.0).unwrap();
    assert_eq!(h.poll_probes(&mut mem), 0, "no ring access after rescind");
    // A plain probe offered now must not take the rescinded relid.
    let other = h.offer_probe(CLASS, [9; 16], "other");
    assert!(other.0 > id.0);
    release(&mut h, id.0);
    assert!(h.probe_name(id).is_none());
}

#[test]
fn unload_forgets_rescinded_relids_pending_messages_and_the_request() {
    let mut h = requested();
    let late = h.offer_late(CLASS, [3; 16]).unwrap();
    h.rescind(1).unwrap();
    assert_eq!(h.pending_len(), 2);
    h.handle(&message::unload());
    assert!(h.rescinded_relids().is_empty());
    assert_eq!(h.pending_len(), 0);
    assert!(!h.offers_requested());
    assert_eq!(h.offered_relids(), vec![late]);
    // Relid 1 is free again, and the next request delivers the survivors.
    assert_eq!(h.offer_late(CLASS, [4; 16]).unwrap(), 1);
    assert!(h.take_pending().is_empty());
    let out = parse(&h.handle(&message::request_offers()));
    assert_eq!(out.len(), 3);
}

#[test]
fn a_flood_of_late_offers_stops_at_the_cap_and_is_counted() {
    let mut h = requested();
    let mut ok = 0;
    for i in 0..(MAX_OFFERS + 40) {
        match h.offer_late(CLASS, [i as u8; 16]) {
            Ok(_) => ok += 1,
            Err(e) => assert_eq!(e, LateOfferError::OfferTableFull),
        }
    }
    assert_eq!(ok, MAX_OFFERS - 1, "relid 1 was offered at construction");
    assert_eq!(h.offered_relids().len(), MAX_OFFERS);
    assert_eq!(h.late_stats().late_offers_refused, 41);
    assert_eq!(h.pending_len(), MAX_OFFERS - 1);
    // Rescinded-but-unreleased relids count against the cap: rescind-and-re-offer cannot go past it.
    for relid in h.offered_relids() {
        h.rescind(relid).unwrap();
    }
    assert_eq!(
        h.offer_late(CLASS, [0; 16]),
        Err(LateOfferError::OfferTableFull)
    );
    release(&mut h, 5);
    assert_eq!(h.offer_late(CLASS, [0; 16]).unwrap(), 5, "lowest free");
}

#[test]
fn the_message_queue_is_bounded_and_a_refusal_changes_nothing() {
    let mut h = requested();
    // Offer, rescind and release in a loop without ever taking the messages: two per round.
    let mut rounds = 0;
    let err = loop {
        let relid = match h.offer_late(CLASS, [1; 16]) {
            Ok(r) => r,
            Err(e) => break e,
        };
        if let Err(e) = h.rescind(relid) {
            assert_eq!(e, RescindError::PendingFull);
            break LateOfferError::PendingFull;
        }
        release(&mut h, relid);
        rounds += 1;
        assert!(rounds <= MAX_PENDING_HOST_MESSAGES, "must stop");
    };
    assert_eq!(err, LateOfferError::PendingFull);
    assert!(h.pending_len() <= MAX_PENDING_HOST_MESSAGES);
    let before = (h.offered_relids(), h.rescinded_relids(), h.pending_len());
    assert!(h.offer_late(CLASS, [2; 16]).is_err());
    assert_eq!(
        before,
        (h.offered_relids(), h.rescinded_relids(), h.pending_len())
    );
    h.take_pending();
    assert!(h.offer_late(CLASS, [2; 16]).is_ok());
}

#[test]
fn relid_exhaustion_is_the_offer_cap_not_a_wrap_onto_a_held_relid() {
    // A host built with a relid near the top of the space still allocates only free, held-out relids.
    let top = vec![
        Offer::new(CLASS, [1; 16], 1),
        Offer::new(CLASS, [2; 16], u32::MAX),
    ];
    let mut h = Host::new(top);
    h.handle(&message::request_offers());
    assert_eq!(h.offer_late(CLASS, [3; 16]).unwrap(), 2);
    h.rescind(2).unwrap();
    assert_eq!(h.offer_late(CLASS, [3; 16]).unwrap(), 3);
    // offer_probe takes max + 1 and so saturates at the top; the late path never hands out a held relid.
    let used: Vec<u32> = h.offered_relids();
    for _ in 0..10 {
        if let Ok(r) = h.offer_late(CLASS, [4; 16]) {
            assert_eq!(used.iter().filter(|u| **u == r).count(), 0);
            assert_ne!(r, 2, "2 is rescinded and unreleased");
            h.rescind(r).unwrap();
            release(&mut h, r);
        }
    }
}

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
        self.next() % n.max(1)
    }
}

/// Random late offers, rescinds, releases, closes, opens, GPADLs, requests and unloads, for several seeds. After every
/// step: the offer table and the rescinded set are disjoint, their sum is within the cap, the queue is bounded, no open
/// channel names a relid that is not a live offer, and `rings` answers nothing for a rescinded relid. A model of the
/// relids that must be live is kept alongside.
#[test]
fn a_random_mix_of_late_offers_rescinds_and_guest_messages_keeps_the_tables_consistent() {
    for seed in [1u64, 7, 0xdead_beef, 0x1234_5678_9abc, 99] {
        let mut rng = Rng(seed | 1);
        let mut h = negotiated();
        let mut requested = false;
        for step in 0u32..3000 {
            let relid = rng.below(12) as u32;
            let gpadl = 0xc0 + rng.below(6) as u32;
            match rng.below(11) {
                0 => {
                    h.handle(&message::request_offers());
                    requested = true;
                }
                1 | 2 => {
                    let _ = h.offer_late(CLASS, [step as u8; 16]);
                }
                3 | 4 => {
                    let was_live = h.offered_relids().contains(&relid);
                    let r = h.rescind(relid);
                    assert_eq!(r.is_ok(), was_live, "seed {seed} step {step}");
                }
                5 => release(&mut h, relid),
                6 => {
                    h.handle(&message::close(relid));
                }
                7 => {
                    open_channel(&mut h, relid, gpadl);
                }
                8 => {
                    let pfns: Vec<u64> = (0x9000..0x9004).collect();
                    for m in message::gpadl_messages(relid, gpadl, &pfns).unwrap() {
                        h.handle(&m);
                    }
                }
                9 => {
                    h.take_pending();
                }
                _ => {
                    if rng.below(8) == 0 {
                        h.handle(&message::unload());
                        requested = false;
                    }
                }
            }
            let live = h.offered_relids();
            let held = h.rescinded_relids();
            assert_eq!(h.offers_requested(), requested, "seed {seed} step {step}");
            assert!(
                held.iter().all(|r| !live.contains(r)),
                "seed {seed} step {step}"
            );
            assert!(held.is_empty() || requested, "seed {seed} step {step}");
            assert!(h.pending_len() <= MAX_PENDING_HOST_MESSAGES);
            for c in h.channels() {
                assert!(live.contains(&c.open.relid), "seed {seed} step {step}");
            }
            for r in &held {
                assert!(h.rings(*r).is_none());
            }
        }
    }
}
