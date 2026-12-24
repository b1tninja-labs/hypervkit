//! The guest driver (`hypervkit-vmbus-guest`) against this host, message for message. It shows the two ends agree,
//! not that either matches a real Windows or Linux guest or host.

use std::collections::VecDeque;

use hypervkit_vmbus::probe::ProbeEvent;
use hypervkit_vmbus::{ChannelId, GpadlLimits, Host, ProbeResponder, Reply};
use hypervkit_vmbus_guest::{ChannelRings, Connection, Event, PageAllocator};
use hypervkit_vmbus_protocol::message::{InitiateContact, Offer, SUPPORTED_VERSIONS, message_kind};
use hypervkit_vmbus_protocol::{HvMessage, Packet, SparseMemory, WriteOutcome};

const CLASS: [u8; 16] = [7; 16];

#[derive(Default)]
struct Log {
    events: Vec<Event>,
    /// The type of each message the guest posted.
    posted: Vec<u32>,
}

fn deliver(replies: Vec<HvMessage>, guest: &mut Connection, log: &mut Log) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for reply in replies {
        assert_eq!(reply.message_type, 1);
        let step = guest.handle(&reply.payload);
        log.events.extend(step.event);
        out.extend(step.send);
    }
    out
}

/// Posts `first` and everything the two ends then say until both are quiet.
fn run(host: &mut Host, guest: &mut Connection, first: Option<Vec<u8>>) -> Log {
    let mut log = Log::default();
    let mut queue: VecDeque<Vec<u8>> = first.into_iter().collect();
    loop {
        let replies = match queue.pop_front() {
            Some(message) => {
                log.posted.push(message_kind(&message).unwrap());
                host.handle(&message)
            }
            None => host.take_pending(),
        };
        if replies.is_empty() && queue.is_empty() {
            return log;
        }
        queue.extend(deliver(replies, guest, &mut log));
    }
}

fn pair(offers: u32) -> (Host, Connection) {
    let offers = (1..=offers)
        .map(|relid| Offer::new(CLASS, [u8::try_from(relid).unwrap(); 16], relid))
        .collect();
    (
        Host::new(offers),
        Connection::new(InitiateContact::default()),
    )
}

#[test]
fn contact_brings_the_hosts_offers() {
    let (mut host, mut guest) = pair(2);
    let first = guest.connect();
    let log = run(&mut host, &mut guest, first);
    let newest = SUPPORTED_VERSIONS[0];
    assert_eq!(
        log.events,
        [
            Event::VersionAccepted(newest),
            Event::Offered(1),
            Event::Offered(2),
            Event::AllOffersDelivered,
        ]
    );
    assert_eq!(
        (host.version(), guest.version()),
        (Some(newest), Some(newest))
    );
    for (offer, relid) in guest.offers().zip(1..) {
        assert_eq!(
            *offer,
            Offer::new(CLASS, [u8::try_from(relid).unwrap(); 16], relid)
        );
    }
    assert!(host.offers_requested() && guest.all_offers_delivered());
}

#[test]
fn the_guest_walks_down_to_a_version_the_host_takes() {
    let (host, mut guest) = pair(1);
    let mut host = host.with_version_ceiling(4, 1);
    let first = guest.connect();
    let log = run(&mut host, &mut guest, first);
    let taken = 4 << 16 | 1;
    assert_eq!(
        (host.version(), guest.version()),
        (Some(taken), Some(taken))
    );
    let tried = 1 + SUPPORTED_VERSIONS.iter().position(|v| *v == taken).unwrap();
    assert_eq!(log.posted.iter().filter(|k| **k == 14).count(), tried);
    assert_eq!(guest.offers().count(), 1);
}

#[test]
fn a_host_that_takes_no_version_leaves_the_guest_idle() {
    let (host, mut guest) = pair(1);
    let mut host = host.with_version_ceiling(0, 1);
    let first = guest.connect();
    let log = run(&mut host, &mut guest, first);
    assert_eq!(log.events, [Event::VersionsExhausted]);
    assert_eq!(log.posted.len(), SUPPORTED_VERSIONS.len());
    assert!(guest.connect().is_some(), "it may try again");
}

#[test]
fn a_late_offer_is_rescinded_and_its_relid_released() {
    let (mut host, mut guest) = pair(1);
    let first = guest.connect();
    run(&mut host, &mut guest, first);

    let relid = host.offer_late(CLASS, [9; 16]).unwrap();
    let log = run(&mut host, &mut guest, None);
    assert_eq!(log.events, [Event::Offered(relid)]);

    host.rescind(relid).unwrap();
    let log = run(&mut host, &mut guest, None);
    assert_eq!(log.events, [Event::Rescinded(relid)]);
    assert!(guest.offer(relid).is_none());
    assert_eq!(host.rescinded_relids(), [relid]);

    let release = guest.release(relid);
    run(&mut host, &mut guest, release);
    assert_eq!(host.rescinded_relids(), [] as [u32; 0]);
    assert_eq!(host.late_stats().relids_released, 1);
    assert_eq!(guest.release(relid), None);
}

#[test]
fn a_released_live_offer_is_declined() {
    let (mut host, mut guest) = pair(2);
    let first = guest.connect();
    run(&mut host, &mut guest, first);
    let release = guest.release(2);
    run(&mut host, &mut guest, release);
    assert_eq!(host.offered_relids(), [1]);
    assert_eq!(host.late_stats().offers_declined, 1);
}

#[test]
fn unload_resets_both_ends_and_they_connect_again() {
    let (mut host, mut guest) = pair(1);
    let first = guest.connect();
    run(&mut host, &mut guest, first);

    let unload = guest.unload();
    let log = run(&mut host, &mut guest, unload);
    assert_eq!(log.events, [Event::Unloaded]);
    assert_eq!((host.version(), guest.version()), (None, None));
    assert_eq!(guest.offers().count(), 0);

    let first = guest.connect();
    run(&mut host, &mut guest, first);
    assert_eq!(guest.offers().count(), 1);
}

/// Completes each packet that asks for it, with its own payload.
struct Echo;

impl ProbeResponder for Echo {
    fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
        if p.completion_requested() {
            vec![Reply {
                packet_type: 0xb,
                flags: 0,
                transaction_id: p.transaction_id,
                payload: p.payload().to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

const FIRST_PAGE: u64 = 0x8000;
const PAGES: usize = 64;

/// A connected guest with one offered probe channel, and the guest's memory.
fn probe_pair() -> (Host, Connection, ChannelId, SparseMemory, PageAllocator) {
    let (mut host, mut guest) = pair(0);
    let id = host.offer_probe(CLASS, [5; 16], "echo");
    assert!(host.set_probe_responder(id, Box::new(Echo)));
    let first = guest.connect();
    run(&mut host, &mut guest, first);
    let mut memory = SparseMemory::new();
    for pfn in (FIRST_PAGE..).take(PAGES) {
        memory.map_page(pfn);
    }
    let pages = PageAllocator::new(FIRST_PAGE, PAGES).unwrap();
    (host, guest, id, memory, pages)
}

/// Posts every message of a GPADL; the handle and what came back.
fn gpadl(host: &mut Host, guest: &mut Connection, relid: u32, pfns: &[u64]) -> (u32, Vec<Event>) {
    let (handle, messages) = guest.create_gpadl(relid, pfns).unwrap();
    let mut events = Vec::new();
    for message in messages {
        events.extend(run(host, guest, Some(message)).events);
    }
    (handle, events)
}

#[test]
fn packets_go_both_ways_over_an_opened_channel_and_it_closes() {
    let (mut host, mut guest, id, mut memory, mut pages) = probe_pair();
    // Enough data pages that the GPADL takes body messages too.
    let rings = ChannelRings::allocate(&mut pages, &mut memory, 20, 20).unwrap();
    let (handle, events) = gpadl(&mut host, &mut guest, id.0, rings.pages());
    assert_eq!(events, [Event::GpadlCreated(handle)]);
    assert_eq!(host.gpadl_pfns(handle), Some(rings.pages()));

    let open = guest.open(id.0, handle, rings.downstream_offset(), &[0xab; 8]);
    assert_eq!(
        run(&mut host, &mut guest, open).events,
        [Event::Opened(id.0)]
    );
    assert!(guest.is_open(id.0));
    assert_eq!(guest.teardown(handle), None, "in use by the open channel");

    // More than a ring's worth of traffic, so both rings wrap.
    let size = 20 * 4096;
    for transaction in 0..100u64 {
        let payload = vec![u8::try_from(transaction).unwrap(); 2048];
        let sent = rings.send(&mut memory, 6, transaction, 1, &payload);
        assert_eq!(sent, WriteOutcome::Written);
        assert_eq!(host.poll_probes(&mut memory), 1);
        let got = rings.receive(&mut memory, 16);
        assert!(!got.signal_host, "our host leaves no pending send size");
        let got = got.packets;
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].packet_type, got[0].transaction_id),
            (0xb, transaction)
        );
        assert_eq!(got[0].payload(), payload);
        assert!(got[0].ring_offset < size);
    }
    let seen = host
        .drain_probe(id)
        .into_iter()
        .filter(|r| matches!(r.event, ProbeEvent::Packet(_)))
        .count();
    assert!(seen > 0);

    let close = guest.close(id.0);
    run(&mut host, &mut guest, close);
    assert_eq!(host.channels().len(), 0);
    let teardown = guest.teardown(handle);
    assert_eq!(
        run(&mut host, &mut guest, teardown).events,
        [Event::GpadlTornDown(handle)]
    );
    assert_eq!(host.gpadl_count(), 0);
    assert!(pages.free(rings.pages()));
}

#[test]
fn a_refused_gpadl_and_a_refused_open_are_reported() {
    let (host, mut guest, id, mut memory, mut pages) = probe_pair();
    let mut host = host.with_gpadl_limits(GpadlLimits {
        max_incomplete: 0,
        ..GpadlLimits::default()
    });
    let big = pages.alloc(40).unwrap();
    let (handle, events) = gpadl(&mut host, &mut guest, id.0, &big);
    assert_eq!(events, [Event::GpadlFailed(handle)]);
    assert_eq!(guest.open(id.0, handle, 20, &[]), None);

    let rings = ChannelRings::allocate(&mut pages, &mut memory, 2, 2).unwrap();
    let (handle, _) = gpadl(&mut host, &mut guest, id.0, rings.pages());
    // A send ring of one page is a header with no data.
    let open = guest.open(id.0, handle, 1, &[]);
    assert_eq!(
        run(&mut host, &mut guest, open).events,
        [Event::OpenFailed(id.0)]
    );
    assert!(!guest.is_open(id.0));
}

#[test]
fn a_rescinded_open_channel_is_closed_and_torn_down_before_its_release() {
    let (mut host, mut guest, id, mut memory, mut pages) = probe_pair();
    let rings = ChannelRings::allocate(&mut pages, &mut memory, 2, 2).unwrap();
    let (handle, _) = gpadl(&mut host, &mut guest, id.0, rings.pages());
    let open = guest.open(id.0, handle, rings.downstream_offset(), &[]);
    run(&mut host, &mut guest, open);

    host.rescind(id.0).unwrap();
    assert_eq!(
        run(&mut host, &mut guest, None).events,
        [Event::Rescinded(id.0)]
    );
    assert_eq!(guest.release(id.0), None, "still open");
    let close = guest.close(id.0);
    run(&mut host, &mut guest, close);
    assert_eq!(guest.release(id.0), None, "the GPADL is still there");
    let teardown = guest.teardown(handle);
    run(&mut host, &mut guest, teardown);
    let release = guest.release(id.0);
    assert!(release.is_some());
    run(&mut host, &mut guest, release);
    assert_eq!(host.rescinded_relids(), [] as [u32; 0]);
}

#[test]
fn a_gpadl_half_built_when_the_rescind_arrives_can_still_be_given_up() {
    let (mut host, mut guest, id, _memory, mut pages) = probe_pair();
    // Enough pages that the header does not carry them all, so the host waits for a body it will never get.
    let frames = pages.alloc(40).unwrap();
    let (handle, messages) = guest.create_gpadl(id.0, &frames).unwrap();
    assert!(messages.len() > 1);
    assert_eq!(
        run(&mut host, &mut guest, Some(messages[0].clone())).events,
        []
    );
    assert_eq!(guest.teardown(handle), None, "still being created");

    host.rescind(id.0).unwrap();
    assert_eq!(
        run(&mut host, &mut guest, None).events,
        [Event::Rescinded(id.0)]
    );
    assert_eq!(guest.release(id.0), None, "the GPADL is still there");
    let teardown = guest.teardown(handle);
    assert_eq!(
        run(&mut host, &mut guest, teardown).events,
        [Event::GpadlTornDown(handle)]
    );
    let release = guest.release(id.0);
    run(&mut host, &mut guest, release);
    assert_eq!(host.rescinded_relids(), [] as [u32; 0]);
}

#[test]
fn a_rescinded_relid_does_not_wait_for_a_teardown_answer() {
    // The teardown is posted before the rescind arrives, or after it; in neither case does the answer come.
    for torn_down_first in [true, false] {
        let (mut host, mut guest, id, _memory, mut pages) = probe_pair();
        let frames = pages.alloc(4).unwrap();
        let (handle, _) = gpadl(&mut host, &mut guest, id.0, &frames);
        let mut teardown = None;
        if torn_down_first {
            teardown = guest.teardown(handle);
            assert_eq!(
                guest.release(id.0),
                None,
                "a live relid waits for the answer"
            );
        }
        host.rescind(id.0).unwrap();
        run(&mut host, &mut guest, None);
        if !torn_down_first {
            assert_eq!(guest.release(id.0), None, "the teardown is not posted");
            teardown = guest.teardown(handle);
        }
        assert!(teardown.is_some());

        let release = guest.release(id.0);
        assert!(release.is_some(), "torn down first: {torn_down_first}");
        // An answer that comes after all changes nothing.
        let answer = hypervkit_vmbus_protocol::message::gpadl_torndown(handle);
        assert_eq!(guest.handle(&answer).event, None);
        assert_eq!(guest.teardown(handle), None, "forgotten");
        run(&mut host, &mut guest, release);
        assert_eq!(host.rescinded_relids(), [] as [u32; 0]);
    }
}
