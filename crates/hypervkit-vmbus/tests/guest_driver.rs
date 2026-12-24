//! The guest driver (`hypervkit-vmbus-guest`) against this host, message for message. It shows the two ends agree,
//! not that either matches a real Windows or Linux guest or host.

use std::collections::VecDeque;

use hypervkit_vmbus::Host;
use hypervkit_vmbus_guest::{Connection, Event};
use hypervkit_vmbus_protocol::HvMessage;
use hypervkit_vmbus_protocol::message::{InitiateContact, Offer, SUPPORTED_VERSIONS, message_kind};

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
