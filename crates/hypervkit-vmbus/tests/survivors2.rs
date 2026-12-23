//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for `hypervkit-vmbus`.
//! Public API only. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc, clippy::assert_is_empty)]

use hypervkit_vmbus::host::{MAX_CHANNELS, MAX_GPADLS};
use hypervkit_vmbus::{Host, MAX_PENDING_HOST_MESSAGES, RescindError};
use hypervkit_vmbus_protocol::HvMessage;
use hypervkit_vmbus_protocol::message::{self, HostMessage, HvsockError, InitiateContact, Offer};

const CLASS: [u8; 16] = [0x39; 16];

fn parse(out: &[HvMessage]) -> Vec<HostMessage> {
    out.iter()
        .map(|m| HostMessage::parse(&m.payload).unwrap())
        .collect()
}

/// A host with one offer (relid 1) whose guest has requested offers and been told they are all delivered.
fn requested() -> Host {
    let mut h = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]);
    h.handle(
        &InitiateContact {
            version: 5 << 16 | 3,
            ..InitiateContact::default()
        }
        .to_message(),
    );
    let out = parse(&h.handle(&message::request_offers()));
    assert_eq!(out.last(), Some(&HostMessage::AllOffersDelivered));
    h
}

// host.rs:396 `pending.len() >= MAX_PENDING_HOST_MESSAGES` -> `>` in rescind: with the queue exactly full a rescind is
// refused and counted; with one place left it is queued.
#[test]
fn rescind_is_refused_with_the_queue_at_exactly_the_cap() {
    assert_eq!(MAX_PENDING_HOST_MESSAGES, 512);
    let mut h = requested();
    // Offer, rescind and release, two queued messages a round, until 510 wait.
    for _ in 0..(MAX_PENDING_HOST_MESSAGES - 2) / 2 {
        let relid = h.offer_late(CLASS, [2; 16]).unwrap();
        h.rescind(relid).unwrap();
        assert!(
            h.handle(&message::GuestMessage::RelIdReleased { relid }.to_message())
                .is_empty()
        );
    }
    assert_eq!(h.pending_len(), MAX_PENDING_HOST_MESSAGES - 2);
    // One late offer: 511 wait. A rescind of relid 1 takes the last place.
    let extra = h.offer_late(CLASS, [3; 16]).unwrap();
    assert_eq!(h.pending_len(), MAX_PENDING_HOST_MESSAGES - 1);
    h.rescind(1).unwrap();
    assert_eq!(h.pending_len(), MAX_PENDING_HOST_MESSAGES);
    let before = h.late_stats().rescinds_refused;
    // Exactly full: refused, counted, nothing changed.
    assert_eq!(h.rescind(extra), Err(RescindError::PendingFull));
    assert_eq!(h.late_stats().rescinds_refused, before + 1);
    assert_eq!(h.pending_len(), MAX_PENDING_HOST_MESSAGES);
    assert!(h.offered_relids().contains(&extra));
}

// message.rs:430 `user_data.len() > USER_DATA_SIZE` -> `>=` in hvsock_pipe: exactly 120 bytes are accepted and copied, 121
// refused.
#[test]
fn hvsock_pipe_accepts_exactly_120_user_data_bytes_and_refuses_121() {
    let data: Vec<u8> = (0..120u8).map(|b| b ^ 0x5a).collect();
    let offer = Offer::hvsock_pipe(CLASS, [1; 16], 7, &data).unwrap();
    let m = offer.to_message();
    assert_eq!(&m[0x3c..0x3c + 120], &data[..]);
    assert_eq!(
        Offer::hvsock_pipe(CLASS, [1; 16], 7, &[0; 121]).unwrap_err(),
        HvsockError::UserDataTooLong { got: 121 }
    );
    // The sibling builder pinned at 120 as well.
    assert!(Offer::pipe_mode(CLASS, [1; 16], 7, &data).is_ok());
    assert!(Offer::pipe_mode(CLASS, [1; 16], 7, &[0; 121]).is_err());
}

// host.rs:42 `MAX_GPADLS 256` -> `257` and host.rs:46 `MAX_CHANNELS 256` -> `257`: the documented figures, as literals.
#[test]
fn the_gpadl_and_channel_caps_are_256() {
    assert_eq!(MAX_GPADLS, 256);
    assert_eq!(MAX_CHANNELS, 256);
}
