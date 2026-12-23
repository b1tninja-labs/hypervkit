//! Test-gap pass over `hypervkit-hv`: the KVP pool rules for every pool byte, the reply-flag truth table, and the
//! packet-level KVP entry point (wrong type, a reply sent as a request, version mismatch, transaction id echo).
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use hypervkit_ic::KvpStore;
use hypervkit_ic::proto::{
    self as ic, HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, REPLY_FLAGS, REQUEST_FLAGS,
    kvp,
};

#[test]
fn only_pools_zero_and_three_are_settable_and_every_builder_agrees() {
    let key = kvp::utf16z("k");
    for pool in 0..=255u8 {
        let settable = pool == 0 || pool == 3;
        assert_eq!(kvp::is_settable_pool(pool), settable, "pool {pool}");
        assert_eq!(
            kvp::build_set(pool, kvp::TYPE_DWORD, &key, &[0; 4]).is_ok(),
            settable,
            "set {pool}"
        );
        assert_eq!(
            kvp::build_delete(pool, &key).is_ok(),
            settable,
            "delete {pool}"
        );
        // Enumerate and get address any of the four pools, and no other.
        assert_eq!(
            kvp::build_enumerate(pool, 0).is_ok(),
            pool < 4,
            "enum {pool}"
        );
        assert_eq!(kvp::build_get(pool, &key).is_ok(), pool < 4, "get {pool}");
        // The header reader refuses the same pools the guest could name.
        let mut p = vec![0u8; kvp::PAYLOAD_SIZE];
        p[1] = pool;
        assert_eq!(kvp::read_request_header(&p).is_ok(), pool < 4, "hdr {pool}");
    }
}

#[test]
fn the_reply_flag_is_bits_zero_and_two_for_every_flags_byte() {
    for flags in 0..=255u8 {
        let mut h = IcHeader::request(1, 8, 0);
        h.flags = flags;
        assert_eq!(h.is_reply(), flags & 5 == 5, "flags {flags:#x}");
    }
    assert!(!IcHeader::request(1, 8, 0).is_reply());
    assert_eq!(IcHeader::request(1, 8, 0).flags, REQUEST_FLAGS);
    assert!(IcHeader::request(1, 8, 0).reply(8, 0).is_reply());
    assert_eq!(IcHeader::request(1, 8, 0).reply(8, 0).flags, REPLY_FLAGS);
}

fn kvp_request(payload: &[u8], tid: u8) -> Vec<u8> {
    let mut h = IcHeader::request(kvp::MESSAGE_TYPE, payload.len() as u16, tid);
    h.frame = IcVersion::new(3, 0);
    h.message = IcVersion::new(4, 0);
    ic::write_packet(&h, payload).unwrap()
}

#[test]
fn handle_packet_echoes_every_transaction_id_and_answers_with_reply_flags() {
    let mut store = KvpStore::new();
    let key = kvp::utf16z("k");
    store.set(0, kvp::TYPE_DWORD, &key, &[1, 0, 0, 0]).unwrap();
    for tid in 0..=255u8 {
        let req = kvp_request(&kvp::build_enumerate(0, 0).unwrap(), tid);
        let rep = store.handle_packet(&req, None).unwrap();
        let (h, payload) = ic::parse_packet(&rep, None).unwrap();
        assert_eq!(h.transaction_id, tid);
        assert!(h.is_reply());
        assert_eq!(
            (h.frame, h.message),
            (IcVersion::new(3, 0), IcVersion::new(4, 0))
        );
        assert_eq!(usize::from(h.payload_size), kvp::PAYLOAD_SIZE);
        assert_eq!(payload.len(), kvp::PAYLOAD_SIZE);
        assert_eq!(h.status, kvp::STATUS_OK);
        assert_eq!(rep.len(), HEADER_SIZE + kvp::PAYLOAD_SIZE);
    }
}

#[test]
fn handle_packet_refuses_what_is_not_a_kvp_request_without_touching_the_store() {
    let mut store = KvpStore::new();
    let set = kvp::build_set(0, kvp::TYPE_DWORD, &kvp::utf16z("k"), &[9; 4]).unwrap();
    // A reply, not a request.
    let mut h =
        IcHeader::request(kvp::MESSAGE_TYPE, set.len() as u16, 1).reply(set.len() as u16, 0);
    let pkt = ic::write_packet(&h, &set).unwrap();
    assert_eq!(store.handle_packet(&pkt, None), Err(IcError::Invalid));
    // Another message type.
    for ty in [0u16, 1, 3, 7, 0xffff] {
        h = IcHeader::request(ty, set.len() as u16, 1);
        let pkt = ic::write_packet(&h, &set).unwrap();
        assert_eq!(
            store.handle_packet(&pkt, None),
            Err(IcError::Invalid),
            "type {ty}"
        );
    }
    // Versions that are neither zero nor the negotiated pair.
    let agreed = IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(4, 0),
    };
    h = IcHeader::request(kvp::MESSAGE_TYPE, set.len() as u16, 1);
    h.frame = IcVersion::new(3, 0);
    h.message = IcVersion::new(4, 1);
    let pkt = ic::write_packet(&h, &set).unwrap();
    assert_eq!(
        store.handle_packet(&pkt, Some(&agreed)),
        Err(IcError::VersionMismatch)
    );
    // A packet that is the right size but a payload of the wrong size for KVP gets an INVALID reply, not a panic.
    let short = kvp_request(&set[..set.len() - 1], 2);
    let rep = store.handle_packet(&short, None).unwrap();
    assert_eq!(
        ic::parse_packet(&rep, None).unwrap().0.status,
        kvp::STATUS_INVALID
    );
    // None of that stored anything.
    assert!(store.is_empty());
    // The same set, well formed, does.
    let ok = store
        .handle_packet(&kvp_request(&set, 3), Some(&agreed))
        .unwrap();
    assert_eq!(
        ic::parse_packet(&ok, None).unwrap().0.status,
        kvp::STATUS_OK
    );
    assert_eq!(store.len(0), 1);
}
