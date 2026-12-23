use super::*;

const V1: IcVersion = IcVersion::new(1, 0);
const V3: IcVersion = IcVersion::new(3, 0);
const V4: IcVersion = IcVersion::new(4, 0);
const V5: IcVersion = IcVersion::new(5, 0);

/// Recorded: first 0x14 bytes of the Linux `hv_utils` heartbeat reply, after the ring descriptor and pipe header.
const RECORDED: [u8; 20] = [
    3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 0x28, 0, 0, 0, 0, 0, 1, 5, 0, 0,
];

#[test]
fn recorded_heartbeat_reply_header_decodes() {
    let h = IcHeader::parse_prefix(&RECORDED).unwrap();
    assert_eq!(h.frame, IcVersion::new(3, 0));
    assert_eq!(h.msg_type, heartbeat::MESSAGE_TYPE);
    assert_eq!(h.message, IcVersion::new(3, 0));
    assert_eq!(usize::from(h.payload_size), heartbeat::PAYLOAD_SIZE);
    assert_eq!(h.status, 0);
    assert_eq!(h.transaction_id, 1);
    assert_eq!(h.flags, 5);
    assert_eq!(h.reserved, 0);
    assert_eq!(h.to_bytes(), RECORDED);
    assert!(h.is_reply());
}

#[test]
fn recorded_header_plus_a_built_payload_parses_as_a_packet() {
    let h = IcHeader::parse_prefix(&RECORDED).unwrap();
    let mut packet = RECORDED.to_vec();
    packet.extend_from_slice(&heartbeat::build_request(8));
    let (parsed, payload) = parse_packet(&packet, None).unwrap();
    assert_eq!(parsed, h);
    assert_eq!(heartbeat::seq(payload).unwrap(), 8);
    // A header-only capture: prefix parse works, packet parse refuses.
    assert_eq!(parse_packet(&RECORDED, None), Err(IcError::SizeMismatch));
}

#[test]
fn header_round_trips_and_has_the_documented_offsets() {
    let mut h = IcHeader::request(7, 3, 9);
    h.frame = IcVersion::new(3, 0);
    h.message = IcVersion::new(1, 2);
    h.status = 0x8007_0103;
    let b = h.to_bytes();
    assert_eq!(&b[0..12], &[3, 0, 0, 0, 7, 0, 1, 0, 2, 0, 3, 0]);
    assert_eq!(&b[12..16], &0x8007_0103u32.to_le_bytes());
    assert_eq!((b[16], b[17]), (9, 3));
    assert_eq!(IcHeader::parse_prefix(&b).unwrap(), h);
}

#[test]
fn write_and_parse_packet_enforce_sizes() {
    let h = IcHeader::request(1, 3, 1);
    let packet = write_packet(&h, &[1, 2, 3]).unwrap();
    assert_eq!(packet.len(), HEADER_SIZE + 3);
    assert_eq!(parse_packet(&packet, None).unwrap().1, &[1, 2, 3]);
    assert_eq!(write_packet(&h, &[1, 2]), Err(IcError::SizeMismatch));
    assert_eq!(
        write_packet(&IcHeader::request(1, 0, 1), &[]),
        Err(IcError::Invalid)
    );
    let big = vec![0u8; MAX_PAYLOAD + 1];
    assert_eq!(
        write_packet(&IcHeader::request(1, 0, 1), &big),
        Err(IcError::TooLong)
    );
    assert_eq!(parse_packet(&packet[..10], None), Err(IcError::Truncated));
    assert_eq!(
        parse_packet(&packet[..packet.len() - 1], None),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        parse_packet(&vec![0u8; MAX_PACKET + 1], None),
        Err(IcError::TooLong)
    );
}

#[test]
fn negotiated_versions_are_enforced_except_for_negotiation() {
    let agreed = IcVersions {
        frame: V3,
        message: V4,
    };
    let mut h = IcHeader::request(1, 1, 1);
    assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
    h.frame = V3;
    h.message = V4;
    assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
    h.message = V5;
    assert_eq!(
        parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)),
        Err(IcError::VersionMismatch)
    );
    h.msg_type = NEGOTIATE_TYPE;
    assert!(parse_packet(&write_packet(&h, &[0]).unwrap(), Some(&agreed)).is_ok());
}

#[test]
fn negotiation_round_trips_with_documented_layout() {
    let p = negotiate::build(&[V1, V3], &[V3, V4, V5]).unwrap();
    assert_eq!(p.len(), 8 + 4 * 5);
    assert_eq!(&p[..8], &[2, 0, 3, 0, 0, 0, 0, 0]);
    assert_eq!(&p[8..12], &[1, 0, 0, 0]);
    assert_eq!(&p[12..16], &[3, 0, 0, 0]);
    let (f, m) = negotiate::parse(&p).unwrap();
    assert_eq!(f, [V1, V3]);
    assert_eq!(m, [V3, V4, V5]);
    assert_eq!(IcVersion::new(1, 2).to_wire(), 0x0002_0001);
    assert_eq!(IcVersion::from_wire(0x0002_0001), IcVersion::new(1, 2));
}

#[test]
fn negotiation_refuses_bad_counts_and_lengths() {
    assert_eq!(negotiate::build(&[], &[V1]), Err(IcError::Invalid));
    assert_eq!(negotiate::build(&[V1], &[V1; 65]), Err(IcError::Invalid));
    assert_eq!(negotiate::parse(&[0; 7]), Err(IcError::Truncated));
    let mut p = negotiate::build(&[V1], &[V3]).unwrap();
    assert!(negotiate::parse(&p[..p.len() - 1]).is_err());
    p[0] = 0;
    assert_eq!(negotiate::parse(&p), Err(IcError::Invalid));
}

#[test]
fn pick_takes_the_last_common_entry_and_highest_is_order_independent() {
    assert_eq!(negotiate::pick(&[V1, V3, V5], &[V3, V4, V1]), Some(V3));
    assert_eq!(negotiate::pick(&[V1], &[V3]), None);
    assert_eq!(negotiate::pick(&[V5, V3], &[V3, V5]), Some(V3));
    assert_eq!(negotiate::pick_highest(&[V5, V3], &[V3, V5]), Some(V5));
}

#[test]
fn heartbeat_request_and_reply() {
    let r = heartbeat::build_request(0x0102_0304_0506_0708);
    assert_eq!(r.len(), 40);
    assert_eq!(&r[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert!(heartbeat::is_valid_reply(10, &heartbeat::build_request(11)));
    assert!(!heartbeat::is_valid_reply(
        10,
        &heartbeat::build_request(10)
    ));
    assert!(!heartbeat::is_valid_reply(10, &[0; 16]));
    assert!(heartbeat::is_valid_reply(
        u64::MAX,
        &heartbeat::build_request(0)
    ));
}

fn le32(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap().to_le_bytes()
}

#[test]
fn kvp_set_has_the_documented_layout() {
    let k = kvp::utf16z("Name");
    let v = kvp::utf16z("value");
    let p = kvp::build_set(0, kvp::TYPE_STRING, &k, &v).unwrap();
    assert_eq!(p.len(), kvp::PAYLOAD_SIZE);
    assert_eq!((p[0], p[1]), (1, 0));
    assert_eq!(&p[4..8], &1u32.to_le_bytes());
    assert_eq!(&p[8..12], &le32(k.len()));
    assert_eq!(&p[12..16], &le32(v.len()));
    assert_eq!(&p[0x10..0x10 + k.len()], &k[..]);
    assert_eq!(&p[0x210..0x210 + v.len()], &v[..]);
    assert_eq!(
        kvp::read_request_header(&p).unwrap(),
        (kvp::Operation::Set, 0)
    );
}

#[test]
fn kvp_refuses_what_the_host_would_not_send() {
    let k = kvp::utf16z("K");
    let v = kvp::utf16z("v");
    assert_eq!(
        kvp::build_set(1, kvp::TYPE_STRING, &k, &v),
        Err(IcError::Invalid)
    );
    assert_eq!(kvp::build_set(0, 99, &k, &v), Err(IcError::Invalid));
    assert!(kvp::build_set(3, kvp::TYPE_DWORD, &k, &[1, 0, 0, 0]).is_ok());
    assert!(kvp::build_set(3, kvp::TYPE_DWORD, &k, &[1, 0]).is_err());
    assert!(kvp::build_set(3, kvp::TYPE_QWORD, &k, &[0; 8]).is_ok());
    assert!(kvp::is_valid_key(&k));
    assert!(!kvp::is_valid_key(&[0, 0]));
    assert!(
        !kvp::is_valid_key(&[b'a', 0, 0, 0, b'b', 0, 0, 0]),
        "early NUL"
    );
    assert!(!kvp::is_valid_key(&[b'a', 0, b'b', 0]), "no terminator");
    assert!(!kvp::is_valid_key(&[b'a', 0, 0]), "odd length");
    assert!(kvp::build_delete(2, &k).is_err());
    assert!(kvp::build_enumerate(4, 0).is_err());
    assert!(kvp::build_enumerate(3, 0).is_ok());
}

#[test]
fn kvp_delete_and_enumerate_layouts() {
    let k = kvp::utf16z("Gone");
    let d = kvp::build_delete(3, &k).unwrap();
    assert_eq!((d[0], d[1]), (2, 3));
    assert_eq!(&d[4..8], &le32(k.len()));
    assert_eq!(&d[8..8 + k.len()], &k[..]);
    let e = kvp::build_enumerate(2, 0x11).unwrap();
    assert_eq!((e[0], e[1]), (3, 2));
    assert_eq!(&e[4..8], &0x11u32.to_le_bytes());
    assert_eq!(
        kvp::read_request_header(&e).unwrap(),
        (kvp::Operation::Enumerate, 2)
    );
    assert_eq!(
        kvp::read_request_header(&e[..10]),
        Err(IcError::SizeMismatch)
    );
    let mut bad = e.clone();
    bad[1] = 4;
    assert_eq!(kvp::read_request_header(&bad), Err(IcError::Invalid));
}

#[test]
fn kvp_enumerate_reply_parses_and_revalidates() {
    let k = kvp::utf16z("Key");
    let v = kvp::utf16z("Val");
    let mut p = vec![0u8; kvp::PAYLOAD_SIZE];
    p[4..8].copy_from_slice(&5u32.to_le_bytes());
    p[8..12].copy_from_slice(&1u32.to_le_bytes());
    p[12..16].copy_from_slice(&le32(k.len()));
    p[16..20].copy_from_slice(&le32(v.len()));
    p[0x14..0x14 + k.len()].copy_from_slice(&k);
    p[0x214..0x214 + v.len()].copy_from_slice(&v);
    let r = kvp::parse_enumerate_reply(&p).unwrap();
    assert_eq!((r.index, r.value_type), (5, 1));
    assert_eq!(r.key, k);
    assert_eq!(r.value, v);
    p[8..12].copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(kvp::parse_enumerate_reply(&p), Err(IcError::Invalid));
    p[8..12].copy_from_slice(&1u32.to_le_bytes());
    p[12..16].copy_from_slice(&0x201u32.to_le_bytes());
    assert_eq!(kvp::parse_enumerate_reply(&p), Err(IcError::Invalid));
    assert_eq!(
        kvp::parse_enumerate_reply(&p[..100]),
        Err(IcError::SizeMismatch)
    );
}

const JOB: [u8; 16] = *b"0123456789abcdef";

#[test]
fn guest_service_start_write_short_layouts() {
    let s = guest_service::build_start(JOB, "C:\\a", "D:\\b", 3, 0x1122_3344_5566_7788).unwrap();
    assert_eq!(s.len(), guest_service::START_SIZE);
    assert_eq!(&s[0x14..0x24], &JOB);
    assert_eq!(&s[0x24..0x28], &[b'C', 0, b':', 0]);
    assert_eq!(&s[0x22c..0x230], &[b'D', 0, b':', 0]);
    assert_eq!(&s[0x434..0x438], &3u32.to_le_bytes());
    assert_eq!(&s[0x438..0x440], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(
        guest_service::read_operation(&s).unwrap(),
        (guest_service::Operation::Start, JOB)
    );

    let w = guest_service::build_write(JOB, 0x1000, &[9, 8, 7]).unwrap();
    assert_eq!(w.len(), guest_service::WRITE_SIZE);
    assert_eq!(&w[0x28..0x30], &0x1000u64.to_le_bytes());
    assert_eq!(&w[0x30..0x34], &3u32.to_le_bytes());
    assert_eq!(&w[0x34..0x37], &[9, 8, 7]);
    assert_eq!(
        guest_service::read_operation(&w).unwrap().0,
        guest_service::Operation::Write
    );

    let o = guest_service::build_short(guest_service::Operation::Op3, JOB).unwrap();
    assert_eq!(o.len(), guest_service::SHORT_SIZE);
    assert_eq!(
        guest_service::read_operation(&o).unwrap(),
        (guest_service::Operation::Op3, JOB)
    );
}

#[test]
fn guest_service_refusals() {
    let long = "x".repeat(260);
    assert!(guest_service::build_start(JOB, &long, "", 0, 0).is_err());
    assert!(guest_service::build_start(JOB, &"x".repeat(259), "", 0, 0).is_ok());
    assert_eq!(
        guest_service::build_write(JOB, 0, &vec![0; guest_service::MAX_CHUNK + 1]),
        Err(IcError::TooLong)
    );
    assert!(guest_service::build_write(JOB, 0, &vec![0; guest_service::MAX_CHUNK]).is_ok());
    assert!(guest_service::build_short(guest_service::Operation::Start, JOB).is_err());
    let o = guest_service::build_short(guest_service::Operation::Op2, JOB).unwrap();
    let mut grown = o.clone();
    grown.push(0);
    assert_eq!(
        guest_service::read_operation(&grown),
        Err(IcError::SizeMismatch)
    );
    let mut unknown = o;
    unknown[0] = 9;
    assert_eq!(
        guest_service::read_operation(&unknown),
        Err(IcError::Invalid)
    );
    assert_eq!(
        guest_service::read_operation(&[0; 8]),
        Err(IcError::Truncated)
    );
}

// ---- KVP store and shutdown. Tests below check this module's own arithmetic and round trips, not recorded bytes,
// except where a test says "recorded".

#[test]
fn recorded_no_more_items_status_and_reply_flags() {
    // Recorded: 0x80070103 ends an enumeration (notes, follow-up 5); reply flags 5 (recorded heartbeat reply).
    assert_eq!(kvp::STATUS_NO_MORE_ITEMS, 0x8007_0103);
    let req = IcHeader::request(kvp::MESSAGE_TYPE, 1, 7);
    let r = req.reply(0x28, 0);
    assert_eq!((r.flags, r.transaction_id, r.msg_type), (5, 7, 2));
    assert!(r.is_reply());
    assert_eq!(
        IcHeader::parse_prefix(&RECORDED).unwrap().flags,
        REPLY_FLAGS
    );
}

#[test]
fn kvp_set_parses_back_what_build_set_wrote() {
    // Own arithmetic: round trip of the recorded set offsets.
    let k = kvp::utf16z("Name");
    let v = kvp::utf16z("value");
    let p = kvp::build_set(3, kvp::TYPE_STRING, &k, &v).unwrap();
    let r = kvp::parse_set(&p).unwrap();
    assert_eq!((r.pool, r.value_type, r.key, r.value), (3, 1, k.clone(), v));
    let mut bad = p.clone();
    bad[8..12].copy_from_slice(&0x201u32.to_le_bytes());
    assert_eq!(kvp::parse_set(&bad), Err(IcError::Invalid));
    assert_eq!(
        kvp::parse_set(&kvp::build_delete(0, &k).unwrap()),
        Err(IcError::Invalid)
    );
    assert_eq!(kvp::parse_set(&p[..20]), Err(IcError::SizeMismatch));
}

#[test]
fn kvp_enumerate_reply_round_trips() {
    let k = kvp::utf16z("Key");
    let v = 7u32.to_le_bytes();
    let p = kvp::build_enumerate_reply(9, kvp::TYPE_DWORD, &k, &v).unwrap();
    assert_eq!(&p[4..8], &9u32.to_le_bytes());
    assert_eq!(&p[0x14..0x14 + k.len()], &k[..]);
    assert_eq!(&p[0x214..0x218], &v);
    let r = kvp::parse_enumerate_reply(&p).unwrap();
    assert_eq!(
        (r.index, r.value_type, r.key, r.value),
        (9, 4, k, v.to_vec())
    );
    assert!(kvp::build_enumerate_reply(0, 99, &kvp::utf16z("K"), &v).is_err());
}

#[test]
fn kvp_store_set_get_delete_enumerate() {
    let mut s = kvp::KvpStore::new();
    assert!(s.is_empty());
    let (ka, kb) = (kvp::utf16z("a"), kvp::utf16z("b"));
    let (va, vb) = (kvp::utf16z("one"), kvp::utf16z("two"));
    assert_eq!(s.set(1, 1, &kb, &vb), Ok(true));
    assert_eq!(s.set(1, 1, &ka, &va), Ok(true));
    assert_eq!(s.set(1, 1, &ka, &vb), Ok(false), "replace");
    assert_eq!(s.set(4, 1, &ka, &va), Err(IcError::Invalid));
    assert_eq!(s.len(1), 2);
    assert_eq!(s.len(0), 0);
    assert_eq!(s.get(1, &ka), Some((1, &vb[..])));
    assert_eq!(s.get(0, &ka), None);
    // Sorted key order (chosen here): a then b.
    assert_eq!(s.enumerate(1, 0).map(|e| e.0.to_vec()), Some(ka.clone()));
    assert_eq!(s.enumerate(1, 1).map(|e| e.0.to_vec()), Some(kb.clone()));
    assert_eq!(s.enumerate(1, 2), None);
    assert!(s.delete(1, &ka));
    assert!(!s.delete(1, &ka));
    assert!(!s.delete(9, &ka));
    assert_eq!(s.len(1), 1);
}

#[test]
fn kvp_store_handles_requests_into_replies() {
    let mut s = kvp::KvpStore::new();
    let k = kvp::utf16z("Key");
    let v = kvp::utf16z("Val");
    let set = kvp::build_set(3, kvp::TYPE_STRING, &k, &v).unwrap();
    let r = s.handle_request(&set);
    assert_eq!(
        (r.status, r.payload.len()),
        (kvp::STATUS_OK, kvp::PAYLOAD_SIZE)
    );
    assert_eq!(s.get(3, &k), Some((1, &v[..])));

    let en = s.handle_request(&kvp::build_enumerate(3, 0).unwrap());
    assert_eq!(en.status, kvp::STATUS_OK);
    let parsed = kvp::parse_enumerate_reply(&en.payload).unwrap();
    assert_eq!(
        (parsed.index, parsed.key, parsed.value),
        (0, k.clone(), v.clone())
    );
    let end = s.handle_request(&kvp::build_enumerate(3, 1).unwrap());
    assert_eq!(end.status, kvp::STATUS_NO_MORE_ITEMS);

    let get = s.handle_request(&kvp::build_get(3, &k).unwrap());
    assert_eq!(get.status, kvp::STATUS_OK);
    assert_eq!(kvp::parse_enumerate_reply(&get.payload).unwrap().value, v);
    let miss = s.handle_request(&kvp::build_get(3, &kvp::utf16z("Nope")).unwrap());
    assert_eq!(miss.status, kvp::STATUS_NOT_FOUND);

    let del = s.handle_request(&kvp::build_delete(3, &k).unwrap());
    assert_eq!(del.status, kvp::STATUS_OK);
    let again = s.handle_request(&kvp::build_delete(3, &k).unwrap());
    assert_eq!(again.status, kvp::STATUS_NOT_FOUND);
    assert!(s.is_empty());

    assert_eq!(s.handle_request(&[1, 2, 3]).status, kvp::STATUS_INVALID);
    let mut unk = vec![0u8; kvp::PAYLOAD_SIZE];
    unk[0] = 77;
    assert_eq!(s.handle_request(&unk).status, kvp::STATUS_INVALID);
}

#[test]
fn kvp_store_packet_reply_carries_header_fields() {
    let mut s = kvp::KvpStore::new();
    let payload = kvp::build_enumerate(0, 0).unwrap();
    let h = IcHeader::request(kvp::MESSAGE_TYPE, kvp::PAYLOAD_SIZE as u16, 42);
    let packet = write_packet(&h, &payload).unwrap();
    let reply = s.handle_packet(&packet, None).unwrap();
    let (rh, rp) = parse_packet(&reply, None).unwrap();
    assert!(rh.is_reply());
    assert_eq!(
        (rh.transaction_id, rh.status),
        (42, kvp::STATUS_NO_MORE_ITEMS)
    );
    assert_eq!(rp.len(), kvp::PAYLOAD_SIZE);
    // A reply is not a request.
    assert_eq!(s.handle_packet(&reply, None), Err(IcError::Invalid));
    let hb = write_packet(&IcHeader::request(1, 1, 1), &[0]).unwrap();
    assert_eq!(s.handle_packet(&hb, None), Err(IcError::Invalid));
}

#[test]
fn shutdown_request_round_trips_unconfirmed_layout() {
    // Own arithmetic on an unconfirmed layout: 3 u32 then 2048 message bytes.
    assert_eq!(shutdown::PAYLOAD_SIZE, 12 + 2048);
    let r = shutdown::ShutdownRequest {
        reason_code: 5,
        timeout_seconds: 30,
        flags: shutdown::FLAG_FORCE,
        message: "bye".into(),
    };
    let p = r.to_payload().unwrap();
    assert_eq!(&p[..12], &[5, 0, 0, 0, 30, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&p[12..16], b"bye\0");
    let back = shutdown::ShutdownRequest::from_payload(&p).unwrap();
    assert_eq!(back, r);
    assert!(back.is_forced());
    let long = shutdown::ShutdownRequest {
        message: "x".repeat(2048),
        ..r.clone()
    };
    assert_eq!(long.to_payload(), Err(IcError::TooLong));
    assert!(shutdown::ShutdownRequest::from_payload(&p[..20]).is_err());
    let mut unterminated = p.clone();
    unterminated[12..].fill(b'x');
    assert_eq!(
        shutdown::ShutdownRequest::from_payload(&unterminated),
        Err(IcError::Invalid)
    );
}

#[test]
fn shutdown_reply_packet_pairs_with_the_request() {
    let r = shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 0,
        flags: 0,
        message: String::new(),
    };
    let req = r.to_packet(3).unwrap();
    let (h, _) = parse_packet(&req, None).unwrap();
    assert_eq!((h.msg_type, h.flags, h.transaction_id), (3, 3, 3));
    let reply = shutdown::ShutdownReply::accepted().to_packet(&req).unwrap();
    let (rh, got) = shutdown::ShutdownReply::from_packet(&reply).unwrap();
    assert!(got.is_accepted());
    assert_eq!((rh.transaction_id, rh.flags), (3, 5));
    let failed = shutdown::ShutdownReply {
        status: shutdown::STATUS_FAIL,
    }
    .to_packet(&req)
    .unwrap();
    assert!(
        !shutdown::ShutdownReply::from_packet(&failed)
            .unwrap()
            .1
            .is_accepted()
    );
    // A request is not a reply, and a reply cannot be replied to.
    assert_eq!(
        shutdown::ShutdownReply::from_packet(&req),
        Err(IcError::Invalid)
    );
    assert_eq!(
        shutdown::ShutdownReply::accepted().to_packet(&reply),
        Err(IcError::Invalid)
    );
}
