//! Tests of `ic::vss`: the doc table checked against the constants (`include_str!` of the host-side findings), golden
//! bytes, round trips, bounds, strict and lenient decode, and a seeded fuzz of the decoders. Every layout is from
//! decompile; no Windows guest has run.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

use hypervkit_ic::proto::vss::{
    self, AUTO_RECOVER_SIZE, FREEZE_SIZE, Gate, LUN_ENTRY_SIZE, LunList, MAX_LUNS, Mode, Operation,
    QUERY_SIZE_V6, QUERY_SIZE_V7, Reply, Request, SECOND_ARRAY_SIZE, SHORT_SIZE, decode_reply,
    decode_request, encode_request,
};
use hypervkit_ic::proto::{
    HEADER_SIZE, IcError, IcProfile, IcVersion, IcVersions, MAX_PAYLOAD, negotiate, parse_packet,
};

const DOC: &str = include_str!("../../../docs/ic-host-side-ghidra-2026-12-20.md");

const V4: IcVersion = IcVersion::new(4, 0);
const V5: IcVersion = IcVersion::new(5, 0);
const V6: IcVersion = IcVersion::new(6, 0);
const V7: IcVersion = IcVersion::new(7, 0);

fn section_4_5() -> &'static str {
    let from = DOC.find("### 4.5 VSS").expect("section 4.5");
    let rest = &DOC[from..];
    let to = rest.find("### 4.6").expect("section 4.6");
    &rest[..to]
}

/// The table row of `op`: the line that starts `| <op> ` in section 4.5.
fn row(op: Operation) -> &'static str {
    let prefix = format!("| {} ", op.code());
    section_4_5()
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("row for op {}", op.code()))
}

fn hex(n: usize) -> String {
    format!("`{n:#x}`")
}

// ---- doc-checked tables ----

#[test]
fn doc_rows_name_the_host_function_and_the_code() {
    for op in Operation::ALL {
        let r = row(op);
        assert!(r.contains(op.host_function()), "{r}");
        assert_eq!(Operation::from_code(op.code()), Some(op));
    }
    assert_eq!(Operation::from_code(0), None);
    assert_eq!(Operation::from_code(1), None);
    assert_eq!(Operation::from_code(9), None);
}

#[test]
fn doc_rows_state_the_sizes() {
    for (op, sizes) in [
        (Operation::CheckHotBackup, vec![SHORT_SIZE]),
        (Operation::GetDirectMappedDevicesInfo, vec![SHORT_SIZE]),
        (Operation::BackupComplete, vec![SHORT_SIZE]),
        (Operation::Freeze, vec![FREEZE_SIZE]),
        (Operation::Thaw, vec![SHORT_SIZE]),
        (Operation::AutoRecover, vec![FREEZE_SIZE, AUTO_RECOVER_SIZE]),
        (
            Operation::QueryGuestClusterInformation,
            vec![QUERY_SIZE_V6, QUERY_SIZE_V7],
        ),
    ] {
        for s in sizes {
            assert!(
                row(op).contains(&hex(s)),
                "op {} size {s:#x}: {}",
                op.code(),
                row(op)
            );
        }
    }
    assert_eq!(request_size_at(Operation::Freeze, V5), Some(0x1874));
    assert_eq!(request_size_at(Operation::AutoRecover, V5), Some(0x1874));
    assert_eq!(request_size_at(Operation::AutoRecover, V6), Some(0x30d4));
    assert_eq!(request_size_at(Operation::AutoRecover, V7), Some(0x30d4));
    assert_eq!(
        request_size_at(Operation::QueryGuestClusterInformation, V6),
        Some(0x1c90)
    );
    assert_eq!(
        request_size_at(Operation::QueryGuestClusterInformation, V7),
        Some(0x1c98)
    );
    // Freeze and auto recover have no reply buffer; the others reply with a buffer of the request size or 0x20.
    assert!(row(Operation::Freeze).contains("none"));
    assert!(row(Operation::AutoRecover).contains("none"));
    assert_eq!(vss::reply_size(Operation::Freeze, V5), None);
    assert_eq!(vss::reply_size(Operation::Thaw, V5), Some(0x20));
    assert_eq!(
        vss::reply_size(Operation::QueryGuestClusterInformation, V7),
        Some(0x1c98)
    );
    assert_eq!(vss::reply_size(Operation::BackupComplete, V4), Some(0x20));
}

fn request_size_at(op: Operation, v: IcVersion) -> Option<usize> {
    vss::request_size(op, v)
}

#[test]
fn doc_rows_state_the_version_gates() {
    for (op, needle) in [
        (Operation::CheckHotBackup, "5.0 (`0x80070032` below)"),
        (Operation::GetDirectMappedDevicesInfo, "none checked"),
        (
            Operation::BackupComplete,
            "4.0 (below that it silently succeeds",
        ),
        (Operation::Freeze, "| 5.0 |"),
        (Operation::Thaw, "| 5.0 |"),
        (Operation::AutoRecover, "| 5.0 |"),
        (
            Operation::QueryGuestClusterInformation,
            "6.0 (6.0 request `0x1c90`, 7.0 `0x1c98`)",
        ),
    ] {
        assert!(row(op).contains(needle), "op {}: {}", op.code(), row(op));
    }
    assert_eq!(Operation::CheckHotBackup.min_version(), V5);
    assert_eq!(
        Operation::GetDirectMappedDevicesInfo.min_version(),
        IcVersion::new(0, 0)
    );
    assert_eq!(Operation::BackupComplete.min_version(), V4);
    assert_eq!(Operation::QueryGuestClusterInformation.min_version(), V6);
    assert_eq!(
        vss::STATUS_NOT_SUPPORTED,
        0x8007_0032,
        "doc: `0x80070032` below 5.0"
    );
    assert!(DOC.contains("`0x80070032`"));
    assert_eq!(
        vss::gate(Operation::CheckHotBackup, V4),
        Gate::Refused {
            status: Some(0x8007_0032)
        }
    );
    assert_eq!(
        vss::gate(Operation::BackupComplete, IcVersion::new(3, 0)),
        Gate::SilentSuccess
    );
    assert_eq!(vss::gate(Operation::BackupComplete, V4), Gate::Send);
    assert_eq!(
        vss::gate(Operation::Freeze, V4),
        Gate::Refused { status: None }
    );
    assert_eq!(
        vss::gate(Operation::QueryGuestClusterInformation, V5),
        Gate::Refused { status: None }
    );
    assert_eq!(
        vss::gate(Operation::GetDirectMappedDevicesInfo, IcVersion::new(0, 0)),
        Gate::Send
    );
}

#[test]
fn doc_rows_state_the_timeouts_and_the_hot_backup_limit() {
    use std::time::Duration;
    for (op, secs) in [
        (Operation::CheckHotBackup, Some(60)),
        (Operation::GetDirectMappedDevicesInfo, Some(60)),
        (Operation::BackupComplete, None),
        (Operation::Freeze, Some(1200)),
        (Operation::Thaw, Some(60)),
        (Operation::AutoRecover, Some(600)),
        (Operation::QueryGuestClusterInformation, Some(60)),
    ] {
        let want = match secs {
            None => "infinite".to_string(),
            Some(1200) => "1 200 s".to_string(),
            Some(s) => format!("{s} s"),
        };
        assert!(row(op).contains(&want), "op {}: {}", op.code(), row(op));
        assert_eq!(op.timeout(), secs.map(Duration::from_secs));
    }
    assert!(row(Operation::CheckHotBackup).contains("must be below 7"));
    assert_eq!(vss::HOT_BACKUP_LIMIT, 7);
    assert!(row(Operation::CheckHotBackup).contains("0x80004005"));
    assert_eq!(vss::STATUS_HOT_BACKUP_REFUSED, 0x8000_4005);
    assert!(row(Operation::Freeze).contains("0x18-byte LUN"));
    assert_eq!(LUN_ENTRY_SIZE, 0x18);
    assert_eq!(vss::LUN_OFFSET, 0x14);
    assert_eq!(vss::LUN_COUNT_OFFSET, 0x10);
    assert!(row(Operation::AutoRecover).contains("second array at `+0x1874`"));
    assert_eq!(vss::SECOND_ARRAY_OFFSET, 0x1874);
    assert_eq!(MAX_LUNS, 260);
    assert_eq!(SECOND_ARRAY_SIZE, 0x1860);
}

#[test]
fn doc_states_the_version_lists_and_frame_versions() {
    let line = DOC
        .lines()
        .find(|l| l.starts_with("| VSS | config word"))
        .expect("version row");
    assert!(
        line.contains("**5.0, 4.0** (count 2, in that order)"),
        "{line}"
    );
    assert!(line.contains("**5.0, 6.0, 7.0** (count 3)"), "{line}");
    assert_eq!(vss::host_versions(true), [V5, V4]);
    assert_eq!(vss::host_versions(false), [V5, V6, V7]);
    assert!(section_4_5().contains("Frame 1.0/3.0"));
    assert_eq!(
        vss::FRAME_VERSIONS,
        [IcVersion::new(1, 0), IcVersion::new(3, 0)]
    );
    // Feature index 5 is VSS and the doc says the host accepts types up to 8.
    assert!(DOC.contains("| 5 VSS |"));
    assert_eq!(vss::MESSAGE_TYPE, 5);
    // The ordering note: with "last match wins" a guest offering both gets 4.0.
    assert_eq!(
        negotiate::pick(vss::host_versions(true), &[V5, V4]),
        Some(V4)
    );
    assert_eq!(
        negotiate::pick(vss::host_versions(false), &[V5, V6, V7]),
        Some(V7)
    );
}

#[test]
fn the_unconfirmed_items_are_still_unconfirmed_in_the_doc() {
    // If the doc starts to decode the config word or names operations 0 and 1, this module's notes must change.
    assert!(DOC.contains("the `0x100` config word that selects the 5.0/4.0 list is not decoded"));
    assert!(DOC.contains("the names of operations 0 and 1 are not seen"));
}

#[test]
fn every_size_fits_one_ic_packet() {
    for s in [
        SHORT_SIZE,
        FREEZE_SIZE,
        AUTO_RECOVER_SIZE,
        QUERY_SIZE_V6,
        QUERY_SIZE_V7,
    ] {
        assert!(s <= MAX_PAYLOAD, "{s:#x}");
        assert!(s + HEADER_SIZE <= hypervkit_ic::proto::MAX_PACKET);
    }
}

// ---- golden bytes ----

#[test]
fn golden_short_requests() {
    let mut want = vec![0u8; 0x20];
    want[0] = 2;
    assert_eq!(encode_request(&Request::CheckHotBackup, V5).unwrap(), want);
    want[0] = 6;
    assert_eq!(encode_request(&Request::Thaw, V7).unwrap(), want);
    want[0] = 4;
    want[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    assert_eq!(
        encode_request(
            &Request::BackupComplete {
                word_8: 0x1122_3344
            },
            V4
        )
        .unwrap(),
        want
    );
    want[0] = 3;
    assert_eq!(
        encode_request(
            &Request::GetDirectMappedDevicesInfo {
                word_8: 0x1122_3344
            },
            V5
        )
        .unwrap(),
        want
    );
}

#[test]
fn golden_freeze_with_two_luns() {
    let req = Request::Freeze(LunList {
        word_8: 1,
        word_c: 2,
        luns: vec![[0xaa; 24], [0xbb; 24]],
    });
    let p = encode_request(&req, V5).unwrap();
    assert_eq!(p.len(), 0x1874);
    assert_eq!(p[0], 5);
    assert_eq!(&p[1..8], &[0; 7]);
    assert_eq!(&p[8..12], &[1, 0, 0, 0]);
    assert_eq!(&p[12..16], &[2, 0, 0, 0]);
    assert_eq!(&p[0x10..0x14], &[2, 0, 0, 0]);
    assert!(p[0x14..0x2c].iter().all(|&b| b == 0xaa));
    assert!(p[0x2c..0x44].iter().all(|&b| b == 0xbb));
    assert!(p[0x44..].iter().all(|&b| b == 0));
    assert_eq!(decode_request(&p, V5, Mode::Strict), Ok(req));
}

#[test]
fn golden_query_and_auto_recover_sizes() {
    let q6 = encode_request(&Request::QueryGuestClusterInformation, V6).unwrap();
    assert_eq!((q6.len(), q6[0]), (0x1c90, 8));
    let q7 = encode_request(&Request::QueryGuestClusterInformation, V7).unwrap();
    assert_eq!((q7.len(), q7[0]), (0x1c98, 8));
    let a5 = encode_request(&auto(vec![]), V5).unwrap();
    assert_eq!((a5.len(), a5[0]), (0x1874, 7));
    let a6 = encode_request(&auto(vec![]), V6).unwrap();
    assert_eq!((a6.len(), a6[0]), (0x30d4, 7));
}

fn auto(second: Vec<u8>) -> Request {
    Request::AutoRecover {
        list: LunList::default(),
        second_array: second,
    }
}

// ---- gates and bounds ----

#[test]
fn a_gated_request_is_not_encoded_or_decoded() {
    assert_eq!(
        encode_request(&Request::CheckHotBackup, V4),
        Err(IcError::Unsupported)
    );
    assert_eq!(
        encode_request(&Request::BackupComplete { word_8: 0 }, IcVersion::new(3, 0)),
        Err(IcError::Unsupported)
    );
    assert_eq!(
        encode_request(&Request::QueryGuestClusterInformation, V5),
        Err(IcError::Unsupported)
    );
    let mut p = vec![0u8; 0x20];
    p[0] = 2;
    assert_eq!(
        decode_request(&p, V4, Mode::Strict),
        Err(IcError::Unsupported)
    );
}

#[test]
fn lun_and_second_array_bounds() {
    let max = LunList {
        luns: vec![[1; 24]; MAX_LUNS],
        ..LunList::default()
    };
    let p = encode_request(&Request::Freeze(max.clone()), V5).unwrap();
    assert_eq!(
        decode_request(&p, V5, Mode::Strict),
        Ok(Request::Freeze(max))
    );
    let over = LunList {
        luns: vec![[1; 24]; MAX_LUNS + 1],
        ..LunList::default()
    };
    assert_eq!(
        encode_request(&Request::Freeze(over), V5),
        Err(IcError::TooLong)
    );
    // A count field above the maximum.
    let mut bad = encode_request(&Request::Freeze(LunList::default()), V5).unwrap();
    bad[0x10..0x14].copy_from_slice(&261u32.to_le_bytes());
    assert_eq!(
        decode_request(&bad, V5, Mode::Strict),
        Err(IcError::Invalid)
    );
    assert_eq!(
        decode_request(&bad, V5, Mode::Lenient),
        Err(IcError::Invalid)
    );
    bad[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_request(&bad, V5, Mode::Lenient),
        Err(IcError::Invalid)
    );
    // Second array: right length at 6.0, wrong length, or present below 6.0.
    let good = auto(vec![7; SECOND_ARRAY_SIZE]);
    let p = encode_request(&good, V6).unwrap();
    assert_eq!(decode_request(&p, V6, Mode::Strict), Ok(good));
    assert_eq!(encode_request(&auto(vec![0; 5]), V6), Err(IcError::Invalid));
    assert_eq!(
        encode_request(&auto(vec![0; SECOND_ARRAY_SIZE]), V5),
        Err(IcError::Invalid)
    );
}

#[test]
fn strict_rejects_trailing_and_short_and_reserved_bytes() {
    let p = encode_request(&Request::Thaw, V5).unwrap();
    let mut longer = p.clone();
    longer.push(0);
    assert_eq!(
        decode_request(&longer, V5, Mode::Strict),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        decode_request(&longer, V5, Mode::Lenient),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        decode_request(&p[..0x1f], V5, Mode::Strict),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        decode_request(&[], V5, Mode::Strict),
        Err(IcError::Truncated)
    );
    let mut reserved = p.clone();
    reserved[3] = 1;
    assert_eq!(
        decode_request(&reserved, V5, Mode::Strict),
        Err(IcError::Invalid)
    );
    assert!(decode_request(&reserved, V5, Mode::Lenient).is_ok());
    let mut tail = p;
    tail[0x1f] = 1;
    assert_eq!(
        decode_request(&tail, V5, Mode::Strict),
        Err(IcError::Invalid)
    );
    assert_eq!(decode_request(&tail, V5, Mode::Lenient), Ok(Request::Thaw));
    // A nonzero entry past the count in a freeze.
    let mut f = encode_request(&Request::Freeze(LunList::default()), V5).unwrap();
    f[0x100] = 9;
    assert_eq!(decode_request(&f, V5, Mode::Strict), Err(IcError::Invalid));
    assert!(decode_request(&f, V5, Mode::Lenient).is_ok());
}

#[test]
fn unknown_operations_by_mode() {
    for code in [0u8, 1, 9, 0x80, 0xff] {
        let mut p = vec![0u8; 0x20];
        p[0] = code;
        assert_eq!(
            decode_request(&p, V5, Mode::Strict),
            Err(IcError::Invalid),
            "{code}"
        );
        assert_eq!(
            decode_request(&p, V5, Mode::Lenient),
            Err(IcError::Unsupported),
            "{code}"
        );
    }
}

// ---- replies ----

fn short_reply(first: u8, value: u32) -> Vec<u8> {
    let mut p = vec![0u8; 0x20];
    p[0] = first;
    p[8..12].copy_from_slice(&value.to_le_bytes());
    p
}

#[test]
fn short_replies_and_the_hot_backup_limit() {
    for (value, status) in [(0, 0), (6, 0), (7, 0x8000_4005), (u32::MAX, 0x8000_4005)] {
        let r = decode_reply(
            Operation::CheckHotBackup,
            V5,
            &short_reply(2, value),
            Mode::Strict,
        )
        .unwrap();
        assert_eq!(
            r,
            Reply::Short {
                first_byte: 2,
                value
            }
        );
        assert_eq!(r.hot_backup_status(), Some(status));
    }
    assert_eq!(
        decode_reply(Operation::Thaw, V5, &short_reply(0, 0), Mode::Strict),
        Ok(Reply::Short {
            first_byte: 0,
            value: 0
        })
    );
    assert_eq!(
        decode_reply(
            Operation::Thaw,
            V5,
            &short_reply(0, 0)[..0x1f],
            Mode::Strict
        ),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        decode_reply(Operation::Thaw, V5, &[], Mode::Strict),
        Err(IcError::Truncated)
    );
    assert_eq!(
        decode_reply(
            Operation::CheckHotBackup,
            V4,
            &short_reply(2, 0),
            Mode::Strict
        ),
        Err(IcError::Unsupported)
    );
    assert_eq!(Reply::None.hot_backup_status(), None);
}

#[test]
fn replies_to_freeze_and_auto_recover_carry_no_payload() {
    for op in [Operation::Freeze, Operation::AutoRecover] {
        assert_eq!(decode_reply(op, V5, &[], Mode::Strict), Ok(Reply::None));
        assert_eq!(
            decode_reply(op, V5, &[1, 2], Mode::Strict),
            Err(IcError::Invalid)
        );
        assert_eq!(
            decode_reply(op, V5, &[1, 2], Mode::Lenient),
            Ok(Reply::None)
        );
    }
}

#[test]
fn cluster_reply_sizes_by_version() {
    let op = Operation::QueryGuestClusterInformation;
    assert!(
        matches!(decode_reply(op, V6, &vec![1; 0x1c90], Mode::Strict), Ok(Reply::Cluster(v)) if v.len() == 0x1c90)
    );
    assert!(matches!(
        decode_reply(op, V7, &vec![1; 0x1c98], Mode::Strict),
        Ok(Reply::Cluster(_))
    ));
    assert_eq!(
        decode_reply(op, V7, &vec![1; 0x1c90], Mode::Strict),
        Err(IcError::SizeMismatch)
    );
    assert!(decode_reply(op, V7, &vec![1; 0x1c90], Mode::Lenient).is_ok());
    assert_eq!(
        decode_reply(op, V6, &vec![1; 0x1c98], Mode::Lenient),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        decode_reply(op, V5, &vec![1; 0x1c90], Mode::Lenient),
        Err(IcError::Unsupported)
    );
}

// ---- packets and negotiation ----

#[test]
fn request_packet_carries_type_5_and_the_negotiated_versions() {
    let neg = IcVersions {
        frame: IcVersion::new(3, 0),
        message: V6,
    };
    let pkt = vss::request_packet(&Request::Thaw, &neg, 9).unwrap();
    let (h, body) = parse_packet(&pkt, Some(&neg)).unwrap();
    assert_eq!((h.msg_type, h.transaction_id, h.flags), (5, 9, 3));
    assert_eq!((h.frame, h.message), (neg.frame, neg.message));
    assert_eq!(
        decode_request(body, neg.message, Mode::Strict),
        Ok(Request::Thaw)
    );
    let old = IcVersions {
        frame: neg.frame,
        message: V4,
    };
    assert_eq!(
        vss::request_packet(&Request::Thaw, &old, 1),
        Err(IcError::Unsupported)
    );
}

#[test]
fn negotiation_request_offers_the_host_lists() {
    for legacy in [true, false] {
        let pkt = vss::negotiation_request(IcProfile::WindowsShaped, legacy, 1).unwrap();
        let (h, body) = parse_packet(&pkt, None).unwrap();
        assert_eq!(h.msg_type, 0);
        let (frame, message) = negotiate::parse(body).unwrap();
        assert_eq!(frame, vss::FRAME_VERSIONS);
        assert_eq!(message, vss::host_versions(legacy));
    }
}

// ---- round trips and fuzz ----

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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n
    }
}

fn random_request(rng: &mut Rng, v: IcVersion) -> Request {
    let list = |rng: &mut Rng| LunList {
        word_8: rng.next() as u32,
        word_c: rng.next() as u32,
        luns: (0..rng.below(MAX_LUNS + 1))
            .map(|_| {
                let mut e = [0u8; 24];
                for b in &mut e {
                    *b = rng.byte();
                }
                e
            })
            .collect(),
    };
    match rng.below(7) {
        0 => Request::CheckHotBackup,
        1 => Request::GetDirectMappedDevicesInfo {
            word_8: rng.next() as u32,
        },
        2 => Request::BackupComplete {
            word_8: rng.next() as u32,
        },
        3 => Request::Freeze(list(rng)),
        4 => Request::Thaw,
        5 => Request::AutoRecover {
            list: list(rng),
            second_array: if v.major >= 6 && rng.below(2) == 0 {
                (0..SECOND_ARRAY_SIZE).map(|_| rng.byte()).collect()
            } else {
                Vec::new()
            },
        },
        _ if v < V6 => Request::Thaw,
        _ => Request::QueryGuestClusterInformation,
    }
}

#[test]
fn round_trips_over_random_requests_and_versions() {
    let mut rng = Rng(0x5eed_0005);
    for _ in 0..600 {
        let v = [V5, V6, V7, IcVersion::new(5, 3), IcVersion::new(6, 1)][rng.below(5)];
        let req = random_request(&mut rng, v);
        let want_second = matches!(&req, Request::AutoRecover { second_array, .. } if second_array.is_empty())
            && v.major >= 6;
        let bytes = encode_request(&req, v).unwrap();
        assert_eq!(Some(bytes.len()), vss::request_size(req.operation(), v));
        let back = decode_request(&bytes, v, Mode::Strict).unwrap();
        if want_second {
            // Empty encodes as zeros and decodes as the zero array.
            let Request::AutoRecover { second_array, .. } = &back else {
                unreachable!()
            };
            assert!(second_array.iter().all(|&b| b == 0));
        } else {
            assert_eq!(back, req);
        }
        assert_eq!(encode_request(&back, v).unwrap(), bytes);
    }
}

fn run_fuzz(seed: u64) -> u64 {
    let mut rng = Rng(seed | 1);
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |n: u64| digest = (digest ^ n).wrapping_mul(0x0100_0000_01b3);
    let versions = [IcVersion::new(0, 0), V4, V5, V6, V7, IcVersion::new(9, 9)];
    for i in 0..20_000usize {
        let v = versions[rng.below(versions.len())];
        let payload: Vec<u8> = match i % 4 {
            // Pure random bytes of a size near a real one.
            0 => {
                let sizes = [
                    0, 1, 7, 8, 0x1f, 0x20, 0x21, 0x1874, 0x30d4, 0x1c90, 0x1c98, 0x33ec,
                ];
                let n = sizes[rng.below(sizes.len())] + rng.below(3);
                (0..n).map(|_| rng.byte()).collect()
            }
            // A valid request with some bytes flipped.
            1 | 2 => {
                let ver = [V5, V6, V7][rng.below(3)];
                let mut b = encode_request(&random_request(&mut rng, ver), ver).unwrap();
                for _ in 0..=rng.below(4) {
                    let at = rng.below(b.len());
                    b[at] ^= 1 << rng.below(8);
                }
                b
            }
            // A zero payload with a chosen operation byte and a hostile count.
            _ => {
                let size = [0x20, 0x1874, 0x30d4, 0x1c90][rng.below(4)];
                let mut b = vec![0u8; size];
                b[0] = rng.byte();
                if size > 0x14 {
                    b[0x10..0x14].copy_from_slice(&(rng.next() as u32).to_le_bytes());
                }
                b
            }
        };
        for mode in [Mode::Strict, Mode::Lenient] {
            match decode_request(&payload, v, mode) {
                Ok(req) => {
                    mix(u64::from(req.operation().code()));
                    // A strict decode re-encodes to the same bytes (a zero second array stays zero).
                    if mode == Mode::Strict {
                        assert_eq!(encode_request(&req, v).unwrap(), payload);
                    }
                    assert!(payload.len() <= MAX_PAYLOAD);
                }
                Err(e) => mix(e as u64 + 100),
            }
            for op in Operation::ALL {
                if let Ok(r) = decode_reply(op, v, &payload, mode) {
                    mix(match r {
                        Reply::None => 1,
                        Reply::Short { value, .. } => u64::from(value),
                        Reply::Cluster(v) => v.len() as u64,
                    });
                }
            }
        }
    }
    digest
}

#[test]
fn fuzz_20000_inputs_never_panic_and_are_deterministic() {
    let a = run_fuzz(0x1234_5678_9abc_def1);
    assert_eq!(a, run_fuzz(0x1234_5678_9abc_def1));
    assert_ne!(a, run_fuzz(0x0fed_cba9_8765_4321));
}
