//! The driver against host answers written from the two storage notes, byte offsets and all, not from our host's code.

use super::*;
use crate::{Capacity, Inquiry};

fn packet(packet_type: u16, transaction_id: u64, payload: &[u8]) -> Packet {
    let mut bytes = vec![0; 16];
    bytes.extend_from_slice(payload);
    Packet {
        ring_offset: 0,
        packet_type,
        data_offset: 2,
        length: u16::try_from(bytes.len() / 8).unwrap(),
        flags: 0,
        transaction_id,
        bytes,
    }
}

fn reply(len: usize, at: &[(usize, u32)]) -> Vec<u8> {
    let mut p = vec![0; len];
    put(&mut p, 0, &1u32.to_le_bytes());
    for &(at, v) in at {
        put(&mut p, at, &v.to_le_bytes());
    }
    p
}

fn answer(d: &mut StorVsc, to: &Outgoing, at: &[(usize, u32)]) -> Step {
    d.handle(&packet(
        0xb,
        to.transaction_id,
        &reply(to.payload.len(), at),
    ))
}

fn ready() -> StorVsc {
    let mut d = StorVsc::new();
    let begin = d.start().unwrap();
    let version = answer(&mut d, &begin, &[]).send.remove(0);
    let properties = answer(&mut d, &version, &[]).send.remove(0);
    let end = answer(&mut d, &properties, &[(24, 0x20_0000)])
        .send
        .remove(0);
    let step = answer(&mut d, &end, &[]);
    assert_eq!(
        step.events,
        [Event::Ready {
            max_transfer: 0x1_0000
        }]
    );
    d
}

#[test]
fn the_handshake_is_48_bytes_until_a_version_is_accepted() {
    let mut d = StorVsc::new();
    let begin = d.start().unwrap();
    assert_eq!((begin.packet_type, begin.flags), (6, 1));
    assert_eq!(begin.payload.len(), 48);
    assert_eq!(begin.payload[..8], [7, 0, 0, 0, 1, 0, 0, 0]);
    assert!(d.start().is_none());

    let version = answer(&mut d, &begin, &[]).send.remove(0);
    assert_eq!(version.payload.len(), 48);
    assert_eq!(
        (version.payload[0], &version.payload[12..14]),
        (9, &[2, 6][..])
    );
    let properties = answer(&mut d, &version, &[]).send.remove(0);
    assert_eq!((properties.payload[0], properties.payload.len()), (10, 64));
    let end = answer(&mut d, &properties, &[(24, 0x4000)]).send.remove(0);
    assert_eq!((end.payload[0], end.payload.len()), (8, 64));
    assert!(!d.ready());
    let step = answer(&mut d, &end, &[]);
    assert_eq!(
        step.events,
        [Event::Ready {
            max_transfer: 0x4000
        }]
    );
    assert_eq!(d.version(), 0x0602);
}

#[test]
fn refused_versions_are_walked_and_a_bad_step_fails() {
    let mut d = StorVsc::new();
    let begin = d.start().unwrap();
    let mut out = answer(&mut d, &begin, &[]).send.remove(0);
    for v in &VERSIONS[1..] {
        out = answer(&mut d, &out, &[(8, 0xc000_0059)]).send.remove(0);
        assert_eq!(out.payload[12..14], v.to_le_bytes());
    }
    let step = answer(&mut d, &out, &[(8, 0xc000_0059)]);
    assert_eq!(step.events, [Event::Failed(Failure::Version)]);

    let mut d = StorVsc::new();
    let begin = d.start().unwrap();
    let step = answer(&mut d, &begin, &[(8, 1)]);
    assert_eq!(step.events, [Event::Failed(Failure::Init)]);
    assert_eq!(step.send.len(), 0);

    let mut d = StorVsc::new();
    let begin = d.start().unwrap();
    let version = answer(&mut d, &begin, &[]).send.remove(0);
    let properties = answer(&mut d, &version, &[]).send.remove(0);
    let step = answer(&mut d, &properties, &[(24, 0)]);
    assert_eq!(step.events, [Event::Failed(Failure::TransferSize)]);
}

#[test]
fn a_read_names_its_pages_and_a_completion_ends_it() {
    let mut d = ready();
    let (id, out) = d.read(0x0102_0304, 9, 512, &[0x55, 0x66]).unwrap();
    assert_eq!((out.packet_type, out.flags, out.data_offset), (9, 1, 6));
    // Reserved, one range, its length and offset, the two pages, then the request.
    let words: Vec<u32> = out.payload[..16]
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(words, [0, 1, 9 * 512, 0]);
    assert_eq!(out.payload[16..24], 0x55u64.to_le_bytes());
    let srb = &out.payload[32..];
    assert_eq!(srb.len(), 64);
    assert_eq!(
        (srb[0], srb[12], srb[20], srb[21], srb[22]),
        (3, 0x34, 10, 0x14, 1)
    );
    assert_eq!(word(srb, 24), Some(9 * 512));
    assert_eq!(srb[28..38], [0x28, 0, 1, 2, 3, 4, 0, 0, 9, 0]);
    assert_eq!((word(srb, 52), word(srb, 56)), (Some(0x40), Some(60)));

    let done = d.handle(&packet(0xb, id, &reply(64, &[(14, 1), (24, 9 * 512)])));
    let status = Status {
        srb: 1,
        scsi: 0,
        transferred: 9 * 512,
        sense: None,
    };
    assert!(status.is_success());
    assert_eq!(done.events, [Event::Completed { id, status }]);
    // It is ended once.
    let again = d.handle(&packet(0xb, id, &reply(64, &[(14, 1)])));
    assert_eq!(again.events, []);

    let (_, far) = d.read(1 << 32, 1, 512, &[1]).unwrap();
    assert_eq!(
        far.payload[24 + 28..][..10],
        [0x88, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    );
}

#[test]
fn a_check_condition_and_an_overlong_transfer_are_failures() {
    let mut d = ready();
    let (id, _) = d.inquiry(1).unwrap();
    let mut p = reply(64, &[]);
    p[14] = 0x84;
    p[15] = 2;
    p[21] = 18;
    p[28] = 0x70;
    p[30] = 7;
    p[40] = 0x27;
    let step = d.handle(&packet(0xb, id, &p));
    let [Event::Completed { status, .. }] = step.events[..] else {
        panic!("{step:?}")
    };
    assert!(!status.is_success());
    let sense = Sense {
        key: 7,
        asc: 0x27,
        ascq: 0,
    };
    assert_eq!(status.sense, Some(sense));

    let (id, _) = d.inquiry(1).unwrap();
    let step = d.handle(&packet(0xb, id, &reply(64, &[(14, 1), (24, 37)])));
    let [Event::Completed { status, .. }] = step.events[..] else {
        panic!("{step:?}")
    };
    assert_eq!((status.is_success(), status.transferred), (false, 0));
}

#[test]
fn a_read_counts_in_the_blocks_the_disk_reports() {
    let mut d = ready();
    let (id, out) = d.read(7, 3, 4096, &[1, 2, 3]).unwrap();
    // The range's length, then the SRB's, then the CDB's count, which stays in blocks.
    assert_eq!(word(&out.payload, 8), Some(3 * 4096));
    let srb = &out.payload[40..];
    assert_eq!(word(srb, 24), Some(3 * 4096));
    assert_eq!(srb[28..38], [0x28, 0, 0, 0, 0, 7, 0, 0, 3, 0]);
    let step = d.handle(&packet(0xb, id, &reply(64, &[(14, 1), (24, 3 * 4096)])));
    let [Event::Completed { status, .. }] = step.events[..] else {
        panic!("{step:?}")
    };
    assert_eq!((status.is_success(), status.transferred), (true, 3 * 4096));
    assert!(d.read(0, 17, 4096, &[1; 17]).is_none(), "over the maximum");
    assert!(d.read(0, 1, 0, &[]).is_none());
}

#[test]
fn a_short_inquiry_or_mode_sense_with_data_overrun_succeeds_and_a_short_read_does_not() {
    let mut d = ready();
    let end = |command: Option<(u64, Outgoing)>, d: &mut StorVsc, moved: u32| {
        let (id, _) = command.unwrap();
        let step = d.handle(&packet(0xb, id, &reply(64, &[(14, 0x12), (24, moved)])));
        let [Event::Completed { status, .. }] = step.events[..] else {
            panic!("{step:?}")
        };
        (status.is_success(), status.srb, status.transferred)
    };
    let inquiry = d.inquiry(1);
    assert_eq!(end(inquiry, &mut d, 31), (true, 1, 31));
    let empty = d.inquiry(1);
    assert_eq!(end(empty, &mut d, 0), (false, 0x12, 0));
    let sense = d.execute(&Command {
        cdb: &[0x1a, 0, 0x3f, 0, 192, 0],
        direction: Direction::In,
        pages: &[1],
        length: 192,
    });
    assert_eq!(end(sense, &mut d, 4), (true, 1, 4));
    let read = d.read(0, 2, 512, &[1]);
    assert_eq!(end(read, &mut d, 512), (false, 0x12, 512));
}

#[test]
fn commands_that_do_not_fit_are_not_sent() {
    let mut d = StorVsc::new();
    assert!(d.inquiry(1).is_none(), "not ready");
    let mut d = ready();
    assert!(d.read(0, 0, 512, &[]).is_none());
    assert!(d.read(0, 9, 512, &[1]).is_none(), "one page is too few");
    assert!(d.read(0, 8, 512, &[1, 2]).is_none(), "two are too many");
    assert!(d.read(0, 129, 512, &[1; 17]).is_none(), "over the maximum");
    assert!(d.read(0, 128, 512, &[1; 16]).is_some());
    for _ in 1..MAX_OUTSTANDING {
        assert!(d.inquiry(1).is_some());
    }
    assert!(d.inquiry(1).is_none(), "too many outstanding");
}

#[test]
fn a_rescan_is_reported_and_data_parses() {
    let mut d = ready();
    let mut p = vec![0; 64];
    p[0] = 0xb;
    assert_eq!(d.handle(&packet(6, 0, &p)).events, [Event::Rescan]);

    let mut data = [b' '; 36];
    data[0] = 0;
    data[8..11].copy_from_slice(b"ABC");
    let inquiry = Inquiry::parse(&data).unwrap();
    assert_eq!(
        (inquiry.device_type, &inquiry.vendor[..]),
        (0, &b"ABC     "[..])
    );
    let ten = [0, 0, 0, 99, 0, 0, 2, 0];
    let capacity = Capacity {
        last_lba: 99,
        block_len: 512,
    };
    assert_eq!(Capacity::parse_10(&ten), Some(capacity));
    let sixteen = [0, 0, 0, 0, 0, 0, 0, 99, 0, 0, 2, 0];
    assert_eq!(Capacity::parse_16(&sixteen), Some(capacity));
}

#[test]
fn a_rescind_aborts_what_is_outstanding_and_ends_the_device() {
    let mut d = ready();
    let (first, _) = d.inquiry(1).unwrap();
    let (second, _) = d.read_capacity_10(2).unwrap();
    let step = d.rescind();
    assert_eq!(
        step.events,
        [
            Event::Aborted { id: first },
            Event::Aborted { id: second },
            Event::Failed(Failure::Rescinded),
        ]
    );
    assert_eq!(step.send.len(), 0);
    assert!(!d.ready());
    assert!(d.inquiry(1).is_none() && d.start().is_none());
    let late = d.handle(&packet(0xb, first, &reply(64, &[(14, 1)])));
    assert_eq!(late.events, []);
    assert_eq!(d.rescind().events, []);
}
