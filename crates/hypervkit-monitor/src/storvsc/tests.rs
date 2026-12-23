use std::collections::BTreeMap;

use super::*;

/// A guest-style packet: type `kind`, offset 2, length `2 + payload.len()/8` (payload padded to 8), flags 1.
fn packet(kind: u16, txid: u64, payload: &[u8]) -> Packet {
    let padded = payload.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + payload.len()].copy_from_slice(payload);
    Packet::from_bytes(0, bytes).unwrap()
}

fn vstor(operation: u32, version: u16) -> Vec<u8> {
    let mut p = vec![0u8; 64];
    p[0..4].copy_from_slice(&operation.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&version.to_le_bytes());
    p
}

const TXID: u64 = 0xffff_ffff_ffff_fffd;

fn expected_plain() -> Vec<u8> {
    let mut e = vec![0u8; 64];
    e[0] = 1;
    e
}

#[test]
fn the_first_reply_is_the_bytes_of_section_6() {
    let mut r = StorvscResponder::new();
    let replies = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
    assert_eq!(replies.len(), 1);
    let reply = &replies[0];
    assert_eq!(reply.packet_type, 6);
    assert_eq!(reply.flags, 0);
    assert_eq!(reply.transaction_id, TXID);
    // `01 00 00 00 00 00 00 00 00 00 00 00` then 52 zero bytes.
    assert_eq!(reply.payload, expected_plain());
    assert_eq!(&reply.payload[..12], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn the_whole_handshake_is_answered_with_the_chosen_properties() {
    let mut r = StorvscResponder::new();
    let begin = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
    let version = r.on_packet(&packet(6, TXID, &vstor(9, 0x0602)));
    let props = r.on_packet(&packet(6, TXID, &vstor(10, 0)));
    let end = r.on_packet(&packet(6, TXID, &vstor(8, 0)));
    assert_eq!(begin[0].payload, expected_plain());
    assert_eq!(version[0].payload, expected_plain());
    assert_eq!(end[0].payload, expected_plain());
    let p = &props[0].payload;
    assert_eq!(p.len(), 64);
    assert_eq!(&p[0..12], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&p[16..18], &[0, 0], "max_channel_cnt");
    assert_eq!(&p[20..24], &[0, 0, 0, 0], "flags");
    assert_eq!(&p[24..28], &[0x00, 0x00, 0x01, 0x00], "max_transfer_bytes");
    assert!(p[28..].iter().all(|b| *b == 0));
    for reply in begin.iter().chain(&version).chain(&props).chain(&end) {
        assert_eq!(reply.transaction_id, TXID);
    }
    let s = r.stats();
    assert_eq!(
        (
            s.begin_init,
            s.query_version,
            s.query_properties,
            s.end_init
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(s.replies(), 4);
    assert_eq!(s.dropped(), 0);
    assert_eq!(s.last_version_offered, 0x0602);
}

#[test]
fn any_first_offered_version_is_accepted() {
    let mut r = StorvscResponder::new();
    let replies = r.on_packet(&packet(6, TXID, &vstor(9, 0x0501)));
    assert_eq!(replies[0].payload, expected_plain());
    assert_eq!(r.stats().last_version_offered, 0x0501);
}

#[test]
fn the_transaction_id_is_echoed_whatever_it_is() {
    let mut r = StorvscResponder::new();
    let replies = r.on_packet(&packet(6, 0x1234_5678_9abc_def0, &vstor(7, 0)));
    assert_eq!(replies[0].transaction_id, 0x1234_5678_9abc_def0);
}

#[test]
fn a_payload_that_is_not_64_bytes_is_counted_and_dropped() {
    let mut r = StorvscResponder::new();
    for len in [0usize, 4, 8, 56, 72, 128] {
        let mut payload = vec![0u8; len];
        if len >= 4 {
            payload[0] = 7;
        }
        assert!(
            r.on_packet(&packet(6, TXID, &payload)).is_empty(),
            "len {len}"
        );
    }
    assert_eq!(r.stats().dropped_length, 6);
    assert_eq!(r.stats().replies(), 0);
}

#[test]
fn a_length_field_that_disagrees_with_the_bytes_is_dropped() {
    let mut p = packet(6, TXID, &vstor(7, 0));
    p.length = 8; // claims 48 payload bytes while 64 are present
    let mut r = StorvscResponder::new();
    assert!(r.on_packet(&p).is_empty());
    let mut p = packet(6, TXID, &vstor(7, 0));
    p.length = 1; // shorter than the data offset
    assert!(r.on_packet(&p).is_empty());
    let mut p = packet(6, TXID, &vstor(7, 0));
    p.data_offset = 0xffff; // payload() is empty
    assert!(r.on_packet(&p).is_empty());
    assert_eq!(r.stats().dropped_length, 3);
}

#[test]
fn a_packet_that_is_not_inband_is_dropped() {
    let mut r = StorvscResponder::new();
    for kind in [7u16, 9, 0xb, 0, 0xffff] {
        assert!(r.on_packet(&packet(kind, TXID, &vstor(7, 0))).is_empty());
    }
    assert_eq!(r.stats().dropped_kind, 5);
}

#[test]
fn execute_srb_and_unknown_operations_are_dropped_not_answered() {
    let mut r = StorvscResponder::new();
    assert!(r.on_packet(&packet(6, 1, &vstor(3, 0))).is_empty());
    for operation in [0u32, 1, 2, 4, 11, 12, 13, 0xffff_ffff] {
        assert!(r.on_packet(&packet(6, 1, &vstor(operation, 0))).is_empty());
    }
    let s = r.stats();
    assert_eq!(s.dropped_srb, 1);
    assert_eq!(s.dropped_other_operation, 8);
    assert_eq!(s.replies(), 0);
}

#[test]
fn garbage_never_panics_and_counters_stay_consistent() {
    let mut r = StorvscResponder::new();
    // A packet shorter than its own descriptor is not constructible (`from_bytes` refuses under 16 bytes).
    assert!(Packet::from_bytes(0, vec![6, 0, 2]).is_none());
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut sent = 0u64;
    for _ in 0..2000 {
        let n = usize::try_from(next() % 200).unwrap();
        let mut bytes: Vec<u8> = (0..16 + n).map(|_| next().to_le_bytes()[0]).collect();
        if next() % 2 == 0 {
            bytes[0] = 6;
            bytes[1] = 0;
        }
        let packet = Packet::from_bytes(0, bytes).unwrap();
        let _ = r.on_packet(&packet);
        sent += 1;
    }
    let s = r.stats();
    assert_eq!(s.packets, sent);
    assert_eq!(s.replies() + s.dropped(), sent);
}

#[test]
fn shared_stats_follow_the_responder() {
    let shared = Arc::new(Mutex::new(StorvscStats::default()));
    let factory = StorvscResponder::factory_with_shared_stats(Arc::clone(&shared));
    let spec = ProbeSpec::new(SCSI_CLASS, [1; 16], "s").with_responder(factory);
    assert!(spec.responder.is_some());
    let mut r = StorvscResponder::with_shared_stats(Arc::clone(&shared));
    let _ = r.on_packet(&packet(6, TXID, &vstor(7, 0)));
    assert_eq!(shared.lock().unwrap().begin_init, 1);
}

// ---- stage 2: answer_srb ----

/// A `vstor_packet` for `EXECUTE_SRB` with `cdb` and `data_in`.
fn srb(cdb: &[u8], data_in: u8) -> Vec<u8> {
    let mut p = vec![0u8; 64];
    p[0..4].copy_from_slice(&3u32.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    p[21] = 0x14;
    p[20] = u8::try_from(cdb.len()).unwrap();
    p[22] = data_in;
    p[28..28 + cdb.len()].copy_from_slice(cdb);
    p
}

/// A type-9 packet of section 10.1.
fn gpa_direct(txid: u64, len: u32, offset: u32, pfns: &[u64], vstor: &[u8]) -> Vec<u8> {
    let payload = 32 + 8 * pfns.len();
    let mut b = vec![0u8; payload + 64];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[2..4].copy_from_slice(&u16::try_from(payload / 8).unwrap().to_le_bytes());
    b[4..6].copy_from_slice(&u16::try_from((payload + 64) / 8).unwrap().to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..28].copy_from_slice(&len.to_le_bytes());
    b[28..32].copy_from_slice(&offset.to_le_bytes());
    for (i, pfn) in pfns.iter().enumerate() {
        b[32 + 8 * i..40 + 8 * i].copy_from_slice(&pfn.to_le_bytes());
    }
    b[payload..].copy_from_slice(vstor);
    b
}

/// The observed INQUIRY: pfn 0x48ee, offset 0xe00, length 0x24, id 0xc1.
fn observed_inquiry() -> Vec<u8> {
    gpa_direct(
        0xc1,
        0x24,
        0xe00,
        &[0x48ee],
        &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
    )
}

#[derive(Default)]
struct Mem {
    writes: Vec<(u64, Vec<u8>)>,
    fail_after: Option<usize>,
}

impl GuestWrite for Mem {
    fn write(&mut self, gpa: u64, data: &[u8]) -> bool {
        if self.fail_after.is_some_and(|n| self.writes.len() >= n) {
            return false;
        }
        self.writes.push((gpa, data.to_vec()));
        true
    }
}

fn completion_bytes(srb_status: u8, dtl: u32) -> Vec<u8> {
    let mut e = vec![0u8; 64];
    e[0] = 1;
    e[12] = 0x34;
    e[14] = srb_status;
    e[24..28].copy_from_slice(&dtl.to_le_bytes());
    e
}

#[test]
fn inquiry_gets_the_absent_target_bytes_and_the_section_10_7_a_completion() {
    let mut mem = Mem::default();
    let reply = answer_srb(&observed_inquiry(), &mut mem).unwrap();
    assert_eq!(reply.packet_type, 11);
    assert_eq!(reply.flags, 0);
    assert_eq!(reply.transaction_id, 0xc1);
    // 01 00 00 00 at 0; 34 00 at 12; 01 at 14; 00 at 15; 24 00 00 00 at 24.
    assert_eq!(reply.payload, completion_bytes(1, 36));
    assert_eq!(&reply.payload[12..16], &[0x34, 0, 1, 0]);
    assert_eq!(&reply.payload[24..28], &[0x24, 0, 0, 0]);
    let mut data = vec![0u8; 36];
    data[0] = 0x7f;
    data[4] = 0x1f;
    assert_eq!(mem.writes, vec![(0x48e_e000 + 0xe00, data)]);
}

#[test]
fn the_data_is_written_before_the_completion_is_returned() {
    // A failing writer yields no completion at all (never an INQUIRY completion with no data).
    let mut mem = Mem {
        fail_after: Some(0),
        ..Mem::default()
    };
    assert!(answer_srb(&observed_inquiry(), &mut mem).is_none());
    assert!(mem.writes.is_empty());
}

#[test]
fn a_non_inquiry_command_is_no_such_lun_and_writes_nothing() {
    // TEST UNIT READY (type 6, no data), READ CAPACITY(10) with data, MODE SENSE(6), and an empty CDB.
    let mut mem = Mem::default();
    let mut tur = vec![0u8; 16];
    tur[0..2].copy_from_slice(&6u16.to_le_bytes());
    tur[2..4].copy_from_slice(&2u16.to_le_bytes());
    tur[4..6].copy_from_slice(&10u16.to_le_bytes());
    tur[8..16].copy_from_slice(&0x77u64.to_le_bytes());
    tur.extend(srb(&[0; 6], 2));
    let reply = answer_srb(&tur, &mut mem).unwrap();
    assert_eq!(reply.transaction_id, 0x77);
    assert_eq!(reply.packet_type, 11);
    assert_eq!(reply.payload, completion_bytes(0x20, 0));
    assert_eq!(reply.payload[14], 0x20);
    assert_eq!(reply.payload[15], 0);
    assert_eq!(&reply.payload[24..28], &[0, 0, 0, 0]);
    for cdb in [
        &[0x25u8, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        &[0x1a, 0, 0x3f, 0, 0x40, 0][..],
        &[][..],
    ] {
        let packet = gpa_direct(9, 8, 0, &[0x100], &srb(cdb, 1));
        let reply = answer_srb(&packet, &mut mem).unwrap();
        assert_eq!(reply.payload, completion_bytes(0x20, 0));
        assert_eq!(reply.transaction_id, 9);
    }
    assert!(mem.writes.is_empty());
}

#[test]
fn a_command_that_returns_no_data_is_answered_even_if_its_range_is_malformed() {
    // TEST UNIT READY and READ CAPACITY with a data range the INQUIRY path would refuse in every way; the answer
    // touches no guest page, so the range is not looked at. (Before: all of these got no reply and the guest hung.)
    let tur = srb(&[0; 6], 2);
    let cap = srb(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1);
    for vstor in [&tur, &cap] {
        for (count, len, offset, pfns) in [
            (0u32, 8u32, 0u32, vec![0x100u64]),
            (2, 8, 0, vec![0x100]),
            (1, 8, 4096, vec![0x100]),
            (1, 0xffff_ffff, 0, vec![0x100]),
            (1, 0x10000, 0, vec![0x100]), // array too short for 16 pages
            (1, 8, 0, vec![u64::MAX]),
        ] {
            let mut p = gpa_direct(0x31, len, offset, &pfns, vstor);
            p[20..24].copy_from_slice(&count.to_le_bytes());
            let mut mem = Mem::default();
            let reply = answer_srb(&p, &mut mem)
                .unwrap_or_else(|| panic!("count {count} len {len:#x} offset {offset}"));
            assert_eq!(reply.payload, completion_bytes(0x20, 0));
            assert_eq!(reply.transaction_id, 0x31);
            assert!(mem.writes.is_empty());
        }
    }
    // The same ranges for an INQUIRY are still refused: that command would write through them.
    let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    for (count, len, offset) in [(0u32, 0x24u32, 0u32), (2, 0x24, 0), (1, 0x24, 4096)] {
        let mut p = gpa_direct(0x31, len, offset, &[0x100], &inq);
        p[20..24].copy_from_slice(&count.to_le_bytes());
        assert!(answer_srb(&p, &mut Mem::default()).is_none());
    }
    // A packet that is not operation 3, or of another type, is still not trusted whatever its opcode.
    let mut p = gpa_direct(1, 8, 0, &[0x100], &tur);
    p[0..2].copy_from_slice(&7u16.to_le_bytes());
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
}

#[test]
fn an_unbacked_second_page_leaves_the_first_pages_bytes_and_returns_no_completion() {
    // The documented partial write: the data of page 1 is in the guest's buffer, the command is never completed.
    let p = gpa_direct(
        1,
        36,
        0xff0,
        &[0x10, 0x20],
        &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
    );
    let mut mem = Mem {
        fail_after: Some(1),
        ..Mem::default()
    };
    assert!(answer_srb(&p, &mut mem).is_none());
    assert_eq!(mem.writes.len(), 1);
    assert_eq!(mem.writes[0].0, 0x1_0ff0);
}

#[test]
fn report_luns_is_an_empty_list_of_eight_zero_bytes() {
    let mut cdb = [0u8; 12];
    cdb[0] = 0xa0;
    cdb[6..10].copy_from_slice(&4096u32.to_be_bytes());
    let packet = gpa_direct(5, 4096, 0, &[0x2000], &srb(&cdb, 1));
    let mut mem = Mem::default();
    let reply = answer_srb(&packet, &mut mem).unwrap();
    assert_eq!(reply.payload, completion_bytes(1, 8));
    assert_eq!(reply.payload[24], 8);
    assert_eq!(mem.writes, vec![(0x200_0000, vec![0u8; 8])]);
}

#[test]
fn a_transfer_across_pages_is_split_per_page() {
    let packet = gpa_direct(
        2,
        36,
        0xff0,
        &[0x10, 0x20],
        &srb(&[0x12, 0, 0, 0, 0x24, 0], 1),
    );
    let mut mem = Mem::default();
    let reply = answer_srb(&packet, &mut mem).unwrap();
    assert_eq!(reply.payload, completion_bytes(1, 36));
    assert_eq!(mem.writes.len(), 2);
    assert_eq!((mem.writes[0].0, mem.writes[0].1.len()), (0x1_0ff0, 16));
    assert_eq!((mem.writes[1].0, mem.writes[1].1.len()), (0x20_000, 20));
    let all: Vec<u8> = mem.writes.iter().flat_map(|w| w.1.clone()).collect();
    assert_eq!(all[0], 0x7f);
    assert_eq!(all[4], 0x1f);
    assert_eq!(all.iter().filter(|b| **b != 0).count(), 2);
}

#[test]
fn a_short_buffer_gets_a_short_answer() {
    let packet = gpa_direct(2, 5, 0, &[0x10], &srb(&[0x12, 0, 0, 0, 5, 0], 1));
    let mut mem = Mem::default();
    let reply = answer_srb(&packet, &mut mem).unwrap();
    assert_eq!(reply.payload, completion_bytes(1, 5));
    assert_eq!(mem.writes, vec![(0x10_000, vec![0x7f, 0, 0, 0, 0x1f])]);
}

#[test]
fn an_inquiry_with_no_buffer_is_not_answered_with_zero_bytes() {
    // Zero data would make a phantom disk (section 10.3 fact 3).
    let mut p = vec![0u8; 16];
    p[0..2].copy_from_slice(&6u16.to_le_bytes());
    p[2..4].copy_from_slice(&2u16.to_le_bytes());
    p.extend(srb(&[0x12, 0, 0, 0, 0x24, 0], 1));
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
    let zero_len = gpa_direct(1, 0, 0, &[], &srb(&[0x12, 0, 0, 0, 0x24, 0], 1));
    assert!(answer_srb(&zero_len, &mut Mem::default()).is_none());
}

#[test]
fn malformed_ranges_are_refused_without_a_write() {
    let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    let good = gpa_direct(1, 0x24, 0, &[0x10], &inq);
    assert!(answer_srb(&good, &mut Mem::default()).is_some());
    for count in [0u32, 2, 0xffff_ffff] {
        let mut p = good.clone();
        p[20..24].copy_from_slice(&count.to_le_bytes());
        assert!(
            answer_srb(&p, &mut Mem::default()).is_none(),
            "count {count}"
        );
    }
    // offset of a page or more
    for offset in [4096u32, 0xffff_ffff] {
        let p = gpa_direct(1, 0x24, offset, &[0x10], &inq);
        assert!(
            answer_srb(&p, &mut Mem::default()).is_none(),
            "offset {offset}"
        );
    }
    // frame-number array shorter than the pages the range spans (data offset too small)
    let p = gpa_direct(1, 0x24, 0xff0, &[0x10], &inq);
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
    // truncated packets, at every length
    for cut in 0..good.len() {
        let _ = answer_srb(&good[..cut], &mut Mem::default());
        assert!(
            answer_srb(&good[..cut], &mut Mem::default()).is_none(),
            "cut {cut}"
        );
    }
    // data offset beyond the packet
    let mut p = good.clone();
    p[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
    // not operation 3, and wrong packet types
    let mut p = good.clone();
    let at = usize::from(u16::from_le_bytes([p[2], p[3]])) * 8;
    p[at] = 10;
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
    for ty in [0u16, 7, 11, 0xffff] {
        let mut p = good.clone();
        p[0..2].copy_from_slice(&ty.to_le_bytes());
        assert!(answer_srb(&p, &mut Mem::default()).is_none(), "type {ty}");
    }
}

#[test]
fn huge_byte_counts_are_refused() {
    let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    for len in [MAX_DMA_BYTES + 1, 0x7fff_ffff, 0xffff_ffff] {
        // Even with a frame array that would fit the arithmetic in 32 bits.
        let p = gpa_direct(1, len, 0xfff, &[0x10], &inq);
        assert!(answer_srb(&p, &mut Mem::default()).is_none(), "len {len}");
    }
    // The cap itself is allowed when the array is complete (offset 0: 16 pages).
    let pfns: Vec<u64> = (0..16).map(|i| 0x100 + i).collect();
    let p = gpa_direct(1, MAX_DMA_BYTES, 0, &pfns, &inq);
    let mut mem = Mem::default();
    assert!(answer_srb(&p, &mut mem).is_some());
    assert_eq!(mem.writes.len(), 1);
    // One page of array for a 16-page range is refused.
    let p = gpa_direct(1, MAX_DMA_BYTES, 0, &[0x100], &inq);
    assert!(answer_srb(&p, &mut Mem::default()).is_none());
}

#[test]
fn frame_number_arithmetic_that_overflows_is_refused_before_any_write() {
    let inq = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    // pfn * 4096 overflows
    for pfn in [u64::MAX, 1u64 << 52, (u64::MAX >> 12) + 1] {
        let p = gpa_direct(1, 0x24, 0, &[pfn], &inq);
        let mut mem = Mem::default();
        assert!(answer_srb(&p, &mut mem).is_none(), "pfn {pfn:#x}");
        assert!(mem.writes.is_empty());
    }
    // The last frame that fits plus an in-page offset overflows nowhere; the highest page is still addressed.
    let top = u64::MAX >> 12;
    let p = gpa_direct(1, 0x24, 0xe00, &[top], &inq);
    let mut mem = Mem::default();
    assert!(answer_srb(&p, &mut mem).is_some());
    assert_eq!(mem.writes[0].0, (top << 12) + 0xe00);
    // The first page is fine and the second overflows: nothing at all is written.
    let p = gpa_direct(1, 36, 0xff0, &[0x10, u64::MAX], &inq);
    let mut mem = Mem::default();
    assert!(answer_srb(&p, &mut mem).is_none());
    assert!(mem.writes.is_empty());
    // The second write fails: no completion.
    let p = gpa_direct(1, 36, 0xff0, &[0x10, 0x20], &inq);
    let mut mem = Mem {
        fail_after: Some(1),
        ..Mem::default()
    };
    assert!(answer_srb(&p, &mut mem).is_none());
}

#[test]
fn answer_srb_never_panics_on_garbage() {
    let mut seed = 0x1234_5678_9abc_def1_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = observed_inquiry();
    for _ in 0..5000 {
        let mut b = base.clone();
        for _ in 0..=(next() % 6) {
            let i = usize::try_from(next()).unwrap() % b.len();
            b[i] = next().to_le_bytes()[0];
        }
        let cut = usize::try_from(next()).unwrap() % (b.len() + 1);
        b.truncate(cut.max(1));
        if let Some(r) = answer_srb(&b, &mut |_gpa: u64, _d: &[u8]| true) {
            assert_eq!(r.payload.len(), 64);
            assert_eq!(r.payload[0], 1);
        }
    }
}

#[test]
fn the_responder_routes_execute_srb_through_answer_srb_when_it_has_a_writer() {
    let log = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
    let sink = Arc::clone(&log);
    let mut r = StorvscResponder::new().with_guest_write(Box::new(move |gpa: u64, data: &[u8]| {
        sink.lock().unwrap().push((gpa, data.to_vec()));
        true
    }));
    let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
    let replies = r.on_packet(&packet);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].payload, completion_bytes(1, 36));
    assert_eq!(log.lock().unwrap().len(), 1);
    // An inband EXECUTE_SRB (no data) is answered too.
    let replies = r.on_packet(&packet_with(6, 3, &srb(&[0; 6], 2)));
    assert_eq!(replies[0].payload, completion_bytes(0x20, 0));
    // The handshake still works.
    assert_eq!(r.on_packet(&packet_with(6, 4, &vstor(7, 0))).len(), 1);
    let s = r.stats();
    assert_eq!((s.answered_srb, s.dropped_srb, s.begin_init), (2, 0, 1));
    assert_eq!(s.replies() + s.dropped(), s.packets);
}

fn packet_with(kind: u16, txid: u64, payload: &[u8]) -> Packet {
    packet(kind, txid, payload)
}

#[test]
fn without_a_writer_a_gpa_direct_packet_is_still_dropped() {
    let mut r = StorvscResponder::new();
    let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
    assert!(r.on_packet(&packet).is_empty());
    assert_eq!(r.stats().dropped_kind, 1);
}

#[test]
fn the_absent_target_responder_writes_through_the_probe_memory() {
    use hypervkit_vmbus::{PageMemory, SparseMemory};
    use std::collections::BTreeMap;
    let mut ram = SparseMemory::new();
    ram.map_page(0x48ee);
    let gpadls: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
    let mut r = StorvscResponder::new().with_absent_target();
    let replies = {
        let mut access = ProbeMemory::new(&mut ram, &gpadls);
        r.on_packet_with_memory(&packet, &mut access)
    };
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].payload, completion_bytes(1, 36));
    let data = ram.read(0x48e_e000 + 0xe00, 36).unwrap();
    assert_eq!((data[0], data[4]), (0x7f, 0x1f));
    assert_eq!(data.iter().filter(|b| **b != 0).count(), 2);
    // An unbacked page: no completion.
    let packet = Packet::from_bytes(
        0,
        gpa_direct(2, 36, 0, &[0x9999], &srb(&[0x12, 0, 0, 0, 0x24, 0], 1)),
    )
    .unwrap();
    let mut access = ProbeMemory::new(&mut ram, &gpadls);
    assert!(r.on_packet_with_memory(&packet, &mut access).is_empty());
    assert_eq!((r.stats().answered_srb, r.stats().dropped_srb), (1, 1));
    // The default responder ignores the memory and drops the packet as in stage 1.
    let mut d = StorvscResponder::new();
    let mut access = ProbeMemory::new(&mut ram, &gpadls);
    assert!(d.on_packet_with_memory(&packet, &mut access).is_empty());
    assert_eq!(d.stats().dropped_kind, 1);
}

// ---- Windows-shaped profile (docs/ghidra-storvsc-findings.md; from a decompile, no Windows guest has run) ----

fn win() -> StorvscResponder {
    StorvscResponder::new().with_profile(StorProfile::WindowsShaped)
}

/// A handshake packet of `len` bytes (a multiple of 8) with operation `operation` and `version` at offset 12.
fn vstor_len(len: usize, operation: u32, version: u16) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0..4].copy_from_slice(&operation.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&version.to_le_bytes());
    p
}

fn status_of(reply: &Reply) -> u32 {
    u32::from_le_bytes(reply.payload[8..12].try_into().unwrap())
}

#[test]
fn the_default_profile_is_linux_and_its_bytes_do_not_change() {
    assert_eq!(StorProfile::default(), StorProfile::LinuxObserved);
    let mut r = StorvscResponder::new();
    assert_eq!(r.profile(), StorProfile::LinuxObserved);
    // 48-byte packets are still dropped, a 0x0A00 offer is still accepted with zero at offset 12.
    assert!(
        r.on_packet(&packet(6, TXID, &vstor_len(48, 7, 0)))
            .is_empty()
    );
    let v = r.on_packet(&packet(6, TXID, &vstor(9, 0x0a00)));
    assert_eq!(v[0].payload, expected_plain());
    assert_eq!(r.stats().refused_version, 0);
}

#[test]
fn windows_48_byte_begin_and_query_version_are_answered_with_48_bytes() {
    let mut r = win();
    let b = r.on_packet(&packet(6, TXID, &vstor_len(48, 7, 0)));
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].payload.len(), 48);
    assert_eq!(&b[0].payload[..12], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(b[0].transaction_id, TXID);
    let v = r.on_packet(&packet(6, TXID, &vstor_len(48, 9, 0x0602)));
    assert_eq!(v[0].payload.len(), 48);
    assert_eq!(r.stats().dropped(), 0);
    // A 64-byte BEGIN is not what the guest sends before a version is accepted.
    let mut r = win();
    assert!(r.on_packet(&packet(6, 1, &vstor(7, 0))).is_empty());
    assert_eq!(r.stats().dropped_length, 1);
}

#[test]
fn windows_echoes_the_offered_version_and_refuses_the_rest_with_the_mismatch_status() {
    // The six offers of the Windows guest, in its order, each on a fresh initialization.
    let offers = [
        (0x0a00u16, false),
        (0x0602, true),
        (0x0600, true),
        (0x0501, true),
        (0x0402, false),
        (0x0200, false),
    ];
    for (offer, served) in offers {
        let mut r = win();
        let v = r.on_packet(&packet(6, TXID, &vstor_len(48, 9, offer)));
        let reply = &v[0];
        assert_eq!(reply.payload.len(), 48, "{offer:#x}");
        assert_eq!(&reply.payload[0..4], &[1, 0, 0, 0]);
        if served {
            assert_eq!(status_of(reply), 0, "{offer:#x}");
            assert_eq!(
                u16::from_le_bytes([reply.payload[12], reply.payload[13]]),
                offer
            );
            assert_eq!(r.negotiated_version(), offer);
        } else {
            assert_eq!(status_of(reply), 0xC000_0059, "{offer:#x}");
            assert_eq!(&reply.payload[12..14], &[0, 0]);
            assert_eq!(r.negotiated_version(), 0);
            assert_eq!(r.packet_len(), 48);
            assert_eq!(r.stats().refused_version, 1);
        }
    }
    // The walk of a real offer sequence: 0x0A00 refused, then 0x0602 served.
    let mut r = win();
    let first = r.on_packet(&packet(6, 1, &vstor_len(48, 9, 0x0a00)));
    assert_eq!(status_of(&first[0]), STATUS_REVISION_MISMATCH);
    let second = r.on_packet(&packet(6, 2, &vstor_len(48, 9, 0x0602)));
    assert_eq!(status_of(&second[0]), 0);
    assert_eq!(r.stats().last_version_offered, 0x0602);
}

#[test]
fn after_0x0602_the_packets_are_64_bytes_and_so_are_the_replies() {
    let mut r = win();
    let _ = r.on_packet(&packet(6, 1, &vstor_len(48, 7, 0)));
    let v = r.on_packet(&packet(6, 2, &vstor_len(48, 9, 0x0602)));
    assert_eq!(v[0].payload.len(), 48, "the reply to the offer is 48");
    assert_eq!(r.packet_len(), 64);
    // 48-byte packets are now dropped: the guest sends 64.
    assert!(r.on_packet(&packet(6, 3, &vstor_len(48, 10, 0))).is_empty());
    let p = r.on_packet(&packet(6, 4, &vstor_len(64, 10, 0)));
    assert_eq!(p[0].payload.len(), 64);
    let e = r.on_packet(&packet(6, 5, &vstor_len(64, 8, 0)));
    assert_eq!(e[0].payload.len(), 64);
    assert_eq!(r.stats().dropped_length, 1);
}

#[test]
fn a_repeated_begin_initialization_starts_over_at_48_bytes() {
    let mut r = win();
    let _ = r.on_packet(&packet(6, 1, &vstor_len(48, 9, 0x0602)));
    assert_eq!(r.packet_len(), 64);
    let b = r.on_packet(&packet(6, 2, &vstor_len(48, 7, 0)));
    assert_eq!(b[0].payload.len(), 48);
    assert_eq!((r.packet_len(), r.negotiated_version()), (48, 0));
    // Repeating the whole sequence any number of times answers each time.
    for _ in 0..10 {
        assert_eq!(r.on_packet(&packet(6, 3, &vstor_len(48, 7, 0))).len(), 1);
        assert_eq!(
            r.on_packet(&packet(6, 3, &vstor_len(48, 9, 0x0600))).len(),
            1
        );
    }
    assert_eq!(r.stats().dropped(), 0);
}

#[test]
fn windows_version_zero_and_odd_versions_are_refused() {
    for v in [0u16, 1, 0x0601, 0x0603, 0x0a01, 0xffff] {
        let mut r = win();
        let reply = r.on_packet(&packet(6, 1, &vstor_len(48, 9, v)));
        assert_eq!(status_of(&reply[0]), STATUS_REVISION_MISMATCH, "{v:#x}");
        assert_eq!(r.negotiated_version(), 0);
    }
}

#[test]
fn windows_packets_of_the_wrong_length_or_operation_are_dropped_or_ignored() {
    for len in [0usize, 4, 8, 40, 56, 72, 128] {
        let mut r = win();
        let mut payload = vec![0u8; len];
        if len >= 4 {
            payload[0] = 7;
        }
        assert!(r.on_packet(&packet(6, 1, &payload)).is_empty(), "len {len}");
        assert_eq!(r.stats().dropped_length, 1);
    }
    let mut r = win();
    for operation in [0u32, 1, 2, 4, 5, 6, 11, 12, 13, 14, 0xffff_ffff] {
        assert!(
            r.on_packet(&packet(6, 1, &vstor_len(48, operation, 0)))
                .is_empty(),
            "op {operation}"
        );
    }
    assert_eq!(r.stats().dropped_other_operation, 11);
    // A length field that disagrees with the bytes is dropped as before.
    let mut p = packet(6, 1, &vstor_len(48, 7, 0));
    p.length = 12;
    assert!(r.on_packet(&p).is_empty());
}

#[test]
fn max_transfer_bytes_is_validated_at_construction() {
    for bad in [0u32, MAX_TRANSFER_BYTES_LIMIT + 1, u32::MAX] {
        assert_eq!(
            StorvscResponder::new().with_max_transfer_bytes(bad).err(),
            Some(StorvscConfigError::MaxTransferBytes(bad))
        );
    }
    assert!(
        StorvscResponder::new()
            .with_max_transfer_bytes(0)
            .unwrap_err()
            .to_string()
            .contains("max_transfer_bytes")
    );
    for good in [1u32, 0x1000, MAX_TRANSFER_BYTES_LIMIT] {
        let mut r = win().with_max_transfer_bytes(good).unwrap();
        let _ = r.on_packet(&packet(6, 1, &vstor_len(48, 9, 0x0602)));
        let p = r.on_packet(&packet(6, 2, &vstor_len(64, 10, 0)));
        assert_eq!(&p[0].payload[24..28], &good.to_le_bytes());
        // The 48-byte QUERY_PROPERTIES of an unnegotiated guest carries it too.
        let mut r = win().with_max_transfer_bytes(good).unwrap();
        let p = r.on_packet(&packet(6, 2, &vstor_len(48, 10, 0)));
        assert_eq!(p[0].payload.len(), 48);
        assert_eq!(&p[0].payload[24..28], &good.to_le_bytes());
    }
    // The default constant is inside the range and is what the Linux profile still answers.
    assert!((1..=MAX_TRANSFER_BYTES_LIMIT).contains(&MAX_TRANSFER_BYTES));
}

#[test]
fn windows_never_completes_more_than_the_requested_length() {
    // The observed INQUIRY asks for 0x24 in the range; the vstor packet's own length decides under Windows.
    let with_request = |dtl: u32, range: u32| {
        let mut v = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        v[24..28].copy_from_slice(&dtl.to_le_bytes());
        gpa_direct(1, range, 0, &[0x10], &v)
    };
    for (dtl, range, want) in [(36u32, 36u32, 36u32), (5, 36, 5), (36, 5, 5), (1, 36, 1)] {
        let mut mem = Mem::default();
        let r = answer_srb_for(
            &with_request(dtl, range),
            &mut mem,
            StorProfile::WindowsShaped,
        )
        .unwrap();
        let got = u32::from_le_bytes(r.payload[24..28].try_into().unwrap());
        assert_eq!(got, want, "dtl {dtl} range {range}");
        assert!(got <= dtl);
        assert_eq!(
            mem.writes.iter().map(|w| w.1.len()).sum::<usize>(),
            usize::try_from(want).unwrap()
        );
    }
    // Asked for nothing: no completion and no write, rather than a longer one.
    let mut mem = Mem::default();
    assert!(answer_srb_for(&with_request(0, 36), &mut mem, StorProfile::WindowsShaped).is_none());
    assert!(mem.writes.is_empty());
    // The Linux profile is unchanged: the vstor length is not looked at.
    let r = answer_srb(&with_request(0, 36), &mut Mem::default()).unwrap();
    assert_eq!(r.payload, completion_bytes(1, 36));
    // A REPORT LUNS asking for 4 bytes gets 4.
    let mut cdb = [0u8; 12];
    cdb[0] = 0xa0;
    let mut v = srb(&cdb, 1);
    v[24..28].copy_from_slice(&4u32.to_le_bytes());
    let p = gpa_direct(1, 4096, 0, &[0x20], &v);
    let r = answer_srb_for(&p, &mut Mem::default(), StorProfile::WindowsShaped).unwrap();
    assert_eq!(&r.payload[24..28], &[4, 0, 0, 0]);
}

#[test]
fn the_responder_passes_its_profile_to_answer_srb() {
    let mut v = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    v[24..28].copy_from_slice(&5u32.to_le_bytes());
    let p = Packet::from_bytes(0, gpa_direct(1, 36, 0, &[0x10], &v)).unwrap();
    let mut r = win().with_guest_write(Box::new(|_: u64, _: &[u8]| true));
    let replies = r.on_packet(&p);
    assert_eq!(&replies[0].payload[24..28], &[5, 0, 0, 0]);
    let mut r = StorvscResponder::new().with_guest_write(Box::new(|_: u64, _: &[u8]| true));
    assert_eq!(&r.on_packet(&p)[0].payload[24..28], &[36, 0, 0, 0]);
}

#[test]
fn a_check_condition_has_the_bits_the_windows_guest_needs() {
    for (key, asc, ascq) in [(5u8, 0x25u8, 0u8), (0xf5, 0x20, 0), (3, 0x11, 0x01)] {
        let r = check_condition_reply(0x42, key, asc, ascq);
        assert_eq!((r.packet_type, r.flags, r.transaction_id), (11, 0, 0x42));
        let p = &r.payload;
        assert_eq!(p.len(), 64);
        assert_eq!(&p[0..4], &[1, 0, 0, 0]);
        assert_eq!(p[14], 0x84);
        assert_ne!(p[14] & 0x80, 0, "autosense bit");
        assert_eq!(p[15], 2);
        assert!(p[21] <= 0x14);
        assert_eq!(p[21], 18);
        assert_eq!(p[28], 0x70, "fixed format");
        assert_eq!(p[30], key & 0x0f);
        assert_eq!(p[35], 10, "additional sense length");
        assert_eq!((p[40], p[41]), (asc, ascq));
        assert_eq!(&p[24..28], &[0, 0, 0, 0], "no data");
        assert_eq!(p[23], 0, "byte 23 stays zero");
        assert!(28 + usize::from(p[21]) <= p.len());
    }
}

#[test]
fn the_enumerate_bus_packet_is_64_bytes_op_11_txid_0_and_nothing_else() {
    let r = enumerate_bus_packet();
    assert_eq!((r.packet_type, r.flags, r.transaction_id), (6, 0, 0));
    assert_eq!(r.payload.len(), 64);
    assert_eq!(&r.payload[0..4], &11u32.to_le_bytes());
    assert!(r.payload[4..].iter().all(|b| *b == 0));
}

#[test]
fn hostile_packets_never_panic_and_no_reply_exceeds_64_bytes() {
    for profile in [StorProfile::LinuxObserved, StorProfile::WindowsShaped] {
        let mut r = StorvscResponder::new().with_profile(profile);
        let mut seed = 0x0bad_5eed_dead_beef_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut sent = 0u64;
        for i in 0..4000 {
            // Mostly well-formed handshake shapes with random bytes, sometimes pure noise.
            let len = [0usize, 4, 40, 48, 48, 56, 64, 64, 72][usize::try_from(next() % 9).unwrap()];
            let mut payload: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
            if len >= 4 && next() % 4 != 0 {
                let ops = [7u32, 8, 9, 10, 3, 0xb, 0, 1];
                let o = ops[usize::try_from(next() % 8).unwrap()];
                payload[0..4].copy_from_slice(&o.to_le_bytes());
            }
            let mut p = packet(6, next(), &payload);
            if next() % 8 == 0 {
                p.length = u16::try_from(next() % 40).unwrap();
            }
            if next() % 16 == 0 {
                p.packet_type = u16::try_from(next() % 16).unwrap();
            }
            let replies = r.on_packet(&p);
            assert!(replies.len() <= 1, "iteration {i}");
            for reply in &replies {
                assert!(reply.payload.len() <= 64, "iteration {i}");
                assert!(reply.payload.len() >= 48, "iteration {i}");
                assert_eq!(&reply.payload[0..4], &[1, 0, 0, 0]);
            }
            sent += 1;
        }
        let s = r.stats();
        assert_eq!(s.packets, sent);
        assert_eq!(s.replies() + s.dropped(), sent);
        assert!(r.packet_len() == 48 || r.packet_len() == 64);
    }
}

// ---- Completion packets, the completion-requested gate and the size guard (docs/ghidra-vmbkmcl-findings.md) ----

/// A guest packet like [`packet`] with explicit descriptor flags.
fn packet_flags(kind: u16, txid: u64, flags: u16, payload: &[u8]) -> Packet {
    let mut p = packet(kind, txid, payload);
    p.flags = flags;
    p.bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    p
}

/// A model of the receive side of the Windows guest's VMBus library (`FUN_140005dd0`, from a decompile; **not** a
/// Windows guest): a table of pending transaction ids. Only a type `0xb` packet whose id (low 32 bits) is pending
/// completes a request; types 6, 7 and 9 are never matched and go to the unsolicited-packet callback; a completion for
/// an id that is not pending, a type outside {6, 7, 9, 0xb} and a payload above the channel maximum are faults.
#[derive(Debug, Default)]
struct GuestLib {
    next_id: u32,
    pending: BTreeMap<u32, usize>,
    /// (id, reply payload) of completed requests.
    completed: Vec<(u32, Vec<u8>)>,
    /// Host packets queued to the packet callback (type, txid).
    callback: Vec<(u16, u64)>,
    faults: Vec<String>,
}

impl GuestLib {
    /// Sends a synchronous request of `payload`: allocates a small non-zero id, as `0x140010cc4` does.
    fn request(&mut self, payload: &[u8]) -> Packet {
        self.next_id += 1;
        self.pending.insert(self.next_id, payload.len());
        packet(6, u64::from(self.next_id), payload)
    }

    fn receive(&mut self, reply: &Reply) {
        if reply.payload.len().div_ceil(8) * 8 > MAX_PACKET_LEN {
            self.faults
                .push("payload above the maximum packet size".into());
            return;
        }
        match reply.packet_type {
            0xb => {
                // The flags of a completion are not examined; the id is truncated to 32 bits.
                let id = u32::try_from(reply.transaction_id & 0xffff_ffff).unwrap_or(0);
                if self.pending.remove(&id).is_some() {
                    self.completed.push((id, reply.payload.clone()));
                } else {
                    self.faults
                        .push(format!("completion of id {id} which is not pending"));
                }
            }
            6 | 7 | 9 => self
                .callback
                .push((reply.packet_type, reply.transaction_id)),
            other => self.faults.push(format!("type {other}")),
        }
    }

    fn deliver(&mut self, replies: &[Reply]) {
        for r in replies {
            self.receive(r);
        }
    }
}

fn reply_of(packet_type: u16, flags: u16, txid: u64, len: usize) -> Reply {
    Reply {
        packet_type,
        flags,
        transaction_id: txid,
        payload: vec![0; len],
    }
}

#[test]
fn guest_model_completes_only_type_0xb_with_a_pending_id_and_ignores_flags() {
    for flags in [0u16, 1, 0xffff] {
        let mut g = GuestLib::default();
        let p = g.request(&[0; 48]);
        g.receive(&reply_of(0xb, flags, p.transaction_id, 48));
        assert_eq!(g.completed.len(), 1, "flags {flags:#x}");
        assert!(g.pending.is_empty() && g.faults.is_empty());
    }
    // Type 6 with the pending id never completes it (it is an unsolicited packet); neither do 7 and 9.
    for kind in [6u16, 7, 9] {
        let mut g = GuestLib::default();
        let p = g.request(&[0; 48]);
        g.receive(&reply_of(kind, 0, p.transaction_id, 48));
        assert!(g.completed.is_empty(), "type {kind}");
        assert_eq!(g.pending.len(), 1, "the request keeps waiting");
        assert_eq!(g.callback.len(), 1);
    }
    // A completion for an id that is not pending, a second completion, id 0, and an unknown type are faults.
    let mut g = GuestLib::default();
    let p = g.request(&[0; 48]);
    g.receive(&reply_of(0xb, 0, 99, 48));
    g.receive(&reply_of(0xb, 0, 0, 48));
    g.receive(&reply_of(8, 0, p.transaction_id, 48));
    g.receive(&reply_of(0xb, 0, p.transaction_id, 48));
    g.receive(&reply_of(0xb, 0, p.transaction_id, 48));
    assert_eq!(g.completed.len(), 1);
    assert_eq!(g.faults.len(), 4);
    // The id is truncated to 32 bits: the upper half is ignored.
    let mut g = GuestLib::default();
    let p = g.request(&[0; 48]);
    g.receive(&reply_of(0xb, 0, (7 << 32) | p.transaction_id, 48));
    assert_eq!(g.completed.len(), 1);
    // A payload above the maximum is a fault, completion or not.
    let mut g = GuestLib::default();
    let p = g.request(&[0; 48]);
    g.receive(&reply_of(0xb, 0, p.transaction_id, 72));
    assert_eq!((g.completed.len(), g.faults.len()), (0, 1));
}

#[test]
#[allow(clippy::many_single_char_names)]
fn windows_handshake_replies_are_completions_and_linux_keeps_type_6() {
    let requests = [
        (op::BEGIN_INITIALIZATION, 48usize, 0u16),
        (op::QUERY_PROTOCOL_VERSION, 48, 0x0602),
        (op::QUERY_PROPERTIES, 64, 0),
        (op::END_INITIALIZATION, 64, 0),
    ];
    let mut w = win();
    let mut l = StorvscResponder::new();
    for (i, (operation, len, version)) in requests.into_iter().enumerate() {
        let txid = 0x10 + i as u64;
        let p = packet(6, txid, &vstor_len(len, operation, version));
        let r = w.on_packet(&p);
        assert_eq!(r.len(), 1, "op {operation}");
        assert_eq!(
            (r[0].packet_type, r[0].flags, r[0].transaction_id),
            (0xb, 0, txid),
            "op {operation}"
        );
        assert_eq!(r[0].payload.len(), len);
        // The Linux responder, given a 64-byte packet, answers in-band type 6 (V1: documented, unchanged).
        let lr = l.on_packet(&packet(6, txid, &vstor_len(64, operation, version)));
        assert_eq!(
            (lr[0].packet_type, lr[0].flags, lr[0].transaction_id),
            (6, 0, txid)
        );
    }
}

#[test]
#[allow(clippy::many_single_char_names)]
fn a_windows_request_without_the_completion_flag_or_with_txid_zero_gets_no_reply() {
    let mut r = win();
    // Flag clear: nothing, whatever the id, and no state change (the negotiation does not move).
    for flags in [0u16, 2, 0x100, 0xfffe] {
        assert!(
            r.on_packet(&packet_flags(6, 5, flags, &vstor_len(48, 9, 0x0602)))
                .is_empty(),
            "flags {flags:#x}"
        );
    }
    // Flag set, id 0: nothing.
    assert!(
        r.on_packet(&packet_flags(6, 0, 1, &vstor_len(48, 9, 0x0602)))
            .is_empty()
    );
    assert_eq!((r.negotiated_version(), r.packet_len()), (0, 48));
    let s = r.stats();
    assert_eq!(s.dropped_no_completion, 5);
    assert_eq!((s.query_version, s.replies()), (0, 0));
    assert_eq!(s.replies() + s.dropped(), s.packets);
    // Bit 0 set with any other bits is a request that wants its completion.
    assert_eq!(
        r.on_packet(&packet_flags(6, 5, 0xffff, &vstor_len(48, 9, 0x0602)))
            .len(),
        1
    );
    assert_eq!(r.negotiated_version(), 0x0602);
    // EXECUTE_SRB through the gate too, with a writer.
    let mut v = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
    v[24..28].copy_from_slice(&36u32.to_le_bytes());
    let mut p = Packet::from_bytes(0, gpa_direct(1, 36, 0, &[0x10], &v)).unwrap();
    let mut w = win().with_guest_write(Box::new(|_: u64, _: &[u8]| true));
    assert_eq!(w.on_packet(&p).len(), 1);
    p.flags = 0;
    assert!(w.on_packet(&p).is_empty());
    p.flags = 1;
    p.transaction_id = 0;
    assert!(w.on_packet(&p).is_empty());
    assert_eq!(w.stats().dropped_no_completion, 2);
    assert_eq!(w.stats().answered_srb, 1);
    // The Linux profile is unchanged: it answers a request without the flag.
    let mut l = StorvscResponder::new();
    assert_eq!(
        l.on_packet(&packet_flags(6, 0, 0, &vstor(7, 0))).len(),
        1,
        "Linux replies whatever the flags"
    );
    assert_eq!(l.stats().dropped_no_completion, 0);
}

/// Drives the scripted Windows `storvsc.sys` handshake (`docs/ghidra-storvsc-findings.md`: BEGIN at 48 bytes, the
/// version offers newest first, QUERY_PROPERTIES and END at 64) through the guest-library model. `Err` names the
/// step that never completed or faulted.
fn windows_handshake(r: &mut StorvscResponder) -> Result<GuestLib, String> {
    let mut g = GuestLib::default();
    let mut step = |g: &mut GuestLib, name: &str, payload: Vec<u8>| -> Result<Vec<u8>, String> {
        let p = g.request(&payload);
        g.deliver(&r.on_packet(&p));
        if let Some(f) = g.faults.first() {
            return Err(format!("{name}: fault: {f}"));
        }
        match g.completed.last() {
            Some((id, reply)) if u64::from(*id) == p.transaction_id => Ok(reply.clone()),
            _ => Err(format!("{name}: never completed")),
        }
    };
    step(&mut g, "BEGIN", vstor_len(48, op::BEGIN_INITIALIZATION, 0))?;
    // 0x0A00 is refused with the mismatch status, then 0x0602 is served.
    let refused = step(&mut g, "VERSION 0x0A00", vstor_len(48, 9, 0x0a00))?;
    if status_of_bytes(&refused) != STATUS_REVISION_MISMATCH {
        return Err("0x0A00 not refused".into());
    }
    let served = step(&mut g, "VERSION 0x0602", vstor_len(48, 9, 0x0602))?;
    if status_of_bytes(&served) != 0 || served.len() != 48 {
        return Err("0x0602 not served".into());
    }
    let props = step(&mut g, "PROPERTIES", vstor_len(64, op::QUERY_PROPERTIES, 0))?;
    if props.len() != 64 || u32::from_le_bytes(props[24..28].try_into().unwrap()) == 0 {
        return Err("bad properties".into());
    }
    step(&mut g, "END", vstor_len(64, op::END_INITIALIZATION, 0))?;
    Ok(g)
}

fn status_of_bytes(p: &[u8]) -> u32 {
    u32::from_le_bytes(p[8..12].try_into().unwrap())
}

#[test]
fn the_scripted_windows_handshake_completes_under_the_windows_profile_and_fails_under_linux() {
    let g = windows_handshake(&mut win()).expect("the Windows-shaped responder completes");
    assert_eq!(g.completed.len(), 5);
    assert!(g.pending.is_empty() && g.faults.is_empty() && g.callback.is_empty());
    // LinuxObserved drops the 48-byte BEGIN: the first request never completes.
    assert_eq!(
        windows_handshake(&mut StorvscResponder::new()).unwrap_err(),
        "BEGIN: never completed"
    );
    // Even with the 64-byte packets Linux accepts, its type-6 reply is an unsolicited packet to the guest library, so
    // the request keeps waiting: the difference the completion type makes.
    let mut l = StorvscResponder::new();
    let mut g = GuestLib::default();
    let p = g.request(&vstor(op::BEGIN_INITIALIZATION, 0));
    g.deliver(&l.on_packet(&p));
    assert!(g.completed.is_empty());
    assert_eq!(g.pending.len(), 1);
    assert_eq!(g.callback, [(6, p.transaction_id)]);
}

#[test]
#[allow(clippy::many_single_char_names)]
fn an_oversized_reply_is_refused_and_counted_never_sent() {
    // The default limit is the channel's 0x40, and every real reply fits.
    assert_eq!(win().max_packet_len(), 0x40);
    assert_eq!(win().with_max_packet_len(0x1000).max_packet_len(), 0x40);
    // A 48-byte reply does not fit a limit of 40: refused, counted, state of the negotiation still moved.
    let mut r = win().with_max_packet_len(40);
    assert!(r.on_packet(&packet(6, 1, &vstor_len(48, 7, 0))).is_empty());
    let s = r.stats();
    assert_eq!(s.refused_oversize, 1);
    // A limit of 47 is padded the other way: 48 is above it, 47 rounds nothing.
    let mut r = win().with_max_packet_len(48);
    assert_eq!(r.on_packet(&packet(6, 1, &vstor_len(48, 7, 0))).len(), 1);
    assert_eq!(r.stats().refused_oversize, 0);
    // The Linux profile has no guard.
    let mut l = StorvscResponder::new().with_max_packet_len(8);
    assert_eq!(l.on_packet(&packet(6, 1, &vstor(7, 0))).len(), 1);
    assert_eq!(l.stats().refused_oversize, 0);
    // The ENUMERATE_BUS builder is a host-initiated in-band packet, as before, and fits the maximum.
    let e = enumerate_bus_packet();
    assert_eq!((e.packet_type, e.flags), (6, 0));
    assert!(e.payload.len() <= MAX_PACKET_LEN);
    let mut g = GuestLib::default();
    g.receive(&e);
    assert_eq!(g.callback, [(6, 0)]);
    assert!(g.faults.is_empty());
    // Every reply the Windows profile can build fits the model's limit.
    assert!(check_condition_reply(1, 5, 0x25, 0).payload.len() <= MAX_PACKET_LEN);
}

#[test]
fn duplicate_ids_garbage_flags_and_random_packets_keep_the_windows_rules() {
    // Duplicate transaction ids: each request is answered, each reply echoes the id; the host keeps no id table.
    let mut r = win();
    for _ in 0..3 {
        let a = r.on_packet(&packet(6, 0x77, &vstor_len(48, 7, 0)));
        assert_eq!((a[0].packet_type, a[0].transaction_id), (0xb, 0x77));
    }
    // Every flags value: a reply exactly when bit 0 is set.
    for flags in 0..=u16::MAX {
        let mut r = win();
        let out = r.on_packet(&packet_flags(6, 9, flags, &vstor_len(48, 8, 0)));
        assert_eq!(out.len(), usize::from(flags & 1 != 0), "flags {flags:#x}");
    }
    // Seeded fuzz: never a panic; every reply is a completion with the request's id, within the maximum; replies only
    // to requests with bit 0 and a non-zero id; the counters add up.
    let mut seed = 0x1357_9bdf_2468_ace0_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut r = win();
    let mut sent = 0u64;
    for _ in 0..6000 {
        let len = [0usize, 4, 40, 48, 48, 64, 64, 72][usize::try_from(next() % 8).unwrap()];
        let mut payload: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
        if len >= 4 {
            let ops = [7u32, 8, 9, 10, 3, 0xb, 0];
            let o = ops[usize::try_from(next() % 7).unwrap()];
            payload[0..4].copy_from_slice(&o.to_le_bytes());
        }
        let txid = [0u64, 1, u64::MAX, next()][usize::try_from(next() % 4).unwrap()];
        let flags = u16::try_from(next() & 0xffff).unwrap();
        let p = packet_flags(6, txid, flags, &payload);
        let out = r.on_packet(&p);
        sent += 1;
        assert!(out.len() <= 1);
        for reply in &out {
            assert!(flags & 1 != 0 && txid != 0);
            assert_eq!((reply.packet_type, reply.flags), (0xb, 0));
            assert_eq!(reply.transaction_id, txid);
            assert!(reply.payload.len() <= MAX_PACKET_LEN);
        }
    }
    let s = r.stats();
    assert_eq!(s.packets, sent);
    assert_eq!(s.replies() + s.dropped(), sent);
    assert!(s.dropped_no_completion > 50 && s.replies() > 50, "{s:?}");
}

// ---- A read-only disk (src/storvsc/disk.rs) ----

fn tiny_disk() -> disk::ReadOnlyDisk {
    let backend = hypervkit_virtio::ReadOnlyMemBackend::from_bytes(vec![0x5a; 4096]);
    disk::ReadOnlyDisk::new(Box::new(backend), [7; 16]).unwrap()
}

#[test]
fn a_disk_changes_nothing_under_the_linux_profile() {
    // The golden of the stage-2 absent target: INQUIRY `7F`/`1F`, completion srb_status 1, 36 bytes.
    let packet = Packet::from_bytes(0, observed_inquiry()).unwrap();
    let writes = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
    let sink = Arc::clone(&writes);
    let mut with = StorvscResponder::new()
        .with_read_only_disk(tiny_disk())
        .with_guest_write(Box::new(move |gpa: u64, data: &[u8]| {
            sink.lock().unwrap().push((gpa, data.to_vec()));
            true
        }));
    let replies = with.on_packet(&packet);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].packet_type, 0xb);
    assert_eq!(replies[0].payload, completion_bytes(1, 36));
    let w = writes.lock().unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!((w[0].1[0], w[0].1[4]), (0x7f, 0x1f));
    assert_eq!(with.disk_stats().unwrap().commands, 0);
}

#[test]
fn a_windows_responder_with_a_disk_answers_through_the_probe_memory() {
    use hypervkit_vmbus::{PageMemory, SparseMemory};
    let mut ram = SparseMemory::new();
    ram.map_page(0x48ee);
    let gpadls: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut r = win().with_read_only_disk(tiny_disk());
    // The observed INQUIRY with the request's own `data_transfer_length` (offset 24 of the vstor packet) filled in.
    let mut bytes = observed_inquiry();
    bytes[40 + 24..40 + 28].copy_from_slice(&0x24u32.to_le_bytes());
    let packet = Packet::from_bytes(0, bytes).unwrap();
    let replies = {
        let mut access = ProbeMemory::new(&mut ram, &gpadls);
        r.on_packet_with_memory(&packet, &mut access)
    };
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].packet_type, 0xb);
    assert_eq!(replies[0].payload, completion_bytes(1, 36));
    let data = ram.read(0x48e_e000 + 0xe00, 36).unwrap();
    assert_eq!((data[0], data[4]), (0x00, 0x1f));
    assert_eq!(&data[8..16], b"HVMKIT  ");
    let s = r.disk_stats().unwrap();
    assert_eq!(s.commands, 1);
    // Without a disk the same Windows responder keeps the absent-target answer.
    let mut plain = win();
    let replies = {
        let mut access = ProbeMemory::new(&mut ram, &gpadls);
        plain.on_packet_with_memory(&packet, &mut access)
    };
    assert!(
        replies.is_empty(),
        "no absent_target flag: dropped as before"
    );
}

// ---- An address the Windows driver never sends (section 7 of docs/netvsc-validator-ghidra-2026-12-20.md) ----

#[test]
fn an_address_the_windows_driver_never_sends_is_counted_and_still_answered() {
    let mut memory = Mem::default();
    let mut counted = 0u64;
    let mut r = StorvscResponder::new().with_guest_write(Box::new(|_: u64, _: &[u8]| true));
    // (path_id, target_id, lun, unexpected)
    for (addr, unexpected) in [
        ([0u8, 0, 0], false),
        ([7, 1, 0], false),
        ([0, 1, 0xfe], false),
        ([8, 0, 0], true),
        ([0, 2, 0], true),
        ([0, 0, 0xff], true),
        ([0xff, 0xff, 0xff], true),
    ] {
        let mut v = srb(&[0x12, 0, 0, 0, 0x24, 0], 1);
        v[17..20].copy_from_slice(&addr);
        let bytes = gpa_direct(0xc1, 0x24, 0xe00, &[0x48ee], &v);
        // The answer itself is unchanged by the address.
        let direct = answer_srb(&bytes, &mut memory).expect("answered");
        assert_eq!(direct.payload, completion_bytes(1, 36), "{addr:?}");
        let reply = r.on_packet(&Packet::from_bytes(0, bytes).unwrap());
        assert_eq!(reply.len(), 1, "{addr:?}");
        counted += u64::from(unexpected);
        assert_eq!(r.stats().unexpected_address, counted, "{addr:?}");
    }
    let s = r.stats();
    assert_eq!((s.answered_srb, s.dropped_srb), (7, 0));
    // Not part of the reply or drop totals.
    assert_eq!((s.replies(), s.dropped()), (7, 0));
    // The block exists only when non-zero and is delimited by its own lines.
    let block = s.unexpected_address_block().unwrap();
    assert!(
        block.starts_with("--- storvsc unexpected addresses ---\n"),
        "{block}"
    );
    assert!(
        block.ends_with("--- end storvsc unexpected addresses ---\n"),
        "{block}"
    );
    assert!(block.contains(": 4\n"), "{block}");
    assert_eq!(StorvscStats::default().unexpected_address_block(), None);
}
