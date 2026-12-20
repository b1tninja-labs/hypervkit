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
    use hvworker_vmbus::{PageMemory, SparseMemory};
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
