//! Guest-memory access for probe responders (`ProbeMemory`): bounds, and the path through `Host::poll_probes`.
#![allow(clippy::missing_panics_doc, clippy::doc_markdown)]

mod common;

use common::guest;
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::probe::{
    MAX_PROBE_MEMORY_BYTES, MAX_PROBE_MEMORY_OPS, MAX_PROBE_POLL_MEMORY_BYTES,
    MAX_PROBE_POLL_MEMORY_OPS, MemoryError,
};
use hypervkit_vmbus::{GpadlLookup, PollBudget, ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::{Packet, SparseMemory};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

fn setup() -> (SparseMemory, BTreeMap<u32, Vec<u64>>) {
    let mut mem = SparseMemory::new();
    for pfn in [0x10, 0x11, 0x40] {
        mem.map_page(pfn);
    }
    let mut table = BTreeMap::new();
    table.insert(7, vec![0x10, 0x40, 0x11]);
    (mem, table)
}

#[test]
fn reads_and_writes_work_and_fail_without_panicking() {
    let (mut mem, table) = setup();
    let mut pm = ProbeMemory::new(&mut mem, &table);
    pm.write_gpa(0x10_ff0, &[1; 0x20]).unwrap();
    assert_eq!(pm.read_gpa(0x10_ff0, 0x20).unwrap(), vec![1; 0x20]);
    // Unbacked page.
    assert_eq!(pm.read_gpa(0x9000_0000, 4), Err(MemoryError::Unbacked));
    assert_eq!(pm.write_gpa(0x9000_0000, &[0]), Err(MemoryError::Unbacked));
    // Wrapping the address space.
    assert_eq!(pm.read_gpa(u64::MAX - 2, 8), Err(MemoryError::OutOfRange));
    assert_eq!(
        pm.write_gpa(u64::MAX, &[1, 2]),
        Err(MemoryError::OutOfRange)
    );
    // Oversize.
    assert_eq!(
        pm.read_gpa(0x10_000, MAX_PROBE_MEMORY_BYTES + 1),
        Err(MemoryError::TooLarge)
    );
    assert_eq!(
        pm.write_gpa(0x10_000, &vec![0; MAX_PROBE_MEMORY_BYTES + 1]),
        Err(MemoryError::TooLarge)
    );
    assert_eq!(pm.failed, 6);
}

#[test]
fn a_call_may_make_only_so_many_operations() {
    let (mut mem, table) = setup();
    let mut pm = ProbeMemory::new(&mut mem, &table);
    for _ in 0..MAX_PROBE_MEMORY_OPS {
        pm.read_gpa(0x10_000, 1).unwrap();
    }
    assert_eq!(pm.read_gpa(0x10_000, 1), Err(MemoryError::TooManyOps));
    assert_eq!(pm.write_gpa(0x10_000, &[0]), Err(MemoryError::TooManyOps));
}

#[test]
fn write_gpadl_follows_the_page_list_and_stops_at_its_end() {
    let (mut mem, table) = setup();
    {
        let mut pm = ProbeMemory::new(&mut mem, &table);
        assert_eq!(pm.gpadl_pfns(7), Some(&[0x10, 0x40, 0x11][..]));
        // Crosses from GPADL page 0 (pfn 0x10) into page 1 (pfn 0x40), which is not adjacent.
        pm.write_gpadl(7, 4094, &[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
        // To the very end of the third page is fine; one byte more is not.
        pm.write_gpadl(7, 3 * 4096 - 2, &[1, 2]).unwrap();
        assert_eq!(
            pm.write_gpadl(7, 3 * 4096 - 1, &[1, 2]),
            Err(MemoryError::OutOfRange)
        );
        assert_eq!(
            pm.write_gpadl(7, usize::MAX, &[1, 2]),
            Err(MemoryError::OutOfRange)
        );
        assert_eq!(pm.write_gpadl(8, 0, &[1]), Err(MemoryError::Unbacked));
    }
    assert_eq!(mem.read(0x10_ffe, 2).unwrap(), vec![0xaa, 0xbb]);
    assert_eq!(mem.read(0x40_000, 2).unwrap(), vec![0xcc, 0xdd]);
    assert_eq!(mem.read(0x11_ffe, 2).unwrap(), vec![1, 2]);
}

#[test]
fn a_pfn_that_cannot_be_an_address_is_out_of_range() {
    let (mut mem, _) = setup();
    let mut table = BTreeMap::new();
    table.insert(1u32, vec![u64::MAX]);
    let mut pm = ProbeMemory::new(&mut mem, &table);
    assert_eq!(pm.write_gpadl(1, 0, &[1]), Err(MemoryError::OutOfRange));
}

/// A responder that uses the memory: records what it read at the GPA in the packet and writes a marker.
struct Reader(Arc<Mutex<Vec<String>>>);

impl ProbeResponder for Reader {
    fn on_packet(&mut self, _packet: &Packet) -> Vec<Reply> {
        self.0.lock().unwrap().push("no memory".into());
        Vec::new()
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let got = memory.read_gpa(0x8000 << 12 | 0x20, 4);
        // 0xe100 is the channel's ring GPADL, 0xe200 another GPADL of the channel, 0xe300 one made for another channel.
        let pages = |h| memory.gpadl_pfns(h).map(<[u64]>::len);
        let (ring, own, other) = (pages(0xe100), pages(0xe200), pages(0xe300));
        self.0
            .lock()
            .unwrap()
            .push(format!("{got:?} ring={ring:?} own={own:?} other={other:?}"));
        vec![Reply::inband(packet.transaction_id, vec![0; 8])]
    }
}

#[test]
fn the_probe_gives_the_responder_memory_and_the_gpadl_table() {
    let mut g = guest(16);
    let seen = Arc::new(Mutex::new(Vec::new()));
    assert!(
        g.host
            .set_probe_responder(g.id, Box::new(Reader(Arc::clone(&seen))))
    );
    assert!(g.mem.write(0x8000 << 12 | 0x20, &[9, 8, 7, 6]));
    let own = g.id.0;
    make_gpadl(&mut g, own, 0xe200, 0x9000);
    make_gpadl(&mut g, 1, 0xe300, 0xa000);
    assert!(g.put(6, 5, 1, &[0; 8]));
    assert_eq!(g.poll(), 1);
    // Changed from `Some(16)` for the ring GPADL: the responder no longer sees the channel's ring (review finding
    // #2), nor a GPADL created for another channel; it sees its own channel's other GPADLs.
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["Ok([9, 8, 7, 6]) ring=None own=Some(4) other=None"]
    );
}

fn make_gpadl(g: &mut common::Guest, relid: u32, handle: u32, first_pfn: u64) {
    let pfns: Vec<u64> = (first_pfn..first_pfn + 4).collect();
    for p in &pfns {
        g.mem.map_page(*p);
    }
    for m in hypervkit_vmbus_protocol::message::gpadl_messages(relid, handle, &pfns).unwrap() {
        g.host.handle(&m);
    }
    assert!(
        g.host.gpadl_pfns(handle).is_some(),
        "the host itself has it"
    );
}

/// Records, for each handle asked, whether a write through the responder's memory access is accepted.
struct Writer(Vec<u32>, Arc<Mutex<Vec<Result<(), MemoryError>>>>);

impl ProbeResponder for Writer {
    fn on_packet(&mut self, _packet: &Packet) -> Vec<Reply> {
        Vec::new()
    }

    fn on_packet_with_memory(
        &mut self,
        _packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        for h in &self.0 {
            let r = memory.write_gpadl(*h, 0, &[0xee; 8]);
            self.1.lock().unwrap().push(r);
        }
        Vec::new()
    }
}

#[test]
fn a_responder_cannot_write_to_its_rings_or_to_another_channels_gpadl() {
    let mut g = guest(16);
    let own = g.id.0;
    make_gpadl(&mut g, own, 0xe200, 0x9000);
    make_gpadl(&mut g, 1, 0xe300, 0xa000);
    let results = Arc::new(Mutex::new(Vec::new()));
    g.host.set_probe_responder(
        g.id,
        Box::new(Writer(vec![0xe100, 0xe300, 0xe200], Arc::clone(&results))),
    );
    let ring_page = |g: &common::Guest| g.mem.read(0x8003 << 12, 8).unwrap();
    let ring_before = ring_page(&g);
    assert!(g.put(6, 5, 1, &[0; 8]));
    g.poll();
    assert_eq!(
        results.lock().unwrap().as_slice(),
        [
            Err(MemoryError::Unbacked),
            Err(MemoryError::Unbacked),
            Ok(())
        ]
    );
    // The ring GPADL's page 3 and the other channel's page were not written; the channel's own GPADL was.
    assert_eq!(ring_page(&g), ring_before);
    assert_eq!(g.mem.read(0xa000 << 12, 8).unwrap(), vec![0; 8]);
    assert_eq!(g.mem.read(0x9000 << 12, 8).unwrap(), vec![0xee; 8]);
}

#[test]
fn a_responder_that_ignores_memory_still_gets_on_packet() {
    struct Plain(Arc<Mutex<u32>>);
    impl ProbeResponder for Plain {
        fn on_packet(&mut self, _p: &Packet) -> Vec<Reply> {
            *self.0.lock().unwrap() += 1;
            Vec::new()
        }
    }
    let mut g = guest(16);
    let n = Arc::new(Mutex::new(0));
    g.host
        .set_probe_responder(g.id, Box::new(Plain(Arc::clone(&n))));
    assert!(g.put(6, 5, 1, &[0; 8]));
    g.poll();
    assert_eq!(*n.lock().unwrap(), 1);
}

#[test]
fn a_type_7_reply_is_written_with_its_data_offset_after_the_ranges() {
    struct Seven;
    impl ProbeResponder for Seven {
        fn on_packet(&mut self, p: &Packet) -> Vec<Reply> {
            let mut payload = vec![0u8; 8 + 8 + 16];
            payload[4] = 1; // one range
            payload[16] = 0x6b;
            vec![Reply {
                packet_type: 7,
                flags: 1,
                transaction_id: p.transaction_id,
                payload,
            }]
        }
    }
    let mut g = guest(16);
    g.host.set_probe_responder(g.id, Box::new(Seven));
    assert!(g.put(6, 5, 1, &[0; 8]));
    g.poll();
    let mut mem = g.mem.clone();
    let got = g.recv.read(&mut mem);
    assert_eq!(got.len(), 1);
    assert_eq!(
        &got[0][..4],
        &[7, 0, 4, 0],
        "type 7, data offset 4 (32 bytes)"
    );
    assert_eq!(got[0][32], 0x6b);
}

#[test]
fn gpadl_lookup_is_object_safe() {
    let table: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let dynamic: &dyn GpadlLookup = &table;
    assert!(dynamic.pfns(1).is_none());
}

#[test]
fn the_poll_budget_is_charged_across_calls_and_refuses_when_spent() {
    let (mut mem, table) = setup();
    let mut budget = PollBudget::new();
    // Sixteen calls of 64 operations spend the 1024 operations of the poll.
    for _ in 0..MAX_PROBE_POLL_MEMORY_OPS / MAX_PROBE_MEMORY_OPS {
        let mut pm = ProbeMemory::with_budget(&mut mem, &table, &mut budget);
        for _ in 0..MAX_PROBE_MEMORY_OPS {
            pm.read_gpa(0x10_000, 1).unwrap();
        }
    }
    assert_eq!(budget.ops_used(), MAX_PROBE_POLL_MEMORY_OPS);
    assert!(!budget.has_room_for_a_call());
    let mut pm = ProbeMemory::with_budget(&mut mem, &table, &mut budget);
    assert_eq!(pm.read_gpa(0x10_000, 1), Err(MemoryError::PollBudget));
    assert_eq!(pm.write_gpa(0x10_000, &[1]), Err(MemoryError::PollBudget));
    assert_eq!(pm.failures.poll_budget, 2);
    assert_eq!(pm.failed, 2);
    // Without a budget the same call is fine: the per-poll cap is the budget's, not the call's.
    let mut alone = ProbeMemory::new(&mut mem, &table);
    assert!(alone.read_gpa(0x10_000, 1).is_ok());
}

#[test]
fn the_poll_budget_caps_bytes_too() {
    let (mut mem, table) = setup();
    let mut budget = PollBudget::new();
    let steps = MAX_PROBE_POLL_MEMORY_BYTES / MAX_PROBE_MEMORY_BYTES;
    for i in 0..steps {
        // One call of one operation each, so the per-call cap is not what stops it.
        let mut pm = ProbeMemory::with_budget(&mut mem, &table, &mut budget);
        let r = pm.read_gpa(0x10_000, MAX_PROBE_MEMORY_BYTES);
        // The page is a single 4 KiB page, so the read itself is refused as unbacked; the bytes are charged anyway.
        assert_eq!(r, Err(MemoryError::Unbacked), "step {i}");
    }
    assert_eq!(budget.bytes_used(), MAX_PROBE_POLL_MEMORY_BYTES);
    let mut pm = ProbeMemory::with_budget(&mut mem, &table, &mut budget);
    assert_eq!(pm.read_gpa(0x10_000, 1), Err(MemoryError::PollBudget));
}

#[test]
fn early_refusals_of_write_gpadl_cost_an_operation_and_are_counted() {
    let (mut mem, table) = setup();
    let mut pm = ProbeMemory::new(&mut mem, &table);
    // An unknown handle, 64 times: each is an operation, so the 65th is refused for the call's cap.
    for _ in 0..MAX_PROBE_MEMORY_OPS {
        assert_eq!(pm.write_gpadl(99, 0, &[1]), Err(MemoryError::Unbacked));
    }
    assert_eq!(pm.write_gpadl(99, 0, &[1]), Err(MemoryError::TooManyOps));
    assert_eq!(pm.write_gpadl(7, 0, &[1]), Err(MemoryError::TooManyOps));
    assert_eq!(pm.failed, MAX_PROBE_MEMORY_OPS + 2);
    assert_eq!(pm.failures.unbacked, MAX_PROBE_MEMORY_OPS as u64);
    assert_eq!(pm.failures.too_many_ops, 2);
    assert_eq!(pm.failures.total(), (MAX_PROBE_MEMORY_OPS + 2) as u64);
    // An out-of-range write is counted by its reason.
    let mut pm = ProbeMemory::new(&mut mem, &table);
    assert_eq!(
        pm.write_gpadl(7, 3 * 4096, &[1]),
        Err(MemoryError::OutOfRange)
    );
    assert_eq!(pm.failures.out_of_range, 1);
}

#[test]
fn write_gpadl_is_not_atomic_when_a_later_page_is_unbacked() {
    // Page 0 of the GPADL is backed, page 1 (pfn 0x41) is not: the first piece stays written.
    let (mut mem, _) = setup();
    let mut table = BTreeMap::new();
    table.insert(3u32, vec![0x10, 0x41]);
    {
        let mut pm = ProbeMemory::new(&mut mem, &table);
        assert_eq!(
            pm.write_gpadl(3, 4094, &[0xaa, 0xbb, 0xcc, 0xdd]),
            Err(MemoryError::Unbacked)
        );
    }
    assert_eq!(mem.read(0x10_ffe, 2).unwrap(), vec![0xaa, 0xbb]);
}

#[test]
fn a_frame_that_is_not_an_address_writes_nothing_even_on_a_later_page() {
    let (mut mem, _) = setup();
    let mut table = BTreeMap::new();
    table.insert(3u32, vec![0x10, u64::MAX]);
    {
        let mut pm = ProbeMemory::new(&mut mem, &table);
        assert_eq!(
            pm.write_gpadl(3, 4094, &[0xaa, 0xbb, 0xcc, 0xdd]),
            Err(MemoryError::OutOfRange)
        );
    }
    assert_eq!(
        mem.read(0x10_ffe, 2).unwrap(),
        vec![0, 0],
        "nothing written"
    );
}
