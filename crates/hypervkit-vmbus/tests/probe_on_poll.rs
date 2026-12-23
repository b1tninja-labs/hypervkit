//! `ProbeResponder::on_poll` (packets the responder originates) and `ProbeMemory::read_gpadl`.
#![allow(clippy::missing_panics_doc, clippy::doc_markdown)]

mod common;

use common::guest;
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::probe::{MAX_PROBE_MEMORY_BYTES, MAX_REPLIES_PER_PACKET, MemoryError};
use hypervkit_vmbus::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::{Packet, SparseMemory};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Originates `queue` (one batch per poll), and records whether a packet was seen.
struct Originator {
    queue: Arc<Mutex<Vec<Vec<Reply>>>>,
    polls: Arc<Mutex<u32>>,
    packets: Arc<Mutex<u32>>,
}

impl ProbeResponder for Originator {
    fn on_packet(&mut self, _packet: &Packet) -> Vec<Reply> {
        *self.packets.lock().unwrap() += 1;
        Vec::new()
    }

    fn on_poll(&mut self, _memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        *self.polls.lock().unwrap() += 1;
        let mut q = self.queue.lock().unwrap();
        if q.is_empty() {
            Vec::new()
        } else {
            q.remove(0)
        }
    }
}

struct Plain;

impl ProbeResponder for Plain {
    fn on_packet(&mut self, _packet: &Packet) -> Vec<Reply> {
        Vec::new()
    }
}

#[test]
fn the_default_on_poll_originates_nothing() {
    let mut g = guest(16);
    assert!(g.host.set_probe_responder(g.id, Box::new(Plain)));
    for _ in 0..3 {
        assert_eq!(g.poll(), 0);
    }
    let stats = g.host.probe_stats(g.id).unwrap();
    assert_eq!((stats.replies_sent, stats.replies_dropped), (0, 0));
    assert_eq!(g.recv.read(&mut g.mem).len(), 0);
}

#[test]
fn a_reply_originated_by_on_poll_reaches_the_guest_without_any_guest_packet() {
    let mut g = guest(16);
    let queue = Arc::new(Mutex::new(vec![vec![Reply::inband(
        0x55,
        vec![1, 2, 3, 4, 5, 6, 7, 8],
    )]]));
    let (polls, packets) = (Arc::new(Mutex::new(0)), Arc::new(Mutex::new(0)));
    assert!(g.host.set_probe_responder(
        g.id,
        Box::new(Originator {
            queue: Arc::clone(&queue),
            polls: Arc::clone(&polls),
            packets: Arc::clone(&packets),
        })
    ));
    assert_eq!(g.poll(), 0, "the guest wrote nothing");
    let got = g.recv.read(&mut g.mem);
    assert_eq!(got.len(), 1);
    assert_eq!(&got[0][8..16], &0x55u64.to_le_bytes());
    assert_eq!(&got[0][16..24], &[1, 2, 3, 4, 5, 6, 7, 8]);
    let stats = g.host.probe_stats(g.id).unwrap();
    assert_eq!((stats.replies_sent, stats.packets_seen), (1, 0));
    // The next poll has nothing to originate; the hook was asked each time.
    assert_eq!(g.poll(), 0);
    assert_eq!(g.recv.read(&mut g.mem).len(), 0);
    assert_eq!((*polls.lock().unwrap(), *packets.lock().unwrap()), (2, 0));
    // The record of the reply is in the probe log like any other.
    assert!(g.host.drain_probe(g.id).iter().any(|r| matches!(
        &r.event,
        hypervkit_vmbus::probe::ProbeEvent::Reply { written: true, .. }
    )));
}

#[test]
fn more_than_the_per_poll_reply_cap_is_truncated_and_counted() {
    let mut g = guest(64);
    let batch: Vec<Reply> = (0..MAX_REPLIES_PER_PACKET + 4)
        .map(|i| Reply::inband(i as u64, vec![0; 8]))
        .collect();
    let queue = Arc::new(Mutex::new(vec![batch]));
    assert!(g.host.set_probe_responder(
        g.id,
        Box::new(Originator {
            queue,
            polls: Arc::default(),
            packets: Arc::default(),
        })
    ));
    g.poll();
    let stats = g.host.probe_stats(g.id).unwrap();
    assert_eq!(stats.replies_sent, MAX_REPLIES_PER_PACKET as u64);
    assert_eq!(stats.replies_dropped, 4);
}

#[test]
fn on_poll_is_not_asked_while_a_reply_waits_for_ring_room() {
    // A tiny ring: two pages each way. Fill the guest's receive ring with big originated replies.
    let mut g = guest(4);
    let big = || Reply::inband(1, vec![0; 3000]);
    let queue = Arc::new(Mutex::new(vec![
        vec![big(), big()],
        vec![Reply::inband(9, vec![0; 8])],
    ]));
    let polls = Arc::new(Mutex::new(0));
    assert!(g.host.set_probe_responder(
        g.id,
        Box::new(Originator {
            queue,
            polls: Arc::clone(&polls),
            packets: Arc::default(),
        })
    ));
    g.poll();
    let first = g.host.probe_stats(g.id).unwrap();
    assert!(first.replies_deferred > 0, "{first:?}");
    // While one waits and the guest has not read, polls flush nothing and do not ask for more.
    let asked = *polls.lock().unwrap();
    g.poll();
    g.poll();
    assert_eq!(*polls.lock().unwrap(), asked, "asked while a reply waited");
    // The guest reads; the waiting reply is written; only then is the hook asked again.
    let drained = g.recv.read(&mut g.mem).len();
    assert!(drained >= 1);
    g.poll();
    g.recv.read(&mut g.mem);
    g.poll();
    assert!(*polls.lock().unwrap() > asked);
}

fn table() -> (SparseMemory, BTreeMap<u32, Vec<u64>>) {
    let mut mem = SparseMemory::new();
    for pfn in [0x10, 0x11, 0x40] {
        mem.map_page(pfn);
    }
    let mut table = BTreeMap::new();
    table.insert(7, vec![0x10, 0x40, 0x11]);
    (mem, table)
}

#[test]
fn read_gpadl_follows_the_page_list_and_refuses_what_leaves_it() {
    let (mut mem, table) = table();
    assert!(mem.write(0x10_ffe, &[0xaa, 0xbb]));
    assert!(mem.write(0x40_000, &[0xcc, 0xdd]));
    assert!(mem.write(0x11_ffe, &[1, 2]));
    let mut pm = ProbeMemory::new(&mut mem, &table);
    // Crosses page 0 (pfn 0x10) into page 1 (pfn 0x40), which is not adjacent.
    assert_eq!(
        pm.read_gpadl(7, 4094, 4).unwrap(),
        vec![0xaa, 0xbb, 0xcc, 0xdd]
    );
    assert_eq!(pm.read_gpadl(7, 3 * 4096 - 2, 2).unwrap(), vec![1, 2]);
    assert_eq!(pm.read_gpadl(7, 5, 0).unwrap(), Vec::<u8>::new());
    let before = pm.failed;
    assert_eq!(
        pm.read_gpadl(7, 3 * 4096 - 1, 2),
        Err(MemoryError::OutOfRange)
    );
    assert_eq!(
        pm.read_gpadl(7, usize::MAX, 2),
        Err(MemoryError::OutOfRange)
    );
    assert_eq!(
        pm.read_gpadl(7, 1, usize::MAX),
        Err(MemoryError::TooLarge),
        "a length over the cap is refused before the range"
    );
    assert_eq!(
        pm.read_gpadl(7, 0, MAX_PROBE_MEMORY_BYTES + 1),
        Err(MemoryError::TooLarge)
    );
    assert_eq!(pm.read_gpadl(8, 0, 1), Err(MemoryError::Unbacked));
    assert_eq!(pm.failed, before + 5);
}

#[test]
fn read_gpadl_refuses_a_pfn_that_is_not_an_address_and_an_unbacked_page() {
    let (mut mem, _) = table();
    let mut table = BTreeMap::new();
    table.insert(1u32, vec![u64::MAX]);
    table.insert(2u32, vec![0x7fff_ffff]);
    let mut pm = ProbeMemory::new(&mut mem, &table);
    assert_eq!(pm.read_gpadl(1, 0, 1), Err(MemoryError::OutOfRange));
    assert_eq!(pm.read_gpadl(2, 0, 1), Err(MemoryError::Unbacked));
}

#[test]
fn read_gpadl_counts_one_operation_per_page() {
    let (mut mem, table) = table();
    let mut pm = ProbeMemory::new(&mut mem, &table);
    pm.read_gpadl(7, 0, 3 * 4096).unwrap();
    for _ in 0..hypervkit_vmbus::probe::MAX_PROBE_MEMORY_OPS - 3 {
        pm.read_gpadl(7, 0, 1).unwrap();
    }
    assert_eq!(pm.read_gpadl(7, 0, 1), Err(MemoryError::TooManyOps));
}
