//! `Host::poll_probes` keeps a channel's rings from one poll to the next. These fail if a poll ever misses what the guest
//! wrote because of that: after idle polls, and after the guest changes what the channel's rings are made of.
#![allow(clippy::missing_panics_doc)]

mod common;

use common::{Guest, guest};
use hypervkit_vmbus::{ProbeResponder, Reply};
use hypervkit_vmbus_protocol::message::{self, Open, gpadl_messages};
use hypervkit_vmbus_protocol::ring::split_gpadl;
use hypervkit_vmbus_protocol::{Packet, Ring};

/// Answers every packet with one reply that carries the packet's transaction id.
struct Echo;

impl ProbeResponder for Echo {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        vec![Reply::inband(packet.transaction_id, vec![0xee; 8])]
    }
}

const GPADL: u32 = 0xe100;

fn echo_guest() -> Guest {
    let mut g = guest(8);
    assert!(g.host.set_probe_responder(g.id, Box::new(Echo)));
    // Idle polls first, so that whatever a poll keeps is in place before anything changes.
    for _ in 0..3 {
        assert_eq!(g.poll(), 0);
    }
    g
}

/// The guest writes `txid` to `send`; the next poll, and no later one, must read it and answer in `recv`.
fn served(g: &mut Guest, send: &Ring, recv: &Ring, txid: u64) {
    assert!(send.write_packet(&mut g.mem, 6, txid, 1, &[0x5a; 16]));
    assert_eq!(g.host.poll_probes(&mut g.mem), 1, "packet {txid} missed");
    let got = recv.read(&mut g.mem);
    assert_eq!(got.len(), 1, "no reply to {txid}");
    assert_eq!(got[0][8..16], txid.to_le_bytes());
}

/// Tears the ring GPADL down and builds it again under the same handle over `pfns`, the channel staying open.
fn rebuild_gpadl(g: &mut Guest, pfns: &[u64]) {
    for p in pfns {
        g.mem.map_page(*p);
    }
    g.host.handle(&message::gpadl_teardown(g.id.0, GPADL));
    for m in gpadl_messages(g.id.0, GPADL, pfns).unwrap() {
        g.host.handle(&m);
    }
}

#[test]
fn a_packet_written_after_idle_polls_is_served_by_the_next_poll() {
    let mut g = echo_guest();
    let (send, recv) = (g.send.clone(), g.recv.clone());
    for txid in 1..4 {
        served(&mut g, &send, &recv, txid);
        assert_eq!(g.poll(), 0);
    }
}

#[test]
fn a_gpadl_rebuilt_over_other_pages_under_an_open_channel_moves_the_rings() {
    // Every page of both rings, then only the last page of the send ring, then only of the receive ring.
    let all: Vec<u64> = (0x9000..0x9008).collect();
    let mut one_send: Vec<u64> = (0x8000..0x8008).collect();
    one_send[3] = 0x9100;
    let mut one_recv: Vec<u64> = (0x8000..0x8008).collect();
    one_recv[7] = 0x9101;
    for pfns in [all, one_send, one_recv] {
        let mut g = echo_guest();
        rebuild_gpadl(&mut g, &pfns);
        let (send, recv) = split_gpadl(&pfns, 4).unwrap();
        assert_eq!(g.host.rings(g.id.0), Some((send.clone(), recv.clone())));
        // Far enough to run through every data page of both rings.
        for txid in 1..=600 {
            served(&mut g, &send, &recv, txid);
        }
    }
}

#[test]
fn a_reopen_at_another_downstream_offset_moves_the_rings() {
    let mut g = echo_guest();
    g.host.handle(
        &Open {
            relid: g.id.0,
            open_id: 8,
            ring_gpadl: GPADL,
            target_vcpu: 0,
            downstream_offset: 6,
            user_data: Vec::new(),
        }
        .to_message(),
    );
    let pfns: Vec<u64> = (0x8000..0x8008).collect();
    let (send, recv) = split_gpadl(&pfns, 6).unwrap();
    // The guest starts the new rings empty.
    for ring in [&send, &recv] {
        use hypervkit_mem::GuestMemory;
        assert!(g.mem.write(ring.pages()[0] << 12, &[0; 8]));
    }
    for txid in 1..=600 {
        served(&mut g, &send, &recv, txid);
    }
}
