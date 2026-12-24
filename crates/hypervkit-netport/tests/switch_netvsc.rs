//! virtio-net and netvsc ports on one switch, in memory. The netvsc guest side is stood in for at the two seams
//! the responder exposes: the guest's frames reach `FrameSink::on_frame` (what the responder calls for each
//! frame it read from a send section) and frames for the guest are read back from the `NetVspLink` inject queue
//! (what the responder wraps in a RNDIS packet and publishes). Both seams are tested against the responder
//! itself in `hypervkit-monitor`; this file tests the wiring.

#![cfg(all(feature = "virtio", feature = "netvsp"))] // the far end of each exchange is a virtio guest
#![allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]

mod common;

use common::{BCAST, Guest, eth};
use hypervkit_monitor::netvsp::{
    FrameSink, MAX_INJECT_FRAME, MAX_INJECT_QUEUE, NetVspLink, NetVspResponder,
};
use hypervkit_netport::{NetVspPort, Pump, SwitchHandle};

const MAC_V: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const MAC_N: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const MAC_M: [u8; 6] = [0x02, 0, 0, 0, 0, 0x03];

/// A netvsc "guest": its link, the sink the responder would call, and the attachment.
struct Nv {
    link: NetVspLink,
    sink: hypervkit_netport::SwitchSink,
    att: NetVspPort,
}

impl Nv {
    fn new(h: &SwitchHandle) -> Self {
        let link = NetVspLink::new();
        let att = NetVspPort::new(h.attach().unwrap(), link.clone());
        // The sink type plugs into the real responder.
        let _responder = NetVspResponder::with_link(link.clone()).with_sink(Box::new(att.sink()));
        Self {
            link,
            sink: att.sink(),
            att,
        }
    }

    fn guest_sends(&mut self, frame: &[u8]) {
        self.sink.on_frame(frame);
    }

    fn guest_receives(&self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.link.pop_injected()).collect()
    }
}

fn pump_of(h: &SwitchHandle, nv: &[&Nv]) -> Pump {
    let mut p = Pump::new(h.clone());
    for n in nv {
        p.add_netvsc(n.att.clone());
    }
    p
}

#[test]
fn virtio_to_netvsc_and_back_through_the_switch() {
    let h = SwitchHandle::new();
    let mut v = Guest::new(&h, MAC_V);
    let mut n = Nv::new(&h);
    let pump = pump_of(&h, &[&n]);

    // virtio broadcasts, the netvsc guest gets it in its inject queue; the sender gets nothing back.
    let who = eth(BCAST, MAC_V, b"who has N");
    v.send(&who);
    let o = pump.pump(1, 64);
    assert_eq!((o.switch.deliveries, o.injected), (1, 1));
    assert_eq!(n.guest_receives(), [who]);
    assert_eq!(v.recv(), None);

    // netvsc replies unicast; virtio receives it, and only it.
    let is_at = eth(MAC_V, MAC_N, b"N is here");
    n.guest_sends(&is_at);
    let o = pump.pump(2, 64);
    assert_eq!((o.switch.deliveries, o.injected), (1, 0));
    assert_eq!(v.recv(), Some(is_at));
    assert!(
        n.guest_receives().is_empty(),
        "no echo to the netvsc sender"
    );
    assert_eq!(h.lookup(MAC_N, 2), Some(n.att.port().id()));
    assert_eq!(h.lookup(MAC_V, 2), Some(v.port.id()));

    // Learned unicast, virtio to netvsc: not flooded to a third port.
    let mut m = Guest::new(&h, MAC_M);
    let data = eth(MAC_N, MAC_V, b"data");
    v.send(&data);
    let _ = pump.pump(3, 64);
    assert_eq!(n.guest_receives(), [data]);
    assert_eq!(m.recv(), None);
    assert_eq!(n.att.port().stats().tx_frames, 1);
    assert_eq!(n.att.port().stats().rx_frames, 2);
}

#[test]
fn a_full_inject_queue_leaves_frames_on_the_port_in_order_and_counts_the_deferral() {
    let h = SwitchHandle::new();
    let mut src = Nv::new(&h);
    let dst = Nv::new(&h);
    let pump = pump_of(&h, &[&dst]);
    let total = MAX_INJECT_QUEUE + 36;
    for k in 0..total {
        src.guest_sends(&eth(BCAST, MAC_V, &(k as u32).to_le_bytes()));
    }
    for t in 0..4 {
        let _ = pump.pump(t, 64);
    }
    assert_eq!(
        dst.link.queue_len(),
        MAX_INJECT_QUEUE,
        "the 65th is not injected"
    );
    assert_eq!(dst.att.port().pending(), total - MAX_INJECT_QUEUE);
    assert!(dst.att.port().stats().rx_deferred > 0);
    assert_eq!(
        dst.att.port().stats().inject_refused,
        0,
        "nothing was dropped"
    );

    // The guest takes 10 (publishes them); the next pump moves 10 more, in order.
    let mut got: Vec<Vec<u8>> = (0..10).filter_map(|_| dst.link.pop_injected()).collect();
    let _ = pump.pump(10, 64);
    assert_eq!(dst.link.queue_len(), MAX_INJECT_QUEUE);
    got.extend(dst.guest_receives());
    let _ = pump.pump(11, 64);
    got.extend(dst.guest_receives());
    let _ = pump.pump(12, 64);
    got.extend(dst.guest_receives());
    let want: Vec<Vec<u8>> = (0..total)
        .map(|k| eth(BCAST, MAC_V, &(k as u32).to_le_bytes()))
        .collect();
    assert_eq!(got, want, "every frame, once, in order");
    assert_eq!(dst.att.port().pending(), 0);
}

#[test]
fn a_frame_too_big_for_a_netvsc_receive_section_is_refused_and_counted_and_the_next_one_arrives() {
    let h = SwitchHandle::new();
    let mut v = Guest::new(&h, MAC_V);
    let n = Nv::new(&h);
    let pump = pump_of(&h, &[&n]);
    let big = eth(BCAST, MAC_V, &vec![9u8; MAX_INJECT_FRAME - 14 + 1]);
    assert_eq!(big.len(), MAX_INJECT_FRAME + 1);
    let fits = eth(BCAST, MAC_V, &vec![8u8; MAX_INJECT_FRAME - 14]);
    v.send(&big);
    v.send(&fits);
    let o = pump.pump(1, 64);
    assert_eq!(o.switch.deliveries, 2);
    assert_eq!(o.injected, 1);
    assert_eq!(n.att.port().stats().inject_refused, 1);
    assert_eq!(n.guest_receives(), [fits]);
}

#[test]
fn a_session_reset_drops_what_waited_for_the_netvsc_guest_on_the_port_and_in_the_queue() {
    let h = SwitchHandle::new();
    let mut v = Guest::new(&h, MAC_V);
    let n = Nv::new(&h);
    let pump = pump_of(&h, &[&n]);
    for k in 0..3u8 {
        v.send(&eth(BCAST, MAC_V, &[k]));
    }
    let _ = pump.pump(1, 2);
    assert_eq!(n.link.queue_len(), 2, "two injected after the first pump");
    let _ = h.pump(2, 64);
    assert_eq!(n.att.port().pending(), 1);
    assert_eq!(n.att.reset(), 3);
    assert_eq!((n.link.queue_len(), n.att.port().pending()), (0, 0));
    assert_eq!(n.att.port().stats().resets, 1);
    assert_eq!(pump.pump(3, 64).injected, 0);
}

#[test]
fn dropping_every_handle_of_a_netvsc_port_detaches_it() {
    let h = SwitchHandle::new();
    let n = Nv::new(&h);
    assert_eq!(h.port_count(), 1);
    drop(n);
    assert_eq!(h.port_count(), 0);
}

#[test]
fn two_netvsc_ports_talk_and_a_flood_from_one_cannot_starve_the_other() {
    let h = SwitchHandle::new();
    let mut a = Nv::new(&h);
    let mut b = Nv::new(&h);
    let pump = pump_of(&h, &[&a, &b]);
    for k in 0..400u32 {
        a.guest_sends(&eth(BCAST, MAC_V, &k.to_le_bytes()));
    }
    assert_eq!(a.att.port().switch_counters().queue_full, 400 - 256);
    assert_eq!(a.att.port().stats().tx_refused, 400 - 256);
    b.guest_sends(&eth(MAC_V, MAC_N, b"from b"));
    let _ = pump.pump(1, 2);
    assert_eq!(
        b.att.port().ingress_pending(),
        0,
        "B served within two frames"
    );
    let got = a.guest_receives();
    assert_eq!(got, [eth(MAC_V, MAC_N, b"from b")]);
}
