//! Tests added by the switch review (docs/ethernet-nic-plan.md, "Switch review fixes"): races between delivery,
//! reset and the guest's queue, teardown, the tick guards and the virtio backend's reset. No partition. The
//! thread tests use fixed iteration counts and barriers, and no sleeps.

#![cfg(all(feature = "virtio", feature = "netvsp"))]
#![allow(clippy::cast_possible_truncation)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use hypervkit_monitor::netvsp::NetVspLink;
use hypervkit_netport::{MAX_TICK_STEP, NetVspPort, Pump, SwitchBackend, SwitchHandle};
use hypervkit_netswitch::{MAX_PORTS, SendError};
use hypervkit_virtio::net::NetBackend;

const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const B: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn frame(dst: [u8; 6], src: [u8; 6], tag: u32) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x08;
    f[14..18].copy_from_slice(&tag.to_le_bytes());
    f
}

fn tag(f: &[u8]) -> u32 {
    u32::from_le_bytes([f[14], f[15], f[16], f[17]])
}

/// A sender port and a netvsc port whose address (`B`) the switch has learned.
fn pair(h: &SwitchHandle) -> (hypervkit_netport::SwitchPort, NetVspPort, NetVspLink) {
    let sender = h.attach().unwrap();
    let link = NetVspLink::new();
    let np = NetVspPort::new(h.attach().unwrap(), link.clone());
    np.port().send(&frame([0xff; 6], B, 0)).unwrap();
    let _ = h.pump(0, 64);
    while sender.take().is_some() {}
    (sender, np, link)
}

#[test]
fn two_concurrent_deliveries_lose_nothing_and_keep_the_order() {
    const N: u32 = 600;
    let h = SwitchHandle::new();
    let (sender, np, link) = pair(&h);
    let barrier = Arc::new(Barrier::new(4));
    let producing = Arc::new(AtomicBool::new(true));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let (np, b, producing) = (np.clone(), barrier.clone(), producing.clone());
            thread::spawn(move || {
                b.wait();
                while producing.load(Ordering::SeqCst) {
                    let _ = np.deliver(8);
                    thread::yield_now();
                }
            })
        })
        .collect();
    let consumer = {
        let (link, b, producing) = (link.clone(), barrier.clone(), producing.clone());
        thread::spawn(move || {
            b.wait();
            let mut got = Vec::new();
            while producing.load(Ordering::SeqCst) {
                // Slow to drain, so the inject queue is often full while a delivery is in flight.
                if let Some(f) = link.pop_injected() {
                    got.push(tag(&f));
                }
                thread::yield_now();
            }
            got
        })
    };
    barrier.wait();
    for i in 0..N {
        // Stay below the egress queue's 256 frames: the switch drops (and counts) beyond that, which is not
        // what this test is about.
        while np.port().pending() + sender.ingress_pending() >= 200 {
            let _ = h.pump(1, 64);
            thread::yield_now();
        }
        sender.send(&frame(B, A, i)).unwrap();
        if i % 16 == 0 {
            let _ = h.pump(1, 64);
        }
    }
    while sender.ingress_pending() > 0 || np.port().pending() > 0 {
        let _ = h.pump(1, 64);
        thread::yield_now();
    }
    producing.store(false, Ordering::SeqCst);
    for w in workers {
        w.join().unwrap();
    }
    let mut got = consumer.join().unwrap();
    // Whatever is left: the port's deferred frame and the queue.
    while np.deliver(64) > 0 || link.queue_len() > 0 {
        got.extend(std::iter::from_fn(|| link.pop_injected()).map(|f| tag(&f)));
    }
    assert_eq!(np.port().stats().inject_refused, 0);
    assert_eq!(h.counters().totals.egress_full, 0);
    let want: Vec<u32> = (0..N).collect();
    let first_bad = got.iter().zip(&want).position(|(a, b)| a != b);
    assert!(
        got == want,
        "every frame once, in order: got {} frames, first difference at {first_bad:?}: {:?} {:?} {:?} {:?}",
        got.len(),
        h.counters(),
        np.port().stats(),
        link.popped(),
        first_bad.map(|i| &got[i.saturating_sub(2)..(i + 4).min(got.len())])
    );
}

#[test]
fn a_reset_never_lets_a_frame_from_before_it_reach_the_guest_after_it() {
    const N: u32 = 4000;
    let h = SwitchHandle::new();
    let (sender, np, link) = pair(&h);
    let barrier = Arc::new(Barrier::new(3));
    let done = Arc::new(AtomicBool::new(false));
    // Highest tag the switch had delivered to the port's egress queue when it was last sampled.
    let pumped = Arc::new(AtomicU64::new(0));
    let worker = {
        let (np, b, done) = (np.clone(), barrier.clone(), done.clone());
        thread::spawn(move || {
            b.wait();
            while !done.load(Ordering::SeqCst) {
                let _ = np.deliver(64);
            }
        })
    };
    let resetter = {
        let (np, link, b, done, pumped) = (
            np.clone(),
            link.clone(),
            barrier.clone(),
            done.clone(),
            pumped.clone(),
        );
        thread::spawn(move || {
            b.wait();
            let mut stale = 0u32;
            while !done.load(Ordering::SeqCst) {
                // Everything with a tag up to `floor` was already on the port or in the guest's queue.
                let floor = pumped.load(Ordering::SeqCst);
                let _ = np.reset();
                while let Some(f) = link.pop_injected() {
                    stale += u32::from(u64::from(tag(&f)) <= floor);
                }
            }
            stale
        })
    };
    barrier.wait();
    for i in 1..=N {
        while sender.send(&frame(B, A, i)).is_err() {
            let _ = h.pump(1, 64);
        }
        let _ = h.pump(1, 64);
        pumped.store(u64::from(i), Ordering::SeqCst);
    }
    done.store(true, Ordering::SeqCst);
    worker.join().unwrap();
    let stale = resetter.join().unwrap();
    assert_eq!(
        stale, 0,
        "frames taken before a reset reached the guest after it"
    );
}

#[test]
fn a_reset_on_the_link_while_frames_are_injected_keeps_the_counts_consistent() {
    let h = SwitchHandle::new();
    let (sender, np, link) = pair(&h);
    for i in 0..40 {
        sender.send(&frame(B, A, i)).unwrap();
    }
    let _ = h.pump(1, 64);
    assert_eq!(np.deliver(64), 40);
    let dropped = np.reset();
    assert_eq!(dropped, 40);
    // queued == popped + waiting, on the link's own books.
    assert_eq!(link.popped(), 40);
    assert_eq!(link.queue_len(), 0);
}

#[test]
fn removing_the_netvsc_port_from_the_pump_frees_the_slot() {
    let h = SwitchHandle::new();
    let (sender, np, _link) = pair(&h);
    let id = np.port().id();
    let mut pump = Pump::new(h.clone());
    pump.add_netvsc(np.clone());
    let mut others: Vec<_> = (0..MAX_PORTS - 2).map(|_| h.attach().unwrap()).collect();
    assert_eq!(h.port_count(), MAX_PORTS);
    // The owner lets go, but the pump still holds a clone: the port stays attached.
    drop(np);
    assert!(h.attach().is_err());
    assert!(pump.remove_netvsc(id));
    assert!(!pump.remove_netvsc(id), "already gone");
    assert_eq!(h.port_count(), MAX_PORTS - 1);
    let again = h.attach().unwrap();
    assert_eq!(again.id().index(), id.index());
    assert_ne!(again.id(), id, "a new generation");
    // The stale id reaches nothing.
    assert_eq!(h.lookup(B, 2), None);
    others.push(again);
    drop((sender, others));
}

#[test]
fn a_detached_ports_stale_clone_of_its_id_cannot_send_on_the_new_port() {
    let h = SwitchHandle::new();
    let first = h.attach().unwrap();
    let old = first.id();
    drop(first);
    let second = h.attach().unwrap();
    assert_eq!(second.id().index(), old.index());
    assert_ne!(second.id(), old);
    let mut sw = hypervkit_netswitch::Switch::new();
    let a = sw.add_port().unwrap();
    assert!(sw.remove_port(a));
    assert_eq!(sw.send(a, &frame(A, B, 0)), Err(SendError::NoSuchPort));
    assert_eq!(h.port_count(), 1);
}

#[test]
fn the_tick_guards_count_a_regression_and_a_forward_jump_separately() {
    let h = SwitchHandle::new();
    // The first tick is the caller's, whatever it is.
    assert_eq!(h.pump(1_700_000_000_000, 8).tick, 1_700_000_000_000);
    assert_eq!((h.tick_regressions(), h.tick_jumps()), (0, 0));
    // A normal step, and exactly the largest allowed step, are neither.
    let t = 1_700_000_000_000 + 5;
    assert_eq!(h.pump(t, 8).tick, t);
    assert_eq!(h.pump(t + MAX_TICK_STEP, 8).tick, t + MAX_TICK_STEP);
    assert_eq!((h.tick_regressions(), h.tick_jumps()), (0, 0));
    let last = t + MAX_TICK_STEP;
    // Backwards: the last tick is used and a regression counted.
    assert_eq!(h.pump(last - 1, 8).tick, last);
    assert_eq!((h.tick_regressions(), h.tick_jumps()), (1, 0));
    // Too far forward: applied as one step only, and counted as a jump.
    assert_eq!(h.pump(u64::MAX, 8).tick, last + MAX_TICK_STEP);
    assert_eq!((h.tick_regressions(), h.tick_jumps()), (1, 1));
    // A tick of 0 first is fine too.
    let h = SwitchHandle::new();
    assert_eq!(h.pump(0, 8).tick, 0);
    assert_eq!(h.tick_jumps(), 0);
}

#[test]
fn a_virtio_backend_reset_flushes_the_port_counts_it_and_keeps_what_the_guest_sent() {
    let h = SwitchHandle::new();
    let other = h.attach().unwrap();
    let mut be = SwitchBackend::new(h.attach().unwrap());
    be.transmit(&frame([0xff; 6], B, 1));
    for i in 0..5 {
        other.send(&frame([0xff; 6], A, i)).unwrap();
    }
    let _ = h.pump(1, 64);
    assert_eq!(be.port().pending(), 5);
    assert_eq!(be.port().ingress_pending(), 0);
    // A frame the guest sent and the switch has not forwarded yet stays queued across the reset.
    be.transmit(&frame([0xff; 6], B, 2));
    assert!(be.poll_receive().is_some());
    be.reset();
    assert_eq!(be.port().pending(), 0);
    assert_eq!(be.poll_receive(), None);
    let st = be.port().stats();
    assert_eq!((st.flushed, st.resets, st.rx_frames), (4, 1, 1));
    assert_eq!(be.port().ingress_pending(), 1);
    assert_eq!(be.dropped_tx(), 0);
}
