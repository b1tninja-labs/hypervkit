//! Second review pass over `hypervkit-netport`: the host-only pin capability, the source of a taken frame, and a pin made
//! while another thread pumps and sends.
#![allow(clippy::cast_possible_truncation)]

use std::sync::atomic::{AtomicBool, Ordering};

use hypervkit_netport::{HostPort, SwitchHandle};
use hypervkit_netswitch::PinError;

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

fn frame(dst: [u8; 6], src: [u8; 6], tag: u8) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x08;
    f[14] = tag;
    f
}

#[test]
fn only_a_host_port_can_pin_and_it_pins_through_the_switch() {
    let h = SwitchHandle::new();
    let host: HostPort = h.attach_host().unwrap();
    host.pin_mac(mac(1)).unwrap();
    assert_eq!(h.lookup(mac(1), 0), Some(host.port().id()));
    // Another host port cannot take it, and the refusal is the switch's.
    let other = h.attach_host().unwrap();
    assert_eq!(other.pin_mac(mac(1)), Err(PinError::PinnedElsewhere));
    // A guest port sending the pinned source is refused.
    let guest = h.attach().unwrap();
    assert!(guest.send(&frame([0xff; 6], mac(1), 0)).is_err());
    assert_eq!(h.counters().totals.dropped_pinned_source, 1);
}

#[test]
fn a_taken_frame_names_its_switch_port() {
    let h = SwitchHandle::new();
    let a = h.attach().unwrap();
    let b = h.attach().unwrap();
    a.send(&frame([0xff; 6], mac(2), 5)).unwrap();
    let _ = h.pump(0, 64);
    let (f, from) = b.take_with_source().unwrap();
    assert_eq!((f[14], from), (5, a.id()));
    assert_eq!(b.stats().rx_frames, 1, "counted like take");
}

/// One thread sends from a spoofing port and pumps while another pins the spoofed address on a host port. Whatever the
/// interleaving, the sending port's ledger closes and, once the pin exists, nothing from the spoofer is accepted.
#[test]
fn pinning_while_another_thread_pumps_and_sends_keeps_the_ledger() {
    for _ in 0..20 {
        let h = SwitchHandle::new();
        let owner = h.attach_host().unwrap();
        let atk = h.attach().unwrap();
        let vic = h.attach().unwrap();
        // The victim's address is learned: every spoofed frame is plain unicast to it.
        vic.send(&frame([0xff; 6], mac(9), 0)).unwrap();
        let _ = h.pump(0, 64);
        while atk.take().is_some() {}
        while owner.port().take().is_some() {}
        let pinned = AtomicBool::new(false);
        let (accepted, refused) = std::thread::scope(|sc| {
            let sender = sc.spawn(|| {
                let (mut ok, mut no) = (0u64, 0u64);
                for i in 0..1500u32 {
                    let after_pin = pinned.load(Ordering::SeqCst);
                    match atk.send(&frame(mac(9), mac(5), i as u8)) {
                        Ok(()) => {
                            // A frame sent after the pin returned must have been refused.
                            assert!(!after_pin, "accepted after the pin");
                            ok += 1;
                        }
                        Err(_) => no += 1,
                    }
                    let _ = h.pump(1, 64);
                    while vic.take().is_some() {}
                }
                (ok, no)
            });
            let pin_thread = sc.spawn(|| {
                for _ in 0..50 {
                    std::thread::yield_now();
                }
                owner.pin_mac(mac(5)).unwrap();
                pinned.store(true, Ordering::SeqCst);
            });
            pin_thread.join().unwrap();
            sender.join().unwrap()
        });
        // Drain what is left.
        while h.pump(2, 64).deliveries > 0 {}
        while vic.take().is_some() {}
        let a = atk.switch_counters();
        let v = vic.switch_counters();
        assert_eq!(accepted + refused, 1500);
        assert_eq!(a.rx, accepted);
        assert_eq!(a.dropped_pinned_source, refused, "refusals at ingress");
        assert_eq!(atk.ingress_pending(), 0);
        // Everything accepted was delivered to the victim, dropped late, filtered or refused by a full egress.
        assert_eq!(
            a.rx,
            v.tx + v.egress_full + a.filtered + a.dropped_pinned_late,
            "{a:?} {v:?}"
        );
        assert_eq!(
            h.lookup(mac(5), 3),
            Some(owner.port().id()),
            "the pin holds"
        );
    }
}
