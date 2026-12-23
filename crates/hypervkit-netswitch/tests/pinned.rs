//! Pinned (static) MAC entries: never moved, aged or evicted by learning; spoofed sources from other ports drop.

use hypervkit_netswitch::{DropReason, PORT_PIN_MAX, PinError, SendError, Switch, SwitchError};

const P: [u8; 6] = [2, 0, 0, 0, 0, 0x50];
const A: [u8; 6] = [2, 0, 0, 0, 0, 0x0a];

fn frame(dst: [u8; 6], src: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12] = 0x88;
    f[13] = 0xb5;
    f
}

fn three() -> Result<(Switch, [hypervkit_netswitch::PortId; 3]), SwitchError> {
    let mut s = Switch::new();
    let p = [s.add_port()?, s.add_port()?, s.add_port()?];
    Ok((s, p))
}

#[test]
fn a_pin_is_not_moved_by_a_flood_from_another_port_even_after_the_hold() {
    let (mut s, [pp, atk, vic]) = three().unwrap();
    s.pin_mac(pp, P).unwrap();
    for t in (100..400).step_by(5) {
        let _ = s.send(atk, &frame([0xff; 6], P));
        let _ = s.poll(t, 64);
    }
    assert_eq!(s.lookup(P, 400), Some(pp));
    assert_eq!(s.counters().moved, 0);
    // Unicast to the pinned address goes to its port only.
    s.send(vic, &frame(P, A)).unwrap();
    let d = s.poll(401, 64);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].to, pp);
    assert_eq!(s.pending(atk), 0);
}

#[test]
fn a_spoofed_source_is_dropped_and_counted_on_the_sending_port() {
    let (mut s, [pp, atk, _]) = three().unwrap();
    s.pin_mac(pp, P).unwrap();
    assert_eq!(
        s.send(atk, &frame([0xff; 6], P)),
        Err(SendError::Dropped(DropReason::PinnedSource))
    );
    let c = s.port_counters(atk).unwrap();
    assert_eq!((c.dropped_pinned_source, c.rx), (1, 0));
    assert_eq!(c.dropped_total(), 1);
    // The owner's own frames pass, and learn nothing new.
    s.send(pp, &frame([0xff; 6], P)).unwrap();
    assert_eq!(s.poll(1, 64).len(), 2);
    assert_eq!(s.table_len(), 0, "a pin takes no row of the learned table");
}

#[test]
fn a_frame_queued_before_the_pin_is_dropped_at_forwarding_and_counted() {
    let (mut s, [pp, atk, _]) = three().unwrap();
    s.send(atk, &frame([0xff; 6], P)).unwrap();
    s.pin_mac(pp, P).unwrap();
    assert_eq!(s.poll(1, 64).len(), 0);
    assert_eq!(s.counters().pinned_late_dropped, 1);
    assert_eq!(s.lookup(P, 1), Some(pp));
}

#[test]
fn a_pin_replaces_a_learned_entry_and_never_ages() {
    let (mut s, [pp, atk, _]) = three().unwrap();
    s.send(atk, &frame([0xff; 6], P)).unwrap();
    let _ = s.poll(0, 64);
    assert_eq!(s.lookup(P, 0), Some(atk));
    s.pin_mac(pp, P).unwrap();
    assert_eq!(s.lookup(P, 0), Some(pp));
    assert_eq!(s.table_len(), 0);
    assert_eq!(
        s.lookup(P, u64::MAX),
        Some(pp),
        "far past the age, still there"
    );
}

#[test]
fn pins_are_limited_per_port_and_refusals_are_counted() {
    let (mut s, [pp, other, _]) = three().unwrap();
    for i in 0..PORT_PIN_MAX {
        s.pin_mac(pp, [2, 0, 0, 0, 1, u8::try_from(i).unwrap()])
            .unwrap();
    }
    assert_eq!(s.pin_mac(pp, [2, 0, 0, 0, 1, 99]), Err(PinError::PortLimit));
    assert_eq!(
        s.pin_mac(other, [2, 0, 0, 0, 1, 0]),
        Err(PinError::PinnedElsewhere)
    );
    assert_eq!(s.pin_mac(other, [0xff; 6]), Err(PinError::BadMac));
    assert_eq!(s.pin_mac(other, [0; 6]), Err(PinError::BadMac));
    assert_eq!(s.counters().pin_refused, 4);
    // Pinning again on the same port is not a refusal.
    s.pin_mac(pp, [2, 0, 0, 0, 1, 0]).unwrap();
    assert_eq!(s.counters().pin_refused, 4);
    // Another port still has its own allowance.
    s.pin_mac(other, [2, 0, 0, 0, 2, 0]).unwrap();
}

#[test]
fn a_pin_goes_with_its_port_and_a_stale_handle_cannot_pin() {
    let (mut s, [pp, atk, _]) = three().unwrap();
    s.pin_mac(pp, P).unwrap();
    assert!(s.remove_port(pp));
    assert_eq!(s.lookup(P, 0), None);
    assert_eq!(s.pinned(P), None);
    assert_eq!(s.pin_mac(pp, P), Err(PinError::NoSuchPort));
    // The address can be pinned afresh, and the old spoof guard is gone with the old pin.
    s.send(atk, &frame([0xff; 6], P)).unwrap();
    let np = s.add_port().unwrap();
    assert_eq!(s.pin_mac(np, P), Ok(()));
}
