//! The external-interrupt route acknowledges at the PIC when the processor takes the vector, not before: the guest's EOI,
//! masks, rotation and reinitialisation meet no interrupt that has not happened (the datasheet's interrupt sequence sets
//! ISR and clears IRR at INTA, `x86platform:8259a§interrupt-sequence`).

use super::*;
use crate::clock::ManualClock;

const BASE: i64 = 1_800_000_000;

fn outb(h: &mut ChipsetHost, port: u16, value: u8) {
    let access = IoAccess {
        write: true,
        size: 1,
    };
    h.port_io(port, access, u64::from(value));
}

/// The route with a level card on `nic`, the pair at 0x20 and 0x28 with everything unmasked, `icw4` on the master.
fn host(nic: u8, icw4: u8) -> (ChipsetHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    let mut h = ChipsetHost::new(clock.clone(), BASE)
        .with_legacy(None, &[])
        .with_nic_irq(nic)
        .with_extint_delivery();
    init(&mut h, 0x20, 0x28, icw4);
    (h, clock)
}

fn init(h: &mut ChipsetHost, master: u8, slave: u8, icw4: u8) {
    for (port, value) in [
        (0x20, 0x11),
        (0x21, master),
        (0x21, 0x04),
        (0x21, icw4),
        (0xa0, 0x11),
        (0xa1, slave),
        (0xa1, 0x02),
        (0xa1, 0x01),
        (0x21, 0x00),
        (0xa1, 0x00),
    ] {
        outb(h, port, value);
    }
}

/// A byte for COM1 with its receive interrupt on: IRQ 4.
fn raise_irq4(h: &mut ChipsetHost) {
    outb(h, 0x3f9, 0x01);
    outb(h, 0x3fc, 0x08);
    assert_eq!(h.push_com1_input(b"x"), 1);
    let _ = h.sync();
}

/// One period of the PIT in mode 0: IRQ 0.
fn raise_irq0(h: &mut ChipsetHost, clock: &ManualClock) {
    outb(h, 0x43, 0x30);
    outb(h, 0x40, 0xa9);
    outb(h, 0x40, 0x04);
    clock.advance(Duration::from_micros(1500));
    let _ = h.sync();
}

fn in_service(h: &ChipsetHost, chip: usize) -> u8 {
    h.legacy.as_ref().unwrap().pic.in_service(chip)
}

#[test]
fn an_eoi_for_the_handler_that_runs_is_not_spent_on_a_vector_that_is_only_waiting() {
    let (mut h, clock) = host(11, 0x01);
    raise_irq4(&mut h);
    assert_eq!(h.peek_extint(), Some(0x24));
    h.extint_injected();
    raise_irq0(&mut h, &clock);
    assert_eq!(h.peek_extint(), Some(0x20));
    outb(&mut h, 0x20, 0x20); // IRQ 4's handler ends
    outb(&mut h, 0x21, 0x01);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), None);
    assert_eq!(in_service(&h, 0), 0, "nothing stays in service");
}

#[test]
fn the_same_holds_across_the_cascade_when_the_waiting_level_line_falls() {
    let (mut h, _) = host(11, 0x01);
    raise_irq4(&mut h);
    h.extint_injected();
    h.set_nic_line(true);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x2b));
    outb(&mut h, 0x20, 0x20); // IRQ 4's handler ends
    h.set_nic_line(false);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), None);
    assert_eq!((in_service(&h, 0), in_service(&h, 1)), (0, 0));
}

#[test]
fn a_withdrawn_vector_does_not_rotate_the_priorities_in_automatic_eoi() {
    let (mut h, clock) = host(3, 0x03);
    outb(&mut h, 0x20, 0x80); // rotate in automatic EOI mode: set
    h.set_nic_line(true);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x23));
    outb(&mut h, 0x21, 0x08);
    let _ = h.sync();
    h.set_nic_line(false);
    let _ = h.sync();
    outb(&mut h, 0x21, 0x01); // hold IRQ 0 back until both wait
    raise_irq4(&mut h);
    raise_irq0(&mut h, &clock);
    outb(&mut h, 0x21, 0x00);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x20), "IRQ 0 is still the highest");
}

#[test]
fn a_window_request_is_dropped_with_the_vector_it_was_for() {
    for fall in [false, true] {
        let (mut h, _) = host(11, 0x01);
        h.set_nic_line(true);
        let _ = h.sync();
        h.extint_deferred();
        if fall {
            h.set_nic_line(false);
        } else {
            outb(&mut h, 0xa1, 0x08);
        }
        let _ = h.sync();
        assert_eq!(h.peek_extint(), None);
        assert!(!h.extint_window_armed(), "fall: {fall}");
    }
}

#[test]
fn a_vector_waiting_over_a_new_vector_base_goes_out_with_the_new_one() {
    let (mut h, _) = host(11, 0x01);
    h.set_nic_line(true);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x2b));
    init(&mut h, 0x40, 0x48, 0x01);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x4b));
}

#[test]
fn a_held_vector_goes_before_a_later_tick_until_the_guest_masks_it() {
    for mask in [false, true] {
        let (mut h, clock) = host(11, 0x01);
        raise_irq4(&mut h);
        h.extint_held();
        raise_irq0(&mut h, &clock);
        assert_eq!(h.peek_extint(), Some(0x24), "it waited first");
        if mask {
            outb(&mut h, 0x21, 0x10);
            assert_eq!(h.peek_extint(), Some(0x20));
            outb(&mut h, 0x21, 0x00);
            assert_eq!(h.peek_extint(), Some(0x20), "masked: the hold is gone");
        } else {
            h.extint_injected();
            assert_eq!(in_service(&h, 0), 0x10);
            assert_eq!(h.peek_extint(), Some(0x20), "then the tick, nested");
        }
    }
}
