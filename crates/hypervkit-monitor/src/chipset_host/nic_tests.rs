//! The network card's interrupt line in the 8259 pair (`docs/targets/legacy.md` 16.32 step 4): a level input the guest never
//! programs, delivered once per assertion and again after the EOI for as long as the line stays high.

use super::*;
use crate::clock::ManualClock;

const BASE: i64 = 1_800_000_000;
/// IRQ 11 is the slave's line 3; with the slave at 0x28 its vector is 0x2b.
const IRQ: u8 = 11;
const VECTOR: u32 = 0x2b;

fn access(write: bool, size: u8) -> IoAccess {
    IoAccess { write, size }
}

fn outb(h: &mut ChipsetHost, port: u16, value: u8) {
    h.port_io(port, access(true, 1), u64::from(value));
}

fn host(with_nic: bool) -> ChipsetHost {
    let clock = Arc::new(ManualClock::new());
    let mut h = ChipsetHost::new(clock, BASE).with_legacy(None, &[]);
    if with_nic {
        h = h.with_nic_irq(IRQ);
    }
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x20),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xa0, 0x11),
        (0xa1, 0x28),
        (0xa1, 0x02),
        (0xa1, 0x01),
        (0x21, 0x00),
        (0xa1, 0x00),
    ] {
        outb(&mut h, port, value);
    }
    h
}

fn vectors(h: &mut ChipsetHost) -> Vec<u32> {
    h.sync().iter().map(|c| c.vector).collect()
}

fn eoi(h: &mut ChipsetHost) {
    outb(h, 0xa0, 0x20);
    outb(h, 0x20, 0x20);
}

#[test]
fn a_raised_line_gives_one_vector_and_a_held_line_gives_another_after_the_eoi() {
    let mut h = host(true);
    h.set_nic_line(true);
    assert_eq!(vectors(&mut h), [VECTOR]);
    assert_eq!(vectors(&mut h), [], "not again before the EOI");
    eoi(&mut h);
    assert_eq!(
        vectors(&mut h),
        [VECTOR],
        "a level that is still high interrupts again"
    );
    eoi(&mut h);
    h.set_nic_line(false);
    assert_eq!(vectors(&mut h), []);
    assert_eq!(
        h.nic_irqs(),
        1,
        "one rising edge of the line, held through two deliveries"
    );
}

#[test]
fn a_line_masked_in_the_pic_is_not_lost() {
    let mut h = host(true);
    outb(&mut h, 0xa1, 0x08); // mask slave line 3
    h.set_nic_line(true);
    assert_eq!(vectors(&mut h), []);
    outb(&mut h, 0xa1, 0x00);
    assert_eq!(
        vectors(&mut h),
        [VECTOR],
        "the level is still there when the mask goes"
    );
}

#[test]
fn a_line_that_falls_before_it_is_taken_leaves_nothing_behind() {
    let mut h = host(true);
    outb(&mut h, 0xa1, 0x08);
    h.set_nic_line(true);
    let _ = h.sync();
    h.set_nic_line(false);
    let _ = h.sync();
    outb(&mut h, 0xa1, 0x00);
    assert_eq!(vectors(&mut h), [], "a level source holds no latch");
}

#[test]
fn without_a_nic_irq_the_line_is_ignored() {
    let mut h = host(false);
    h.set_nic_line(true);
    assert_eq!(vectors(&mut h), []);
    assert_eq!(h.nic_irqs(), 0);
}

/// With the external-interrupt route the PIC acknowledges at `sync`, before the processor can take the vector. A guest
/// that masks the line in between (with `IF` clear) must not get it, and must get it when it unmasks.
#[test]
fn a_vector_waiting_for_the_processor_is_withdrawn_when_the_guest_masks_the_line() {
    let mut h = host(true).with_extint_delivery();
    h.set_nic_line(true);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x2b));
    outb(&mut h, 0xa1, 0x08);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), None, "masked before the processor took it");
    outb(&mut h, 0xa1, 0x00);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x2b), "the level is still there");
}

#[test]
fn a_vector_waiting_for_the_processor_is_withdrawn_when_the_line_falls() {
    let mut h = host(true).with_extint_delivery();
    h.set_nic_line(true);
    let _ = h.sync();
    h.set_nic_line(false);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), None);
    // Nothing is left in service: the next assertion is delivered.
    h.set_nic_line(true);
    let _ = h.sync();
    assert_eq!(h.peek_extint(), Some(0x2b));
}
