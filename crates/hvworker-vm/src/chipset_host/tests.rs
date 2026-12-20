use super::*;
use crate::clock::ManualClock;

const BASE: i64 = 1_800_000_000;

fn host() -> (ChipsetHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (ChipsetHost::new(clock.clone(), BASE), clock)
}

fn ioapic_write(h: &mut ChipsetHost, reg: u32, value: u32) {
    assert!(h.mmio_write(IOAPIC_BASE, 4, u64::from(reg)));
    assert!(h.mmio_write(IOAPIC_BASE + 0x10, 4, u64::from(value)));
}

/// Programs `pin`: vector, fixed, physical destination 0, edge or level, unmasked.
fn route(h: &mut ChipsetHost, pin: u8, vector: u8, level: bool) {
    let reg = 0x10 + 2 * u32::from(pin);
    ioapic_write(h, reg + 1, 0);
    ioapic_write(h, reg, u32::from(vector) | if level { 1 << 15 } else { 0 });
}

const WRITE1: IoAccess = IoAccess {
    write: true,
    size: 1,
};
const READ1: IoAccess = IoAccess {
    write: false,
    size: 1,
};

#[test]
fn the_pages_are_claimed_and_nothing_else() {
    assert!(ChipsetHost::claims_mmio(IOAPIC_BASE));
    assert!(ChipsetHost::claims_mmio(IOAPIC_BASE + 0xfff));
    assert!(!ChipsetHost::claims_mmio(IOAPIC_BASE + 0x1000));
    assert!(ChipsetHost::claims_mmio(HPET_BASE + 0x3ff));
    assert!(!ChipsetHost::claims_mmio(HPET_BASE - 1));
    assert!(!ChipsetHost::claims_mmio(0xFEE0_0000));
    assert!(ChipsetHost::claims_port(0x70) && ChipsetHost::claims_port(0x71));
    assert!(!ChipsetHost::claims_port(0x72));
    let (mut h, _) = host();
    assert_eq!(h.mmio_read(0x1000, 4), None);
    assert!(!h.mmio_write(0x1000, 4, 0));
}

#[test]
fn the_io_apic_reads_its_version_and_entry_count_through_the_window() {
    let (mut h, _) = host();
    assert!(h.mmio_write(IOAPIC_BASE, 4, 1));
    assert_eq!(
        h.mmio_read(IOAPIC_BASE + 0x10, 4),
        Some(0x0017_0020),
        "version 0x20, last entry 23 (the model's own values, unconfirmed)"
    );
    assert_eq!(h.report().ioapic_accesses, 2);
}

#[test]
fn hostile_sizes_and_holes_are_refused_without_a_panic() {
    let (mut h, _) = host();
    for size in [0usize, 3, 5, 6, 7, 8, 9, 16, 4096, usize::MAX] {
        let read = h.mmio_read(IOAPIC_BASE + 0x10, size).unwrap();
        assert_eq!(read, u64::MAX, "ioapic size {size}");
        assert!(h.mmio_write(IOAPIC_BASE + 0x10, size, u64::MAX));
        h.mmio_read(HPET_BASE, size).unwrap();
        assert!(h.mmio_write(HPET_BASE + 0x10, size, u64::MAX));
    }
    // A hole in the page, and an unaligned HPET access.
    assert_eq!(h.mmio_read(IOAPIC_BASE + 0x800, 4), Some(0xffff_ffff));
    assert!(h.mmio_write(IOAPIC_BASE + 0x800, 4, 1));
    assert_eq!(h.mmio_read(HPET_BASE + 0x800, 8), Some(u64::MAX));
    assert_eq!(h.mmio_read(HPET_BASE + 1, 4), Some(0xffff_ffff));
    assert!(h.report().refused >= 10);
    assert!(h.sync().is_empty(), "nothing hostile raised an interrupt");
}

#[test]
fn the_hpet_is_read_in_every_width_and_the_counter_follows_the_clock() {
    let (mut h, clock) = host();
    let cap = h.mmio_read(HPET_BASE, 8).unwrap();
    assert_eq!(cap >> 32, 100_000_000);
    assert_eq!(h.mmio_read(HPET_BASE + 4, 4), Some(cap >> 32));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1)); // enable
    clock.advance(Duration::from_micros(10)); // 100 ticks of 100 ns
    assert_eq!(h.mmio_read(HPET_BASE + 0xf0, 8), Some(100));
    assert_eq!(h.mmio_read(HPET_BASE + 0xf0, 4), Some(100));
}

#[test]
fn an_hpet_one_shot_edge_on_a_routed_pin_is_delivered_once() {
    let (mut h, clock) = host();
    route(&mut h, 8, 0x41, false);
    // timer 0: interrupt enabled, edge, routed to pin 8 (allowed by the default route mask).
    assert!(h.mmio_write(HPET_BASE + 0x100, 8, (1 << 2) | (8 << 9)));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 1000)); // 100 us
    assert!(h.sync().is_empty());
    let due = h.next_due().expect("an armed timer is due at some time");
    assert_eq!(due, Duration::from_micros(100));
    clock.advance(due);
    let sent = h.sync();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].vector, 0x41);
    assert_eq!(sent[0].interrupt_type, InterruptType::Fixed);
    assert_eq!(sent[0].trigger_mode, TriggerMode::Edge);
    assert_eq!(sent[0].destination, 0);
    assert!(h.sync().is_empty(), "a one-shot fires once");
    assert_eq!(h.next_due(), None);
    assert_eq!(h.report().hpet_fires, 1);
}

#[test]
fn an_edge_that_fires_while_the_pin_is_masked_goes_out_when_it_is_unmasked() {
    let (mut h, clock) = host();
    assert!(h.mmio_write(HPET_BASE + 0x100, 8, (1 << 2) | (9 << 9)));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 10));
    clock.advance(Duration::from_millis(1));
    assert!(h.sync().is_empty(), "masked at reset");
    route(&mut h, 9, 0x52, false);
    let sent = h.sync();
    assert_eq!(sent.iter().map(|c| c.vector).collect::<Vec<_>>(), [0x52]);
}

#[test]
fn a_level_timer_holds_its_line_until_the_status_bit_is_cleared_and_the_guest_acknowledges() {
    let (mut h, clock) = host();
    route(&mut h, 10, 0x60, true);
    // timer 0: level, interrupt enabled, pin 10.
    assert!(h.mmio_write(HPET_BASE + 0x100, 8, (1 << 1) | (1 << 2) | (10 << 9)));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 10));
    clock.advance(Duration::from_millis(1));
    let sent = h.sync();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].trigger_mode, TriggerMode::Level);
    assert_eq!(sent[0].vector, 0x60);
    assert_eq!(h.report().level_deliveries, 1);
    // No second delivery while the remote IRR is set, however often it is synchronised.
    assert!(h.sync().is_empty());
    // The guest clears the HPET status bit (write one), then acknowledges: the line is low, nothing more is sent.
    assert!(h.mmio_write(HPET_BASE + 0x20, 8, 1));
    assert!(h.sync().is_empty());
    h.eoi(0x60);
    assert!(h.sync().is_empty());
    assert_eq!(h.report().eois, 1);
}

#[test]
fn an_acknowledged_level_line_that_is_still_high_is_delivered_again() {
    let (mut h, clock) = host();
    route(&mut h, 10, 0x60, true);
    assert!(h.mmio_write(HPET_BASE + 0x100, 8, (1 << 1) | (1 << 2) | (10 << 9)));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 10));
    clock.advance(Duration::from_millis(1));
    assert_eq!(h.sync().len(), 1);
    h.eoi(0x60); // the status bit is still set
    assert_eq!(h.sync().len(), 1, "a level source that is still asserting");
}

#[test]
fn the_rtc_reads_the_wall_clock_and_follows_the_monitor_clock() {
    let (mut h, clock) = host();
    h.port_io(0x70, WRITE1, 0x00);
    let seconds = h.port_io(0x71, READ1, 0) & 0xff;
    clock.advance(Duration::from_secs(5));
    h.port_io(0x70, WRITE1, 0x00);
    let later = h.port_io(0x71, READ1, 0) & 0xff;
    let bcd = |v: u64| i64::try_from((v >> 4) * 10 + (v & 15)).unwrap();
    assert_eq!((bcd(later) - bcd(seconds)).rem_euclid(60), 5);
    assert_eq!(h.report().rtc_accesses, 4);
}

#[test]
fn wide_rtc_accesses_are_refused_and_the_index_port_is_write_only() {
    let (mut h, _) = host();
    let word = IoAccess {
        write: false,
        size: 2,
    };
    assert_eq!(h.port_io(0x70, word, 0x1234_0000) & 0xffff, 0xffff);
    let dword = IoAccess {
        write: true,
        size: 4,
    };
    assert_eq!(h.port_io(0x70, dword, 7), 7);
    assert_eq!(h.report().refused, 2);
    assert_eq!(h.port_io(0x70, READ1, 0) & 0xff, 0xff);
}

#[test]
fn the_rtc_periodic_interrupt_reaches_pin_8_and_a_register_c_read_lowers_it() {
    let (mut h, clock) = host();
    route(&mut h, RTC_PIN, 0x28, false);
    // Periodic interrupt on: register B bit 6 (24-hour kept), rate 6 (1024 Hz) in register A.
    h.port_io(0x70, WRITE1, 0x0a);
    h.port_io(0x71, WRITE1, 0x26);
    h.port_io(0x70, WRITE1, 0x0b);
    h.port_io(0x71, WRITE1, 0x42);
    let due = h.next_due().expect("a periodic interrupt is armed");
    assert!(due <= Duration::from_millis(1), "{due:?}");
    clock.advance(due);
    let sent = h.sync();
    assert_eq!(sent.iter().map(|c| c.vector).collect::<Vec<_>>(), [0x28]);
    // While the flag is set the line is high and the chipset schedules nothing for the RTC.
    assert_eq!(h.next_due(), None);
    h.port_io(0x70, WRITE1, 0x0c);
    let c = h.port_io(0x71, READ1, 0) & 0xff;
    assert_eq!(c & 0xc0, 0xc0, "IRQF and PF were set: {c:#x}");
    assert!(h.sync().is_empty());
    assert!(h.next_due().is_some(), "the next tick is scheduled again");
}

#[test]
fn a_hostile_periodic_timer_cannot_make_the_chipset_wake_faster_than_the_floor() {
    let (mut h, clock) = host();
    route(&mut h, 8, 0x41, false);
    // timer 0 periodic (capable), enabled, pin 8; comparator 1, period 1 tick.
    assert!(h.mmio_write(
        HPET_BASE + 0x100,
        8,
        (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9)
    ));
    assert!(h.mmio_write(HPET_BASE + 0x10, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 1));
    assert!(h.mmio_write(HPET_BASE + 0x108, 8, 1));
    clock.advance(Duration::from_micros(1));
    let sent = h.sync();
    assert!(sent.len() <= 1);
    let again = h.next_due().unwrap();
    assert!(again >= clock.now() + MIN_WAKE_INTERVAL, "{again:?}");
}

#[test]
fn an_smi_delivery_is_dropped_and_counted() {
    let (mut h, _) = host();
    // Pin 3: delivery mode SMI (010), edge, unmasked. The HPET cannot reach pin 3, so raise the line directly.
    ioapic_write(&mut h, 0x10 + 6, 2 << 8);
    if let Some(delivery) = h.ioapic.assert_irq(3) {
        h.queue(delivery);
    }
    assert!(h.sync().is_empty());
    assert_eq!(h.report().dropped, 1);
    assert_eq!(h.report().ioapic_deliveries, 0);
}

#[test]
fn the_report_lists_the_unmasked_entries() {
    let (mut h, _) = host();
    assert!(h.report().ioapic_entries.is_empty());
    route(&mut h, 4, 0x34, false);
    let entries = h.report().ioapic_entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, 4);
    assert_eq!(entries[0].1 & 0xff, 0x34);
}

#[test]
fn a_delivery_converts_field_by_field() {
    let delivery = Delivery {
        pin: 3,
        vector: 0x77,
        dest: 2,
        dest_mode: DestMode::Logical,
        delivery_mode: DeliveryMode::LowestPriority,
        trigger: Trigger::Level,
    };
    let control = to_control(&delivery).unwrap();
    assert_eq!(control.vector, 0x77);
    assert_eq!(control.destination, 2);
    assert_eq!(control.destination_mode, DestinationMode::Logical);
    assert_eq!(control.interrupt_type, InterruptType::LowestPriority);
    assert_eq!(control.trigger_mode, TriggerMode::Level);
    for mode in [
        DeliveryMode::Smi,
        DeliveryMode::ExtInt,
        DeliveryMode::Reserved(3),
    ] {
        assert!(
            to_control(&Delivery {
                delivery_mode: mode,
                ..delivery
            })
            .is_none()
        );
    }
}

#[test]
fn the_rtc_update_ended_interrupt_comes_once_a_second_until_register_c_is_read() {
    let (mut h, clock) = host();
    route(&mut h, RTC_PIN, 0x28, false);
    h.port_io(0x70, WRITE1, 0x0b);
    h.port_io(0x71, WRITE1, 0x12);
    let mut delivered = 0;
    for _ in 0..3 {
        let due = h.next_due().expect("update-ended is armed");
        assert!(due > clock.now(), "{due:?}");
        clock.advance(due.saturating_sub(clock.now()));
        let sent = h.sync();
        delivered += sent.len();
        assert_eq!(sent.len(), 1, "{sent:?}");
        h.port_io(0x70, WRITE1, 0x0c);
        assert_eq!(h.port_io(0x71, READ1, 0) & 0x90, 0x90);
        assert!(h.sync().is_empty(), "the line falls with the flags");
    }
    assert_eq!(delivered, 3);
    assert!(clock.now() >= Duration::from_secs(2));
}
