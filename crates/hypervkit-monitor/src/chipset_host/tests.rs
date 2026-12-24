use super::*;
use crate::clock::ManualClock;
use hypervkit_virtio::blk::{BlkError, BlockBackend};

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

// ---- the legacy interrupt devices ------------------------------------------------------------------------------------

mod legacy {
    use super::*;
    use hypervkit_virtio::blk::MemBackend;
    use std::sync::Mutex;

    fn access(write: bool, size: u8) -> IoAccess {
        IoAccess { write, size }
    }

    fn legacy_host(ide: Option<IdeBackend>) -> (ChipsetHost, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        let host = ChipsetHost::new(clock.clone(), BASE).with_legacy(ide, &[]);
        (host, clock)
    }

    fn outb(h: &mut ChipsetHost, port: u16, value: u8) {
        h.port_io(port, access(true, 1), u64::from(value));
    }

    fn inb(h: &mut ChipsetHost, port: u16) -> u8 {
        (h.port_io(port, access(false, 1), 0) & 0xff) as u8
    }

    /// The usual PC/AT programming: master base 0x20, slave base 0x28, everything unmasked.
    fn init_pic(h: &mut ChipsetHost) {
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
            outb(h, port, value);
        }
    }

    fn vectors(controls: &[InterruptControl]) -> Vec<u32> {
        controls.iter().map(|c| c.vector).collect()
    }

    fn program_pit(h: &mut ChipsetHost, control: u8, count: u16) {
        outb(h, 0x43, control);
        outb(h, 0x40, (count & 0xff) as u8);
        outb(h, 0x40, (count >> 8) as u8);
    }

    #[test]
    fn without_with_legacy_nothing_here_is_claimed_and_the_report_has_no_legacy_part() {
        let (mut h, clock) = host();
        for port in [
            0x20, 0x21, 0x40, 0x43, 0x3f8, 0x3ff, 0x1f0, 0x1f7, 0x3f6, 0xa0,
        ] {
            assert!(!h.claims_port_here(port), "{port:#x}");
        }
        assert!(h.claims_port_here(0x70));
        assert!(!h.forwards_to_bus(0x43, access(true, 1)));
        clock.advance(Duration::from_secs(5));
        assert!(h.sync().is_empty());
        assert_eq!(h.next_due(), None);
        assert_eq!(h.report().legacy, None);
        assert_eq!(h.push_com1_input(b"x"), 0);
    }

    #[test]
    fn the_ide_ports_are_claimed_only_with_a_disk() {
        let (h, _) = legacy_host(None);
        for port in [
            0x20, 0x21, 0xa0, 0xa1, 0x4d0, 0x4d1, 0x40, 0x43, 0x3f8, 0x3ff,
        ] {
            assert!(h.claims_port_here(port), "{port:#x}");
        }
        for port in [0x1f0, 0x1f7, 0x3f6, 0x42, 0x61, 0x41, 0x3f0, 0x400, 0x22] {
            assert!(!h.claims_port_here(port), "{port:#x}");
        }
        let (h, _) = legacy_host(Some(IdeBackend::new(MemBackend::new(8))));
        for port in [0x1f0, 0x1f1, 0x1f7, 0x3f6] {
            assert!(h.claims_port_here(port), "{port:#x}");
        }
        assert!(!h.claims_port_here(0x1f8) && !h.claims_port_here(0x3f7));
    }

    #[test]
    fn a_pit_rate_generator_and_a_square_wave_reach_the_guest_as_vector_0x20_through_the_pic() {
        for control in [0x34u8, 0x36] {
            let (mut h, clock) = legacy_host(None);
            init_pic(&mut h);
            program_pit(&mut h, control, 1193); // about 1 ms
            assert!(h.sync().is_empty(), "nothing before the first period ends");
            let due = h.next_due().expect("the PIT is armed");
            assert!(
                due >= Duration::from_micros(999),
                "1193 ticks of 838 ns: {due:?}"
            );
            clock.advance(Duration::from_micros(1500));
            let out = h.sync();
            assert_eq!(vectors(&out), [0x20], "control {control:#x}");
            assert_eq!(
                (
                    out[0].interrupt_type,
                    out[0].trigger_mode,
                    out[0].destination_mode,
                    out[0].destination
                ),
                (
                    InterruptType::Fixed,
                    TriggerMode::Edge,
                    DestinationMode::Physical,
                    0
                )
            );
            // The PIC holds IRQ 0 in service until the guest's EOI: more periods, no second vector.
            clock.advance(Duration::from_millis(5));
            assert!(h.sync().is_empty());
            outb(&mut h, 0x20, 0x20); // non-specific EOI
            assert_eq!(
                vectors(&h.sync()),
                [0x20],
                "the pending edge follows the EOI"
            );
            let report = h.report().legacy.unwrap();
            assert_eq!(report.pic_deliveries, 2);
            assert_eq!(report.last_vector, Some(0x20));
            assert_eq!(report.irq0_vector, Some(0x20));
            assert!(
                report.pit_edges >= 2 && report.pit_coalesced >= 1,
                "{report:?}"
            );
        }
    }

    fn extint_host() -> (ChipsetHost, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        let host = ChipsetHost::new(clock.clone(), BASE)
            .with_legacy(None, &[])
            .with_extint_delivery();
        (host, clock)
    }

    #[test]
    fn with_extint_delivery_the_pic_vectors_are_queued_for_the_monitor_and_not_returned_as_apic_requests()
     {
        let (mut h, clock) = extint_host();
        init_pic(&mut h);
        program_pit(&mut h, 0x34, 1193);
        assert_eq!(h.peek_extint(), None);
        clock.advance(Duration::from_micros(1500));
        assert!(h.sync().is_empty(), "no local-APIC request for the 8259");
        assert_eq!(h.peek_extint(), Some(0x20));
        let report = h.report().legacy.unwrap();
        assert_eq!(report.pic_deliveries, 1, "the PIC acknowledged it");
        assert_eq!(report.last_vector, Some(0x20));
        assert_eq!(report.extint.unwrap().max_queued, 1);
        // Not taken yet: the PIC holds IRQ 0 in service, so the guest's EOI is what lets the next one through.
        clock.advance(Duration::from_millis(5));
        assert!(h.sync().is_empty());
        assert_eq!(h.report().legacy.unwrap().pic_deliveries, 1);
        h.extint_injected();
        assert_eq!(h.peek_extint(), None);
        assert_eq!(h.report().legacy.unwrap().extint.unwrap().injected, 1);
        outb(&mut h, 0x20, 0x20); // EOI
        assert!(h.sync().is_empty());
        assert_eq!(
            h.peek_extint(),
            Some(0x20),
            "the edge that waited follows the EOI"
        );
    }

    #[test]
    fn without_extint_delivery_the_report_has_no_extint_part_and_sync_returns_the_vector_as_before()
    {
        let (mut h, clock) = legacy_host(None);
        init_pic(&mut h);
        program_pit(&mut h, 0x34, 1193);
        clock.advance(Duration::from_micros(1500));
        assert_eq!(vectors(&h.sync()), [0x20]);
        assert_eq!(h.peek_extint(), None);
        assert_eq!(h.report().legacy.unwrap().extint, None);
        // The setters do nothing without the route.
        h.extint_injected();
        h.extint_deferred();
        h.extint_window_exit();
        h.extint_stop_requested();
        assert!(!h.extint_window_armed() && !h.extint_backlog());
        assert_eq!(h.report().legacy.unwrap().extint, None);
    }

    #[test]
    fn with_extint_delivery_without_the_legacy_devices_does_nothing() {
        let clock = Arc::new(ManualClock::new());
        let h = ChipsetHost::new(clock, BASE).with_extint_delivery();
        assert_eq!(h.peek_extint(), None);
        assert_eq!(h.report().legacy, None);
    }

    #[test]
    fn a_full_extint_queue_drops_the_next_acknowledged_vector_and_counts_it() {
        let (mut h, clock) = extint_host();
        init_pic(&mut h);
        program_pit(&mut h, 0x34, 1193);
        {
            let e = h.legacy.as_mut().unwrap().extint.as_mut().unwrap();
            e.queue
                .extend(std::iter::repeat_n(0x77u8, EXTINT_QUEUE_CAP));
        }
        clock.advance(Duration::from_micros(1500));
        assert!(h.sync().is_empty());
        let report = h.report().legacy.unwrap();
        assert_eq!(report.extint.unwrap().dropped, 1);
        assert_eq!(
            report.pic_deliveries, 1,
            "the PIC acknowledged it all the same"
        );
        assert_eq!(h.peek_extint(), Some(0x77), "the oldest stays at the front");
        assert!(h.extint_backlog());
    }

    #[test]
    fn the_extint_counters_saturate_and_a_failure_is_logged() {
        let (mut h, _) = extint_host();
        {
            let e = h.legacy.as_mut().unwrap().extint.as_mut().unwrap();
            e.counts.injected = u32::MAX;
            e.counts.deferred = u32::MAX;
            e.counts.window_exits = u32::MAX;
            e.counts.stops_requested = u32::MAX;
            e.counts.failures = u32::MAX;
            e.queue.push_back(1);
        }
        h.extint_injected();
        h.extint_deferred();
        h.extint_window_exit();
        h.extint_stop_requested();
        h.extint_failed("why");
        let c = h.report().legacy.unwrap().extint.unwrap();
        assert_eq!(
            (
                c.injected,
                c.deferred,
                c.window_exits,
                c.stops_requested,
                c.failures
            ),
            (u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX)
        );
        assert!(
            !h.extint_window_armed(),
            "the window exit cleared the request"
        );
        assert!(h.report().log.iter().any(|l| l.contains("why")));
    }

    #[test]
    fn a_masked_or_uninitialised_pic_delivers_nothing() {
        let (mut h, clock) = legacy_host(None);
        program_pit(&mut h, 0x34, 1193);
        clock.advance(Duration::from_millis(3));
        assert!(h.sync().is_empty(), "every input is masked before ICW");
        assert!(h.report().legacy.unwrap().pit_edges >= 1);
        init_pic(&mut h);
        outb(&mut h, 0x21, 0x01); // mask IRQ 0
        clock.advance(Duration::from_millis(3));
        assert!(h.sync().is_empty(), "masked");
        outb(&mut h, 0x21, 0x00);
        assert_eq!(vectors(&h.sync()), [0x20], "the edge latched while masked");
    }

    #[test]
    fn a_pit_count_of_two_and_a_huge_clock_jump_cost_one_delivery_per_eoi() {
        let (mut h, clock) = legacy_host(None);
        init_pic(&mut h);
        program_pit(&mut h, 0x34, 2);
        clock.advance(Duration::from_secs(3600));
        assert_eq!(vectors(&h.sync()), [0x20]);
        assert!(h.sync().is_empty());
        let report = h.report().legacy.unwrap();
        assert_eq!(report.pic_deliveries, 1);
        assert!(report.pit_coalesced > 1_000_000, "{report:?}");
        // The wake-up is never closer than the floor, however fast the timer.
        let due = h.next_due().unwrap();
        assert!(due >= clock.now() + MIN_WAKE_INTERVAL, "{due:?}");
    }

    #[test]
    fn com1_transmit_is_captured_and_the_status_register_says_the_transmitter_is_empty() {
        let (mut h, _) = legacy_host(None);
        for byte in *b"login: " {
            outb(&mut h, 0x3f8, byte);
        }
        assert_eq!(inb(&mut h, 0x3fd) & 0x60, 0x60);
        let report = h.report().legacy.unwrap();
        assert_eq!(report.com1_output, b"login: ");
        assert_eq!(report.com1_tx_total, 7);
        assert_eq!(report.uart_accesses, 8);
    }

    #[test]
    fn com1_receive_raises_irq4_as_vector_0x24_until_the_byte_is_read() {
        let (mut h, _) = legacy_host(None);
        init_pic(&mut h);
        outb(&mut h, 0x3f9, 0x01); // IER: received data
        outb(&mut h, 0x3fc, 0x08); // MCR: OUT2 gates the interrupt line
        assert!(h.sync().is_empty());
        assert_eq!(h.push_com1_input(b"ab"), 2);
        assert_eq!(vectors(&h.sync()), [0x24]);
        assert_eq!(inb(&mut h, 0x3fd) & 1, 1, "data ready");
        outb(&mut h, 0x20, 0x20);
        assert!(
            h.sync().is_empty(),
            "still one pending byte but the line is one edge"
        );
        assert_eq!(inb(&mut h, 0x3f8), b'a');
        assert_eq!(inb(&mut h, 0x3f8), b'b');
        assert!(h.sync().is_empty());
        let report = h.report().legacy.unwrap();
        assert_eq!(report.irq4_vector, Some(0x24));
        assert_eq!(report.com1_input_accepted, 2);
    }

    #[test]
    fn com1_input_from_the_config_is_there_at_start_and_a_flood_is_dropped_and_counted() {
        let clock = Arc::new(ManualClock::new());
        let big = vec![7u8; Uart16550Rx::INPUT_CAP + 100];
        let mut h = ChipsetHost::new(clock, BASE).with_legacy(None, &big);
        let report = h.report().legacy.unwrap();
        assert!(report.com1_input_dropped >= 90, "{report:?}");
        assert_eq!(
            report.com1_input_accepted + report.com1_input_dropped,
            big.len() as u64
        );
        assert!(report.com1_input_accepted <= (Uart16550Rx::INPUT_CAP + 16) as u64);
        assert_eq!(
            h.push_com1_input(&[1; 1000]),
            0,
            "the queue is full: nothing more is taken"
        );
        assert_eq!(inb(&mut h, 0x3f8), 7);
    }

    #[test]
    fn port_0x43_writes_are_forwarded_to_the_bus_and_channel_zero_ignores_a_channel_two_command() {
        let (mut h, clock) = legacy_host(None);
        init_pic(&mut h);
        program_pit(&mut h, 0x34, 1193);
        // A channel-2 control word (select 2) and its count on 0x42, which the bus model owns.
        assert!(h.forwards_to_bus(0x43, access(true, 1)));
        assert!(
            h.forwards_to_bus(0x43, access(true, 2)),
            "any width, as before"
        );
        assert!(
            !h.forwards_to_bus(0x43, access(false, 1)),
            "a read is the chipset's alone"
        );
        assert!(!h.forwards_to_bus(0x40, access(true, 1)));
        assert!(!h.forwards_to_bus(0x42, access(true, 1)));
        assert!(!h.forwards_to_bus(0x61, access(true, 1)));
        outb(&mut h, 0x43, 0xb0);
        clock.advance(Duration::from_micros(1500));
        assert_eq!(
            vectors(&h.sync()),
            [0x20],
            "channel 0 is undisturbed by the channel-2 word"
        );
        let report = h.report().legacy.unwrap();
        assert_eq!(report.pit_foreign, 1);
        assert_eq!(report.pit_shared_writes, 2);
        assert_eq!(inb(&mut h, 0x43), 0xff, "the control port reads all ones");
        assert!(h.claims_port_here(0x43) && !h.claims_port_here(0x42) && !h.claims_port_here(0x61));
    }

    /// A disk shared with the test, to look at what the guest wrote.
    #[derive(Clone)]
    struct Shared(Arc<Mutex<MemBackend>>);

    impl BlockBackend for Shared {
        fn len_sectors(&self) -> u64 {
            self.0.lock().unwrap().len_sectors()
        }
        fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
            self.0.lock().unwrap().read(sector, buf)
        }
        fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
            self.0.lock().unwrap().write(sector, data)
        }
        fn flush(&mut self) -> Result<(), BlkError> {
            self.0.lock().unwrap().flush()
        }
    }

    fn lba_command(h: &mut ChipsetHost, lba: u8, count: u8, command: u8) {
        outb(h, 0x3f6, 0x00);
        outb(h, 0x1f2, count);
        outb(h, 0x1f3, lba);
        outb(h, 0x1f4, 0);
        outb(h, 0x1f5, 0);
        outb(h, 0x1f6, 0xe0);
        outb(h, 0x1f7, command);
    }

    #[test]
    fn an_ide_sector_written_and_read_back_through_port_io_raises_irq14_as_vector_0x2e() {
        let disk = Shared(Arc::new(Mutex::new(MemBackend::new(64))));
        let (mut h, _) = legacy_host(Some(IdeBackend::new(disk.clone())));
        init_pic(&mut h);
        // Write sector 5 with word writes to the data port.
        lba_command(&mut h, 5, 1, 0x30);
        assert_eq!(inb(&mut h, 0x1f7) & 0x08, 0x08, "DRQ");
        for word in 0..256u16 {
            h.port_io(0x1f0, access(true, 2), u64::from(word ^ 0xa5a5));
        }
        let out = h.sync();
        assert_eq!(
            vectors(&out),
            [0x2e],
            "IRQ 14 is the slave's line 6: 0x28 + 6"
        );
        outb(&mut h, 0xa0, 0x20);
        outb(&mut h, 0x20, 0x20);
        assert_eq!(
            inb(&mut h, 0x1f7) & 0x89,
            0,
            "status read: no DRQ, no ERR, not busy"
        );
        // The monitor syncs after every exit, so the line is seen to fall before the next command raises it.
        assert!(h.sync().is_empty());
        let mut stored = [0u8; 512];
        disk.0.lock().unwrap().read(5, &mut stored).unwrap();
        assert_eq!(stored[..4], [0xa5, 0xa5, 0xa4, 0xa5]);
        // Read it back with dword reads (two words each).
        lba_command(&mut h, 5, 1, 0x20);
        let mut back = Vec::new();
        for _ in 0..128 {
            let v = u32::try_from(h.port_io(0x1f0, access(false, 4), 0)).unwrap();
            back.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(back, stored);
        assert_eq!(vectors(&h.sync()), [0x2e]);
        let report = h.report().legacy.unwrap();
        assert_eq!(report.ide_irqs, 2);
        assert_eq!(report.irq14_vector, Some(0x2e));
        let ide = report.ide.unwrap();
        assert_eq!((ide.sectors_written, ide.sectors_read), (1, 1));
        assert!(report.ide_accesses >= 400, "{report:?}");
    }

    #[test]
    fn an_ide_interrupt_is_one_edge_until_the_status_register_is_read_and_nien_silences_it() {
        let (mut h, _) = legacy_host(Some(IdeBackend::new(MemBackend::new(8))));
        init_pic(&mut h);
        lba_command(&mut h, 0, 1, 0xec); // IDENTIFY
        assert_eq!(vectors(&h.sync()), [0x2e]);
        outb(&mut h, 0xa0, 0x20);
        outb(&mut h, 0x20, 0x20);
        for _ in 0..5 {
            assert!(h.sync().is_empty(), "a held line is not a new edge");
        }
        // With nIEN set the line is not driven at all.
        let _ = inb(&mut h, 0x1f7);
        outb(&mut h, 0x3f6, 0x02);
        lba_command(&mut h, 0, 1, 0xec);
        outb(&mut h, 0x3f6, 0x02);
        assert!(h.sync().is_empty());
    }

    #[test]
    fn hostile_widths_on_byte_registers_are_refused_and_change_nothing() {
        let (mut h, clock) = legacy_host(Some(IdeBackend::new(MemBackend::new(8))));
        init_pic(&mut h);
        outb(&mut h, 0x3ff, 0x5a); // scratch register
        let before = h.report();
        let mut refused = 0;
        for port in [
            0x20u16, 0x21, 0xa0, 0xa1, 0x4d0, 0x40, 0x43, 0x3f8, 0x3f9, 0x3fa, 0x3fb, 0x3fc, 0x3fd,
            0x3ff, 0x1f1, 0x1f2, 0x1f7, 0x3f6,
        ] {
            for size in [2u8, 4] {
                let read = h.port_io(port, access(false, size), 0x1122_3344_5566_7788);
                assert_eq!(
                    read,
                    if size == 2 {
                        0x1122_3344_5566_ffff
                    } else {
                        0xffff_ffff
                    },
                    "in {port:#x} width {size} reads all ones of the width"
                );
                assert_eq!(
                    h.port_io(port, access(true, size), 0x1122_3344_5566_7788),
                    0x1122_3344_5566_7788
                );
                refused += 2;
            }
        }
        let after = h.report();
        assert_eq!(after.refused - before.refused, refused);
        let (b, a) = (before.legacy.unwrap(), after.legacy.unwrap());
        assert_eq!(
            (
                b.pic_accesses,
                b.pit_accesses,
                b.uart_accesses,
                b.ide_accesses
            ),
            (
                a.pic_accesses,
                a.pit_accesses,
                a.uart_accesses,
                a.ide_accesses
            ),
            "a refused access reaches no device"
        );
        assert_eq!(inb(&mut h, 0x3ff), 0x5a, "scratch survives a 16-bit write");
        assert_eq!(inb(&mut h, 0x21), 0x00, "the mask survives a 16-bit write");
        clock.advance(Duration::from_secs(1));
        assert!(h.sync().is_empty());
        assert_eq!(after.log.len().min(LOG_LIMIT), after.log.len());
    }

    #[test]
    fn unknown_ports_and_a_flood_of_every_width_never_panic_and_stay_bounded() {
        let (mut h, clock) = legacy_host(Some(IdeBackend::new(MemBackend::new(16))));
        // A deterministic xorshift over ports near and on every claimed range.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let ports = [
            0x20u16, 0x21, 0xa0, 0xa1, 0x4d0, 0x4d1, 0x40, 0x41, 0x42, 0x43, 0x3f8, 0x3f9, 0x3fa,
            0x3fb, 0x3fc, 0x3fd, 0x3fe, 0x3ff, 0x1ef, 0x1f0, 0x1f1, 0x1f2, 0x1f3, 0x1f4, 0x1f5,
            0x1f6, 0x1f7, 0x1f8, 0x3f6, 0x3f7, 0x0000, 0xffff, 0x70, 0x71,
        ];
        let mut deliveries = 0usize;
        let mut syncs = 0usize;
        for i in 0..60_000u32 {
            let r = next();
            let port = ports[usize::try_from(r % ports.len() as u64).unwrap()];
            let size = [1u8, 2, 4, 1][((r >> 16) % 4) as usize];
            let write = (r >> 20) & 1 == 1;
            h.port_io(port, access(write, size), next());
            if i % 7 == 0 {
                clock.advance(Duration::from_micros(next() % 5000));
                syncs += 1;
                deliveries += h.sync().len();
            }
            if i % 50 == 0 {
                // A guest that ends interrupts keeps the lines moving.
                outb(&mut h, 0x20, 0x20);
                outb(&mut h, 0xa0, 0x20);
            }
        }
        assert!(deliveries <= syncs * MAX_ACKS_PER_SYNC);
        let report = h.report();
        assert!(report.log.len() <= LOG_LIMIT);
        assert!(report.legacy.unwrap().com1_output.len() <= COM1_OUTPUT_CAP);
    }

    #[test]
    fn a_stream_of_transmitted_bytes_beyond_the_cap_is_counted_not_kept() {
        let (mut h, _) = legacy_host(None);
        let n = COM1_OUTPUT_CAP + 1000;
        for _ in 0..n {
            h.port_io(0x3f8, access(true, 1), u64::from(b'x'));
        }
        let report = h.report().legacy.unwrap();
        assert_eq!(report.com1_output.len(), COM1_OUTPUT_CAP);
        assert_eq!(report.com1_output_dropped, 1000);
        assert_eq!(report.com1_tx_total, n as u64);
    }

    #[test]
    fn serve_port_gives_a_0x43_write_to_both_pits_and_each_keeps_its_own_channel() {
        use crate::bus::PortBus;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock.clone());
        init_pic(&mut h);
        let put = |h: &mut ChipsetHost, bus: &mut PortBus, port: u16, value: u8| {
            h.serve_port(bus, port, access(true, 1), u64::from(value))
        };
        // Channel 0 through the chipset, 1 ms; its port is not the bus's.
        put(&mut h, &mut bus, 0x43, 0x34);
        put(&mut h, &mut bus, 0x40, 0xa9);
        put(&mut h, &mut bus, 0x40, 0x04);
        // Channel 2: write only a low byte, then a new control word must restart the low/high toggle on the bus's model.
        bus.write(0x42, 0x34); // 0x42 is the bus's alone
        h.serve_port(&mut bus, 0x43, access(true, 1), 0xb0); // select 2, lo/hi, mode 0
        bus.write(0x42, 0x10);
        bus.write(0x42, 0x00);
        // Latch the channel-2 count (select 2, access 0) and read it back through the bus.
        h.serve_port(&mut bus, 0x43, access(true, 1), 0x80);
        let low = bus.read(0x42, access(false, 1));
        let high = bus.read(0x42, access(false, 1));
        assert_eq!(
            (high << 8) | low,
            0x0010,
            "the 0xb0 word reached the channel-2 model"
        );
        // Channel 0 was not disturbed by either.
        clock.advance(Duration::from_micros(1500));
        assert_eq!(vectors(&h.sync()), [0x20]);
        assert_eq!(bus.counts().get(&0x43), Some(&3));
        assert_eq!(bus.counts().get(&0x40), Some(&2));
        // A read of 0x43 is the chipset's alone and is counted once.
        let rax = h.serve_port(&mut bus, 0x43, access(false, 1), 0);
        assert_eq!(rax & 0xff, 0xff);
        assert_eq!(bus.counts().get(&0x43), Some(&4));
        let report = h.report().legacy.unwrap();
        assert_eq!((report.pit_shared_writes, report.pit_foreign), (3, 2));
    }

    #[test]
    fn the_config_rules_for_the_legacy_fields() {
        use crate::assemble::VmConfig;
        let mut c = VmConfig::default();
        assert_eq!(c.check_legacy(), Ok(()));
        c.legacy_irq = true;
        assert!(c.check_legacy().unwrap_err().contains("chipset"));
        c.chipset = true;
        assert_eq!(c.check_legacy(), Ok(()));
        c.ide = Some(IdeFactory::new(|| IdeBackend::new(MemBackend::new(1))));
        assert_eq!(c.check_legacy(), Ok(()));
        c.legacy_irq = false;
        assert!(c.check_legacy().unwrap_err().contains("legacy_irq"));
        c.ide = None;
        c.com1_input = vec![1];
        assert!(c.check_legacy().unwrap_err().contains("com1_input"));
        let cloned = VmConfig {
            ide: Some(IdeFactory::new(|| IdeBackend::new(MemBackend::new(2)))),
            ..VmConfig::default()
        };
        let disk = cloned.clone().ide.unwrap().make();
        assert_eq!(disk.len_sectors(), 2);
    }

    fn serve_out(h: &mut ChipsetHost, bus: &mut crate::bus::PortBus, port: u16, bytes: &[u8]) {
        for &byte in bytes {
            h.serve_port(bus, port, access(true, 1), u64::from(byte));
        }
    }

    #[test]
    fn com1_bytes_reach_the_bus_serial_device_once_in_order_and_are_counted() {
        use crate::bus::PortBus;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock);
        serve_out(&mut h, &mut bus, 0x3f8, b"login:");
        // Reads, other registers and other devices add nothing.
        h.serve_port(&mut bus, 0x3fd, access(false, 1), 0);
        serve_out(&mut h, &mut bus, 0x3f9, &[0x01]);
        serve_out(&mut h, &mut bus, 0x20, &[0x11]);
        assert_eq!(bus.uart().output(), b"login:");
        assert_eq!(bus.uart().total_written(), 6);
        // The chipset owns the port: the bus counted each access once and its own device answered none.
        assert_eq!(bus.counts().get(&0x3f8), Some(&6));
        let report = h.report().legacy.unwrap();
        assert_eq!(report.com1_output, b"login:");
        assert_eq!((report.com1_merged, report.com1_merge_dropped), (6, 0));
        assert!(h.claims_port_here(0x3f8) && h.claims_port_here(0x3ff));
    }

    #[test]
    fn a_transmit_with_the_divisor_latch_set_is_not_output_and_is_not_merged() {
        use crate::bus::PortBus;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock);
        serve_out(&mut h, &mut bus, 0x3fb, &[0x80]); // DLAB
        serve_out(&mut h, &mut bus, 0x3f8, &[0x0c]); // divisor low
        serve_out(&mut h, &mut bus, 0x3fb, &[0x03]);
        serve_out(&mut h, &mut bus, 0x3f8, b"ok");
        assert_eq!(bus.uart().output(), b"ok");
        assert_eq!(h.report().legacy.unwrap().com1_merged, 2);
    }

    #[test]
    fn without_the_legacy_devices_serve_port_leaves_the_bus_serial_device_to_the_bus() {
        use crate::bus::PortBus;
        let clock = Arc::new(ManualClock::new());
        let mut h = ChipsetHost::new(clock.clone(), BASE);
        let mut bus = PortBus::new(clock);
        assert!(!h.claims_port_here(0x3f8));
        bus.write(0x3f8, u32::from(b'A'));
        serve_out(&mut h, &mut bus, 0x70, &[0x0a]);
        bus.write(0x3f8, u32::from(b'B'));
        assert_eq!(bus.uart().output(), b"AB");
        assert!(h.report().legacy.is_none());
    }

    #[test]
    fn bytes_from_both_devices_land_in_the_order_they_arrived() {
        use crate::bus::PortBus;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock);
        bus.write(0x3f8, u32::from(b'A'));
        serve_out(&mut h, &mut bus, 0x3f8, b"BC");
        bus.write(0x3f8, u32::from(b'D'));
        serve_out(&mut h, &mut bus, 0x3f8, b"E");
        assert_eq!(bus.uart().output(), b"ABCDE");
        assert_eq!(h.report().legacy.unwrap().com1_merged, 3);
    }

    #[test]
    fn the_serial_cap_is_shared_and_what_it_refuses_is_counted_as_merge_dropped() {
        use crate::bus::PortBus;
        use crate::devices::Uart16550;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock);
        for _ in 0..Uart16550::MAX_OUTPUT - 10 {
            bus.write(0x3f8, u32::from(b'.'));
        }
        serve_out(&mut h, &mut bus, 0x3f8, &[b'x'; 30]);
        assert_eq!(bus.uart().output().len(), Uart16550::MAX_OUTPUT);
        assert_eq!(bus.uart().dropped(), 20);
        let report = h.report().legacy.unwrap();
        assert_eq!((report.com1_merged, report.com1_merge_dropped), (10, 20));
        assert_eq!(report.com1_merged + report.com1_merge_dropped, 30);
    }

    #[test]
    fn a_flood_past_both_caps_keeps_the_cap_and_counts_every_other_byte() {
        use crate::bus::PortBus;
        use crate::devices::Uart16550;
        let (mut h, clock) = legacy_host(None);
        let mut bus = PortBus::new(clock);
        let n = Uart16550::MAX_OUTPUT + 70_000;
        for _ in 0..n {
            h.serve_port(&mut bus, 0x3f8, access(true, 1), u64::from(b'z'));
        }
        assert_eq!(bus.uart().output().len(), Uart16550::MAX_OUTPUT);
        let report = h.report().legacy.unwrap();
        assert_eq!(report.com1_merged, Uart16550::MAX_OUTPUT as u64);
        assert_eq!(report.com1_merge_dropped, 70_000);
        assert_eq!(report.com1_tx_total, n as u64);
    }
}

// ==== survivors3: round 3 of the mutation audit (docs/mutation-audit-round3-2026-12-20.md); appended, nothing above touched ====

mod survivors3 {
    use super::*;
    use crate::bus::PortBus;

    fn legacy() -> (ChipsetHost, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        let h = ChipsetHost::new(clock.clone(), BASE).with_legacy(None, &[]);
        (h, clock)
    }

    fn out3f8(h: &mut ChipsetHost, byte: u8) {
        h.port_io(
            0x3f8,
            IoAccess {
                write: true,
                size: 1,
            },
            u64::from(byte),
        );
    }

    #[test]
    fn the_pending_buffer_keeps_exactly_the_cap_and_counts_the_bytes_it_had_no_room_for() {
        // chipset_host.rs:330 `self.pending.len() < COM1_OUTPUT_CAP` -> `<=`; :333 `pending_lost.saturating_add(1)`
        // -> `(0)`. One byte of room: the first transmitted byte is kept, the next two are lost.
        let (mut h, _) = legacy();
        h.legacy.as_mut().unwrap().pending = vec![b'.'; COM1_OUTPUT_CAP - 1];
        out3f8(&mut h, b'a');
        let l = h.legacy.as_ref().unwrap();
        assert_eq!((l.pending.len(), l.pending_lost), (COM1_OUTPUT_CAP, 0));
        assert_eq!(l.pending.last(), Some(&b'a'));
        out3f8(&mut h, b'b');
        out3f8(&mut h, b'c');
        let l = h.legacy.as_ref().unwrap();
        assert_eq!((l.pending.len(), l.pending_lost), (COM1_OUTPUT_CAP, 2));
        assert_eq!(l.pending.last(), Some(&b'a'));
    }

    #[test]
    fn a_merge_counts_the_lost_bytes_once_even_with_nothing_pending() {
        // chipset_host.rs merge_com1: the `lost` term of com1_merge_dropped removed; `l.pending_lost == 0` -> `!= 0` in
        // the early return; `std::mem::take(&mut l.pending_lost)` -> a plain copy (never reset).
        let (mut h, clock) = legacy();
        let mut bus = PortBus::new(clock);
        {
            let l = h.legacy.as_mut().unwrap();
            l.pending.clear();
            l.pending_lost = 5;
        }
        h.merge_com1(&mut bus);
        let r = h.report().legacy.unwrap();
        assert_eq!((r.com1_merged, r.com1_merge_dropped), (0, 5));
        assert_eq!(h.legacy.as_ref().unwrap().pending_lost, 0);
        // A second merge has nothing new: the five are not counted twice.
        h.merge_com1(&mut bus);
        let r = h.report().legacy.unwrap();
        assert_eq!((r.com1_merged, r.com1_merge_dropped), (0, 5));
        // Bytes and a lost count together: both are added.
        {
            let l = h.legacy.as_mut().unwrap();
            l.pending = b"xy".to_vec();
            l.pending_lost = 3;
        }
        h.merge_com1(&mut bus);
        let r = h.report().legacy.unwrap();
        assert_eq!((r.com1_merged, r.com1_merge_dropped), (2, 8));
        assert_eq!(bus.uart().output(), b"xy");
        assert!(h.legacy.as_ref().unwrap().pending.is_empty());
    }

    #[test]
    fn an_edge_for_pin_24_is_dropped_and_noted_and_pin_23_is_delivered() {
        // chipset_host.rs:670 `usize::from(pin) >= PINS` -> `>`: pin 24 is one past the 24-entry table.
        let (mut h, _) = host();
        h.pulse(24);
        let r = h.report();
        assert_eq!(r.dropped, 1);
        assert_eq!(r.log, ["an edge for pin 24, which the I/O APIC lacks"]);
        assert!(h.sync().is_empty());
        route(&mut h, 23, 0x57, false);
        h.pulse(23);
        let sent = h.sync();
        assert_eq!(sent.iter().map(|c| c.vector).collect::<Vec<_>>(), [0x57]);
        assert_eq!(h.report().dropped, 1);
    }
}

#[test]
fn the_guest_driven_counters_saturate_instead_of_wrapping() {
    let (mut h, _) = host();
    h.stats.ioapic_accesses = u32::MAX;
    h.stats.hpet_accesses = u32::MAX;
    h.stats.rtc_accesses = u32::MAX;
    h.stats.refused = u32::MAX;
    h.stats.eois = u32::MAX;
    h.stats.request_failures = u32::MAX;
    h.stats.dropped = u32::MAX;
    h.stats.ioapic_deliveries = u32::MAX;
    h.stats.level_deliveries = u32::MAX;
    h.stats.hpet_fires = u32::MAX;
    h.stats.hpet_messages = u32::MAX;
    // One more of each access the guest can make.
    assert!(h.mmio_read(IOAPIC_BASE, 4).is_some());
    assert!(h.mmio_write(IOAPIC_BASE, 4, 0));
    assert!(h.mmio_read(HPET_BASE, 4).is_some());
    assert!(h.mmio_write(HPET_BASE + 0x10, 4, 0));
    h.port_io(0x70, WRITE1, 0);
    h.mmio_read(IOAPIC_BASE, 3); // a hostile size: refused
    h.eoi(0x40);
    h.request_failed(
        &InterruptControl::from_msi(0xFEE0_0000, 0x40).unwrap(),
        "test",
    );
    // A pin the I/O APIC lacks, and a routed edge: dropped and delivered.
    h.pulse(255);
    route(&mut h, 3, 0x41, true);
    h.pulse(3);
    let s = &h.stats;
    assert_eq!(s.ioapic_accesses, u32::MAX);
    assert_eq!(s.hpet_accesses, u32::MAX);
    assert_eq!(s.rtc_accesses, u32::MAX);
    assert_eq!(s.refused, u32::MAX);
    assert_eq!(s.eois, u32::MAX);
    assert_eq!(s.request_failures, u32::MAX);
    assert_eq!(s.dropped, u32::MAX);
    assert_eq!(s.ioapic_deliveries, u32::MAX);
    assert_eq!(s.level_deliveries, u32::MAX);
}

// ---- ide_compat: begin ----
mod ide_channel {
    use super::*;
    use hypervkit_virtio::blk::MemBackend;

    fn access(write: bool, size: u8) -> IoAccess {
        IoAccess { write, size }
    }

    fn outb(h: &mut ChipsetHost, port: u16, value: u8) {
        h.port_io(port, access(true, 1), u64::from(value));
    }

    fn inb(h: &mut ChipsetHost, port: u16) -> u8 {
        (h.port_io(port, access(false, 1), 0) & 0xff) as u8
    }

    fn host(disk: bool, cd: bool, compat: AtaCompat) -> ChipsetHost {
        let mut h = ChipsetHost::new(Arc::new(ManualClock::new()), 1_800_000_000).with_legacy_ide(
            disk.then(|| IdeBackend::new(MemBackend::new(8))),
            cd.then(|| IdeBackend::new(MemBackend::new(16))),
            &[],
            compat,
        );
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

    /// Device 1 answers `IDENTIFY PACKET DEVICE` with 512 bytes and IRQ 14; returns word 0.
    fn identify_packet(h: &mut ChipsetHost) -> u16 {
        outb(h, 0x3f6, 0x00);
        outb(h, 0x1f6, 0xb0);
        assert_eq!(
            (inb(h, 0x1f4), inb(h, 0x1f5)),
            (0x14, 0xeb),
            "ATAPI signature"
        );
        outb(h, 0x1f7, 0xa1);
        let vectors: Vec<u32> = h.sync().iter().map(|c| c.vector).collect();
        assert_eq!(vectors, [0x2e], "the CD drives IRQ 14 while selected");
        let first = h.port_io(0x1f0, access(false, 2), 0);
        for _ in 1..256 {
            h.port_io(0x1f0, access(false, 2), 0);
        }
        u16::try_from(first).unwrap()
    }

    #[test]
    fn the_cdrom_is_device_1_beside_the_disk_and_the_disk_still_answers_as_device_0() {
        let mut h = host(true, true, AtaCompat::Legacy);
        assert_eq!(identify_packet(&mut h), 0x8580);
        outb(&mut h, 0x1f6, 0xa0);
        outb(&mut h, 0x1f7, 0xec);
        assert_eq!(inb(&mut h, 0x1f7) & 0x08, 0x08, "the disk identifies");
        let report = h.report().legacy.unwrap();
        assert_eq!(report.ide_compat, AtaCompat::Legacy);
        assert_eq!(report.ide_cdrom.map(|c| c.data_words), Some(256));
        assert!(report.ide.is_some());
    }

    #[test]
    fn a_cdrom_alone_claims_the_ports_and_reports_no_disk() {
        let mut h = host(false, true, AtaCompat::Legacy);
        for port in [0x1f0, 0x1f7, 0x3f6] {
            assert!(h.claims_port_here(port), "{port:#x}");
        }
        assert_eq!(inb(&mut h, 0x1f7), 0, "no device 0");
        assert_eq!(identify_packet(&mut h), 0x8580);
        let report = h.report().legacy.unwrap();
        assert_eq!(report.ide, None);
        assert_eq!(report.ide_compat, AtaCompat::Strict, "there is no disk");
        assert!(report.ide_cdrom.is_some());
    }

    #[test]
    fn without_a_cdrom_device_1_is_the_disk_as_before_and_none_is_reported() {
        let mut h = host(true, false, AtaCompat::Strict);
        outb(&mut h, 0x1f6, 0xb0);
        assert_ne!((inb(&mut h, 0x1f4), inb(&mut h, 0x1f5)), (0x14, 0xeb));
        assert_eq!(h.report().legacy.unwrap().ide_cdrom, None);
        assert!(!host(false, false, AtaCompat::Strict).claims_port_here(0x1f0));
    }
}

mod ide_compat {
    use super::*;
    use hypervkit_virtio::blk::MemBackend;

    fn status_after(compat: AtaCompat, command: u8) -> (u8, u8) {
        let clock = Arc::new(ManualClock::new());
        let ide = Some(IdeBackend::new(MemBackend::new(8)));
        let mut h = ChipsetHost::new(clock, BASE).with_legacy_compat(ide, &[], compat);
        h.port_io(
            0x1f7,
            IoAccess {
                write: true,
                size: 1,
            },
            u64::from(command),
        );
        let read = |h: &mut ChipsetHost, port| {
            (h.port_io(
                port,
                IoAccess {
                    write: false,
                    size: 1,
                },
                0,
            ) & 0xff) as u8
        };
        let status = read(&mut h, 0x1f7);
        let error = read(&mut h, 0x1f1);
        (status, error)
    }

    #[test]
    fn the_level_reaches_the_disk_and_the_default_is_strict() {
        // RECALIBRATE (0x10, unconfirmed): aborted when strict, completed when legacy.
        let (strict, strict_error) = status_after(AtaCompat::Strict, 0x10);
        assert_eq!(strict & 0x01, 0x01, "ERR");
        assert_ne!(strict_error, 0);
        let (legacy, legacy_error) = status_after(AtaCompat::Legacy, 0x10);
        assert_eq!(legacy & 0x01, 0, "no ERR");
        assert_eq!(legacy_error, 0);
        // `with_legacy` is the strict one.
        let clock = Arc::new(ManualClock::new());
        let ide = Some(IdeBackend::new(MemBackend::new(8)));
        let mut h = ChipsetHost::new(clock, BASE).with_legacy(ide, &[]);
        h.port_io(
            0x1f7,
            IoAccess {
                write: true,
                size: 1,
            },
            0x10,
        );
        assert_eq!(
            h.port_io(
                0x1f7,
                IoAccess {
                    write: false,
                    size: 1
                },
                0
            ) & 1,
            1
        );
        assert_eq!(h.report().legacy.unwrap().ide_compat, AtaCompat::Strict);
    }

    #[test]
    fn the_report_carries_the_level_and_ide_compat_needs_a_disk_in_the_config() {
        use crate::assemble::VmConfig;
        let clock = Arc::new(ManualClock::new());
        let ide = Some(IdeBackend::new(MemBackend::new(8)));
        let h = ChipsetHost::new(clock, BASE).with_legacy_compat(ide, &[], AtaCompat::Legacy);
        assert_eq!(h.report().legacy.unwrap().ide_compat, AtaCompat::Legacy);
        let mut c = VmConfig {
            chipset: true,
            legacy_irq: true,
            ide_compat: AtaCompat::Legacy,
            ..VmConfig::default()
        };
        assert!(c.check_legacy().unwrap_err().contains("ide_compat"));
        c.ide = Some(IdeFactory::new(|| IdeBackend::new(MemBackend::new(1))));
        assert_eq!(c.check_legacy(), Ok(()));
    }
}
// ---- ide_compat: end ----

mod com1 {
    use super::*;
    use crate::bus::PortBus;
    use std::sync::Arc;

    /// A chipset with the receiving COM1 and pin 4 routed to vector 0x31, edge, and the bus it merges output into.
    fn com1() -> (ChipsetHost, PortBus) {
        let (h, clock) = host();
        let mut h = h.with_com1_receiver().without_rtc();
        route(&mut h, COM1_PIN, 0x31, false);
        (h, PortBus::new(clock as Arc<dyn Clock>))
    }

    fn out(h: &mut ChipsetHost, bus: &mut PortBus, port: u16, value: u8) {
        h.serve_port(bus, port, WRITE1, u64::from(value));
    }

    fn inp(h: &mut ChipsetHost, bus: &mut PortBus, port: u16) -> u8 {
        h.serve_port(bus, port, READ1, 0).to_le_bytes()[0]
    }

    /// DTR, RTS and OUT2, then the receive interrupt on.
    fn open(h: &mut ChipsetHost, bus: &mut PortBus) {
        out(h, bus, 0x3fc, 0x0b);
        out(h, bus, 0x3f9, 0x01);
    }

    fn vectors(h: &mut ChipsetHost) -> Vec<u32> {
        h.sync().iter().map(|c| c.vector).collect()
    }

    #[test]
    fn only_com1_is_claimed_and_the_rtc_can_be_left_to_the_bus() {
        let (h, _) = com1();
        assert!(h.claims_port_here(0x3f8) && h.claims_port_here(0x3ff));
        assert!(!h.claims_port_here(0x3f7) && !h.claims_port_here(0x400));
        assert!(!h.claims_port_here(0x70) && !h.claims_port_here(0x71));
        assert!(!h.claims_port_here(0x20) && !h.claims_port_here(0x40));
        let (with_rtc, _) = host();
        let with_rtc = with_rtc.with_com1_receiver();
        assert!(with_rtc.claims_port_here(0x70) && with_rtc.claims_port_here(0x3f8));
        let (plain, _) = host();
        assert!(!plain.claims_port_here(0x3f8) && plain.claims_port_here(0x70));
    }

    #[test]
    fn without_the_receiver_nothing_takes_input_and_the_report_has_no_com1() {
        let (mut h, _) = host();
        assert_eq!(h.push_com1_input(b"x"), 0);
        assert_eq!(h.com1_queued_input(), 0);
        assert_eq!(h.report().com1, None);
    }

    #[test]
    fn the_legacy_com1_wins_over_the_receiver() {
        let (h, _) = host();
        let h = h.with_legacy(None, &[]).with_com1_receiver();
        assert_eq!(h.report().com1, None);
        assert!(h.report().legacy.is_some());
    }

    #[test]
    fn a_pushed_byte_raises_pin_4_once_and_is_read_from_the_receiver() {
        let (mut h, mut bus) = com1();
        open(&mut h, &mut bus);
        assert!(vectors(&mut h).is_empty());
        assert_eq!(h.push_com1_input(b"hi"), 2);
        assert_eq!(h.com1_queued_input(), 1, "the FIFO is off");
        assert_eq!(vectors(&mut h), [0x31]);
        assert!(vectors(&mut h).is_empty(), "an edge pin fires once");
        assert_eq!(inp(&mut h, &mut bus, 0x3fd) & 1, 1);
        assert_eq!(inp(&mut h, &mut bus, 0x3f8), b'h');
        assert_eq!(inp(&mut h, &mut bus, 0x3f8), b'i');
        assert_eq!(inp(&mut h, &mut bus, 0x3fd) & 1, 0);
        assert!(vectors(&mut h).is_empty());
        // The line fell, so the next byte is a new edge.
        h.push_com1_input(b"!");
        assert_eq!(vectors(&mut h), [0x31]);
        let report = h.report().com1.unwrap();
        assert_eq!(
            (
                report.irq_edges,
                report.input_accepted,
                report.input_dropped
            ),
            (2, 3, 0)
        );
    }

    #[test]
    fn no_interrupt_without_out2_or_the_enable_bit() {
        let (mut h, mut bus) = com1();
        out(&mut h, &mut bus, 0x3f9, 0x01);
        h.push_com1_input(b"a");
        assert!(vectors(&mut h).is_empty(), "OUT2 is clear");
        out(&mut h, &mut bus, 0x3f9, 0x00);
        out(&mut h, &mut bus, 0x3fc, 0x0b);
        assert!(vectors(&mut h).is_empty(), "the receive interrupt is off");
        out(&mut h, &mut bus, 0x3f9, 0x01);
        assert_eq!(vectors(&mut h), [0x31]);
    }

    #[test]
    fn the_transmitter_empty_interrupt_follows_each_byte_and_the_output_reaches_the_bus() {
        let (mut h, mut bus) = com1();
        out(&mut h, &mut bus, 0x3fc, 0x0b);
        out(&mut h, &mut bus, 0x3f9, 0x02);
        assert_eq!(vectors(&mut h), [0x31]);
        assert_eq!(inp(&mut h, &mut bus, 0x3fa), 0x02);
        assert!(vectors(&mut h).is_empty());
        out(&mut h, &mut bus, 0x3f8, b'o');
        assert_eq!(vectors(&mut h), [0x31]);
        inp(&mut h, &mut bus, 0x3fa);
        vectors(&mut h);
        out(&mut h, &mut bus, 0x3f8, b'k');
        assert_eq!(bus.uart().output(), b"ok");
        assert_eq!(h.report().com1.unwrap().tx_total, 2);
    }

    #[test]
    fn wide_accesses_are_refused_and_input_past_the_queue_is_counted() {
        let (mut h, mut bus) = com1();
        let wide = IoAccess {
            write: true,
            size: 2,
        };
        h.serve_port(&mut bus, 0x3f8, wide, u64::from(b'w'));
        assert!(bus.uart().output().is_empty());
        assert_eq!(h.report().refused, 1);
        assert_eq!(h.push_com1_input(&vec![b'x'; 5000]), 4097);
        assert_eq!(h.report().com1.unwrap().input_dropped, 903);
    }
}
