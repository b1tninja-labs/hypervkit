//! The receive ring and the address filter.
#![allow(clippy::cast_possible_truncation)]
mod ne2k_common;
use hypervkit_nic_legacy::ne2k::{MAX_RX_FRAME, Ne2k};
use ne2k_common::{Driver, MAC, frame, mar_for};

fn started(rcr: u8, mar: [u8; 8]) -> Driver {
    let mut d = Driver::new();
    d.probe();
    d.ei_init(true, rcr, mar);
    d
}

#[test]
fn frames_arrive_in_order_with_the_header_the_driver_reads() {
    let mut d = started(0x04, [0; 8]);
    let a = frame(MAC, 100);
    let b = frame([0xff; 6], 300);
    assert!(d.nic.receive(&a));
    assert!(d.nic.irq_asserted());
    assert!(d.nic.receive(&b));
    let (status, next, count) = d.get_hdr(0x4c);
    assert_eq!(status & 1, 1);
    assert_eq!(next, 0x4d);
    assert_eq!(count, 104);
    let got = d.rx_poll();
    assert_eq!(got, vec![a, b]);
    assert_eq!(d.nic.counters().rx_frames, 2);
    d.out(7, 0xff);
    assert!(!d.nic.irq_asserted());
}

#[test]
fn a_short_frame_is_padded_to_sixty_bytes() {
    let mut d = started(0x04, [0; 8]);
    assert!(d.nic.receive(&frame(MAC, 20)));
    let got = d.rx_poll();
    assert_eq!(got[0].len(), 60);
    assert_eq!(&got[0][..20], &frame(MAC, 20)[..]);
}

#[test]
fn the_ring_wraps_and_the_driver_reads_across_the_wrap() {
    let mut d = started(0x04, [0; 8]);
    let mut sent = Vec::new();
    // 52 pages in the ring; frames of 1000 bytes take 4 pages. Drain every few so the ring wraps many times.
    for i in 0..60usize {
        let f = frame(MAC, 900 + (i % 5) * 100);
        assert!(d.nic.receive(&f), "frame {i}");
        sent.push(f);
        if i % 3 == 2 {
            let got = d.rx_poll();
            assert_eq!(got.len(), 3);
            assert_eq!(got, sent[i - 2..=i].to_vec());
        }
    }
    assert!(d.nic.ring_is_valid());
}

#[test]
fn a_boundary_one_page_under_the_ring_is_an_empty_ring() {
    let mut d = started(0x04, [0; 8]);
    // Read one frame at a time until one ends exactly at PSTOP: the next starts at PSTART and BNRY is under it.
    let mut wrapped = false;
    for i in 0..200usize {
        assert!(d.nic.receive(&frame(MAC, 300)), "frame {i}");
        assert_eq!(d.rx_poll().len(), 1);
        let r = d.nic.ring_registers();
        if r.bnry + 1 == r.pstart {
            wrapped = true;
            assert!(d.nic.ring_is_valid());
            assert!(!d.nic.rx_would_overflow(1500));
        }
    }
    assert!(wrapped, "no frame ended at PSTOP: change the size");
    assert_eq!(d.nic.counters().rx_bad_ring, 0);
}

#[test]
fn an_undrained_ring_overflows_sets_the_bit_and_counts() {
    let mut d = started(0x04, [0; 8]);
    let mut accepted = 0;
    for _ in 0..40 {
        if d.nic.receive(&frame(MAC, 1500)) {
            accepted += 1;
        }
    }
    // 1500 bytes need 6 pages; the ring has 52, one of which is never used.
    assert_eq!(accepted, 8);
    assert!(d.nic.counters().rx_overflow >= 32);
    assert_ne!(d.inb(7) & 0x10, 0, "OVW");
    // The frames that made it are intact and the card recovers once the driver drains.
    let got = d.rx_poll();
    assert_eq!(got.len(), 8);
    assert!(d.nic.receive(&frame(MAC, 100)));
    assert_eq!(d.inb(0x0f), 32, "missed-packet tally counts the drops");
    assert_eq!(d.inb(0x0f), 0, "and clears on read");
}

#[test]
fn the_filter_follows_the_rcr_the_driver_set() {
    // Station address and broadcast only.
    let mut d = started(0x04, [0; 8]);
    assert!(d.nic.receive(&frame(MAC, 60)));
    assert!(d.nic.receive(&frame([0xff; 6], 60)));
    assert!(!d.nic.receive(&frame([0x02, 0, 0, 0, 0, 9], 60)));
    assert!(!d.nic.receive(&frame([0x01, 0, 0x5e, 0, 0, 1], 60)));
    assert_eq!(d.nic.counters().rx_filtered, 2);
    // Multicast with a hash: only the address in the table.
    let m = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    let mut d = started(0x0c, mar_for(m));
    assert!(d.nic.receive(&frame(m, 60)));
    assert!(!d.nic.receive(&frame([0x01, 0x00, 0x5e, 0x7f, 0, 2], 60)));
    // All multicast (MAR all ones, as the driver writes for ALLMULTI) and promiscuous.
    let mut d = started(0x0c, [0xff; 8]);
    assert!(d.nic.receive(&frame([0x01, 0x00, 0x5e, 0x7f, 0, 2], 60)));
    d.set_multicast(0x1c, [0xff; 8]);
    assert!(d.nic.receive(&frame([0x02, 9, 9, 9, 9, 9], 60)));
}

#[test]
fn a_monitor_mode_or_stopped_receiver_buffers_nothing() {
    let mut d = Driver::new();
    assert!(!d.nic.receive(&frame(MAC, 60)));
    assert_eq!(d.nic.counters().rx_not_running, 1);
    // The probe leaves the card started but in monitor mode (RCR 0x20): nothing is buffered.
    d.probe();
    assert!(!d.nic.receive(&frame(MAC, 60)));
    assert_eq!(d.nic.counters().rx_monitor_dropped, 1);
    d.ei_init(true, 0x04, [0; 8]);
    d.out(0x0c, 0x20);
    assert!(!d.nic.receive(&frame(MAC, 60)));
    assert_eq!(d.nic.counters().rx_monitor_dropped, 2);
    d.out(0, 0x21);
    assert!(!d.nic.receive(&frame(MAC, 60)));
    assert_eq!(d.nic.counters().rx_not_running, 2);
    assert!(!d.nic.irq_asserted());
}

#[test]
fn size_limits_are_enforced_and_counted() {
    let mut d = started(0x04, [0; 8]);
    assert!(!d.nic.receive(&[0xff; 5]));
    assert!(!d.nic.receive(&[0xff; 1519]));
    assert!(d.nic.receive(&[0xff; 1518]));
    assert_eq!(d.nic.counters().rx_too_short, 1);
    assert_eq!(d.nic.counters().rx_too_long, 1);
}

#[test]
fn a_ring_the_guest_programmed_badly_refuses_every_frame() {
    let mut d = started(0x04, [0; 8]);
    d.out(0, 0x22);
    d.out(2, 0xff); // PSTOP beyond the buffer
    assert!(!d.nic.receive(&frame(MAC, 60)));
    assert_eq!(d.nic.counters().rx_bad_ring, 1);
    d.out(2, 0x80);
    d.out(3, 0x10); // BNRY below the ring
    assert!(!d.nic.receive(&frame(MAC, 60)));
    d.out(3, 0x7f);
    assert!(d.nic.receive(&frame(MAC, 60)));
}

/// netdde's `ei_receive` reads at most 9 frames and then acknowledges PRX and RXE. PRX is an event, not the level of
/// the ring: the frames left behind raise nothing until another one arrives (as a real 8390, unconfirmed (from memory)).
#[test]
fn frames_left_after_the_receive_acknowledgment_wait_for_the_next_arrival() {
    let mut d = started(0x04, [0; 8]);
    d.out(0x0f, 0x3f);
    for i in 0..12 {
        assert!(d.nic.receive(&frame(MAC, 60 + i)));
    }
    assert_eq!(d.rx_poll_at_most(9).len(), 9);
    d.out(7, 0x05);
    assert!(
        !d.nic.irq_asserted(),
        "three unread frames must not raise PRX"
    );
    assert!(d.nic.receive(&frame(MAC, 100)));
    assert!(d.nic.irq_asserted());
    assert_eq!(d.rx_poll_at_most(9).len(), 4);
}

#[test]
fn would_overflow_is_true_exactly_while_the_ring_has_no_room() {
    let mut d = started(0x04, [0; 8]);
    let f = frame(MAC, 1500);
    let mut accepted = 0;
    while !d.nic.rx_would_overflow(f.len()) {
        assert!(d.nic.receive(&f));
        accepted += 1;
    }
    assert_eq!(accepted, 8);
    assert_eq!(d.nic.counters().rx_overflow, 0, "asking changes nothing");
    // A driver that acknowledged the receive interrupt with frames still unread gets it again on request.
    d.out(7, 0xff);
    assert!(!d.nic.irq_asserted());
    d.nic.rx_remind();
    assert!(d.nic.irq_asserted());

    // Stopping a running card with those frames unread is counted once.
    assert_eq!(d.nic.counters().stops_with_unread, 0);
    d.out(0, 0x21);
    d.out(0, 0x21);
    assert_eq!(d.nic.counters().stops_with_unread, 1);
    assert_eq!(d.rx_poll().len(), 8);
    assert!(!d.nic.rx_would_overflow(f.len()));
    // A frame no drain would make room for, or that is dropped for another reason, is not worth keeping.
    assert!(!d.nic.rx_would_overflow(MAX_RX_FRAME + 1));
    assert!(!Ne2k::new(MAC).rx_would_overflow(f.len()));
}
