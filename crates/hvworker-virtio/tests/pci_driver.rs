//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::Space;
use hvworker_virtio::console::{self, ConsoleDevice};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, PciEvent, common, layout};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::{EntropyDevice, GuestMemory};

// The shared driver. `#[path]` because a module named `common` would collide with `hvworker_virtio::pci::common`.
#[path = "common/mod.rs"]
mod virtio_driver;
use virtio_driver::{BAR_BASE, Handler, QSIZE, SLOT, World, q_avail};

const TX: usize = console::TRANSMITQ as usize;
const RX: usize = console::RECEIVEQ as usize;

fn console_world() -> World<ConsoleDevice> {
    let mut w = World::new(ConsoleDevice::new(QSIZE));
    w.enumerate(0x1043);
    w
}

#[test]
fn the_driver_finds_the_console_and_its_structures_through_mechanism_1() {
    let w = console_world();
    assert_eq!(w.caps.common, layout::COMMON);
    assert_eq!(w.caps.notify, layout::NOTIFY);
    assert_eq!(w.caps.notify_mult, u64::from(layout::NOTIFY_OFF_MULTIPLIER));
    assert_eq!(w.caps.isr, layout::ISR);
    assert_eq!(w.caps.device, layout::DEVICE);
    assert_eq!(w.caps.msix_size, 3, "config + two queues");
    assert_eq!(w.caps.msix_table, (0, layout::MSIX_TABLE));
    assert_eq!(w.caps.msix_pba, (0, layout::MSIX_PBA));
    // class 07:80:00 from the device
    let mut w = w;
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x07_80_00);
}

#[test]
fn feature_negotiation_follows_the_common_configuration_rules() {
    let mut w = console_world();
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    let offered = w.offered();
    assert_eq!(offered, F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX);
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
    w.c_write(common::DEVICE_FEATURE_SELECT, 4, 2);
    assert_eq!(
        w.c_read(common::DEVICE_FEATURE, 4),
        0,
        "select 2 presents zero"
    );
    // A driver without VERSION_1: FEATURES_OK does not stick.
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    w.c_write(common::DRIVER_FEATURE, 4, F_INDIRECT_DESC);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.get_status() & status::FEATURES_OK, 0);
}

#[test]
fn transmitted_bytes_reach_the_host_and_the_used_interrupt_arrives_as_msix() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    assert!(w.irqs.is_empty());

    assert!(w.mem.write(0x8000, b"hello "));
    assert!(w.mem.write(0x8100, b"console"));
    w.put_desc(TX, 0, 0x8000, 6, 1, 1); // NEXT
    w.put_desc(TX, 1, 0x8100, 7, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);

    assert_eq!(w.dev.device().output(), b"hello console");
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "transmitq is mapped to vector 2");
    assert!(!w.intx);
    assert_eq!(w.dev.isr_status(), 0, "the ISR is unused with MSI-X");
    assert_eq!(w.dev.device_mut().take_output(), b"hello console");
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn host_input_fills_receive_buffers_the_driver_supplied() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);

    // Input with no buffer waits.
    assert_eq!(w.dev.device_mut().push_input(b"early"), 5);
    w.pump();
    assert_eq!(w.dev.device().pending_input(), 5);
    assert!(w.irqs.is_empty());

    // The driver supplies a 3-byte buffer and notifies the receiveq: it gets the first three bytes.
    w.put_desc(RX, 0, 0x9000, 3, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, 3)));
    assert_eq!(w.mem_bytes(0x9000, 3), b"ear");
    assert_eq!(w.irqs, [w.msg(1)], "receiveq is mapped to vector 1");
    w.irqs.clear();

    // A big buffer then takes the rest, and later input is pumped into a waiting buffer with no kick.
    w.put_desc(RX, 1, 0xA000, 64, DESC_F_WRITE, 0);
    w.publish(RX, 1);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((1, 2)));
    assert_eq!(w.mem_bytes(0xA000, 2), b"ly");
    w.irqs.clear();
    w.put_desc(RX, 2, 0xB000, 64, DESC_F_WRITE, 0);
    w.publish(RX, 2);
    w.kick(RX); // nothing pending: the buffer stays with the device, no used entry
    assert_eq!(w.take_used(RX), None);
    assert!(w.irqs.is_empty());
    w.dev.device_mut().push_input(b"late!");
    w.pump();
    assert_eq!(w.take_used(RX), Some((2, 5)));
    assert_eq!(w.mem_bytes(0xB000, 5), b"late!");
    assert_eq!(w.irqs, [w.msg(1)]);
}

#[test]
fn without_msix_the_isr_byte_and_intx_are_used_and_a_read_clears_it() {
    let mut w = console_world();
    // MSI-X stays disabled.
    w.bring_up(F_VERSION_1, 2);
    assert!(w.mem.write(0x8000, b"x"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert!(w.irqs.is_empty());
    assert!(w.intx, "INT#x asserted");
    assert!(w.dev.intx_level());
    assert_eq!(w.bar_read(w.caps.isr, 1), 1, "queue interrupt");
    assert_eq!(w.bar_read(w.caps.isr, 1), 0, "a read clears it");
    assert!(!w.dev.intx_level());
}

#[test]
fn an_event_mapped_to_no_vector_delivers_nothing() {
    let mut w = console_world();
    w.enable_msix();
    w.negotiate(F_VERSION_1);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, NO_VECTOR);
    w.driver_ok();
    assert!(w.mem.write(0x8000, b"q"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(
        w.dev.device().output(),
        b"q",
        "the buffer was still consumed"
    );
    assert!(w.irqs.is_empty());
    assert!(!w.intx);
}

#[test]
fn a_vector_outside_the_table_reads_back_no_vector() {
    let mut w = console_world();
    w.enable_msix();
    w.negotiate(F_VERSION_1);
    w.c_write(common::CONFIG_MSIX_VECTOR, 2, 3); // the table has 3 entries: 0..=2
    assert_eq!(
        w.c_read(common::CONFIG_MSIX_VECTOR, 2),
        u64::from(NO_VECTOR)
    );
    w.c_write(common::CONFIG_MSIX_VECTOR, 2, 2);
    assert_eq!(w.c_read(common::CONFIG_MSIX_VECTOR, 2), 2);
}

#[test]
fn a_masked_vector_becomes_pending_and_is_delivered_when_unmasked() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.msix_entry(2, 0x42, true); // mask vector 2
    assert!(w.mem.write(0x8000, b"m"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert!(w.irqs.is_empty());
    assert!(
        w.bus
            .function(SLOT)
            .unwrap()
            .msix_table()
            .unwrap()
            .is_pending(2)
    );
    assert_eq!(
        w.bar_read(w.caps.msix_pba.1, 8) & 4,
        4,
        "the PBA bit is visible to the guest"
    );
    w.msix_entry(2, 0x42, false); // unmask
    assert_eq!(w.irqs, [w.msg(2)]);
}

#[test]
fn configuration_space_follows_the_negotiated_features_and_a_change_raises_the_config_vector() {
    let mut w = World::new(ConsoleDevice::new(QSIZE).with_size(80, 25));
    w.enumerate(0x1043);
    w.enable_msix();
    // Before negotiation of F_SIZE the dimensions read as zero.
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(w.bar_read(w.caps.device, 2), 0);
    w.bring_up(F_VERSION_1 | console::F_SIZE, 2);
    assert_eq!(w.bar_read(w.caps.device, 2), 80, "cols");
    assert_eq!(w.bar_read(w.caps.device + 2, 2), 25, "rows");
    assert_eq!(
        w.bar_read(w.caps.device + 4, 4),
        0,
        "max_nr_ports without MULTIPORT"
    );
    let gen0 = w.c_read(common::CONFIG_GENERATION, 1);

    w.dev.device_mut().set_size(132, 50);
    w.dev.config_changed();
    w.collect();
    assert_eq!(
        w.irqs,
        [w.msg(0)],
        "configuration changes use config_msix_vector"
    );
    assert_ne!(w.c_read(common::CONFIG_GENERATION, 1), gen0);
    assert_eq!(w.bar_read(w.caps.device, 2), 132);
    assert_eq!(w.bar_read(w.caps.device + 2, 2), 50);
}

#[test]
fn emergency_write_works_on_an_unconfigured_device_and_only_when_offered() {
    let mut w = World::new(ConsoleDevice::new(QSIZE).with_emergency_write());
    w.enumerate(0x1043);
    // no reset, no status, nothing: "can be written at any time"
    w.bar_write(w.caps.device + 8, 4, u64::from(b'A') | 0xAB00);
    w.bar_write(w.caps.device + 8, 1, u64::from(b'B'));
    assert_eq!(w.dev.device().output(), b"AB");
    let mut w = console_world();
    w.bar_write(w.caps.device + 8, 4, u64::from(b'A'));
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn a_zero_status_write_resets_vectors_queues_and_features() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.set_status(0);
    assert_eq!(w.get_status(), 0);
    assert_eq!(
        w.c_read(common::CONFIG_MSIX_VECTOR, 2),
        u64::from(NO_VECTOR)
    );
    w.c_write(common::QUEUE_SELECT, 2, 1);
    assert_eq!(w.c_read(common::QUEUE_MSIX_VECTOR, 2), u64::from(NO_VECTOR));
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 0);
    assert_eq!(w.c_read(common::QUEUE_SIZE, 2), u64::from(QSIZE));
    assert_eq!(w.c_read(common::QUEUE_DESC, 4), 0);
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 1);
    assert_eq!(w.c_read(common::DRIVER_FEATURE, 4), 0);
    // A kick now is ignored.
    assert!(w.mem.write(0x8000, b"z"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"");
    // And the device can be brought up again.
    w.bring_up(F_VERSION_1, 2);
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"z");
}

#[test]
fn a_device_writable_buffer_in_the_transmitq_sets_needs_reset_and_signals_the_config_vector() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.put_desc(TX, 0, 0x8000, 4, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert!(
        w.irqs.contains(&w.msg(0)),
        "configuration change notification"
    );
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn an_event_idx_and_indirect_negotiation_is_visible_to_the_queues() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1 | F_EVENT_IDX | F_INDIRECT_DESC, 2);
    assert!(w.dev.mmio().negotiated(F_EVENT_IDX | F_INDIRECT_DESC));
    // an indirect table of two buffers
    assert!(w.mem.write(0x8000, b"ab"));
    assert!(w.mem.write(0x8100, b"cd"));
    let mut t = [0u8; 32];
    t[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
    t[8..12].copy_from_slice(&2u32.to_le_bytes());
    t[12..14].copy_from_slice(&1u16.to_le_bytes());
    t[14..16].copy_from_slice(&1u16.to_le_bytes());
    t[16..24].copy_from_slice(&0x8100u64.to_le_bytes());
    t[24..28].copy_from_slice(&2u32.to_le_bytes());
    assert!(w.mem.write(0x9000, &t));
    w.put_desc(TX, 0, 0x9000, 32, 4, 0); // INDIRECT
    w.publish(TX, 0);
    // used_event = 0 so the first used entry crosses it
    assert!(
        w.mem
            .write(q_avail(TX) + 4 + 2 * u64::from(QSIZE), &0u16.to_le_bytes())
    );
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"abcd");
    assert_eq!(w.irqs, [w.msg(2)]);
}

#[test]
fn the_same_transport_serves_the_entropy_device() {
    fn counter(buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
    }
    let mut w = World::new(EntropyDevice::new(counter as fn(&mut [u8]), QSIZE));
    w.enumerate(0x1044);
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0xff_00_00, "default class");
    w.enable_msix();
    assert_eq!(w.caps.msix_size, 2, "config + one queue");
    w.bring_up(F_VERSION_1, 1);
    w.put_desc(0, 0, 0x8000, 16, DESC_F_WRITE, 0);
    w.publish(0, 0);
    w.kick(0);
    assert_eq!(w.take_used(0), Some((0, 16)));
    assert_eq!(w.mem_bytes(0x8000, 4), [1, 2, 3, 4]);
    assert_eq!(w.irqs, [w.msg(1)]);
}

#[test]
fn bar_decoding_stops_when_memory_space_is_disabled() {
    let mut w = console_world();
    w.cfg_write(0x04, 2, 0x0000);
    let mut h = Handler {
        dev: &mut w.dev,
        mem: &mut w.mem,
    };
    let mut b = [0u8; 4];
    assert!(!w.bus.bar_read(Space::Memory, BAR_BASE, &mut b, &mut h));
}

#[test]
fn queue_events_are_reported_to_the_caller() {
    let mut w = console_world();
    w.bring_up(F_VERSION_1, 2);
    w.put_desc(TX, 0, 0x8000, 0, 0, 0);
    w.publish(TX, 0);
    let at = w.caps.notify + u64::from(w.queue_notify_off[TX]) * w.caps.notify_mult;
    let ev = w.dev.bar_write(at, 2, TX as u64, &mut w.mem);
    assert_eq!(ev, PciEvent::QueueNotify(1));
    // 1-byte and 8-byte notifications are not 16-bit writes
    assert_eq!(w.dev.bar_write(at, 1, 1, &mut w.mem), PciEvent::Ignored);
}
