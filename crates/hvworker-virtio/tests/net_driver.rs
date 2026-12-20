//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::net::{self, EchoBackend, LoopbackBackend, NetDevice};
use hvworker_virtio::pci::{NO_VECTOR, common};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::{GuestMemory, VirtioDevice};

// The shared driver. `#[path]` because a module named `common` would collide with `hvworker_virtio::pci::common`.
#[path = "common/mod.rs"]
mod virtio_driver;
use virtio_driver::{QSIZE, World, q_avail, q_used};

const RX: usize = net::RECEIVEQ as usize;
const TX: usize = net::TRANSMITQ as usize;
const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];
const PEER: [u8; 6] = [0x02, 0x00, 0x5e, 0xaa, 0xbb, 0xcc];
const WANT: u64 = F_VERSION_1 | net::F_MAC | net::F_STATUS;

fn frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(payload);
    f
}

fn loop_world() -> World<NetDevice<LoopbackBackend>> {
    let mut w = World::new(NetDevice::new(QSIZE, MAC, LoopbackBackend::new()));
    w.enumerate(0x1041);
    w
}

fn echo_world() -> World<NetDevice<EchoBackend>> {
    let mut w = World::new(NetDevice::new(QSIZE, MAC, EchoBackend::new()));
    w.enumerate(0x1041);
    w
}

/// Give the device a writable receive buffer of `len` bytes at `at` as descriptor `i`.
fn give_rx<D: VirtioDevice>(w: &mut World<D>, i: u16, at: u64, len: u32) {
    w.put_desc(RX, u64::from(i), at, len, DESC_F_WRITE, 0);
    w.publish(RX, i);
}

/// Transmit `pkt` behind a zero header as one two-descriptor chain (header, then frame) starting at `i`.
fn send<D: VirtioDevice>(w: &mut World<D>, i: u16, hdr_at: u64, pkt_at: u64, pkt: &[u8]) {
    assert!(w.mem.write(hdr_at, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(pkt_at, pkt));
    w.put_desc(TX, u64::from(i), hdr_at, 12, 1, i + 1);
    w.put_desc(TX, u64::from(i) + 1, pkt_at, pkt.len() as u32, 0, 0);
    w.publish(TX, i);
    w.kick(TX);
}

#[test]
fn the_driver_finds_the_network_device_through_mechanism_1() {
    let mut w = loop_world();
    assert_eq!(w.caps.msix_size, 3, "config + two queues");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x02_00_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1 | net::F_MAC | net::F_STATUS | F_INDIRECT_DESC | F_EVENT_IDX,
        "MRG_RXBUF, CTRL_VQ, MQ and offloads are not offered"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
}

#[test]
fn mac_and_link_status_are_read_from_device_configuration() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    let d = w.caps.device;
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = w.bar_read(d + i as u64, 1) as u8;
    }
    assert_eq!(mac, MAC);
    assert_eq!(w.bar_read(d + 6, 2), u64::from(net::S_LINK_UP));
    assert_eq!(w.bar_read(d + 8, 2), 1, "max_virtqueue_pairs");

    // Link down, then the configuration change interrupt on vector 0.
    w.dev.device_mut().set_link_up(false);
    w.dev.config_changed();
    w.collect();
    assert_eq!(w.bar_read(d + 6, 2), 0);
    assert_eq!(w.irqs, [w.msg(0)]);
}

#[test]
fn status_reads_zero_when_the_driver_did_not_accept_the_feature() {
    let mut w = loop_world();
    w.bring_up(F_VERSION_1 | net::F_MAC, 2);
    assert_eq!(w.bar_read(w.caps.device + 6, 2), 0);
}

#[test]
fn a_transmitted_frame_reaches_the_backend_without_its_header() {
    let mut w = echo_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"ping");
    send(&mut w, 0, 0x8000, 0x8100, &f);
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "transmitq is on vector 2");
    assert_eq!(w.dev.device().transmitted(), 1);
}

#[test]
fn header_and_frame_in_one_descriptor_work_too() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"one buffer");
    let mut buf = vec![0u8; net::HDR_LEN];
    buf.extend_from_slice(&f);
    assert!(w.mem.write(0x8000, &buf));
    w.put_desc(TX, 0, 0x8000, buf.len() as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().pending(), 1);
}

#[test]
fn a_host_frame_gets_a_header_with_one_buffer_and_the_used_length() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 1526);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None, "nothing to deliver yet");
    let f = frame(MAC, PEER, b"hello guest");
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.pump();
    assert_eq!(w.take_used(RX), Some((0, (net::HDR_LEN + f.len()) as u32)));
    let got = w.mem_bytes(0x9000, net::HDR_LEN + f.len());
    assert_eq!(&got[..10], &[0u8; 10], "flags, gso, lengths, csum all zero");
    assert_eq!(&got[10..12], &1u16.to_le_bytes(), "num_buffers is 1");
    assert_eq!(&got[12..], &f[..]);
    assert_eq!(w.irqs, [w.msg(1)], "receiveq is on vector 1");
}

#[test]
fn a_frame_may_spread_over_several_descriptors_of_one_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    // Header split across the first two descriptors, frame across the second and third.
    w.put_desc(RX, 0, 0x9000, 5, DESC_F_WRITE | 1, 1);
    w.put_desc(RX, 1, 0xA000, 20, DESC_F_WRITE | 1, 2);
    w.put_desc(RX, 2, 0xB000, 100, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    let f = frame(MAC, PEER, &[7u8; 30]);
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.kick(RX);
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    let mut all = w.mem_bytes(0x9000, 5);
    all.extend(w.mem_bytes(0xA000, 20));
    all.extend(w.mem_bytes(0xB000, total as usize - 25));
    assert_eq!(&all[10..12], &1u16.to_le_bytes());
    assert_eq!(&all[12..], &f[..]);
}

#[test]
fn a_ping_like_exchange_comes_back_with_the_addresses_swapped() {
    let mut w = echo_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 1526);
    w.kick(RX);
    let f = frame(PEER, MAC, b"echo request");
    send(&mut w, 0, 0x8000, 0x8100, &f);
    w.pump();
    let (id, len) = w.take_used(RX).expect("the reply arrived");
    assert_eq!((id, len as usize), (0, net::HDR_LEN + f.len()));
    let reply = w.mem_bytes(0x9000 + 12, f.len());
    assert_eq!(&reply[..6], &MAC, "now addressed to the guest");
    assert_eq!(&reply[6..12], &PEER, "from the peer");
    assert_eq!(&reply[12..], &f[12..]);
}

#[test]
fn loopback_round_trip_returns_the_same_frame_in_order() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    let a = frame(MAC, MAC, b"first");
    let b = frame(MAC, MAC, b"second frame");
    send(&mut w, 0, 0x8000, 0x8100, &a);
    send(&mut w, 2, 0x8200, 0x8300, &b);
    assert_eq!(w.dev.device().backend().pending(), 2);
    give_rx(&mut w, 0, 0x9000, 256);
    give_rx(&mut w, 1, 0xA000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, (12 + a.len()) as u32)));
    assert_eq!(w.take_used(RX), Some((1, (12 + b.len()) as u32)));
    assert_eq!(w.mem_bytes(0x9000 + 12, a.len()), a);
    assert_eq!(w.mem_bytes(0xA000 + 12, b.len()), b);
    assert_eq!(
        (w.dev.device().transmitted(), w.dev.device().received()),
        (2, 2)
    );
}

#[test]
fn a_receive_buffer_too_small_drops_the_frame_and_returns_the_buffer_empty() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 20);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, &[1u8; 40]));
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, 0)));
    assert_eq!(w.dev.device().dropped_rx(), 1);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_runt_or_giant_host_frame_is_dropped_before_it_costs_a_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 256);
    let b = w.dev.device_mut().backend_mut();
    b.inject(vec![0u8; 5]);
    b.inject(vec![0u8; net::MAX_FRAME + 1]);
    b.inject(frame(MAC, PEER, b"ok"));
    w.kick(RX);
    assert_eq!(w.dev.device().dropped_rx(), 2);
    assert_eq!(w.take_used(RX), Some((0, 12 + 16)));
}

#[test]
fn a_readable_buffer_in_the_receive_queue_needs_a_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"x"));
    w.put_desc(RX, 0, 0x9000, 256, 0, 0); // no WRITE flag
    w.publish(RX, 0);
    w.kick(RX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_writable_or_headerless_transmit_buffer_needs_a_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(TX, 0, 0x8000, 64, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);

    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(TX, 0, 0x8000, 8, 0, 0); // shorter than the header
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
}

#[test]
fn an_undersize_or_oversize_transmit_needs_a_reset_and_is_not_forwarded() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(
        TX,
        0,
        0x8000,
        (net::HDR_LEN + net::MIN_FRAME - 1) as u32,
        0,
        0,
    );
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
    assert_eq!(w.dev.device().transmitted(), 0);

    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(
        TX,
        0,
        0x8000,
        (net::HDR_LEN + net::MAX_FRAME + 1) as u32,
        0,
        0,
    );
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
}

#[test]
fn reset_forgets_a_frame_held_for_a_missing_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"stale"));
    w.kick(RX); // taken from the backend, no buffer: held
    w.negotiate(WANT); // reset and renegotiate
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.avail_idx[RX] = 1;
    w.kick(RX);
    assert_eq!(w.take_used(RX), None);
}

// ---- review fixes: the virtio-net review (docs/ethernet-nic-plan.md, "virtio-net review fixes") ---------------

const NEXT: u16 = 1;
const INDIRECT: u16 = 4;

/// Write the 64-bit feature word as the driver does, both halves.
fn write_features<D: VirtioDevice>(w: &mut World<D>, f: u64) {
    for sel in 0..2u64 {
        w.c_write(common::DRIVER_FEATURE_SELECT, 4, sel);
        w.c_write(common::DRIVER_FEATURE, 4, (f >> (32 * sel)) & 0xffff_ffff);
    }
}

/// Reset, ACKNOWLEDGE, DRIVER: the state in which the driver may still write features.
fn start<D: VirtioDevice>(w: &mut World<D>) {
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
}

#[test]
fn config_does_not_show_a_feature_the_device_has_not_accepted_yet() {
    let mut w = loop_world();
    start(&mut w);
    write_features(&mut w, F_VERSION_1 | net::F_MAC | net::F_STATUS);
    let d = w.caps.device;
    assert_eq!(
        w.bar_read(d + 6, 2),
        0,
        "FEATURES_OK is not set: the feature bits are not settled"
    );
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.bar_read(d + 6, 2), u64::from(net::S_LINK_UP));
}

#[test]
fn a_feature_set_the_device_refused_does_not_shape_the_configuration_either() {
    let mut w = loop_world();
    start(&mut w);
    // No VERSION_1: FEATURES_OK is refused.
    write_features(&mut w, net::F_MAC | net::F_STATUS);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.get_status() & status::FEATURES_OK, 0);
    assert_eq!(w.bar_read(w.caps.device + 6, 2), 0);
}

#[test]
fn a_queue_enabled_before_features_ok_is_built_from_the_features_the_device_accepted() {
    let mut w = loop_world();
    w.enable_msix();
    start(&mut w);
    // The driver offers EVENT_IDX, sets up and enables both queues, then drops EVENT_IDX before FEATURES_OK.
    write_features(&mut w, F_VERSION_1 | net::F_MAC | F_EVENT_IDX);
    w.map_config_vector(0);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    write_features(&mut w, F_VERSION_1 | net::F_MAC);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_ne!(w.get_status() & status::FEATURES_OK, 0);
    w.driver_ok();
    // With EVENT_IDX, used_event 100 would keep the device silent; without it the (zero) flags say "notify".
    let used_event = q_avail(TX) + 4 + 2 * u64::from(QSIZE);
    assert!(w.mem.write(used_event, &100u16.to_le_bytes()));
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"ping"));
    assert_eq!(w.irqs, [w.msg(2)]);
    assert_eq!(
        w.mem_bytes(q_used(TX) + 4 + 8 * u64::from(QSIZE), 2),
        [0, 0],
        "no avail_event: the queue is not an EVENT_IDX queue"
    );
}

#[test]
fn features_written_after_features_ok_or_driver_ok_change_nothing() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1 | net::F_MAC, 2);
    let d = w.caps.device;
    // After DRIVER_OK the driver adds STATUS and EVENT_IDX anyway.
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    let before = w.c_read(common::DRIVER_FEATURE, 4);
    write_features(
        &mut w,
        F_VERSION_1 | net::F_MAC | net::F_STATUS | F_EVENT_IDX | F_INDIRECT_DESC,
    );
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    assert_eq!(w.c_read(common::DRIVER_FEATURE, 4), before);
    assert_eq!(w.bar_read(d + 6, 2), 0, "STATUS was never accepted");
    // The queue still decides on the available flags, not on used_event: suppressed by flag, quiet at once.
    assert!(w.mem.write(q_avail(TX), &1u16.to_le_bytes()));
    let used_event = q_avail(TX) + 4 + 2 * u64::from(QSIZE);
    assert!(w.mem.write(used_event, &0u16.to_le_bytes()));
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"quiet"));
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert!(w.irqs.is_empty(), "{:?}", w.irqs);
    // An indirect head was not negotiated either.
    w.put_desc(TX, 2, 0x7000, 32, INDIRECT, 0);
    w.publish(TX, 2);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_write_of_zero_to_queue_enable_is_ignored_and_counted() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    assert_eq!(w.dev.queue_enable_zero_ignored(), 0);
    w.c_write(common::QUEUE_SELECT, 2, TX as u64);
    w.c_write(common::QUEUE_ENABLE, 2, 0);
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 1, "still enabled");
    w.c_write(common::QUEUE_SELECT, 2, RX as u64);
    w.c_write(common::QUEUE_ENABLE, 2, 2); // bit 0 clear: a zero in all but name
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 1);
    assert_eq!(w.dev.queue_enable_zero_ignored(), 2);
    // The queue still works.
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"still here"));
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().transmitted(), 1);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_reset_drops_the_frames_the_backend_was_holding_for_the_guest() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    send(&mut w, 0, 0x8000, 0x8100, &frame(MAC, MAC, b"first"));
    send(&mut w, 2, 0x8200, 0x8300, &frame(MAC, MAC, b"second"));
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"from the link"));
    assert_eq!(w.dev.device().backend().pending(), 3);
    w.negotiate(WANT); // reset, then a new session
    assert_eq!(w.dev.device().backend().pending(), 0);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None, "nothing of the old session arrives");
}

#[test]
fn an_echo_peer_forgets_pending_replies_at_reset_but_keeps_the_record() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"ping"));
    w.negotiate(WANT);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None);
    assert_eq!(w.dev.device().backend().seen().len(), 1);
}

#[test]
fn a_guest_that_sends_without_end_cannot_grow_the_echo_peer() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let sent = net::MAX_BACKEND_QUEUE_FRAMES + 44;
    for i in 0..sent {
        let f = frame(PEER, MAC, &(i as u32).to_le_bytes());
        let head = (2 * (i % 4)) as u16;
        send(&mut w, head, 0x8000, 0x8100, &f);
        assert_eq!(w.take_used(TX), Some((u32::from(head), 0)));
    }
    let b = w.dev.device().backend();
    assert_eq!(b.seen().len(), net::MAX_SEEN_FRAMES);
    assert_eq!(b.seen_evicted(), (sent - net::MAX_SEEN_FRAMES) as u64);
    assert_eq!(w.dev.device().dropped_tx_backend(), 44);
    assert_eq!(w.dev.device().transmitted(), sent as u64);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn frames_of_exactly_the_largest_and_smallest_size_go_through_in_both_directions() {
    // Guest to host.
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    for (i, len) in [net::HDR_LEN + net::MAX_FRAME, net::HDR_LEN + net::MIN_FRAME]
        .into_iter()
        .enumerate()
    {
        w.put_desc(TX, i as u64, 0x8000, len as u32, 0, 0);
        w.publish(TX, i as u16);
        w.kick(TX);
        assert_eq!(w.take_used(TX), Some((i as u32, 0)), "{len}");
    }
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().transmitted(), 2);
    assert_eq!(w.dev.device().rejected_tx(), 0);

    // One byte over the largest, and one under the smallest: refused, counted, not forwarded.
    for len in [
        net::HDR_LEN + net::MAX_FRAME + 1,
        net::HDR_LEN + net::MIN_FRAME - 1,
    ] {
        let mut w = loop_world();
        w.bring_up(WANT, 2);
        w.put_desc(TX, 0, 0x8000, len as u32, 0, 0);
        w.publish(TX, 0);
        w.kick(TX);
        assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0, "{len}");
        assert_eq!(w.dev.device().transmitted(), 0);
        assert_eq!(w.dev.device().rejected_tx(), 1);
        assert_eq!(w.dev.resets_requested(), 1);
    }

    // Host to guest: a buffer that fits the largest frame exactly takes it; the frame one byte longer is
    // dropped before it costs a buffer.
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x8000, (net::HDR_LEN + net::MAX_FRAME) as u32);
    let b = w.dev.device_mut().backend_mut();
    b.inject(vec![0x11; net::MAX_FRAME + 1]);
    b.inject(vec![0x22; net::MAX_FRAME]);
    w.kick(RX);
    assert_eq!(w.dev.device().dropped_rx(), 1);
    assert_eq!(
        w.take_used(RX),
        Some((0, (net::HDR_LEN + net::MAX_FRAME) as u32))
    );
    assert_eq!(w.mem_bytes(0x8000 + 12, 1), [0x22]);
    assert_eq!(
        w.mem_bytes(0x8000 + 12 + net::MAX_FRAME as u64 - 1, 1),
        [0x22]
    );
    // The smallest frame in the smallest buffer; one byte less buffer drops it and returns the buffer empty.
    give_rx(&mut w, 1, 0x1A000, (net::HDR_LEN + net::MIN_FRAME) as u32);
    give_rx(
        &mut w,
        2,
        0x1B000,
        (net::HDR_LEN + net::MIN_FRAME - 1) as u32,
    );
    w.dev
        .device_mut()
        .backend_mut()
        .inject(vec![0x33; net::MIN_FRAME]);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(vec![0x44; net::MIN_FRAME]);
    w.kick(RX);
    assert_eq!(
        w.take_used(RX),
        Some((1, (net::HDR_LEN + net::MIN_FRAME) as u32))
    );
    assert_eq!(w.take_used(RX), Some((2, 0)));
    assert_eq!(w.dev.device().dropped_rx(), 2);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_transmit_header_split_across_three_descriptors_is_reassembled() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, &[9u8; 20]);
    // 5 + 5 + 2 bytes of header, then 10 bytes of frame in the same descriptor as the last 2, the rest after.
    assert!(w.mem.write(0x8000, &[0u8; 5]));
    assert!(w.mem.write(0x8100, &[0u8; 5]));
    let mut third = vec![0u8; 2];
    third.extend_from_slice(&f[..10]);
    assert!(w.mem.write(0x8200, &third));
    assert!(w.mem.write(0x8300, &f[10..]));
    w.put_desc(TX, 0, 0x8000, 5, NEXT, 1);
    w.put_desc(TX, 1, 0x8100, 5, NEXT, 2);
    w.put_desc(TX, 2, 0x8200, third.len() as u32, NEXT, 3);
    w.put_desc(TX, 3, 0x8300, (f.len() - 10) as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_receive_header_split_across_three_descriptors_is_filled_in_order() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(RX, 0, 0x9000, 5, DESC_F_WRITE | NEXT, 1);
    w.put_desc(RX, 1, 0xA000, 5, DESC_F_WRITE | NEXT, 2);
    w.put_desc(RX, 2, 0xB000, 100, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    let f = frame(MAC, PEER, &[5u8; 30]);
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.kick(RX);
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    let mut all = w.mem_bytes(0x9000, 5);
    all.extend(w.mem_bytes(0xA000, 5));
    all.extend(w.mem_bytes(0xB000, total as usize - 10));
    assert_eq!(&all[10..12], &1u16.to_le_bytes());
    assert_eq!(&all[12..], &f[..]);
}

#[test]
fn a_transmit_chain_that_is_one_indirect_descriptor_is_served() {
    let mut w = echo_world();
    w.bring_up(WANT | F_INDIRECT_DESC, 2);
    let f = frame(PEER, MAC, b"through a table");
    assert!(w.mem.write(0x8000, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(0x8100, &f));
    // The table: header (NEXT), frame.
    let mut table = [0u8; 32];
    table[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
    table[8..12].copy_from_slice(&(net::HDR_LEN as u32).to_le_bytes());
    table[12..14].copy_from_slice(&NEXT.to_le_bytes());
    table[14..16].copy_from_slice(&1u16.to_le_bytes());
    table[16..24].copy_from_slice(&0x8100u64.to_le_bytes());
    table[24..28].copy_from_slice(&(f.len() as u32).to_le_bytes());
    assert!(w.mem.write(0x7000, &table));
    w.put_desc(TX, 0, 0x7000, 32, INDIRECT, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_zero_length_first_descriptor_is_skipped_over_in_both_directions() {
    // Pinned as the current, lenient behaviour: the chain is read as one byte stream, so an empty descriptor
    // in front of the header costs nothing and is not an error.
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"after an empty one");
    assert!(w.mem.write(0x8100, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(0x8200, &f));
    w.put_desc(TX, 0, 0x8000, 0, NEXT, 1);
    w.put_desc(TX, 1, 0x8100, net::HDR_LEN as u32, NEXT, 2);
    w.put_desc(TX, 2, 0x8200, f.len() as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), std::slice::from_ref(&f));

    w.put_desc(RX, 0, 0x9000, 0, DESC_F_WRITE | NEXT, 1);
    w.put_desc(RX, 1, 0xA000, 256, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    w.kick(RX);
    w.pump();
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    assert_eq!(&w.mem_bytes(0xA000 + 12, f.len())[12..], &f[12..]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn counters_say_how_often_the_driver_was_refused_and_the_device_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    assert_eq!(
        (w.dev.device().rejected_tx(), w.dev.resets_requested()),
        (0, 0)
    );
    w.put_desc(TX, 0, 0x8000, 64, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.dev.device().rejected_tx(), 1);
    assert_eq!(w.dev.resets_requested(), 1);
}

/// A device that always has more to do for its first `left` service calls.
struct Greedy {
    left: u32,
}

impl VirtioDevice for Greedy {
    fn device_id(&self) -> u32 {
        1
    }
    fn device_features(&self) -> u64 {
        0
    }
    fn queue_max(&self) -> Vec<u16> {
        vec![QSIZE]
    }
    fn config(&self, _: u64) -> Vec<u8> {
        vec![0; 4]
    }
    fn service(
        &mut self,
        _: u16,
        _: &mut hvworker_virtio::Queue,
        _: &mut dyn GuestMemory,
    ) -> hvworker_virtio::Served {
        let more_work = self.left > 0;
        self.left = self.left.saturating_sub(1);
        hvworker_virtio::Served {
            more_work,
            ..hvworker_virtio::Served::default()
        }
    }
}

#[test]
fn the_transport_remembers_that_a_queue_stopped_at_its_budget_until_the_next_pump() {
    let mut w = World::new(Greedy { left: 2 });
    w.enumerate(0x1041);
    w.negotiate(F_VERSION_1);
    w.setup_queue(0, NO_VECTOR);
    w.driver_ok();
    assert!(!w.dev.more_work());
    w.kick(0);
    assert!(
        w.dev.more_work(),
        "the notification was served and left work"
    );
    w.pump();
    assert!(w.dev.more_work(), "still work after the pump");
    w.pump();
    assert!(!w.dev.more_work(), "the flag is recomputed by every pump");
}
