//! A test-only balloon "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_virtio::GuestMemory;
use hvworker_virtio::balloon::{self, BalloonDevice, stat};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::common;
use hvworker_virtio::queue::DESC_F_WRITE;

// The shared driver. `#[path]` because a module named `common` would collide with `hvworker_virtio::pci::common`.
#[path = "common/mod.rs"]
mod virtio_driver;
use virtio_driver::{QSIZE, World};

const INFLATE: usize = balloon::INFLATEQ as usize;
const DEFLATE: usize = balloon::DEFLATEQ as usize;
const STATS: usize = balloon::STATSQ as usize;
const WANT: u64 = F_VERSION_1 | balloon::F_STATS_VQ | balloon::F_DEFLATE_ON_OOM;

fn balloon_world() -> World<BalloonDevice> {
    let mut w = World::new(BalloonDevice::new(QSIZE));
    w.enumerate(0x1045);
    w
}

fn pfns(list: &[u32]) -> Vec<u8> {
    list.iter().flat_map(|p| p.to_le_bytes()).collect()
}

fn stat_entries(list: &[(u16, u64)]) -> Vec<u8> {
    list.iter()
        .flat_map(|(t, v)| {
            let mut e = t.to_le_bytes().to_vec();
            e.extend_from_slice(&v.to_le_bytes());
            e
        })
        .collect()
}

impl World<BalloonDevice> {
    /// The driver adds a device-readable buffer holding `data` at `at` as descriptor `desc` and kicks `q`.
    fn submit(&mut self, q: usize, desc: u16, at: u64, data: &[u8]) {
        assert!(self.mem.write(at, data));
        self.put_desc(q, u64::from(desc), at, data.len() as u32, 0, 0);
        self.publish(q, desc);
        self.kick(q);
    }
}

#[test]
fn the_driver_finds_the_balloon_and_negotiates_its_features() {
    let mut w = balloon_world();
    assert_eq!(w.caps.msix_size, 4, "config + inflateq, deflateq, statsq");
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1
            | F_INDIRECT_DESC
            | F_EVENT_IDX
            | balloon::F_STATS_VQ
            | balloon::F_DEFLATE_ON_OOM
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 3);
    // Without the stats feature offered there are two queues.
    let mut w = World::new(
        BalloonDevice::new(QSIZE)
            .without_stats_vq()
            .without_deflate_on_oom(),
    );
    w.enumerate(0x1045);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(w.offered(), F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX);
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
}

#[test]
fn inflate_records_the_pages_and_acknowledges_with_an_interrupt_on_the_queue_vector() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[0x100, 0x101, 0x7_ffff]));
    assert_eq!(w.take_used(INFLATE), Some((0, 0)));
    assert_eq!(
        w.dev
            .device()
            .inflated_pages()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [0x100, 0x101, 0x7_ffff]
    );
    assert_eq!(w.irqs, [w.msg(1)], "inflateq is mapped to vector 1");
    w.irqs.clear();
    // A second inflate, scattered over two descriptors, and a repeated PFN.
    assert!(w.mem.write(0x8100, &pfns(&[0x200])));
    assert!(w.mem.write(0x8200, &pfns(&[0x200, 0x201])));
    w.put_desc(INFLATE, 1, 0x8100, 4, 1, 2);
    w.put_desc(INFLATE, 2, 0x8200, 8, 0, 0);
    w.publish(INFLATE, 1);
    w.kick(INFLATE);
    assert_eq!(w.take_used(INFLATE), Some((1, 0)));
    assert_eq!(w.dev.device().inflated_pages().len(), 5);
    // The driver then reports its new balloon size with a 4-byte write to actual.
    w.bar_write(w.caps.device + 4, 4, 5);
    assert_eq!(w.dev.device().actual_pages(), 5);
    assert_eq!(w.bar_read(w.caps.device + 4, 4), 5);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn deflate_removes_pages_and_counts_pages_that_were_never_inflated() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[1, 2, 3, 4]));
    w.irqs.clear();
    w.submit(DEFLATE, 0, 0x9000, &pfns(&[2, 4, 99]));
    assert_eq!(w.take_used(DEFLATE), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "deflateq is mapped to vector 2");
    assert_eq!(
        w.dev
            .device()
            .inflated_pages()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [1, 3]
    );
    assert_eq!(w.dev.device().unknown_deflates(), 1);
    // An empty buffer is acknowledged and changes nothing.
    w.submit(DEFLATE, 1, 0x9100, &[]);
    assert_eq!(w.take_used(DEFLATE), Some((1, 0)));
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_new_target_is_read_through_the_config_space_and_raises_the_config_vector() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    assert_eq!(w.bar_read(w.caps.device, 4), 0);
    let gen0 = w.c_read(common::CONFIG_GENERATION, 1);
    assert!(w.dev.device_mut().set_target_pages(0x4000));
    assert!(!w.dev.device_mut().set_target_pages(0x4000), "no change");
    w.dev.config_changed();
    w.collect();
    assert_eq!(w.irqs, [w.msg(0)], "configuration changes use vector 0");
    assert_ne!(w.c_read(common::CONFIG_GENERATION, 1), gen0);
    assert_eq!(w.bar_read(w.caps.device, 4), 0x4000, "num_pages");
    assert_eq!(w.dev.device().target_pages(), 0x4000);
    // The driver cannot change num_pages; actual is writable a byte at a time.
    w.bar_write(w.caps.device, 4, 7);
    assert_eq!(w.bar_read(w.caps.device, 4), 0x4000);
    w.bar_write(w.caps.device + 4, 1, 0x34);
    w.bar_write(w.caps.device + 5, 1, 0x12);
    assert_eq!(w.dev.device().actual_pages(), 0x1234);
    assert_eq!(w.bar_read(w.caps.device + 4, 4), 0x1234);
}

#[test]
fn a_statistics_round_trip_follows_the_device_driven_protocol() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    // Initialisation: the driver adds a buffer and notifies; the device retains it, no interrupt.
    w.submit(
        STATS,
        0,
        0xA000,
        &stat_entries(&[(stat::MEMTOT, 1 << 30), (stat::MEMFREE, 1 << 20)]),
    );
    assert_eq!(w.take_used(STATS), None, "the device holds the buffer");
    assert!(w.irqs.is_empty());
    assert_eq!(w.dev.device().stats().get(&stat::MEMTOT), Some(&(1 << 30)));

    // The host asks; a pump returns the held buffer and interrupts on the statsq vector.
    w.dev.device_mut().request_stats();
    assert!(w.dev.device().stats_pending());
    w.pump();
    assert_eq!(w.take_used(STATS), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(3)], "statsq is mapped to vector 3");
    assert!(!w.dev.device().stats_pending());
    w.irqs.clear();

    // The driver collects fresh statistics (any order, unknown tag) and adds the buffer again.
    w.submit(
        STATS,
        1,
        0xA100,
        &stat_entries(&[
            (stat::AVAIL, 777),
            (0x77, 5),
            (stat::MEMFREE, 4096),
            (stat::MAJFLT, 3),
        ]),
    );
    assert_eq!(w.take_used(STATS), None);
    let s = w.dev.device().stats();
    assert_eq!(s.get(&stat::AVAIL), Some(&777));
    assert_eq!(s.get(&stat::MEMFREE), Some(&4096), "newer value wins");
    assert_eq!(s.get(&stat::MAJFLT), Some(&3));
    assert_eq!(s.get(&0x77), Some(&5), "unknown tags are kept as sent");
    assert_eq!(w.dev.device().stats_updates(), 2);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);

    // A second request completes the same way, with descriptor 1.
    w.dev.device_mut().request_stats();
    w.pump();
    assert_eq!(w.take_used(STATS), Some((1, 0)));
}

#[test]
fn a_stats_request_made_before_the_first_buffer_waits_for_it() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.dev.device_mut().request_stats();
    w.pump();
    assert_eq!(w.take_used(STATS), None);
    assert!(w.dev.device().stats_pending());
    w.submit(STATS, 0, 0xA000, &[]);
    assert_eq!(w.take_used(STATS), Some((0, 0)), "returned at once");
    assert!(!w.dev.device().stats_pending());
}

fn assert_needs_reset(w: &mut World<BalloonDevice>) {
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_buffer_that_is_not_a_whole_number_of_pfns_needs_a_reset() {
    for q in [INFLATE, DEFLATE] {
        let mut w = balloon_world();
        w.enable_msix();
        w.bring_up(WANT, 3);
        w.submit(q, 0, 0x8000, &[1, 0, 0, 0, 2, 0]);
        assert_needs_reset(&mut w);
        assert!(
            w.dev.device().inflated_pages().is_empty(),
            "nothing recorded"
        );
    }
}

#[test]
fn a_device_writable_buffer_on_a_page_queue_needs_a_reset() {
    for q in [INFLATE, DEFLATE] {
        let mut w = balloon_world();
        w.enable_msix();
        w.bring_up(WANT, 3);
        w.put_desc(q, 0, 0x8000, 4, DESC_F_WRITE, 0);
        w.publish(q, 0);
        w.kick(q);
        assert_needs_reset(&mut w);
        assert!(w.dev.device().inflated_pages().is_empty());
    }
}

#[test]
fn a_malformed_stats_buffer_or_a_second_buffer_needs_a_reset() {
    // length not a multiple of 10
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.submit(STATS, 0, 0xA000, &[0u8; 12]);
    assert_needs_reset(&mut w);

    // device-writable
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.put_desc(STATS, 0, 0xA000, 10, DESC_F_WRITE, 0);
    w.publish(STATS, 0);
    w.kick(STATS);
    assert_needs_reset(&mut w);

    // two buffers at once
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.submit(STATS, 0, 0xA000, &stat_entries(&[(stat::MEMTOT, 1)]));
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    w.submit(STATS, 1, 0xA100, &stat_entries(&[(stat::MEMTOT, 2)]));
    assert_needs_reset(&mut w);
    assert_eq!(w.dev.device().stats().get(&stat::MEMTOT), Some(&1));
}

#[test]
fn a_device_reset_empties_the_balloon_but_keeps_the_host_target() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.dev.device_mut().set_target_pages(10);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[1, 2]));
    w.bar_write(w.caps.device + 4, 4, 2);
    w.submit(STATS, 0, 0xA000, &stat_entries(&[(stat::MEMTOT, 9)]));
    w.set_status(0);
    assert!(w.dev.device().inflated_pages().is_empty());
    assert_eq!(w.dev.device().actual_pages(), 0);
    assert!(w.dev.device().stats().is_empty());
    assert_eq!(w.dev.device().target_pages(), 10);
}
