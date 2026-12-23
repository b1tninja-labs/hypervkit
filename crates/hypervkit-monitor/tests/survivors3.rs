//! Tests that kill the survivors of the third mutation audit (`docs/mutation-audit-round3-2026-12-20.md`) that sit in
//! `hypervkit-monitor` and are reachable through its public API: the synthetic video and HID devices, the read-only disk's
//! page-range check, string port I/O and the chipset's MMIO window edges. Every test names `file:line old -> new` of the
//! mutant it kills (lines of `4c5c417`). The in-crate survivors (private counters of `chipset_host.rs`, the engine host
//! of `services.rs`, now `hypervkit-ic` `channel.rs`) are in `src/chipset_host/tests.rs` and `hypervkit-ic/src/channel/tests.rs`.

use std::sync::{Arc, Mutex};

use hypervkit_ic::{MAX_LOGGED_PACKETS, MAX_PACKET_BYTES, MAX_PACKETS_PER_PASS};
use hypervkit_monitor::chipset_host::{HPET_BASE, IOAPIC_BASE, RTC_PIN};
use hypervkit_monitor::storvsc::disk::ReadOnlyDisk;
use hypervkit_monitor::storvsc::{StorProfile, StorvscResponder};
use hypervkit_monitor::synthdev::hid::{HidKind, SynthHid};
use hypervkit_monitor::synthdev::proto::hid as hid_proto;
use hypervkit_monitor::synthdev::proto::hid::HidIds;
use hypervkit_monitor::synthdev::proto::video as video_proto;
use hypervkit_monitor::synthdev::video::{self, SynthVideo, VideoConfig};
use hypervkit_monitor::vm::string_io::{
    AddrWidth, MAX_STRING_ELEMENTS, MemFault, StringIoRequest, StringIoStatus, StringMemory,
    StringPort, run_string_io,
};
use hypervkit_monitor::{ChipsetHost, ManualClock};
use hypervkit_virtio::blk::ReadOnlyMemBackend;
use hypervkit_vmbus::probe::ProbeResponder;
use hypervkit_vmbus_protocol::packet::Packet;

// ---- packets ------------------------------------------------------------------------------------------------------

/// An in-band packet that waits for a completion (flag 1, transaction id `txid`) carrying exactly `raw` as its data;
/// `raw` must be a multiple of 8 bytes (the caller chooses the padding).
fn inband(txid: u64, raw: &[u8]) -> Packet {
    assert_eq!(raw.len() % 8, 0);
    let mut bytes = vec![0u8; 16 + raw.len()];
    bytes[0..2].copy_from_slice(&6u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + raw.len() / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..].copy_from_slice(raw);
    Packet::from_bytes(0, bytes).unwrap()
}

/// `raw` zero-padded to the next multiple of 8 and then by `extra` more bytes (a multiple of 8).
fn padded(raw: &[u8], extra: usize) -> Vec<u8> {
    let mut v = raw.to_vec();
    v.resize(raw.len().div_ceil(8) * 8 + extra, 0);
    v
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// A video message: `{type, size}` with `size` including the header, then `body`.
fn vmsg(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&le32(kind));
    m.extend_from_slice(&le32(u32::try_from(8 + body.len()).unwrap()));
    m.extend_from_slice(body);
    m
}

fn negotiated_video() -> SynthVideo {
    let mut v = SynthVideo::new(VideoConfig::standard()).unwrap();
    let out = v.on_packet(&inband(1, &padded(&vmsg(1, &le32(0x0005_0003)), 0)));
    assert_eq!(out.len(), 1);
    assert!(v.negotiated());
    v
}

fn shape_chunk(part: u8, argb: u8, w: u32, h: u32, data: &[u8]) -> Vec<u8> {
    let mut b = vec![part, argb];
    for v in [w, h, 0, 0] {
        b.extend_from_slice(&le32(v));
    }
    b.extend_from_slice(data);
    vmsg(8, &b)
}

// ---- video --------------------------------------------------------------------------------------------------------

#[test]
fn the_video_capacity_constants_are_the_documented_numbers() {
    // video.rs:57 MAX_SHAPE_CHUNK 0x2000 -> 0x2001; :61 MAX_MODE_DIM 8192 -> 8193; :65 MAX_MESSAGE_LEN 0x201a -> 0x201b;
    // :53 MAX_REPLY_LEN 0x18b -> 0x18c (a capacity hint, so only the literal and the reply length can pin it).
    assert_eq!(video_proto::MAX_SHAPE_CHUNK, 0x2000);
    assert_eq!(video::MAX_MODE_DIM, 8192);
    assert_eq!(video_proto::MAX_MESSAGE_LEN, 0x201a);
    assert_eq!(
        video_proto::MAX_MESSAGE_LEN,
        0x1a + video_proto::MAX_SHAPE_CHUNK
    );
    assert_eq!(video_proto::MAX_REPLY_LEN, 0x18b);
    let mut v = negotiated_video();
    let out = v.on_packet(&inband(2, &padded(&vmsg(13, &[4]), 0)));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload.len(), video_proto::MAX_REPLY_LEN);
}

#[test]
fn a_video_message_padded_by_seven_bytes_is_taken_and_by_eight_is_malformed() {
    // video.rs:490 `raw.len() - size >= 8` -> `>`: a packet pads a message to 8 bytes, so 8 spare bytes is one quantum
    // too many. Size 9 in 16 bytes (7 spare) is a resolution request; size 8 in 16 bytes (8 spare) a capability request.
    let mut v = negotiated_video();
    let seven = padded(&vmsg(13, &[1]), 0); // size 9 -> 16 bytes
    assert_eq!((seven.len(), 9), (16, 9));
    assert_eq!(v.on_packet(&inband(2, &seven)).len(), 1);
    assert_eq!(v.stats().resolutions_sent, 1);
    assert_eq!(v.stats().dropped_malformed, 0);
    let eight = padded(&vmsg(15, &[]), 8); // size 8 -> 16 bytes
    assert_eq!(eight.len(), 16);
    assert_eq!(v.on_packet(&inband(3, &eight)).len(), 0);
    assert_eq!(v.stats().dropped_malformed, 1);
    assert_eq!(v.stats().capabilities_sent, 0);
    // With no spare byte at all the same message is answered.
    assert_eq!(v.on_packet(&inband(4, &padded(&vmsg(15, &[]), 0))).len(), 1);
    assert_eq!(v.stats().capabilities_sent, 1);
}

#[test]
fn a_pointer_shape_chunk_of_the_cap_is_taken_and_one_byte_more_is_malformed() {
    // video.rs:57 MAX_SHAPE_CHUNK and :65 MAX_MESSAGE_LEN each + 1: a 32x64 ARGB shape is exactly 0x2000 bytes, so it
    // arrives as one message of 0x201a bytes; 0x2001 data bytes make a message of 0x201b, over the message cap.
    let mut v = negotiated_video();
    let full = vec![7u8; 0x2000];
    let m = shape_chunk(0xff, 1, 32, 64, &full);
    assert_eq!(m.len(), 0x201a);
    let out = v.on_packet(&inband(2, &padded(&m, 0)));
    assert_eq!(out.len(), 1, "the completion that was asked for");
    assert_eq!(v.stats().shapes_completed, 1);
    assert_eq!(
        v.shape().map(|s| (s.width, s.height, s.bytes)),
        Some((32, 64, 0x2000))
    );
    let over = vec![7u8; 0x2001];
    let m = shape_chunk(0xff, 1, 32, 64, &over);
    assert_eq!(m.len(), 0x201b);
    assert_eq!(v.on_packet(&inband(3, &padded(&m, 0))).len(), 0);
    let s = v.stats();
    assert_eq!((s.dropped_malformed, s.refused_invalid), (1, 0));
    assert_eq!(s.shapes_completed, 1);
}

#[test]
fn a_pointer_shape_chunk_with_no_data_bytes_starts_an_assembly() {
    // video.rs:706 `m.len() < HEADER` -> `<=`: a chunk of exactly the 0x1a-byte header is a well-formed empty chunk
    // (taken, answered), not a malformed message; one byte short of the header is malformed.
    let mut v = negotiated_video();
    let empty = shape_chunk(0, 0, 16, 2, &[]);
    assert_eq!(empty.len(), 0x1a);
    let out = v.on_packet(&inband(2, &padded(&empty, 0)));
    assert_eq!(out.len(), 1);
    let s = v.stats();
    assert_eq!(
        (
            s.dropped_malformed,
            s.refused_invalid,
            s.fire_and_forget_acked
        ),
        (0, 0, 1)
    );
    // The assembly goes on: the last chunk completes a mono 16x2 shape of 8 bytes.
    let out = v.on_packet(&inband(
        3,
        &padded(&shape_chunk(0xff, 0, 16, 2, &[0; 8]), 0),
    ));
    assert_eq!(out.len(), 1);
    assert_eq!(v.stats().shapes_completed, 1);
    // One byte short of the header: a message of size 0x19.
    let mut short = shape_chunk(0, 0, 16, 2, &[]);
    short.truncate(0x19);
    short[4..8].copy_from_slice(&le32(0x19));
    assert_eq!(v.on_packet(&inband(4, &padded(&short, 0))).len(), 0);
    assert_eq!(v.stats().dropped_malformed, 1);
}

/// A VRAM location (type 3) of `gpa` and a one-output situation update for a 32-bit mode.
fn vram_location(gpa: u64) -> Vec<u8> {
    let mut b = 1u64.to_le_bytes().to_vec();
    b.push(1);
    b.extend_from_slice(&gpa.to_le_bytes());
    vmsg(3, &b)
}

fn situation(width: u32, height: u32, pitch: u32) -> Vec<u8> {
    let mut b = 1u64.to_le_bytes().to_vec();
    b.push(1); // one output
    b.push(1); // active
    b.extend_from_slice(&le32(0)); // vram offset
    b.push(0x20); // depth
    for v in [width, height, pitch] {
        b.extend_from_slice(&le32(v));
    }
    vmsg(5, &b)
}

#[test]
fn a_mode_of_8192_is_taken_and_of_8193_is_refused_in_each_dimension() {
    // video.rs:645 and :646 `(1..=MAX_MODE_DIM)` with MAX_MODE_DIM 8192 -> 8193.
    let mut v = negotiated_video();
    assert_eq!(
        v.on_packet(&inband(2, &padded(&vram_location(0x1000), 0)))
            .len(),
        1
    );
    let mut id = 10;
    let mut ask = |v: &mut SynthVideo, w: u32, h: u32, pitch: u32| {
        id += 1;
        v.on_packet(&inband(id, &padded(&situation(w, h, pitch), 0)))
            .len()
    };
    // 8192 wide, one line high (the pitch 32768 and the 8 MiB VRAM leave room for it).
    assert_eq!(ask(&mut v, 8192, 1, 8192 * 4), 1);
    assert_eq!(v.mode().map(|m| (m.width, m.height)), Some((8192, 1)));
    assert_eq!(ask(&mut v, 8193, 1, 8193 * 4), 0);
    // 8192 high, one pixel wide.
    assert_eq!(ask(&mut v, 1, 8192, 4), 1);
    assert_eq!(v.mode().map(|m| (m.width, m.height)), Some((1, 8192)));
    assert_eq!(ask(&mut v, 1, 8193, 4), 0);
    assert_eq!(v.stats().refused_invalid, 2);
    assert_eq!(v.stats().situation_acked, 2);
}

// ---- HID ----------------------------------------------------------------------------------------------------------

#[test]
fn a_hid_message_of_exactly_the_cap_is_a_known_size_and_one_byte_more_is_malformed() {
    // hid.rs:55 MAX_MESSAGE_LEN 0x240 -> 0x241 and :424 `t <= MAX_MESSAGE_LEN` -> `<`. The header size field excludes the
    // 8 header bytes, so a total of 0x240 has size 0x238. An unknown type shows which check refused or passed it.
    assert_eq!(hid_proto::MAX_MESSAGE_LEN, 0x240);
    assert_eq!(hid_proto::MAX_REPORT_LEN, 0x238);
    let mut h = SynthHid::new(HidKind::Keyboard, HidIds::default());
    let message = |size_field: u32, total: usize| {
        let mut m = vec![0u8; total];
        m[0..4].copy_from_slice(&le32(99));
        m[4..8].copy_from_slice(&le32(size_field));
        m
    };
    let at_cap = message(0x238, 0x240);
    assert_eq!(h.on_packet(&inband(2, &at_cap)).len(), 0);
    let s = h.stats();
    assert_eq!((s.dropped_unknown_type, s.dropped_malformed), (1, 0));
    // One byte more: size 0x239 is a total of 0x241, in a packet padded to 0x248.
    let over = message(0x239, 0x248);
    assert_eq!(h.on_packet(&inband(3, &over)).len(), 0);
    let s = h.stats();
    assert_eq!((s.dropped_unknown_type, s.dropped_malformed), (1, 1));
    // Eight bytes more than a message needs is one padding quantum too many.
    let spare = message(0x238 - 8, 0x240);
    assert_eq!(h.on_packet(&inband(4, &spare)).len(), 0);
    assert_eq!(h.stats().dropped_malformed, 2);
}

// ---- the read-only disk's page range ------------------------------------------------------------------------------

/// A type-9 packet of one range (`len`, `offset`, `pfns`) carrying an INQUIRY for 36 bytes to the disk.
fn disk_inquiry(txid: u64, len: u32, offset: u32, pfns: &[u64]) -> Packet {
    let mut vstor = vec![0u8; 64];
    vstor[0..4].copy_from_slice(&3u32.to_le_bytes());
    vstor[4..8].copy_from_slice(&1u32.to_le_bytes());
    vstor[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    vstor[20] = 6;
    vstor[21] = 0x14;
    vstor[22] = 1;
    vstor[24..28].copy_from_slice(&36u32.to_le_bytes());
    vstor[28..34].copy_from_slice(&[0x12, 0, 0, 0, 0x24, 0]);
    let payload = 32 + 8 * pfns.len();
    let mut b = vec![0u8; payload + 64];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[2..4].copy_from_slice(&u16::try_from(payload / 8).unwrap().to_le_bytes());
    b[4..6].copy_from_slice(&u16::try_from((payload + 64) / 8).unwrap().to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..28].copy_from_slice(&len.to_le_bytes());
    b[28..32].copy_from_slice(&offset.to_le_bytes());
    for (i, pfn) in pfns.iter().enumerate() {
        b[32 + 8 * i..40 + 8 * i].copy_from_slice(&pfn.to_le_bytes());
    }
    b[payload..].copy_from_slice(&vstor);
    Packet::from_bytes(0, b).unwrap()
}

type Writes = Arc<Mutex<Vec<(u64, usize)>>>;

fn disk_responder() -> (StorvscResponder, Writes) {
    let backend = ReadOnlyMemBackend::from_bytes(vec![0u8; 4096]);
    let disk = ReadOnlyDisk::new(Box::new(backend), [7; 16]).unwrap();
    let writes: Writes = Arc::default();
    let log = Arc::clone(&writes);
    let r = StorvscResponder::new()
        .with_profile(StorProfile::WindowsShaped)
        .with_read_only_disk(disk)
        .with_guest_write(Box::new(move |gpa: u64, data: &[u8]| {
            log.lock().unwrap().push((gpa, data.len()));
            true
        }));
    (r, writes)
}

#[test]
fn a_page_range_offset_of_exactly_a_page_is_refused_and_one_byte_less_is_served() {
    // disk.rs:308 `offset >= PAGE` -> `>` (and `len > cap || offset >= PAGE` -> `&&`).
    let (mut r, writes) = disk_responder();
    // Offset 4095: one byte in the first page, 35 in the second.
    let out = r.on_packet(&disk_inquiry(2, 36, 4095, &[0x10, 0x20]));
    assert_eq!(out.len(), 1);
    assert_eq!(
        *writes.lock().unwrap(),
        [(0x10 * 4096 + 4095, 1), (0x20 * 4096, 35)]
    );
    writes.lock().unwrap().clear();
    // Offset 4096 with a frame array that would cover it: refused, nothing written.
    assert_eq!(
        r.on_packet(&disk_inquiry(3, 36, 4096, &[0x10, 0x20])).len(),
        0
    );
    assert_eq!(writes.lock().unwrap().len(), 0);
    assert_eq!(r.disk_stats().unwrap().commands, 2);
}

#[test]
fn a_page_range_longer_than_the_transfer_cap_is_refused_with_a_valid_offset() {
    // disk.rs:308 `len > u64::from(cap) || offset >= PAGE` -> `&&`: the cap is the 0x10000 of the default responder.
    let (mut r, writes) = disk_responder();
    let sixteen: Vec<u64> = (0x100..0x110).collect();
    assert_eq!(
        r.on_packet(&disk_inquiry(2, 0x1_0000, 0, &sixteen)).len(),
        1
    );
    assert_eq!(*writes.lock().unwrap(), [(0x100 * 4096, 36)]);
    writes.lock().unwrap().clear();
    let seventeen: Vec<u64> = (0x100..0x111).collect();
    assert_eq!(
        r.on_packet(&disk_inquiry(3, 0x1_0001, 0, &seventeen)).len(),
        0
    );
    assert_eq!(writes.lock().unwrap().len(), 0);
}

// ---- string I/O ---------------------------------------------------------------------------------------------------

struct Ram(Vec<u8>);

impl StringMemory for Ram {
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
        let at = usize::try_from(addr).map_err(|_| MemFault)?;
        out.copy_from_slice(self.0.get(at..at + out.len()).ok_or(MemFault)?);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let at = usize::try_from(addr).map_err(|_| MemFault)?;
        self.0
            .get_mut(at..at + data.len())
            .ok_or(MemFault)?
            .copy_from_slice(data);
        Ok(())
    }
}

#[derive(Default)]
struct Counter {
    reads: u64,
}

impl StringPort for Counter {
    fn port_in(&mut self, _port: u16, _size: u8) -> u32 {
        self.reads += 1;
        0xab
    }
    fn port_out(&mut self, _port: u16, _size: u8, _value: u32) {}
}

fn rep_insb(count: u64) -> StringIoRequest {
    StringIoRequest {
        port: 0x1f0,
        write: false,
        size: 1,
        rep: true,
        df: false,
        addr_width: AddrWidth::Bits32,
        rcx: count,
        rsi: 0,
        rdi: 0x100,
        seg_base: 0,
    }
}

#[test]
fn a_rep_count_over_4096_moves_exactly_4096_elements_and_leaves_the_rest() {
    // string_io.rs:36 MAX_STRING_ELEMENTS 4096 -> 4097.
    assert_eq!(MAX_STRING_ELEMENTS, 4096);
    let mut ram = Ram(vec![0; 0x100 + 4100]);
    let mut dev = Counter::default();
    let r = run_string_io(&rep_insb(4096), &mut ram, &mut dev);
    assert_eq!(
        (r.status, r.done, r.rcx, r.rdi),
        (StringIoStatus::Complete, 4096, 0, 0x100 + 4096)
    );
    let mut dev = Counter::default();
    let r = run_string_io(&rep_insb(4097), &mut ram, &mut dev);
    assert_eq!(
        (r.status, r.done, r.rcx, r.rdi),
        (StringIoStatus::CapReached, 4096, 1, 0x100 + 4096)
    );
    assert_eq!(dev.reads, 4096);
    assert_eq!(ram.0[0x100 + 4096], 0, "the 4097th element was not stored");
}

// ---- services constants -------------------------------------------------------------------------------------------

#[test]
fn the_integration_channel_caps_are_the_documented_numbers() {
    // services.rs:66 MAX_PACKETS_PER_PASS 64 -> 65, :74 MAX_LOGGED_PACKETS 32 -> 33, :70 MAX_PACKET_BYTES 4096 -> 4097.
    assert_eq!(MAX_PACKETS_PER_PASS, 64);
    assert_eq!(MAX_LOGGED_PACKETS, 32);
    assert_eq!(MAX_PACKET_BYTES, 4096);
}

// ---- chipset MMIO windows and constants ---------------------------------------------------------------------------

fn host() -> (ChipsetHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (ChipsetHost::new(clock.clone(), 1_800_000_000), clock)
}

#[test]
fn the_first_byte_past_the_ioapic_or_hpet_window_is_refused_and_the_last_is_served() {
    // chipset_host.rs:496 and :526 `off >= ioapic::MMIO_SIZE` -> `>` (0x100); :507 and :541 `off >= hpet::MMIO_SIZE`
    // -> `>` (0x400). Both lie inside the claimed 4 KiB page.
    let (mut h, _) = host();
    assert!(h.mmio_read(IOAPIC_BASE + 0xfc, 4).is_some());
    assert_eq!((h.report().ioapic_accesses, h.report().refused), (1, 0));
    assert_eq!(h.mmio_read(IOAPIC_BASE + 0x100, 4), Some(0xffff_ffff));
    assert_eq!((h.report().ioapic_accesses, h.report().refused), (1, 1));
    assert!(h.mmio_write(IOAPIC_BASE + 0x100, 4, 0));
    assert_eq!((h.report().ioapic_accesses, h.report().refused), (1, 2));
    assert_eq!(h.mmio_read(HPET_BASE + 0x3f8, 8).map(|_| ()), Some(()));
    assert_eq!((h.report().hpet_accesses, h.report().refused), (1, 2));
    assert_eq!(h.mmio_read(HPET_BASE + 0x400, 8), Some(u64::MAX));
    assert_eq!((h.report().hpet_accesses, h.report().refused), (1, 3));
    assert!(h.mmio_write(HPET_BASE + 0x400, 4, 0));
    assert_eq!((h.report().hpet_accesses, h.report().refused), (1, 4));
}

#[test]
fn the_chipset_log_keeps_exactly_one_hundred_lines() {
    // chipset_host.rs:92 LOG_LIMIT 100 -> 101: 150 refusals, each noted once, keep 100 lines and count all 150.
    let (mut h, _) = host();
    for _ in 0..150 {
        assert_eq!(h.mmio_read(IOAPIC_BASE + 0x200, 4), Some(0xffff_ffff));
    }
    let report = h.report();
    assert_eq!(report.refused, 150);
    assert_eq!(report.log.len(), 100);
}

#[test]
fn the_rtc_drives_isa_pin_8_on_the_wire() {
    // chipset_host.rs:82 RTC_PIN 8 -> 9: the pin is pinned by the literal, and a periodic RTC interrupt reaches the
    // redirection entry of pin 8 (vector 0x28) written by number, not through the symbol.
    assert_eq!(RTC_PIN, 8);
    let (mut h, clock) = host();
    // Redirection entry of pin 8: registers 0x10 + 2 * 8 (low) and +1 (high), fixed delivery, edge, unmasked.
    let write = |h: &mut ChipsetHost, reg: u32, value: u32| {
        assert!(h.mmio_write(IOAPIC_BASE, 4, u64::from(reg)));
        assert!(h.mmio_write(IOAPIC_BASE + 0x10, 4, u64::from(value)));
    };
    write(&mut h, 0x21, 0);
    write(&mut h, 0x20, 0x28);
    let out = |h: &mut ChipsetHost, port: u16, value: u8| {
        h.port_io(
            port,
            hypervkit_monitor::IoAccess {
                write: true,
                size: 1,
            },
            u64::from(value),
        );
    };
    out(&mut h, 0x70, 0x0a);
    out(&mut h, 0x71, 0x26);
    out(&mut h, 0x70, 0x0b);
    out(&mut h, 0x71, 0x42);
    clock.advance(h.next_due().expect("a periodic interrupt is armed"));
    let sent = h.sync();
    assert_eq!(sent.iter().map(|c| c.vector).collect::<Vec<_>>(), [0x28]);
}
