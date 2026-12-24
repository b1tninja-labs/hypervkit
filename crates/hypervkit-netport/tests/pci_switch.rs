//! Two [`PciHost`] values (each a virtio-net device behind the PCI host the monitor drives) on one in-process switch,
//! through [`SwitchBackend`]. One thread, no partition: the test is the monitor, calling `PciHost::pump` for each host
//! and `SwitchHandle::pump` between them. The guest side is a minimal driver over the BAR, as in
//! `hypervkit-monitor`'s `pci_host` tests.

#![cfg(feature = "virtio")]

use hypervkit_monitor::IoAccess;
use hypervkit_monitor::pci_host::{FIRST_DEVICE_SLOT, MEM64_BASE, PciExtras};
use hypervkit_monitor::{PciDevices, PciHost};
use hypervkit_netport::{SwitchBackend, SwitchHandle};
use hypervkit_whv::GuestMemory;

const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0xa1];
const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0xb2];
const RAM: usize = 1 << 20;
const BCAST: [u8; 6] = [0xff; 6];
/// virtio-net header with `VERSION_1`: 12 bytes.
const NET_HDR: usize = 12;
const RX_AT: u64 = 0x30000;

fn eth(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut f = dst.to_vec();
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(payload);
    f
}

fn cfg(host: &mut PciHost, write: bool, size: u8, port: u16, rax: u64) -> u64 {
    host.port_io(port, IoAccess { write, size }, rax)
}

struct Guest {
    host: PciHost,
    mem: GuestMemory,
    tx_n: u16,
}

impl Guest {
    fn new(handle: &SwitchHandle, mac: [u8; 6]) -> Self {
        let backend = SwitchBackend::new(handle.attach().unwrap());
        let mut host = PciHost::with_extras(
            &PciDevices {
                net: true,
                ..PciDevices::default()
            },
            &PciExtras {
                net_mac: Some(mac),
                ..PciExtras::default()
            },
            Some(Box::new(backend)),
        )
        .unwrap();
        let slot = u64::from(FIRST_DEVICE_SLOT);
        let at = |off: u64| 0x8000_0000 | slot << 11 | off;
        cfg(&mut host, true, 4, 0xCF8, at(0x10));
        cfg(&mut host, true, 4, 0xCFC, MEM64_BASE & 0xffff_ffff);
        cfg(&mut host, true, 4, 0xCF8, at(0x14));
        cfg(&mut host, true, 4, 0xCFC, MEM64_BASE >> 32);
        cfg(&mut host, true, 4, 0xCF8, at(0x04));
        cfg(&mut host, true, 2, 0xCFC, 0x2);
        let mut g = Self {
            host,
            mem: GuestMemory::new(RAM).unwrap(),
            tx_n: 0,
        };
        g.bring_up();
        g
    }

    fn w(&mut self, off: u64, size: usize, v: u64) {
        assert!(
            self.host
                .mmio_write(MEM64_BASE + off, size, v, &mut self.mem)
        );
    }

    fn put(&mut self, at: u64, b: &[u8]) {
        assert!(self.mem.write(usize::try_from(at).unwrap(), b));
    }

    fn get(&self, at: u64, n: usize) -> Vec<u8> {
        self.mem.read(usize::try_from(at).unwrap(), n).unwrap()
    }

    fn bring_up(&mut self) {
        for (off, size, v) in [
            (0x14, 1, 0),
            (0x14, 1, 1),
            (0x14, 1, 3),
            (0x08, 4, 0),
            (0x0c, 4, 1 << 29),
            (0x08, 4, 1),
            (0x0c, 4, 1),
            (0x14, 1, 0xb),
        ] {
            self.w(off, size, v);
        }
        for (q, (d, a, u)) in [
            (0x1000u64, 0x3000u64, 0x4000u64),
            (0x10000, 0x12000, 0x13000),
        ]
        .into_iter()
        .enumerate()
        {
            self.w(0x16, 2, q as u64);
            self.w(0x20, 8, d);
            self.w(0x28, 8, a);
            self.w(0x30, 8, u);
            self.w(0x1c, 2, 1);
        }
        self.w(0x14, 1, 0xf);
    }

    /// Offers one 2048-byte receive buffer (descriptor 0 of queue 0) and kicks.
    fn offer_rx(&mut self) {
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&RX_AT.to_le_bytes());
        d[8..12].copy_from_slice(&2048u32.to_le_bytes());
        d[12..14].copy_from_slice(&2u16.to_le_bytes());
        self.put(0x1000, &d);
        self.put(0x3000 + 4, &0u16.to_le_bytes());
        self.put(0x3000 + 2, &1u16.to_le_bytes());
        self.w(0x3000, 2, 0);
    }

    /// Sends `frame` on queue 1 (a zero header, then the frame in one descriptor).
    fn send(&mut self, frame: &[u8]) {
        let at = 0x20000u64;
        let mut buf = vec![0u8; NET_HDR];
        buf.extend_from_slice(frame);
        self.put(at, &buf);
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&at.to_le_bytes());
        d[8..12].copy_from_slice(&u32::try_from(buf.len()).unwrap().to_le_bytes());
        self.put(0x10000, &d);
        let n = self.tx_n;
        self.put(0x12000 + 4 + 2 * u64::from(n % 256), &0u16.to_le_bytes());
        self.tx_n = n.wrapping_add(1);
        self.put(0x12000 + 2, &self.tx_n.to_le_bytes());
        self.w(0x3000 + 4, 2, 1);
    }

    /// The frame the device put in the receive buffer, if the used ring says it did.
    fn received(&self) -> Option<Vec<u8>> {
        let idx = self.get(0x4000 + 2, 2);
        if u16::from_le_bytes([idx[0], idx[1]]) == 0 {
            return None;
        }
        let e = self.get(0x4000 + 4, 8);
        let len = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as usize;
        Some(self.get(RX_AT + NET_HDR as u64, len - NET_HDR))
    }

    fn pump(&mut self) {
        self.host.pump(&mut self.mem);
    }

    fn counter(&self, name: &str) -> u64 {
        self.host.device_reports()[0].counter(name)
    }
}

#[test]
fn a_frame_one_pci_host_sends_arrives_at_the_other_through_the_switch() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    assert_eq!(h.port_count(), 2);
    b.offer_rx();

    let frame = eth(BCAST, MAC_A, b"hello over the switch");
    a.send(&frame);
    assert_eq!(a.counter("transmitted"), 1);
    assert_eq!(
        h.counters().totals.tx,
        0,
        "nothing delivered before the pump"
    );

    // The monitor's order: the switch moves the frame, then the receiving host serves its queues.
    assert_eq!(h.pump(1, 64).deliveries, 1);
    assert_eq!(b.received(), None, "not delivered until the host pumps");
    b.pump();
    assert_eq!(b.received(), Some(frame.clone()));
    assert_eq!(b.counter("received"), 1);
    assert_eq!(a.received(), None, "no echo to the sender");
    assert!(a.host.net_frames().is_empty(), "the switch is the record");

    // The reply is a learned unicast to A only.
    a.offer_rx();
    let reply = eth(MAC_A, MAC_B, b"and back");
    b.send(&reply);
    assert_eq!(h.pump(2, 64).deliveries, 1);
    a.pump();
    assert_eq!(a.received(), Some(reply));
}

#[test]
fn a_frame_with_no_receive_buffer_waits_in_the_port_and_a_device_reset_drops_it() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    a.send(&eth(BCAST, MAC_A, b"nobody is listening yet"));
    let _ = h.pump(1, 64);
    b.pump();
    assert_eq!(b.counter("received"), 0, "no buffer: nothing delivered");
    // The driver resets the device: what the switch had queued for it is flushed, so the next session starts empty.
    b.bring_up();
    b.offer_rx();
    b.pump();
    assert_eq!(b.received(), None);
    assert_eq!(b.counter("received"), 0);
}

#[test]
fn a_frame_over_the_switch_limit_is_refused_by_the_switch_and_counted_not_delivered() {
    let h = SwitchHandle::new();
    let mut a = Guest::new(&h, MAC_A);
    let mut b = Guest::new(&h, MAC_B);
    b.offer_rx();
    // The device takes it (it is over no limit of its own); the switch's frame limit is 9014 bytes.
    a.send(&eth(BCAST, MAC_A, &[0u8; 9100]));
    let _ = h.pump(1, 64);
    b.pump();
    assert_eq!(b.received(), None);
    assert_eq!(a.counter("transmitted"), 1);
    assert_eq!(a.counter("dropped_tx_backend"), 1, "the refusal is counted");
}
