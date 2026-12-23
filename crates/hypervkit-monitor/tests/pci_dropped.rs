//! `PciHost::dropped` (`docs/security-review-2026-12-20.md` F8, `docs/bounds-audit-2026-12-20.md` U4): the counter of
//! interrupts the host could not deliver is read through the public field and is tested here through the public API.
//! The `INTx` path of [`PciHost::take_messages`] is driven by a net device whose MSI-X stays disabled. The two sites in
//! `vm/exits.rs` (`deliver_msi`: an undecodable message and a refused request) need a monitor and a hypervisor, and are
//! held by `no_guest_driven_counter_in_the_exit_handlers_uses_a_plain_increment` in `vm/exits/tests.rs`.

#![allow(clippy::assert_is_empty)]

use hypervkit_monitor::pci_host::MEM64_BASE;
use hypervkit_monitor::{IoAccess, PciDevices, PciHost};
use hypervkit_whv::GuestMemory;

const RAM: usize = 1 << 20;
const AVAIL_TX: u64 = 0x12000;

fn port(host: &mut PciHost, write: bool, size: u8, port: u16, value: u64) -> u64 {
    host.port_io(port, IoAccess { write, size }, value)
}

struct Rig {
    host: PciHost,
    memory: GuestMemory,
}

impl Rig {
    /// A net-only host, its BAR placed at [`MEM64_BASE`], brought up the way a driver does with MSI-X left off.
    fn new() -> Self {
        let mut host = PciHost::with_devices(&PciDevices {
            net: true,
            ..PciDevices::default()
        })
        .unwrap();
        let slot = 3u64;
        for (reg, value) in [
            (0x10u64, MEM64_BASE & 0xffff_ffff),
            (0x14, MEM64_BASE >> 32),
        ] {
            port(&mut host, true, 4, 0xCF8, 0x8000_0000 | slot << 11 | reg);
            port(&mut host, true, 4, 0xCFC, value);
        }
        port(&mut host, true, 4, 0xCF8, 0x8000_0000 | slot << 11 | 0x04);
        port(&mut host, true, 2, 0xCFC, 0x2);
        let mut rig = Self {
            host,
            memory: GuestMemory::new(RAM).unwrap(),
        };
        rig.bring_up();
        rig
    }

    fn w(&mut self, offset: u64, size: usize, value: u64) {
        assert!(
            self.host
                .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
        );
    }

    fn bring_up(&mut self) {
        self.w(0x14, 1, 0);
        self.w(0x14, 1, 1);
        self.w(0x14, 1, 3);
        self.w(0x08, 4, 0);
        self.w(0x0c, 4, 1 << 29);
        self.w(0x08, 4, 1);
        self.w(0x0c, 4, 1);
        self.w(0x14, 1, 0xb);
        for (q, (desc, avail, used)) in [
            (0x1000u64, 0x3000u64, 0x4000u64),
            (0x10000, AVAIL_TX, 0x13000),
        ]
        .into_iter()
        .enumerate()
        {
            self.w(0x16, 2, q as u64);
            self.w(0x20, 8, desc);
            self.w(0x28, 8, avail);
            self.w(0x30, 8, used);
            self.w(0x1c, 2, 1);
        }
        self.w(0x14, 1, 0xf);
        // One 26-byte transmit descriptor (header and a 14-byte frame) at 0x20000.
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&0x20000u64.to_le_bytes());
        d[8..12].copy_from_slice(&26u32.to_le_bytes());
        assert!(self.memory.write(0x10000, &d));
        assert!(self.memory.write(0x20000, &[0u8; 26]));
    }

    /// Publishes descriptor 0 of the transmit queue as available entry number `n` and kicks it.
    fn kick_tx(&mut self, n: u16) {
        let slot = u64::from(n % 256);
        let at = usize::try_from(AVAIL_TX + 4 + 2 * slot).unwrap();
        assert!(self.memory.write(at, &0u16.to_le_bytes()));
        let idx = usize::try_from(AVAIL_TX + 2).unwrap();
        assert!(self.memory.write(idx, &n.wrapping_add(1).to_le_bytes()));
        self.w(0x3000 + 4, 2, 1);
    }

    /// Kicks until the host has asked for an interrupt it cannot deliver; `Some(kicks)` when it did.
    fn until_intx(&mut self) -> Option<u16> {
        for n in 0..64u16 {
            self.kick_tx(n);
            let before = self.host.dropped;
            let messages = self.host.take_messages();
            assert!(messages.is_empty(), "MSI-X is off: no message is raised");
            if self.host.dropped != before {
                return Some(n + 1);
            }
        }
        None
    }
}

#[test]
fn a_new_host_has_dropped_nothing_and_a_host_without_a_raised_interrupt_stays_at_zero() {
    let mut rig = Rig::new();
    assert_eq!(rig.host.dropped, 0);
    assert!(rig.host.take_messages().is_empty());
    assert_eq!(rig.host.dropped, 0);
}

#[test]
fn an_intx_the_host_cannot_deliver_is_counted_once_and_noted() {
    let mut rig = Rig::new();
    let kicks = rig
        .until_intx()
        .expect("a transmit with MSI-X off raises INTx");
    assert!(
        kicks <= 2,
        "the first completed transmit raises it: {kicks}"
    );
    assert_eq!(rig.host.dropped, 1);
    assert_eq!(
        rig.host
            .log()
            .iter()
            .filter(|l| l.contains("INTx requested"))
            .count(),
        1
    );
    assert_eq!(
        rig.host.delivered, 0,
        "a dropped interrupt is not a delivery"
    );
}

#[test]
fn the_level_stays_asserted_until_read_so_each_poll_counts_one_more() {
    // INTx is a level: until the guest reads the ISR byte the device keeps asking, and every poll of
    // `take_messages` counts that request once (measured, not designed: this pins the current behaviour).
    let mut rig = Rig::new();
    rig.until_intx().unwrap();
    for expected in 2..=6u32 {
        assert!(rig.host.take_messages().is_empty());
        assert_eq!(rig.host.dropped, expected);
    }
}

#[test]
fn the_counter_saturates_at_u32_max_instead_of_wrapping() {
    let mut rig = Rig::new();
    rig.host.dropped = u32::MAX - 1;
    // Make the device raise INTx again and again: the counter stops at the top.
    let mut previous = rig.host.dropped;
    let mut raised = 0;
    for n in 0..64u16 {
        rig.kick_tx(n);
        rig.host.take_messages();
        assert!(rig.host.dropped >= previous, "never goes down: {n}");
        if rig.host.dropped > previous {
            raised += 1;
        }
        previous = rig.host.dropped;
    }
    assert!(raised >= 1, "the first raise moved it from MAX - 1");
    assert_eq!(rig.host.dropped, u32::MAX);
    // One more raise at the ceiling stays there.
    rig.host.dropped = u32::MAX;
    for n in 64..96u16 {
        rig.kick_tx(n);
        rig.host.take_messages();
    }
    assert_eq!(rig.host.dropped, u32::MAX);
}
