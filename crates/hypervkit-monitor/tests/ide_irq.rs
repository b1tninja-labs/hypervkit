//! The IDE interrupt (IRQ 14) through the 8259 pair, against the public `ChipsetHost` API: nIEN (device control bit 1), the
//! slave and master masks, the acknowledge by status read, the cascade's in-service blocking, the alternate status register
//! that does not acknowledge, and an interrupt that arrives before the PIC is programmed. `docs/ide-irq-gap-2026-12-20.md`
//! lists what these tests add to `src/chipset_host/tests.rs`. The rig syncs after every access, as the monitor does after
//! every exit, and records the vectors the PIC hands out.

use std::sync::Arc;

use hypervkit_monitor::{ChipsetHost, IdeBackend, IoAccess, ManualClock};
use hypervkit_virtio::blk::MemBackend;

const BASE: i64 = 1_800_000_000;

struct Rig {
    host: ChipsetHost,
    delivered: Vec<u32>,
}

impl Rig {
    fn new(sectors: u64) -> Self {
        let clock = Arc::new(ManualClock::new());
        let host = ChipsetHost::new(clock, BASE)
            .with_legacy(Some(IdeBackend::new(MemBackend::new(sectors))), &[]);
        Self {
            host,
            delivered: Vec::new(),
        }
    }

    /// A rig with the PC/AT programming: master base 0x20, slave base 0x28, everything unmasked.
    fn programmed(sectors: u64) -> Self {
        let mut r = Self::new(sectors);
        r.init_pic();
        r
    }

    fn init_pic(&mut self) {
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
            self.out(port, value);
        }
    }

    fn sync(&mut self) {
        for c in self.host.sync() {
            self.delivered.push(c.vector);
        }
    }

    fn out(&mut self, port: u16, value: u8) {
        let access = IoAccess {
            write: true,
            size: 1,
        };
        self.host.port_io(port, access, u64::from(value));
        self.sync();
    }

    fn inb(&mut self, port: u16) -> u8 {
        let access = IoAccess {
            write: false,
            size: 1,
        };
        let v = self.host.port_io(port, access, 0);
        self.sync();
        (v & 0xff) as u8
    }

    fn inw(&mut self, port: u16) -> u16 {
        let access = IoAccess {
            write: false,
            size: 2,
        };
        let v = self.host.port_io(port, access, 0);
        self.sync();
        (v & 0xffff) as u16
    }

    /// A one-sector LBA command on drive 0.
    fn command(&mut self, lba: u8, count: u8, command: u8) {
        self.out(0x1f2, count);
        self.out(0x1f3, lba);
        self.out(0x1f4, 0);
        self.out(0x1f5, 0);
        self.out(0x1f6, 0xe0);
        self.out(0x1f7, command);
    }

    /// Both EOIs a handler for IRQ 14 sends: the slave first, then the master.
    fn eoi_both(&mut self) {
        self.out(0xa0, 0x20);
        self.out(0x20, 0x20);
    }

    /// Reads the sector's 256 words off the data port.
    fn drain_sector(&mut self) {
        for _ in 0..256 {
            self.inw(0x1f0);
        }
    }

    fn take(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.delivered)
    }

    fn irqs(&self) -> u32 {
        self.host.report().legacy.unwrap().ide_irqs
    }
}

const IDENTIFY: u8 = 0xec;
const READ_SECTORS: u8 = 0x20;
const NIEN: u8 = 0x02;

#[test]
fn identify_raises_vector_0x2e_once_and_the_status_read_acknowledges_it() {
    let mut r = Rig::programmed(8);
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e]);
    assert_eq!(r.irqs(), 1);
    // The handler: status read first (the acknowledge), then the EOIs.
    let status = r.inb(0x1f7);
    assert_eq!(status & 0x88, 0x08, "DRQ set, BSY clear");
    r.eoi_both();
    r.drain_sector();
    assert_eq!(
        r.take(),
        Vec::<u32>::new(),
        "no second interrupt for IDENTIFY"
    );
    assert_eq!(r.irqs(), 1);
}

#[test]
fn nien_set_before_the_command_means_no_interrupt_and_clearing_it_later_raises_the_latched_one() {
    let mut r = Rig::programmed(8);
    r.out(0x3f6, NIEN);
    r.command(0, 1, IDENTIFY);
    assert_eq!(
        r.take(),
        Vec::<u32>::new(),
        "the line is not driven under nIEN"
    );
    assert_eq!(r.irqs(), 0);
    // The device latched its interrupt (`docs/ata-libata-crosscheck-2026-12-20.md` row 23); nIEN clear exposes it.
    r.out(0x3f6, 0x00);
    assert_eq!(r.take(), [0x2e]);
    assert_eq!(r.irqs(), 1);
}

#[test]
fn a_status_read_under_nien_still_acknowledges_so_clearing_nien_later_raises_nothing() {
    let mut r = Rig::programmed(8);
    r.out(0x3f6, NIEN);
    r.command(0, 1, IDENTIFY);
    let _ = r.inb(0x1f7);
    r.out(0x3f6, 0x00);
    assert_eq!(r.take(), Vec::<u32>::new());
    assert_eq!(r.irqs(), 0);
}

#[test]
fn the_slave_mask_holds_irq14_and_a_status_read_does_not_cancel_the_latched_edge() {
    let mut r = Rig::programmed(8);
    r.out(0xa1, 0x40); // mask IRQ 14 (slave input 6)
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), Vec::<u32>::new());
    // Acknowledge at the device while the PIC still holds the request: the line falls, the edge stays latched.
    let _ = r.inb(0x1f7);
    r.out(0xa1, 0x00);
    assert_eq!(
        r.take(),
        [0x2e],
        "an 8259 in edge mode keeps the request after the line falls: the handler runs and finds the device idle"
    );
    r.eoi_both();
    assert_eq!(r.take(), Vec::<u32>::new());
}

#[test]
fn a_masked_slave_line_is_delivered_on_unmask_and_the_other_slave_inputs_do_not_leak() {
    let mut r = Rig::programmed(8);
    r.out(0xa1, 0xbf); // everything but IRQ 14
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e]);
    let mut r = Rig::programmed(8);
    r.out(0xa1, 0x40);
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), Vec::<u32>::new(), "only bit 6 matters");
    r.out(0xa1, 0x80); // unmask IRQ 14, mask IRQ 15
    assert_eq!(r.take(), [0x2e]);
}

#[test]
fn the_master_cascade_mask_holds_the_slave_and_unmasking_it_delivers() {
    let mut r = Rig::programmed(8);
    r.out(0x21, 0x04); // mask IRQ 2 on the master
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), Vec::<u32>::new());
    assert_eq!(r.irqs(), 1, "the device raised its line; the PIC held it");
    r.out(0x21, 0x00);
    assert_eq!(r.take(), [0x2e]);
}

#[test]
fn the_alternate_status_register_does_not_acknowledge_and_the_status_register_does() {
    let mut r = Rig::programmed(8);
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e]);
    r.eoi_both();
    for _ in 0..4 {
        let alt = r.inb(0x3f6);
        assert_eq!(alt & 0x08, 0x08);
    }
    assert_eq!(r.irqs(), 1, "the line is still high: not a new edge");
    // The line is still asserted, so a status read now is the first acknowledge; a new command is a new edge after that.
    let _ = r.inb(0x1f7);
    r.drain_sector();
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e]);
    assert_eq!(r.irqs(), 2);
}

#[test]
fn the_cascade_stays_in_service_until_the_master_is_also_told_so_a_second_interrupt_waits() {
    let mut r = Rig::programmed(8);
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e]);
    let _ = r.inb(0x1f7);
    r.drain_sector();
    r.command(1, 1, IDENTIFY);
    assert_eq!(
        r.take(),
        Vec::<u32>::new(),
        "IRQ 14 is in service on the slave"
    );
    r.out(0xa0, 0x20); // slave EOI only: the master still has the cascade in service
    assert_eq!(
        r.take(),
        Vec::<u32>::new(),
        "the master's input 2 is in service"
    );
    r.out(0x20, 0x20);
    assert_eq!(r.take(), [0x2e]);
}

#[test]
fn a_multi_sector_read_raises_one_interrupt_per_sector_each_after_the_previous_data_was_read() {
    let mut r = Rig::programmed(8);
    r.command(0, 3, READ_SECTORS);
    for n in 1..=3u32 {
        assert_eq!(r.take(), [0x2e], "sector {n}");
        let status = r.inb(0x1f7);
        assert_eq!(status & 0x88, 0x08);
        r.eoi_both();
        r.drain_sector();
    }
    assert_eq!(r.take(), Vec::<u32>::new());
    assert_eq!(r.irqs(), 3);
    assert_eq!(r.inb(0x1f7) & 0x89, 0, "idle: no DRQ, no ERR, not busy");
}

#[test]
fn a_command_before_the_pic_is_programmed_is_lost_and_the_programming_does_not_invent_a_vector() {
    let mut r = Rig::new(8);
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), Vec::<u32>::new(), "the PIC is not initialised");
    assert_eq!(r.irqs(), 1, "the device did raise its line");
    r.init_pic();
    assert_eq!(
        r.take(),
        Vec::<u32>::new(),
        "ICW1 resets the edge latch, and the held line is not an edge: no spurious vector either"
    );
    let _ = r.inb(0x1f7);
    r.drain_sector();
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x2e], "the next command is delivered normally");
}

#[test]
fn the_vector_follows_the_slave_base_the_guest_programmed() {
    let mut r = Rig::new(8);
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x68),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xa0, 0x11),
        (0xa1, 0x70),
        (0xa1, 0x02),
        (0xa1, 0x01),
        (0x21, 0x00),
        (0xa1, 0x00),
    ] {
        r.out(port, value);
    }
    r.command(0, 1, IDENTIFY);
    assert_eq!(r.take(), [0x76], "base 0x70 + 6");
    assert_eq!(r.host.report().legacy.unwrap().irq14_vector, Some(0x76));
}
