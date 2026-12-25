//! gnumach's use of the 8259 pair against the monitor's delivery, with no interrupt-window exit (none was ever observed)
//! and processor 0 reached only by the monitor's cancel, about 60 times a second: 25,737 stops in the 420 s of the run
//! that did not boot (`docs/targets/legacy.md` 16.79), slower than the 100 Hz tick. The handler's order (mask, end of
//! interrupt, work, unmask) is gnumach's **as recalled, unconfirmed**.

use super::{Fake, IF, init_pic, out};
use crate::bus::IoAccess;
use crate::chipset_host::{ChipsetHost, IdeBackend};
use crate::clock::ManualClock;
use crate::vm::{Monitor, WakeReason};
use hypervkit_whv::{GuestMemory, REG_PENDING_INTERRUPTION, pending_external_interrupt};
use std::sync::Arc;
use std::time::Duration;

const TICK: u8 = 0x20;
const COM1: u8 = 0x24;
const DISK: u8 = 0x2e;
/// Between two chances to reach a running processor: longer than the PIT's period.
const WAKE: Duration = Duration::from_millis(16);

struct Guest {
    m: Monitor,
    hv: Fake,
    clock: Arc<ManualClock>,
    /// How many of the fake's register writes have been looked at for an injection.
    seen: usize,
    /// The injected vector whose handler has not run.
    taken: Option<u8>,
}

impl Guest {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::new());
        let memory = GuestMemory::new(1 << 20).expect("guest memory");
        let mut m = Monitor::new(memory, clock.clone(), 1);
        let ide = IdeBackend::new(hypervkit_virtio::blk::MemBackend::new(4));
        let mut host = ChipsetHost::new(clock.clone(), 1_800_000_000)
            .with_legacy(Some(ide), &[])
            .with_extint_delivery();
        init_pic(&mut host);
        // PIT channel 0, mode 2, 11932: 100 Hz.
        for (port, value) in [(0x43, 0x34), (0x40, 0x9c), (0x40, 0x2e)] {
            out(&mut host, port, value);
        }
        m.chipset = Some(Box::new(host));
        Self {
            m,
            hv: Fake::new(IF | 2),
            clock,
            seen: 0,
            taken: None,
        }
    }

    fn host(&mut self) -> &mut ChipsetHost {
        self.m.chipset.as_mut().unwrap().host_mut()
    }

    fn interrupts(&mut self, on: bool) {
        *self.hv.rflags.lock().unwrap() = if on { IF | 2 } else { 2 };
    }

    fn look(&mut self) {
        let writes = self.hv.writes();
        for (register, value) in writes[self.seen..].iter().flatten() {
            if *register == REG_PENDING_INTERRUPTION {
                let vector = [TICK, COM1, DISK]
                    .into_iter()
                    .find(|&v| pending_external_interrupt(v) == *value)
                    .expect("a known vector");
                assert_eq!(self.taken.replace(vector), None, "one at a time");
            }
        }
        self.seen = writes.len();
    }

    /// What follows every port exit: the chipset's sync and a delivery with processor 0 parked.
    fn after_exit(&mut self) {
        self.m.deliver_chipset(&self.hv);
        self.m.deliver_extint(&self.hv, Some(0));
        self.look();
    }

    fn outb(&mut self, port: u16, value: u8) {
        out(self.host(), port, value);
        self.after_exit();
    }

    fn inb(&mut self, port: u16) {
        let access = IoAccess {
            write: false,
            size: 1,
        };
        self.host().port_io(port, access, 0);
        self.after_exit();
    }

    /// The monitor wakes while the guest runs or halts, cancels processor 0 and, when it parks, injects.
    fn wake(&mut self) -> Option<u8> {
        self.clock.advance(WAKE);
        let cancels = self.hv.cancels().len();
        self.m.service(&self.hv, WakeReason::Timer);
        if self.hv.cancels().len() > cancels {
            self.m
                .service_parked(&self.hv, WakeReason::Cancelled, Some(0));
        }
        self.look();
        self.taken
    }

    fn handle(&mut self, vector: u8) {
        self.taken = None;
        self.interrupts(false);
        let irq = vector - TICK;
        let (data, bit) = if irq < 8 {
            (0x21, 1 << irq)
        } else {
            (0xa1, 1 << (irq - 8))
        };
        self.outb(data, bit);
        if irq >= 8 {
            self.outb(0xa0, 0x20);
        }
        self.outb(0x20, 0x20);
        match vector {
            DISK => self.inb(0x1f7),
            COM1 => self.inb(0x3fa),
            _ => {}
        }
        self.outb(data, 0);
        self.interrupts(true); // iret: no exit
    }

    /// The vectors taken over `wakes` chances, each handled as it comes.
    fn run(&mut self, wakes: u32) -> Vec<u8> {
        let mut handled = Vec::new();
        for _ in 0..wakes {
            if let Some(vector) = self.wake() {
                self.handle(vector);
                handled.push(vector);
            }
            assert_eq!(self.taken, None, "nothing is injected with IF clear");
        }
        handled
    }
}

#[test]
fn the_disk_interrupt_is_not_starved_by_a_tick_that_is_due_at_every_chance() {
    let mut g = Guest::new();
    g.interrupts(false); // the driver starts the command with interrupts off
    for (port, value) in [(0x1f2, 1), (0x1f6, 0xe0), (0x1f7, 0xec)] {
        g.outb(port, value);
    }
    g.interrupts(true);
    let handled = g.run(4);
    assert!(handled.contains(&DISK), "{handled:x?}");
    assert!(handled.contains(&TICK), "{handled:x?}");
}

#[test]
fn the_serial_transmit_interrupt_is_not_starved_by_the_tick() {
    let mut g = Guest::new();
    g.interrupts(false);
    g.outb(0x3fc, 0x08); // MCR: OUT2
    g.outb(0x3f9, 0x02); // IER: transmitter empty
    g.interrupts(true);
    let handled = g.run(4);
    assert!(handled.contains(&COM1), "{handled:x?}");
}

#[test]
fn a_request_raised_with_no_exit_gets_its_turn_after_the_tick_it_arrived_with() {
    let mut g = Guest::new();
    g.outb(0x3fc, 0x08);
    g.outb(0x3f9, 0x01); // IER: received data
    assert_eq!(g.host().push_com1_input(b"x"), 1);
    let handled = g.run(4);
    assert!(handled.contains(&COM1), "{handled:x?}");
}
