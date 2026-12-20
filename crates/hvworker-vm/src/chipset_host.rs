//! The legacy chipset a [`crate::Vm`] can be given (`VmConfig::chipset`): an I/O APIC, an HPET and a CMOS RTC from
//! `hvworker-chipset`, wired together and to the monitor. Plain data and logic, no partition: the unit tests drive it the way
//! the monitor does.
//!
//! **Every register fact lives in `hvworker-chipset` and is unconfirmed** (that crate's README says why); the only
//! confirmed facts here are the ACPI ones (`hvworker_boot::acpi`: the I/O APIC structure and the source override). What this
//! module adds is the wiring, and it is the author's own choices:
//!
//! - ISA interrupt *n* is I/O APIC pin *n* and GSI *n* (no source override, which ACPI 6.6 §5.2.12.5 allows: "It is assumed
//!   that the ISA interrupts will be identity-mapped into the first I/O APIC sources"). The RTC drives pin 8; an HPET timer
//!   routed to a pin drives that pin; legacy-replacement routing (timer 0 to IRQ 0, timer 1 to IRQ 8) drives pins 0 and 8.
//!   The PIT stub raises nothing.
//! - A pin driven by an edge source (an HPET one-shot or periodic timer in edge mode) is pulsed: the line is lowered, raised
//!   and lowered again, so a pin that is already high from another source still gets its edge. A pin driven by a level
//!   source (an HPET timer with its level bit set; the RTC while a flag and its enable are set) follows the source.
//! - Sizes: the I/O APIC window takes 1, 2 and 4-byte accesses and the HPET block 1, 2, 4 and 8 (the models' own rules);
//!   anything else, and any address in the device's page but outside its window, is *refused*: it reads all ones, a write is
//!   dropped and the access is counted (never a panic, never a run ended). The RTC takes byte accesses only.
//! - A delivery the I/O APIC makes with a delivery mode `WHvRequestInterrupt` has no type for (SMI, `ExtINT`, reserved) is
//!   counted and dropped; a level-triggered one then keeps its remote IRR set until an EOI for its vector arrives.
//!
//! Level pins need the guest's EOI. `WHvRunVpExitReasonX64ApicEoi` ("an exit caused by an APIC EOI of a level-triggered
//! interrupt", `WinHvPlatformDefs.h:2817`, `:3264-3273`, the context is the vector) exists, so [`ChipsetHost::eoi`] takes
//! it. **Whether it arrives under this partition's xApic emulation, whether it needs a property, and whether `Rip` must be
//! advanced for it have not been observed**: nothing in the Linux tests routes a level pin.

use crate::bus::{IoAccess, merge_read};
use crate::clock::Clock;
use hvworker_chipset::hpet::{self, Hpet, HpetConfig, Route};
use hvworker_chipset::ioapic::{self, Delivery, DeliveryMode, DestMode, IoApic, PINS, Trigger};
use hvworker_chipset::rtc::Rtc;
use hvworker_chipset::{Clock as ChipsetClock, TimeSource};
use hvworker_sys::{DestinationMode, InterruptControl, InterruptType, TriggerMode};
use std::sync::Arc;
use std::time::Duration;

/// Guest-physical base of the I/O APIC (the value of `hvworker_chipset::ioapic::MMIO_BASE`, the MADT entry's address).
pub const IOAPIC_BASE: u64 = ioapic::MMIO_BASE;
/// Guest-physical base of the HPET block.
pub const HPET_BASE: u64 = hpet::MMIO_BASE;
/// The ISA interrupt the RTC drives (the conventional one; unconfirmed, as the RTC model is).
pub const RTC_PIN: u8 = 8;
/// The pages a device owns: an access anywhere in one is the device's (served or refused), not an unclaimed address.
const PAGE: u64 = 0x1000;
/// The closest together two chipset wake-ups are scheduled. A hostile guest can program a periodic HPET timer with a
/// period of a few ticks; the monitor then wakes at most this often for it.
pub const MIN_WAKE_INTERVAL: Duration = Duration::from_micros(100);
/// The I/O APIC's input count as a pin number.
const PIN_COUNT: u8 = 24;
const _: () = assert!(PIN_COUNT as usize == PINS);
/// Most log lines kept.
const LOG_LIMIT: usize = 100;

/// The monitor clock as the chipset models read it.
struct ModelClock(Arc<dyn Clock>);

impl ChipsetClock for ModelClock {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.0.now().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Wall time for the RTC: a base fixed at construction plus the monitor clock, so that it moves with the clock a test sets.
struct WallTime {
    clock: Arc<dyn Clock>,
    base_seconds: i64,
}

impl WallTime {
    fn total_ns(&self) -> u128 {
        self.clock.now().as_nanos()
    }
}

impl TimeSource for WallTime {
    fn unix_seconds(&self) -> i64 {
        let whole = i64::try_from(self.total_ns() / 1_000_000_000).unwrap_or(i64::MAX);
        self.base_seconds.saturating_add(whole)
    }

    fn subsec_nanos(&self) -> u32 {
        u32::try_from(self.total_ns() % 1_000_000_000).unwrap_or(0)
    }
}

/// What the chipset did, counted over the life of the [`crate::Vm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChipsetReport {
    /// Memory accesses served by the I/O APIC.
    pub ioapic_accesses: u32,
    /// Memory accesses served by the HPET.
    pub hpet_accesses: u32,
    /// Port accesses served by the RTC.
    pub rtc_accesses: u32,
    /// Accesses refused (hostile size, alignment or a hole in a device page).
    pub refused: u32,
    /// Interrupts the I/O APIC delivered (as requests to the platform).
    pub ioapic_deliveries: u32,
    /// Of those, level-triggered.
    pub level_deliveries: u32,
    /// Message interrupts the HPET sent directly (FSB delivery).
    pub hpet_messages: u32,
    /// Timer interrupts the HPET fired.
    pub hpet_fires: u32,
    /// Fires and deliveries that went nowhere (a pin the I/O APIC lacks, a delivery mode the platform has no type for, an
    /// undecodable message).
    pub dropped: u32,
    /// Interrupt requests the platform refused.
    pub request_failures: u32,
    /// Guest EOIs of level-triggered interrupts the monitor was told about.
    pub eois: u32,
    /// The raw redirection entries that were not masked at the end of the run, by pin.
    pub ioapic_entries: Vec<(u8, u64)>,
    /// The HPET main counter at the end of the run.
    pub hpet_counter: u64,
    /// The first events, one line each.
    pub log: Vec<String>,
}

/// The I/O APIC, the HPET and the RTC, and the lines between them.
pub struct ChipsetHost {
    clock: Arc<dyn Clock>,
    ioapic: IoApic,
    hpet: Hpet,
    rtc: Rtc,
    /// Pins the level sources hold high now.
    held: u32,
    /// Interrupts produced by a register access and not yet taken.
    pending: Vec<InterruptControl>,
    /// Clock time of the last [`ChipsetHost::sync`].
    last_sync: Duration,
    stats: ChipsetReport,
}

impl ChipsetHost {
    /// A chipset reading time from `clock`; the RTC's calendar starts at `wall_seconds` (Unix seconds) and follows `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, wall_seconds: i64) -> Self {
        let model_clock: Arc<dyn ChipsetClock> = Arc::new(ModelClock(clock.clone()));
        let wall: Arc<dyn TimeSource> = Arc::new(WallTime {
            clock: clock.clone(),
            base_seconds: wall_seconds,
        });
        Self {
            ioapic: IoApic::new(),
            hpet: Hpet::new(model_clock, HpetConfig::default()),
            rtc: Rtc::new(wall),
            held: 0,
            pending: Vec::new(),
            last_sync: Duration::ZERO,
            stats: ChipsetReport::default(),
            clock,
        }
    }

    /// Whether `gpa` is in the page of the I/O APIC or of the HPET.
    #[must_use]
    pub fn claims_mmio(gpa: u64) -> bool {
        Self::in_page(IOAPIC_BASE, gpa) || Self::in_page(HPET_BASE, gpa)
    }

    fn in_page(base: u64, gpa: u64) -> bool {
        gpa.checked_sub(base).is_some_and(|off| off < PAGE)
    }

    /// Whether `port` is the RTC's (0x70 and 0x71).
    #[must_use]
    pub fn claims_port(port: u16) -> bool {
        Rtc::claims(port)
    }

    fn note(&mut self, line: String) {
        if self.stats.log.len() < LOG_LIMIT {
            self.stats.log.push(line);
        }
    }

    fn refuse(&mut self, what: &str, at: u64, size: usize) {
        self.stats.refused += 1;
        self.note(format!("refused {what} of {size} bytes at {at:#x}"));
    }

    /// A load of `size` bytes from `gpa`. `None` when no chipset device has the page; otherwise the value, all ones of the
    /// access width for a refused access.
    pub fn mmio_read(&mut self, gpa: u64, size: usize) -> Option<u64> {
        let ones = match size {
            1 => 0xff,
            2 => 0xffff,
            4 => 0xffff_ffff,
            _ => u64::MAX,
        };
        if Self::in_page(IOAPIC_BASE, gpa) {
            let off = gpa - IOAPIC_BASE;
            if off >= ioapic::MMIO_SIZE || !matches!(size, 1 | 2 | 4) {
                self.refuse("read", gpa, size);
                return Some(ones);
            }
            self.stats.ioapic_accesses += 1;
            return Some(u64::from(self.ioapic.mmio_read(off, size)) & ones);
        }
        if Self::in_page(HPET_BASE, gpa) {
            let off = gpa - HPET_BASE;
            if off >= hpet::MMIO_SIZE || !matches!(size, 1 | 2 | 4 | 8) || off % size as u64 != 0 {
                self.refuse("read", gpa, size);
                return Some(ones);
            }
            self.stats.hpet_accesses += 1;
            return Some(self.hpet.mmio_read(off, size) & ones);
        }
        None
    }

    /// A store of the low `size` bytes of `value` to `gpa`. False when no chipset device has the page; true when the access
    /// was served or refused.
    pub fn mmio_write(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        let value = match size {
            1 => value & 0xff,
            2 => value & 0xffff,
            4 => value & 0xffff_ffff,
            _ => value,
        };
        if Self::in_page(IOAPIC_BASE, gpa) {
            let off = gpa - IOAPIC_BASE;
            if off >= ioapic::MMIO_SIZE || !matches!(size, 1 | 2 | 4) {
                self.refuse("write", gpa, size);
                return true;
            }
            self.stats.ioapic_accesses += 1;
            let released = self
                .ioapic
                .mmio_write(off, size, u32::try_from(value).unwrap_or(0));
            if let Some(delivery) = released {
                self.queue(delivery);
            }
            return true;
        }
        if Self::in_page(HPET_BASE, gpa) {
            let off = gpa - HPET_BASE;
            if off >= hpet::MMIO_SIZE || !matches!(size, 1 | 2 | 4 | 8) || off % size as u64 != 0 {
                self.refuse("write", gpa, size);
                return true;
            }
            self.stats.hpet_accesses += 1;
            self.hpet.mmio_write(off, size, value);
            return true;
        }
        false
    }

    /// An `in` or `out` on the RTC's ports against `rax`; returns the new `rax`. Only byte accesses are served.
    pub fn port_io(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        if access.size != 1 {
            self.refuse(
                if access.write { "out" } else { "in" },
                u64::from(port),
                usize::from(access.size),
            );
            return if access.write {
                rax
            } else {
                merge_read(rax, access.mask(), access)
            };
        }
        self.stats.rtc_accesses += 1;
        if access.write {
            self.rtc.write(port, rax.to_le_bytes()[0]);
            rax
        } else {
            let value = self.rtc.read(port).map_or(access.mask(), u32::from);
            merge_read(rax, value, access)
        }
    }

    /// The I/O APIC's raw redirection entry for `pin`.
    #[must_use]
    pub fn entry(&self, pin: u8) -> Option<u64> {
        self.ioapic.entry(pin)
    }

    fn queue(&mut self, delivery: Delivery) {
        let Some(control) = to_control(&delivery) else {
            self.stats.dropped += 1;
            self.note(format!(
                "delivery {delivery:?} has no platform type; dropped"
            ));
            return;
        };
        self.stats.ioapic_deliveries += 1;
        if delivery.trigger == Trigger::Level {
            self.stats.level_deliveries += 1;
        }
        if self.stats.ioapic_deliveries <= 20 {
            self.note(format!(
                "ioapic pin {} -> vector {:#x} destination {} ({:?}, {:?})",
                delivery.pin, delivery.vector, delivery.dest, delivery.dest_mode, delivery.trigger
            ));
        }
        self.pending.push(control);
    }

    /// Raises `pin` for one edge and lowers it again.
    fn pulse(&mut self, pin: u8) {
        if usize::from(pin) >= PINS {
            self.stats.dropped += 1;
            self.note(format!("an edge for pin {pin}, which the I/O APIC lacks"));
            return;
        }
        self.ioapic.deassert_irq(pin);
        if let Some(delivery) = self.ioapic.assert_irq(pin) {
            self.queue(delivery);
        }
        self.ioapic.deassert_irq(pin);
    }

    /// Runs the timers to the clock's time, follows the level sources, and returns every interrupt the I/O APIC and the HPET
    /// have to send now (including those a register access released since the last call).
    pub fn sync(&mut self) -> Vec<InterruptControl> {
        let now = self.clock.now();
        self.last_sync = now;
        let model_now = u64::try_from(now.as_nanos()).unwrap_or(u64::MAX);
        for fire in self.hpet.advance_to(model_now) {
            self.stats.hpet_fires += 1;
            if fire.level {
                continue; // the line follows the status bits, below
            }
            match fire.route {
                Route::IoApicPin(pin) | Route::Legacy(pin) => self.pulse(pin),
                Route::Fsb { address, data } => {
                    if let Some(control) = InterruptControl::from_msi(u64::from(address), data) {
                        self.stats.hpet_messages += 1;
                        self.pending.push(control);
                    } else {
                        self.stats.dropped += 1;
                        self.note(format!(
                            "hpet message {address:#x}/{data:#x} does not decode; dropped"
                        ));
                    }
                }
            }
        }
        // The level lines: HPET timers with their status bit set, and the RTC while it requests an interrupt.
        let mut wanted = 0u32;
        let status = self.hpet.level_lines();
        for timer in 0..32u8 {
            if status & (1 << timer) == 0 {
                continue;
            }
            if let Some(Route::IoApicPin(pin) | Route::Legacy(pin)) = self.hpet.route(timer) {
                if usize::from(pin) < PINS {
                    wanted |= 1 << pin;
                }
            }
        }
        if self.rtc.irq_line() {
            wanted |= 1 << RTC_PIN;
        }
        for pin in 0..PIN_COUNT {
            let bit = 1u32 << pin;
            if wanted & bit != 0 && self.held & bit == 0 {
                if let Some(delivery) = self.ioapic.assert_irq(pin) {
                    self.queue(delivery);
                }
            } else if wanted & bit == 0 && self.held & bit != 0 {
                self.ioapic.deassert_irq(pin);
            }
        }
        self.held = wanted;
        // Whatever else is deliverable now: an edge latched while its pin was masked and since unmasked, or a level pin
        // whose line is still high after an EOI. Bounded: each call either delivers one pin or returns `None`.
        for _ in 0..=PINS {
            let Some(delivery) = self.ioapic.poll() else {
                break;
            };
            self.queue(delivery);
        }
        std::mem::take(&mut self.pending)
    }

    /// The guest's end of interrupt for `vector` (an `ApicEoi` exit). Clears the remote IRR of the level entries with that
    /// vector; the next [`ChipsetHost::sync`] delivers any whose line is still high.
    pub fn eoi(&mut self, vector: u8) {
        self.stats.eois += 1;
        if let Some(delivery) = self.ioapic.eoi(vector) {
            self.queue(delivery);
        }
    }

    /// Counts an interrupt the platform refused.
    pub fn request_failed(&mut self, control: &InterruptControl, why: &str) {
        self.stats.request_failures += 1;
        self.note(format!("request_interrupt {control:?} failed: {why}"));
    }

    /// The monitor-clock time at which the chipset next needs a [`ChipsetHost::sync`] without an exit to cause it: the
    /// earliest armed HPET timer, or the RTC's next enabled event unless it is already requesting an interrupt. Never closer
    /// than [`MIN_WAKE_INTERVAL`] after the last sync. `None` when nothing is armed.
    #[must_use]
    pub fn next_due(&self) -> Option<Duration> {
        let now = self.clock.now();
        let mut best: Option<Duration> = None;
        let mut consider = |at: Duration| best = Some(best.map_or(at, |b| b.min(at)));
        if let Some(at) = self.hpet.next_deadline() {
            consider(Duration::from_nanos(at));
        }
        if self.held & (1 << RTC_PIN) == 0 {
            if let Some(rel) = self.rtc.next_event_ns() {
                consider(now + Duration::from_nanos(rel));
            }
        }
        best.map(|at| at.max(self.last_sync + MIN_WAKE_INTERVAL))
    }

    /// What the chipset has done, with the state worth recording.
    #[must_use]
    pub fn report(&self) -> ChipsetReport {
        let mut report = self.stats.clone();
        report.ioapic_entries = (0..PIN_COUNT)
            .filter_map(|pin| self.ioapic.entry(pin).map(|e| (pin, e)))
            .filter(|(_, entry)| entry & (1 << 16) == 0)
            .collect();
        report.hpet_counter = self.hpet.counter();
        report
    }
}

/// An I/O APIC delivery as a `WHV_INTERRUPT_CONTROL`. `None` for a delivery mode the platform has no type for.
#[must_use]
pub fn to_control(delivery: &Delivery) -> Option<InterruptControl> {
    let interrupt_type = match delivery.delivery_mode {
        DeliveryMode::Fixed => InterruptType::Fixed,
        DeliveryMode::LowestPriority => InterruptType::LowestPriority,
        DeliveryMode::Nmi => InterruptType::Nmi,
        DeliveryMode::Init => InterruptType::Init,
        DeliveryMode::Smi | DeliveryMode::ExtInt | DeliveryMode::Reserved(_) => return None,
    };
    Some(InterruptControl {
        interrupt_type,
        destination_mode: match delivery.dest_mode {
            DestMode::Physical => DestinationMode::Physical,
            DestMode::Logical => DestinationMode::Logical,
        },
        trigger_mode: match delivery.trigger {
            Trigger::Edge => TriggerMode::Edge,
            Trigger::Level => TriggerMode::Level,
        },
        target_vtl: 0,
        destination: u32::from(delivery.dest),
        vector: u32::from(delivery.vector),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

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
}
