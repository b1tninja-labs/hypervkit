//! An IA-PC High Precision Event Timer block: one free-running main counter and up to 32 comparators.
//!
//! Sources. ACPI 6.6 reserves the `HPET` table signature and points at the "IA-PC High Precision Event Timer Table"
//! document (`uefi:acpi-6.6§5.2.6`, Table 5.6); the table layout itself is not in ACPI and **the IA-PC HPET
//! specification is not in the `primarysource` catalogue** (checked 2026-12-19). Every register fact below is
//! `(unconfirmed)`, written from the author's memory of that specification.
//!
//! Register map (unconfirmed), all 64-bit registers, 1 KiB block: 0x000 general capabilities and ID (read-only: bits 7:0
//! revision, 12:8 last timer index, 13 64-bit counter, 15 legacy-route capable, 31:16 vendor, 63:32 counter period in
//! femtoseconds), 0x010 general configuration (bit 0 enable, bit 1 legacy routing), 0x020 interrupt status (write one to
//! clear), 0x0F0 main counter, and for timer *n* at 0x100 + 0x20*n*: +0x00 configuration and capability, +0x08
//! comparator, +0x10 FSB interrupt route (low dword = message data, high dword = message address).
//!
//! Timer configuration (unconfirmed): bit 1 level trigger, 2 interrupt enable, 3 periodic, 4 periodic capable (RO),
//! 5 64-bit capable (RO), 6 value-set, 8 force 32-bit, 13:9 I/O APIC route, 14 FSB enable, 15 FSB capable (RO),
//! 63:32 allowed I/O APIC routes (RO).
//!
//! Model choices that are not hardware facts: a comparator fires when the counter has *reached or passed* it (modular
//! distance under half the width), not only on exact equality, so that a comparator written slightly in the past still
//! fires; a one-shot fires once and disarms; a periodic timer that fell behind fires **once** per [`Hpet::advance_to`]
//! call and moves its comparator past the counter; a comparator is armed by writing it.

use crate::clock::Clock;
use std::sync::Arc;

/// Conventional MMIO base (unconfirmed; the `HPET` ACPI table carries the real one).
pub const MMIO_BASE: u64 = 0xFED0_0000;
/// Size of the register block, in bytes.
pub const MMIO_SIZE: u64 = 0x400;
/// Most timers one block can have.
pub const MAX_TIMERS: u8 = 32;
/// Longest counter period the model accepts (100 ns, unconfirmed), in femtoseconds.
pub const MAX_PERIOD_FS: u32 = 100_000_000;

const REG_CAP: u64 = 0x00;
const REG_CONF: u64 = 0x10;
const REG_STA: u64 = 0x20;
const REG_CNT: u64 = 0xF0;
const TIMER_BASE: u64 = 0x100;
const TIMER_STRIDE: u64 = 0x20;
const TIMER_END: u64 = TIMER_BASE + TIMER_STRIDE * MAX_TIMERS as u64;
const FS_PER_NS: u128 = 1_000_000;

/// Where a fired timer's interrupt goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// An input pin of the I/O APIC (the timer's route field).
    IoApicPin(u8),
    /// Legacy replacement routing: ISA IRQ 0 (timer 0) or IRQ 8 (timer 1); the caller maps them (ACPI source override).
    Legacy(u8),
    /// A front-side-bus message: write `data` to `address`.
    Fsb {
        /// Message address.
        address: u32,
        /// Message data.
        data: u32,
    },
}

/// One timer interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fire {
    /// Timer index.
    pub timer: u8,
    /// Destination.
    pub route: Route,
    /// Level-triggered: the line stays asserted until software clears the status bit (see [`Hpet::level_lines`]).
    pub level: bool,
}

/// Build-time capabilities of an [`Hpet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpetConfig {
    /// Number of timers, 1 to 32 (clamped).
    pub num_timers: u8,
    /// Counter period in femtoseconds, clamped to `1..=MAX_PERIOD_FS`; 100 000 000 is 10 MHz.
    pub period_fs: u32,
    /// Vendor id in the capabilities register.
    pub vendor_id: u16,
    /// Bit *n* set: timer *n* can be periodic.
    pub periodic_mask: u32,
    /// Bit *n* set: timer *n* can deliver by FSB message.
    pub fsb_mask: u32,
    /// Allowed I/O APIC inputs, shared by every timer (bit *p* = pin *p*).
    pub route_cap: u32,
}

impl Default for HpetConfig {
    fn default() -> Self {
        Self {
            num_timers: 3,
            period_fs: 100_000_000,
            vendor_id: 0x8086,
            periodic_mask: 0b001,
            fsb_mask: 0b111,
            route_cap: 0x00F0_0F00,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Timer {
    level: bool,
    int_enb: bool,
    periodic: bool,
    val_set: bool,
    mode32: bool,
    route: u8,
    fsb_en: bool,
    armed: bool,
    cmp: u64,
    period: u64,
    fsb: u64,
}

impl Timer {
    const RESET: Self = Self {
        level: false,
        int_enb: false,
        periodic: false,
        val_set: false,
        mode32: false,
        route: 0,
        fsb_en: false,
        armed: false,
        cmp: u64::MAX,
        period: 0,
        fsb: 0,
    };

    fn mask(&self) -> u64 {
        if self.mode32 { 0xFFFF_FFFF } else { u64::MAX }
    }

    /// Whether `counter` has reached or passed the comparator (modular distance under half the width).
    fn passed(&self, counter: u64) -> bool {
        let mask = self.mask();
        (counter.wrapping_sub(self.cmp) & mask) <= mask >> 1
    }
}

/// The HPET block.
pub struct Hpet {
    clock: Arc<dyn Clock>,
    cfg: HpetConfig,
    enabled: bool,
    legacy: bool,
    anchor_ns: u64,
    anchor_cnt: u64,
    status: u32,
    timers: Vec<Timer>,
}

impl std::fmt::Debug for Hpet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hpet")
            .field("enabled", &self.enabled)
            .field("legacy", &self.legacy)
            .field("anchor_cnt", &self.anchor_cnt)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Hpet {
    /// A reset block (counter halted at zero, every timer disarmed and its interrupt disabled) reading time from
    /// `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, mut cfg: HpetConfig) -> Self {
        cfg.num_timers = cfg.num_timers.clamp(1, MAX_TIMERS);
        cfg.period_fs = cfg.period_fs.clamp(1, MAX_PERIOD_FS);
        Self {
            clock,
            timers: vec![Timer::RESET; usize::from(cfg.num_timers)],
            cfg,
            enabled: false,
            legacy: false,
            anchor_ns: 0,
            anchor_cnt: 0,
            status: 0,
        }
    }

    /// Whether `addr` lies inside the block when the device sits at `base`.
    #[must_use]
    pub fn claims(base: u64, addr: u64) -> bool {
        addr.checked_sub(base).is_some_and(|off| off < MMIO_SIZE)
    }

    fn ticks(&self, ns: u64) -> u128 {
        u128::from(ns) * FS_PER_NS / u128::from(self.cfg.period_fs)
    }

    fn counter_at(&self, now: u64) -> u64 {
        if self.enabled {
            let elapsed = self.ticks(now.saturating_sub(self.anchor_ns));
            // Truncation is the 64-bit wrap of the hardware counter.
            self.anchor_cnt.wrapping_add(elapsed as u64)
        } else {
            self.anchor_cnt
        }
    }

    /// The main counter now.
    #[must_use]
    pub fn counter(&self) -> u64 {
        self.counter_at(self.clock.now_ns())
    }

    fn route_of(&self, i: usize) -> Route {
        let t = &self.timers[i];
        if self.legacy && i < 2 {
            Route::Legacy(if i == 0 { 0 } else { 8 })
        } else if t.fsb_en {
            Route::Fsb {
                address: (t.fsb >> 32) as u32,
                data: t.fsb as u32,
            }
        } else {
            Route::IoApicPin(t.route)
        }
    }

    /// Timers whose level-triggered status bit is set (the interrupt line is asserted), as a bit mask. A caller that
    /// wires the line into an I/O APIC re-reads this after every register write and after [`advance`](Hpet::advance).
    #[must_use]
    pub fn level_lines(&self) -> u32 {
        self.status
    }

    /// Where timer `timer`'s interrupt would go now.
    #[must_use]
    pub fn route(&self, timer: u8) -> Option<Route> {
        (usize::from(timer) < self.timers.len()).then(|| self.route_of(usize::from(timer)))
    }

    /// The time, in the clock's nanoseconds, at which the earliest armed timer needs attention, or `None` when the
    /// counter is halted or nothing is armed. A value at or before the clock's "now" means it is due already.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        let now = self.clock.now_ns();
        let counter = self.counter_at(now);
        self.timers
            .iter()
            .filter(|t| t.armed)
            .map(|t| {
                if t.passed(counter) {
                    return now;
                }
                let dist = u128::from(t.cmp.wrapping_sub(counter) & t.mask());
                let target = self.ticks(now.saturating_sub(self.anchor_ns)) + dist;
                let rel = (target * u128::from(self.cfg.period_fs)).div_ceil(FS_PER_NS);
                u64::try_from(rel)
                    .ok()
                    .and_then(|r| self.anchor_ns.checked_add(r))
                    .unwrap_or(u64::MAX)
            })
            .min()
    }

    /// Runs the timers up to the clock's current time. See [`advance_to`](Hpet::advance_to).
    pub fn advance(&mut self) -> Vec<Fire> {
        self.advance_to(self.clock.now_ns())
    }

    /// Runs the timers up to `now` (in the clock's nanoseconds) and returns the interrupts that fired, lowest timer
    /// first. A level-triggered timer whose status bit is already set fires nothing new. A `now` earlier than the
    /// counter's anchor counts as the anchor.
    pub fn advance_to(&mut self, now: u64) -> Vec<Fire> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let counter = self.counter_at(now);
        for i in 0..self.timers.len() {
            let t = &mut self.timers[i];
            if !t.armed || !t.passed(counter) {
                continue;
            }
            let mask = t.mask();
            if t.periodic {
                let per = t.period & mask;
                let dist = counter.wrapping_sub(t.cmp) & mask;
                if let Some(whole) = dist.checked_div(per) {
                    let steps = whole + 1;
                    t.cmp = t.cmp.wrapping_add(steps.wrapping_mul(per))
                        & if t.mode32 { mask } else { u64::MAX };
                } else {
                    t.armed = false;
                }
            } else {
                t.armed = false;
            }
            if !t.int_enb {
                continue;
            }
            let route = self.route_of(i);
            let as_level = self.timers[i].level && !matches!(route, Route::Fsb { .. });
            let bit = 1u32 << i;
            if as_level {
                if self.status & bit != 0 {
                    continue;
                }
                self.status |= bit;
            }
            out.push(Fire {
                timer: i as u8,
                route,
                level: as_level,
            });
        }
        out
    }

    fn read_reg(&self, base: u64) -> u64 {
        match base {
            REG_CAP => {
                1 | (u64::from(self.cfg.num_timers - 1) << 8)
                    | (1 << 13)
                    | (1 << 15)
                    | (u64::from(self.cfg.vendor_id) << 16)
                    | (u64::from(self.cfg.period_fs) << 32)
            }
            REG_CONF => u64::from(self.enabled) | (u64::from(self.legacy) << 1),
            REG_STA => u64::from(self.status),
            REG_CNT => self.counter(),
            b if (TIMER_BASE..TIMER_END).contains(&b) => {
                let n = ((b - TIMER_BASE) / TIMER_STRIDE) as usize;
                let Some(t) = self.timers.get(n) else {
                    return 0;
                };
                match (b - TIMER_BASE) % TIMER_STRIDE {
                    0 => {
                        (u64::from(t.level) << 1)
                            | (u64::from(t.int_enb) << 2)
                            | (u64::from(t.periodic) << 3)
                            | (u64::from((self.cfg.periodic_mask >> n) & 1) << 4)
                            | (1 << 5)
                            | (u64::from(t.val_set) << 6)
                            | (u64::from(t.mode32) << 8)
                            | (u64::from(t.route) << 9)
                            | (u64::from(t.fsb_en) << 14)
                            | (u64::from((self.cfg.fsb_mask >> n) & 1) << 15)
                            | (u64::from(self.cfg.route_cap) << 32)
                    }
                    8 => t.cmp,
                    0x10 => t.fsb,
                    _ => 0,
                }
            }
            _ => 0,
        }
    }

    /// Reads `size` bytes (1, 2, 4 or 8) at a naturally aligned `offset` inside the block. Anything else, and
    /// anything outside the block, reads all ones; unimplemented registers inside it read zero.
    #[must_use]
    pub fn mmio_read(&self, offset: u64, size: usize) -> u64 {
        let Some((base, shift, mask)) = split(offset, size) else {
            return u64::MAX;
        };
        (self.read_reg(base) >> shift) & mask
    }

    /// Writes `size` bytes at `offset`; same access rules as [`mmio_read`](Hpet::mmio_read), bad ones are dropped. The
    /// caller should call [`advance`](Hpet::advance) afterwards: a write can make a timer due.
    pub fn mmio_write(&mut self, offset: u64, size: usize, value: u64) {
        let Some((base, shift, mask)) = split(offset, size) else {
            return;
        };
        let part = (value & mask) << shift;
        if base == REG_STA {
            self.status &= !(part as u32);
            return;
        }
        let merged = (self.read_reg(base) & !(mask << shift)) | part;
        self.write_reg(base, merged);
    }

    fn write_reg(&mut self, base: u64, v: u64) {
        let now = self.clock.now_ns();
        match base {
            REG_CONF => {
                let enable = v & 1 != 0;
                if enable && !self.enabled {
                    self.anchor_ns = now;
                } else if !enable && self.enabled {
                    self.anchor_cnt = self.counter_at(now);
                }
                self.enabled = enable;
                self.legacy = v & 2 != 0;
            }
            REG_CNT => {
                if !self.enabled {
                    self.anchor_cnt = v;
                }
            }
            b if (TIMER_BASE..TIMER_END).contains(&b) => {
                let n = ((b - TIMER_BASE) / TIMER_STRIDE) as usize;
                if n >= self.timers.len() {
                    return;
                }
                let periodic_cap = (self.cfg.periodic_mask >> n) & 1 != 0;
                let fsb_cap = (self.cfg.fsb_mask >> n) & 1 != 0;
                let route_cap = self.cfg.route_cap;
                let t = &mut self.timers[n];
                match (b - TIMER_BASE) % TIMER_STRIDE {
                    0 => {
                        let was_level = t.level;
                        t.level = v & (1 << 1) != 0;
                        t.int_enb = v & (1 << 2) != 0;
                        t.periodic = periodic_cap && v & (1 << 3) != 0;
                        t.val_set = v & (1 << 6) != 0;
                        t.mode32 = v & (1 << 8) != 0;
                        let route = ((v >> 9) & 0x1f) as u8;
                        if (route_cap >> route) & 1 != 0 {
                            t.route = route;
                        }
                        t.fsb_en = fsb_cap && v & (1 << 14) != 0;
                        if was_level && !t.level {
                            self.status &= !(1u32 << n);
                        }
                    }
                    8 => {
                        if t.periodic && !t.val_set {
                            t.period = v;
                        } else {
                            t.cmp = v;
                            t.val_set = false;
                            t.armed = true;
                        }
                    }
                    0x10 if fsb_cap => t.fsb = v,
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// Validates an access and returns the aligned qword register, the bit shift and the value mask.
fn split(offset: u64, size: usize) -> Option<(u64, u32, u64)> {
    if !matches!(size, 1 | 2 | 4 | 8) || offset >= MMIO_SIZE || offset % size as u64 != 0 {
        return None;
    }
    let shift = ((offset & 7) * 8) as u32;
    let mask = if size == 8 {
        u64::MAX
    } else {
        (1u64 << (size * 8)) - 1
    };
    Some((offset & !7, shift, mask))
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    const CONF: u64 = REG_CONF;
    fn tcfg(n: u64) -> u64 {
        TIMER_BASE + TIMER_STRIDE * n
    }
    fn tcmp(n: u64) -> u64 {
        tcfg(n) + 8
    }
    fn tfsb(n: u64) -> u64 {
        tcfg(n) + 0x10
    }

    fn hpet() -> (Hpet, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        (Hpet::new(clock.clone(), HpetConfig::default()), clock)
    }

    fn enable(h: &mut Hpet) {
        h.mmio_write(CONF, 8, 1);
    }

    /// Interrupt enabled, edge, I/O APIC route `route` (must be inside the default capability mask).
    fn config_one_shot(h: &mut Hpet, n: u64, route: u64) {
        h.mmio_write(tcfg(n), 8, (1 << 2) | (route << 9));
    }

    #[test]
    fn capabilities_describe_three_ten_megahertz_timers() {
        let (h, _) = hpet();
        let cap = h.mmio_read(REG_CAP, 8);
        assert_eq!(cap & 0xff, 1, "revision");
        assert_eq!((cap >> 8) & 0x1f, 2, "last timer index");
        assert_eq!((cap >> 13) & 1, 1, "64-bit counter");
        assert_eq!((cap >> 15) & 1, 1, "legacy route capable");
        assert_eq!((cap >> 16) & 0xffff, 0x8086);
        assert_eq!(cap >> 32, 100_000_000, "100 ns in femtoseconds");
        assert_eq!(h.mmio_read(REG_CAP + 4, 4), 100_000_000);
        assert_eq!(h.mmio_read(REG_CAP, 4), cap & 0xffff_ffff);
    }

    #[test]
    fn capabilities_are_read_only() {
        let (mut h, _) = hpet();
        let before = h.mmio_read(REG_CAP, 8);
        h.mmio_write(REG_CAP, 8, 0);
        h.mmio_write(REG_CAP + 4, 4, 1);
        assert_eq!(h.mmio_read(REG_CAP, 8), before);
    }

    #[test]
    fn config_clamps_hostile_capabilities() {
        let clock = Arc::new(ManualClock::new());
        let h = Hpet::new(
            clock.clone(),
            HpetConfig {
                num_timers: 200,
                period_fs: u32::MAX,
                ..HpetConfig::default()
            },
        );
        assert_eq!((h.mmio_read(REG_CAP, 8) >> 8) & 0x1f, 31);
        assert_eq!(h.mmio_read(REG_CAP, 8) >> 32, u64::from(MAX_PERIOD_FS));
        let h = Hpet::new(
            clock,
            HpetConfig {
                num_timers: 0,
                period_fs: 0,
                ..HpetConfig::default()
            },
        );
        assert_eq!((h.mmio_read(REG_CAP, 8) >> 8) & 0x1f, 0);
        assert_eq!(h.mmio_read(REG_CAP, 8) >> 32, 1);
    }

    #[test]
    fn reset_values() {
        let (h, _) = hpet();
        assert_eq!(h.mmio_read(CONF, 8), 0);
        assert_eq!(h.mmio_read(REG_STA, 8), 0);
        assert_eq!(h.mmio_read(REG_CNT, 8), 0);
        let cfg = h.mmio_read(tcfg(0), 8);
        assert_eq!(
            cfg & 0xffff_ffff,
            (1 << 4) | (1 << 5) | (1 << 15),
            "capabilities only"
        );
        assert_eq!(cfg >> 32, 0x00F0_0F00);
        let cfg1 = h.mmio_read(tcfg(1), 8);
        assert_eq!((cfg1 >> 4) & 1, 0, "timer 1 is not periodic capable");
        assert_eq!(h.mmio_read(tcmp(0), 8), u64::MAX);
        assert_eq!(h.next_deadline(), None);
    }

    #[test]
    fn counter_is_halted_until_enabled_then_counts_at_ten_megahertz() {
        let (mut h, clock) = hpet();
        clock.advance_ns(1_000_000);
        assert_eq!(h.counter(), 0, "halted");
        enable(&mut h);
        assert_eq!(h.counter(), 0, "starts from the enable instant");
        clock.advance_ns(1_000);
        assert_eq!(h.counter(), 10);
        assert_eq!(h.mmio_read(REG_CNT, 8), 10);
        clock.advance_ns(150);
        assert_eq!(h.counter(), 11);
        h.mmio_write(CONF, 8, 0);
        clock.advance_ns(5_000);
        assert_eq!(h.counter(), 11, "disabling freezes it");
        enable(&mut h);
        clock.advance_ns(100);
        assert_eq!(h.counter(), 12, "resumes from the frozen value");
    }

    #[test]
    fn counter_is_writable_only_while_halted() {
        let (mut h, clock) = hpet();
        h.mmio_write(REG_CNT, 8, 1000);
        assert_eq!(h.counter(), 1000);
        enable(&mut h);
        h.mmio_write(REG_CNT, 8, 5);
        clock.advance_ns(100);
        assert_eq!(h.counter(), 1001, "write while running was ignored");
        h.mmio_write(REG_CNT, 4, 0xdead);
        assert_eq!(h.counter(), 1001);
    }

    #[test]
    fn counter_wraps_at_sixty_four_bits() {
        let (mut h, clock) = hpet();
        h.mmio_write(REG_CNT, 8, u64::MAX - 4);
        enable(&mut h);
        clock.advance_ns(1_000);
        assert_eq!(h.counter(), 5, "u64::MAX - 4 + 10 wraps");
    }

    #[test]
    fn counter_halves_read_and_write() {
        let (mut h, _) = hpet();
        h.mmio_write(REG_CNT, 4, 0x1111_2222);
        h.mmio_write(REG_CNT + 4, 4, 0x3333_4444);
        assert_eq!(h.mmio_read(REG_CNT, 8), 0x3333_4444_1111_2222);
        assert_eq!(h.mmio_read(REG_CNT + 4, 4), 0x3333_4444);
        assert_eq!(h.mmio_read(REG_CNT + 1, 1), 0x22);
        assert_eq!(h.mmio_read(REG_CNT + 2, 2), 0x1111);
    }

    #[test]
    fn a_non_decimal_period_is_exact_over_long_spans() {
        let clock = Arc::new(ManualClock::new());
        let mut h = Hpet::new(
            clock.clone(),
            HpetConfig {
                period_fs: 69_841_279, // 14.318180 MHz
                ..HpetConfig::default()
            },
        );
        h.mmio_write(CONF, 8, 1);
        clock.advance_ns(1_000_000_000);
        assert_eq!(h.counter(), 14_318_179, "floor(1e15 / 69841279)");
        clock.advance_ns(u64::MAX / 2);
        let _ = h.counter(); // no overflow at huge spans
    }

    #[test]
    fn a_one_shot_fires_once_on_its_comparator() {
        let (mut h, clock) = hpet();
        config_one_shot(&mut h, 1, 10);
        enable(&mut h);
        h.mmio_write(tcmp(1), 8, 100);
        assert_eq!(h.next_deadline(), Some(10_000));
        assert!(h.advance().is_empty());
        clock.advance_ns(9_999);
        assert!(h.advance().is_empty());
        clock.advance_ns(1);
        assert_eq!(
            h.advance(),
            vec![Fire {
                timer: 1,
                route: Route::IoApicPin(10),
                level: false
            }]
        );
        assert!(h.advance().is_empty(), "one-shot disarms");
        assert_eq!(h.next_deadline(), None);
    }

    #[test]
    fn deadline_matches_the_counter_exactly() {
        let (mut h, clock) = hpet();
        config_one_shot(&mut h, 1, 8);
        enable(&mut h);
        clock.advance_ns(37);
        h.mmio_write(tcmp(1), 8, h.counter() + 12_345);
        let at = h.next_deadline().expect("armed");
        assert!(h.advance_to(at - 1).is_empty());
        assert_eq!(h.advance_to(at).len(), 1);
    }

    #[test]
    fn a_comparator_in_the_past_fires_at_once() {
        let (mut h, clock) = hpet();
        config_one_shot(&mut h, 2, 9);
        enable(&mut h);
        clock.advance_ns(10_000); // counter = 100
        h.mmio_write(tcmp(2), 8, 50);
        assert!(h.next_deadline().unwrap() <= clock.now_ns());
        assert_eq!(h.advance().len(), 1);
    }

    #[test]
    fn interrupt_disabled_timer_still_disarms_but_stays_silent() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(1), 8, 10 << 9); // no enable bit
        enable(&mut h);
        h.mmio_write(tcmp(1), 8, 10);
        clock.advance_ns(1_000);
        assert!(h.advance().is_empty());
        assert_eq!(h.next_deadline(), None);
    }

    #[test]
    fn nothing_fires_while_the_counter_is_halted() {
        let (mut h, clock) = hpet();
        config_one_shot(&mut h, 1, 8);
        h.mmio_write(tcmp(1), 8, 1);
        clock.advance_ns(1_000_000);
        assert!(h.advance().is_empty());
        assert_eq!(h.next_deadline(), None);
        enable(&mut h);
        assert!(h.advance().is_empty(), "counter 0 has not reached 1");
        clock.advance_ns(100);
        assert_eq!(h.advance().len(), 1);
    }

    #[test]
    fn thirty_two_bit_mode_compares_the_low_half_with_wrap() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
        h.mmio_write(REG_CNT, 8, 0x1_FFFF_FFF0);
        enable(&mut h);
        h.mmio_write(tcmp(1), 4, 0x10); // wraps past 2^32
        let at = h.next_deadline().expect("armed");
        assert_eq!(at, 3_200, "32 ticks of 100 ns away");
        assert!(h.advance_to(at - 100).is_empty());
        assert_eq!(h.advance_to(at).len(), 1);
        clock.set_ns(at);
        assert_eq!(h.counter() as u32, 0x10);
        assert!(
            h.counter() > u64::from(u32::MAX),
            "the full counter keeps its high half"
        );
    }

    #[test]
    fn thirty_two_bit_mode_ignores_the_comparator_high_half() {
        let (mut h, _) = hpet();
        h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(1), 8, 0xdead_beef_0000_0005);
        assert_eq!((h.mmio_read(tcfg(1), 8) >> 8) & 1, 1);
        assert_eq!(h.next_deadline(), Some(500));
    }

    #[test]
    fn periodic_follows_the_value_set_protocol_and_repeats() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(0), 8, 1000); // accumulator
        assert_eq!(
            (h.mmio_read(tcfg(0), 8) >> 6) & 1,
            0,
            "value-set clears itself"
        );
        h.mmio_write(tcmp(0), 8, 500); // period
        assert_eq!(h.mmio_read(tcmp(0), 8), 1000);
        let mut times = Vec::new();
        for _ in 0..4 {
            let at = h.next_deadline().unwrap();
            clock.set_ns(at);
            assert_eq!(h.advance().len(), 1);
            times.push(at);
        }
        assert_eq!(times, vec![100_000, 150_000, 200_000, 250_000]);
        assert_eq!(h.mmio_read(tcmp(0), 8), 3000);
    }

    #[test]
    fn periodic_is_not_available_on_timers_without_the_capability() {
        let (mut h, _) = hpet();
        h.mmio_write(tcfg(1), 8, 1 << 3);
        assert_eq!((h.mmio_read(tcfg(1), 8) >> 3) & 1, 0);
        h.mmio_write(tcfg(0), 8, 1 << 3);
        assert_eq!((h.mmio_read(tcfg(0), 8) >> 3) & 1, 1);
    }

    #[test]
    fn a_late_periodic_timer_fires_once_and_skips_ahead() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(0), 8, 100);
        h.mmio_write(tcmp(0), 8, 100);
        clock.advance_ns(1_000_000); // counter 10_000: 99 periods late
        assert_eq!(h.advance().len(), 1);
        assert_eq!(h.mmio_read(tcmp(0), 8), 10_100);
        assert!(h.advance().is_empty());
    }

    #[test]
    fn periodic_with_zero_period_fires_once_and_stops() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(0), 8, 10);
        clock.advance_ns(10_000);
        assert_eq!(h.advance().len(), 1);
        assert_eq!(h.next_deadline(), None);
    }

    #[test]
    fn level_timers_set_status_and_wait_for_the_clear() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(1), 8, (1 << 1) | (1 << 2) | (11 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(1), 8, 10);
        clock.advance_ns(1_000);
        assert_eq!(
            h.advance(),
            vec![Fire {
                timer: 1,
                route: Route::IoApicPin(11),
                level: true
            }]
        );
        assert_eq!(h.mmio_read(REG_STA, 8), 0b10);
        assert_eq!(h.level_lines(), 0b10);
        h.mmio_write(tcmp(1), 8, 20);
        clock.advance_ns(1_000);
        assert!(h.advance().is_empty(), "the line is still asserted");
        h.mmio_write(REG_STA, 8, 0b10);
        assert_eq!(h.mmio_read(REG_STA, 8), 0);
        h.mmio_write(tcmp(1), 8, 30);
        clock.advance_ns(1_000);
        assert_eq!(h.advance().len(), 1, "a new status after the clear");
    }

    #[test]
    fn status_write_ignores_zero_bits_and_partial_widths() {
        let (mut h, clock) = hpet();
        for n in 0..3 {
            h.mmio_write(tcfg(n), 8, (1 << 1) | (1 << 2) | (8 << 9));
            h.mmio_write(tcmp(n), 8, 1);
        }
        enable(&mut h);
        clock.advance_ns(1_000);
        assert_eq!(h.advance().len(), 3);
        assert_eq!(h.mmio_read(REG_STA, 8), 0b111);
        h.mmio_write(REG_STA, 8, 0);
        assert_eq!(h.mmio_read(REG_STA, 8), 0b111);
        h.mmio_write(REG_STA, 1, 0b001);
        assert_eq!(h.mmio_read(REG_STA, 8), 0b110);
        h.mmio_write(REG_STA + 4, 4, 0xffff_ffff);
        assert_eq!(
            h.mmio_read(REG_STA, 8),
            0b110,
            "the upper half holds no timers"
        );
    }

    #[test]
    fn switching_a_timer_to_edge_drops_its_level_line() {
        let (mut h, clock) = hpet();
        h.mmio_write(tcfg(1), 8, (1 << 1) | (1 << 2) | (8 << 9));
        enable(&mut h);
        h.mmio_write(tcmp(1), 8, 1);
        clock.advance_ns(1_000);
        h.advance();
        assert_eq!(h.level_lines(), 0b10);
        h.mmio_write(tcfg(1), 8, (1 << 2) | (8 << 9));
        assert_eq!(h.level_lines(), 0);
    }

    #[test]
    fn route_field_obeys_the_capability_mask() {
        let (mut h, _) = hpet();
        h.mmio_write(tcfg(1), 8, 10 << 9);
        assert_eq!(h.route(1), Some(Route::IoApicPin(10)));
        h.mmio_write(tcfg(1), 8, 3 << 9); // pin 3 is not allowed
        assert_eq!(h.route(1), Some(Route::IoApicPin(10)), "unchanged");
        assert_eq!((h.mmio_read(tcfg(1), 8) >> 9) & 0x1f, 10);
        assert_eq!(h.route(3), None);
    }

    #[test]
    fn fsb_delivery_uses_the_message_registers() {
        let (mut h, clock) = hpet();
        h.mmio_write(tfsb(2), 8, (0xfee0_1000u64 << 32) | 0x4041);
        h.mmio_write(tcfg(2), 8, (1 << 2) | (1 << 14));
        enable(&mut h);
        h.mmio_write(tcmp(2), 8, 5);
        clock.advance_ns(500);
        assert_eq!(
            h.advance(),
            vec![Fire {
                timer: 2,
                route: Route::Fsb {
                    address: 0xfee0_1000,
                    data: 0x4041
                },
                level: false
            }]
        );
        assert_eq!(h.level_lines(), 0, "an FSB message has no level line");
        assert_eq!(h.mmio_read(tfsb(2), 4), 0x4041);
    }

    #[test]
    fn fsb_enable_needs_the_capability() {
        let clock = Arc::new(ManualClock::new());
        let mut h = Hpet::new(
            clock,
            HpetConfig {
                fsb_mask: 0,
                ..HpetConfig::default()
            },
        );
        h.mmio_write(tcfg(0), 8, 1 << 14);
        h.mmio_write(tfsb(0), 8, 0x1234);
        assert_eq!((h.mmio_read(tcfg(0), 8) >> 14) & 1, 0);
        assert_eq!(h.mmio_read(tfsb(0), 8), 0);
    }

    #[test]
    fn legacy_routing_sends_timers_zero_and_one_to_irq_zero_and_eight() {
        let (mut h, clock) = hpet();
        h.mmio_write(CONF, 8, 3);
        h.mmio_write(tcfg(0), 8, (1 << 2) | (8 << 9));
        h.mmio_write(tcfg(1), 8, (1 << 2) | (9 << 9));
        h.mmio_write(tcfg(2), 8, (1 << 2) | (10 << 9));
        for n in 0..3 {
            h.mmio_write(tcmp(n), 8, 1);
        }
        clock.advance_ns(1_000);
        let routes: Vec<_> = h.advance().into_iter().map(|f| f.route).collect();
        assert_eq!(
            routes,
            vec![Route::Legacy(0), Route::Legacy(8), Route::IoApicPin(10)]
        );
        assert_eq!(h.mmio_read(CONF, 8), 3);
    }

    #[test]
    fn timers_beyond_the_count_read_zero_and_ignore_writes() {
        let (mut h, _) = hpet();
        h.mmio_write(tcfg(5), 8, u64::MAX);
        h.mmio_write(tcmp(5), 8, u64::MAX);
        assert_eq!(h.mmio_read(tcfg(5), 8), 0);
        assert_eq!(h.mmio_read(tcmp(5), 8), 0);
        assert_eq!(h.mmio_read(0x38, 8), 0, "reserved registers read zero");
    }

    #[test]
    fn bad_access_shapes_are_inert() {
        let (mut h, _) = hpet();
        assert_eq!(h.mmio_read(REG_CAP + 1, 2), u64::MAX, "misaligned");
        assert_eq!(h.mmio_read(REG_CAP, 3), u64::MAX);
        assert_eq!(h.mmio_read(REG_CAP, 0), u64::MAX);
        assert_eq!(h.mmio_read(REG_CAP, 16), u64::MAX);
        assert_eq!(h.mmio_read(MMIO_SIZE, 8), u64::MAX);
        assert_eq!(h.mmio_read(u64::MAX, 8), u64::MAX);
        h.mmio_write(CONF + 1, 2, 1);
        h.mmio_write(CONF, 3, 1);
        h.mmio_write(u64::MAX, 8, 1);
        h.mmio_write(MMIO_SIZE, 8, 1);
        assert_eq!(h.mmio_read(CONF, 8), 0);
    }

    #[test]
    fn config_register_keeps_only_its_two_defined_bits() {
        let (mut h, _) = hpet();
        h.mmio_write(CONF, 8, u64::MAX);
        assert_eq!(h.mmio_read(CONF, 8), 3);
    }

    #[test]
    fn claims_handles_overflow() {
        assert!(Hpet::claims(MMIO_BASE, MMIO_BASE + 0x3ff));
        assert!(!Hpet::claims(MMIO_BASE, MMIO_BASE + 0x400));
        assert!(!Hpet::claims(u64::MAX, 3));
    }
}
