//! An IA-PC High Precision Event Timer block: one free-running main counter and up to 32 comparators.
//!
//! Sources. ACPI 6.6 reserves the `HPET` table signature and points at the "IA-PC High Precision Event Timer Table"
//! document (`uefi:acpi-6.6§5.2.6`, Table 5.6); the table layout itself is not in ACPI and **the IA-PC HPET
//! specification was not in the `primarysource` catalogue** when this was written (checked 2026-12-19). Every register fact
//! below is `(unconfirmed)`, written from the author's memory of that specification, except the points under "Checked
//! against" (it is in the catalogue since, as `hpet-1.0a`).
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
//!
//! Checked against IA-PC HPET 1.0a (`hpet-1.0a`, read through `primarysource`, 2026-12-25): a write to a periodic
//! timer's comparator is its period whether or not value-set is also writing the comparator (§2.3.9.2.2, "the last value
//! written to that register"), and a level timer with its interrupt disabled still sets its status bit without asserting
//! the line (§2.3.8, `Tn_INT_ENB_CNF`).
//!
//! Arming. A comparator is armed only by a write that *completes* it: the high dword in 64-bit mode, the low dword in
//! 32-bit mode, or a qword write. A low-dword-only write to a 64-bit comparator updates the stored bits but leaves the
//! timer disarmed, so a half-written value never fires. The same completion rule decides where a periodic timer's
//! second dword goes: the value-set bit is cleared only by the completing write. At arming the model records the
//! counter and the number of ticks to wait: a comparator ahead of the counter in plain unsigned order, or behind it by
//! more than half the width, waits that many ticks (so `0xC000_0000` in 32-bit mode at counter 0 fires after
//! 3 * 2^30 ticks, not at once); only a comparator behind the counter by at most half the width is due at once.
//! Rewriting the main counter (allowed only while halted) or the force-32-bit bit re-evaluates every armed timer.
//!
//! A block advertises at most 24 timers: the 1 KiB window ends at 0x400 and timer *n* needs 0x20 bytes from 0x100.

use crate::clock::Clock;
use std::sync::Arc;

/// Conventional MMIO base (unconfirmed; the `HPET` ACPI table carries the real one).
pub const MMIO_BASE: u64 = 0xFED0_0000;
/// Size of the register block, in bytes.
pub const MMIO_SIZE: u64 = 0x400;
/// Most timers one block can have: the register window holds timers 0 to 23 (0x100 + 0x20 * 24 = [`MMIO_SIZE`]).
pub const MAX_TIMERS: u8 = 24;
/// Longest counter period the model accepts (100 ns, unconfirmed), in femtoseconds.
pub const MAX_PERIOD_FS: u32 = 100_000_000;

const REG_CAP: u64 = 0x00;
const REG_CONF: u64 = 0x10;
const REG_STA: u64 = 0x20;
const REG_CNT: u64 = 0xF0;
const TIMER_BASE: u64 = 0x100;
const TIMER_STRIDE: u64 = 0x20;
const TIMER_END: u64 = TIMER_BASE + TIMER_STRIDE * MAX_TIMERS as u64;
const _: () = assert!(TIMER_END <= MMIO_SIZE);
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
    /// Number of timers, 1 to [`MAX_TIMERS`] (clamped).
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
    /// Counter value when the comparator was armed.
    arm_cnt: u64,
    /// Ticks after `arm_cnt` at which the timer is due (0: due at once).
    arm_wait: u64,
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
        arm_cnt: 0,
        arm_wait: 0,
    };

    fn mask(&self) -> u64 {
        if self.mode32 { 0xFFFF_FFFF } else { u64::MAX }
    }

    /// Arms the comparator against `counter`: records how many ticks away it is.
    fn arm(&mut self, counter: u64) {
        let mask = self.mask();
        let (lo, cmp) = (counter & mask, self.cmp & mask);
        self.arm_wait = if cmp >= lo {
            cmp - lo
        } else if lo - cmp > mask >> 1 {
            cmp.wrapping_sub(lo) & mask
        } else {
            0
        };
        self.arm_cnt = counter;
        self.armed = true;
    }

    /// Ticks until the timer is due, 0 when it has reached its comparator.
    fn remaining(&self, counter: u64) -> u64 {
        self.arm_wait
            .saturating_sub(counter.wrapping_sub(self.arm_cnt))
    }

    /// Whether `counter` has reached or passed the comparator.
    fn passed(&self, counter: u64) -> bool {
        self.remaining(counter) == 0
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

    /// Timers that assert their level-triggered line (status bit set and interrupt enabled), as a bit mask. A caller that
    /// wires the line into an I/O APIC re-reads this after every register write and after [`advance`](Hpet::advance).
    #[must_use]
    pub fn level_lines(&self) -> u32 {
        self.timers
            .iter()
            .enumerate()
            .filter(|(_, t)| t.int_enb)
            .fold(0, |lines, (i, _)| lines | (self.status & (1 << i)))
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
                let dist = u128::from(t.remaining(counter));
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
                    // The next match is ahead by 1..=`per` ticks, however long the period: not for `arm` to guess, which
                    // takes a comparator more than half the width ahead for one just passed.
                    t.arm_wait = t.cmp.wrapping_sub(counter) & mask;
                    t.arm_cnt = counter;
                } else {
                    t.armed = false;
                }
            } else {
                t.armed = false;
            }
            let int_enb = t.int_enb;
            let route = self.route_of(i);
            let as_level = self.timers[i].level && !matches!(route, Route::Fsb { .. });
            let bit = 1u32 << i;
            if as_level {
                let was_set = self.status & bit != 0;
                self.status |= bit;
                if was_set {
                    continue;
                }
            }
            if !int_enb {
                continue;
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
        if let Some(n) = self.cmp_timer(base) {
            self.write_cmp(n, shift, mask, part);
            return;
        }
        let merged = (self.read_reg(base) & !(mask << shift)) | part;
        self.write_reg(base, merged);
    }

    /// The timer whose comparator register is at `base`, if it exists.
    fn cmp_timer(&self, base: u64) -> Option<usize> {
        if !(TIMER_BASE..TIMER_END).contains(&base) || (base - TIMER_BASE) % TIMER_STRIDE != 8 {
            return None;
        }
        let n = ((base - TIMER_BASE) / TIMER_STRIDE) as usize;
        (n < self.timers.len()).then_some(n)
    }

    /// A write of `part` (already shifted; `mask` is the access mask before shifting) to timer `n`'s comparator
    /// register. Merges with the period in periodic mode, and also with the comparator unless the timer is periodic with
    /// value-set clear; a comparator write arms only when it reaches the top bit of the active width.
    fn write_cmp(&mut self, n: usize, shift: u32, mask: u64, part: u64) {
        let counter = self.counter_at(self.clock.now_ns());
        let t = &mut self.timers[n];
        let hole = !(mask << shift);
        if t.periodic {
            t.period = (t.period & hole) | part;
            if !t.val_set {
                return;
            }
        }
        let top = if t.mode32 { 31 } else { 63 };
        if t.mode32 && shift >= 32 {
            // The high dword is not part of a 32-bit comparator: keep it readable, change nothing else.
            t.cmp = (t.cmp & hole) | part;
            return;
        }
        t.cmp = (t.cmp & hole) | part;
        if (mask << shift) >> top & 1 != 0 {
            t.val_set = false;
            t.arm(counter);
        } else {
            t.armed = false;
        }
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
                    for t in self.timers.iter_mut().filter(|t| t.armed) {
                        t.arm(v);
                    }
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
                let counter = self.counter_at(now);
                let t = &mut self.timers[n];
                match (b - TIMER_BASE) % TIMER_STRIDE {
                    0 => {
                        let was_level = t.level;
                        t.level = v & (1 << 1) != 0;
                        t.int_enb = v & (1 << 2) != 0;
                        t.periodic = periodic_cap && v & (1 << 3) != 0;
                        t.val_set = v & (1 << 6) != 0;
                        let was32 = t.mode32;
                        t.mode32 = v & (1 << 8) != 0;
                        if t.armed && was32 != t.mode32 {
                            t.arm(counter);
                        }
                        let route = ((v >> 9) & 0x1f) as u8;
                        if (route_cap >> route) & 1 != 0 {
                            t.route = route;
                        }
                        t.fsb_en = fsb_cap && v & (1 << 14) != 0;
                        if was_level && !t.level {
                            self.status &= !(1u32 << n);
                        }
                    }
                    8 => {} // handled by write_cmp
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
mod tests;
