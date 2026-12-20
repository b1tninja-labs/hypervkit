//! Property and model fuzz tests for the chipset models, written after `hardening.rs` and `gaps.rs`. Those throw
//! arbitrary register traffic at each device and check for panics and a few drains; this file adds independent models
//! and invariants: the 8259 pair against a from-the-datasheet model through a long random sequence of line changes,
//! mask writes, acknowledges, EOI and priority commands; the I/O APIC's edge and level delivery rules (every delivery
//! decodes its entry, a level pin is never delivered twice before an EOI, a latched edge is delivered once, nothing
//! deliverable is left undelivered after a drain); the HPET main counter against its closed-form definition across
//! enable, disable and arbitrary other register traffic; and the calendar arithmetic of the RTC against round trips.
//!
//! There is no PIT model in this crate (`clock`, `hpet`, `ioapic`, `pic`, `rtc` are the modules), so nothing here
//! exercises one.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::missing_panics_doc,
    clippy::unreadable_literal
)]

use std::sync::Arc;

use hvworker_chipset::hpet::{Hpet, HpetConfig, MAX_PERIOD_FS, MAX_TIMERS, MMIO_SIZE};
use hvworker_chipset::ioapic::{self, DeliveryMode, DestMode, IoApic, Trigger};
use hvworker_chipset::pic::{
    ELCR_MASTER, ELCR_SLAVE, MASTER_CMD, MASTER_DATA, Pic8259, SLAVE_CMD, SLAVE_DATA,
};
use hvworker_chipset::rtc::{self, Civil};
use hvworker_chipset::{Clock, ManualClock};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

// ---- 8259 pair ---------------------------------------------------------------------------------------------------

/// One 8259 as the datasheet describes it (edge-triggered inputs only, fixed vector base, no auto-EOI).
#[derive(Clone, Default)]
struct ModelChip {
    line: u8,
    latched: u8,
    isr: u8,
    imr: u8,
    /// The input with the lowest priority; the highest is the next one round.
    lowest: u8,
    read_isr: bool,
}

impl ModelChip {
    fn order(&self) -> impl Iterator<Item = u8> + use<> {
        let low = self.lowest;
        (1..=8u8).map(move |p| (low + p) & 7)
    }
    fn raise(&mut self, n: u8) {
        if self.line >> n & 1 == 0 {
            self.latched |= 1 << n;
        }
        self.line |= 1 << n;
    }
    fn pending(&self, irr: u8) -> Option<u8> {
        let want = irr & !self.imr;
        for i in self.order() {
            if self.isr >> i & 1 != 0 {
                return None;
            }
            if want >> i & 1 != 0 {
                return Some(i);
            }
        }
        None
    }
    fn highest_in_service(&self) -> Option<u8> {
        self.order().find(|i| self.isr >> i & 1 != 0)
    }
    fn command(&mut self, v: u8) {
        match v {
            0x20 => {
                if let Some(i) = self.highest_in_service() {
                    self.isr &= !(1 << i);
                }
            }
            0x60..=0x67 => self.isr &= !(1 << (v & 7)),
            0xA0 => {
                if let Some(i) = self.highest_in_service() {
                    self.isr &= !(1 << i);
                    self.lowest = i;
                }
            }
            0xE0..=0xE7 => {
                self.isr &= !(1 << (v & 7));
                self.lowest = v & 7;
            }
            0xC0..=0xC7 => self.lowest = v & 7,
            0x0A => self.read_isr = false,
            0x0B => self.read_isr = true,
            _ => unreachable!("the generator only sends these commands"),
        }
    }
}

struct ModelPic {
    master: ModelChip,
    slave: ModelChip,
}

impl ModelPic {
    fn new() -> Self {
        let chip = ModelChip {
            lowest: 7,
            ..ModelChip::default()
        };
        Self {
            master: chip.clone(),
            slave: chip,
        }
    }
    fn slave_irr(&self) -> u8 {
        self.slave.latched
    }
    fn master_irr(&self) -> u8 {
        self.master.latched | (u8::from(self.slave.pending(self.slave_irr()).is_some()) << 2)
    }
    fn pending(&self) -> bool {
        self.master.pending(self.master_irr()).is_some()
    }
    fn acknowledge(&mut self) -> Option<u8> {
        let i = self.master.pending(self.master_irr())?;
        let vector = if i == 2 {
            let v = if let Some(j) = self.slave.pending(self.slave_irr()) {
                self.slave.latched &= !(1 << j);
                self.slave.isr |= 1 << j;
                0x28 + j
            } else {
                0x28 + 7
            };
            self.master.isr |= 1 << 2;
            v
        } else {
            self.master.latched &= !(1 << i);
            self.master.isr |= 1 << i;
            0x20 + i
        };
        Some(vector)
    }
}

/// Over thousands of random operations after a standard two-chip initialisation, the pair's INT output, vector
/// acknowledge, mask, IRR and ISR (read through OCW3) equal an independent datasheet model after every step.
#[test]
fn the_8259_pair_matches_a_datasheet_model_through_random_operations() {
    let mut acks = 0u32;
    let mut spurious = 0u32;
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut pic = Pic8259::new();
        for (cmd, data, base, icw3) in [
            (MASTER_CMD, MASTER_DATA, 0x20, 0x04),
            (SLAVE_CMD, SLAVE_DATA, 0x28, 0x02),
        ] {
            assert!(pic.io_write(cmd, 0x11));
            assert!(pic.io_write(data, base));
            assert!(pic.io_write(data, icw3));
            assert!(pic.io_write(data, 0x01));
        }
        let mut m = ModelPic::new();
        for step in 0..2_500u32 {
            match rng.below(9) {
                0 | 1 => {
                    let irq = rng.below(18) as u8;
                    pic.raise_irq(irq);
                    match irq {
                        0..=7 if irq != 2 => m.master.raise(irq),
                        8..=15 => m.slave.raise(irq - 8),
                        _ => {}
                    }
                }
                2 => {
                    let irq = rng.below(18) as u8;
                    pic.lower_irq(irq);
                    match irq {
                        0..=7 if irq != 2 => m.master.line &= !(1 << irq),
                        8..=15 => m.slave.line &= !(1 << (irq - 8)),
                        _ => {}
                    }
                }
                3 => {
                    let v = if rng.chance(3) { 0 } else { rng.next() as u8 };
                    let (chip, port, model) = if rng.chance(2) {
                        (0, MASTER_DATA, &mut m.master)
                    } else {
                        (1, SLAVE_DATA, &mut m.slave)
                    };
                    assert!(pic.io_write(port, v));
                    model.imr = v;
                    assert_eq!(pic.mask(chip), v);
                }
                4 | 5 => {
                    let got = pic.intr_vector();
                    let want = m.acknowledge();
                    assert_eq!(got, want, "seed {seed} step {step}: acknowledge");
                    if let Some(v) = got {
                        acks += 1;
                        // Whatever it returns is a vector of one of the two chips.
                        assert!((0x20..0x28).contains(&v) || (0x28..0x30).contains(&v));
                        if v == 0x2f {
                            spurious += 1;
                        }
                    }
                }
                6 | 7 => {
                    let level = rng.below(8) as u8;
                    let cmd = [0x20, 0x60 | level, 0xA0, 0xE0 | level, 0xC0 | level]
                        [rng.below(5) as usize];
                    let to_master = rng.chance(2);
                    let (port, model) = if to_master {
                        (MASTER_CMD, &mut m.master)
                    } else {
                        (SLAVE_CMD, &mut m.slave)
                    };
                    assert!(pic.io_write(port, cmd));
                    model.command(cmd);
                }
                _ => {
                    let sel = if rng.chance(2) { 0x0A } else { 0x0B };
                    assert!(pic.io_write(MASTER_CMD, sel));
                    assert!(pic.io_write(SLAVE_CMD, sel));
                    m.master.command(sel);
                    m.slave.command(sel);
                }
            }
            assert_eq!(
                pic.intr_pending(),
                m.pending(),
                "seed {seed} step {step}: INT"
            );
            assert_eq!(
                pic.in_service(0),
                m.master.isr,
                "seed {seed} step {step}: master ISR"
            );
            assert_eq!(
                pic.in_service(1),
                m.slave.isr,
                "seed {seed} step {step}: slave ISR"
            );
            let mr = pic.io_read(MASTER_CMD).unwrap();
            let sr = pic.io_read(SLAVE_CMD).unwrap();
            let (mw, sw) = if m.master.read_isr {
                (m.master.isr, m.slave.isr)
            } else {
                (m.master_irr(), m.slave_irr())
            };
            assert_eq!((mr, sr), (mw, sw), "seed {seed} step {step}: IRR/ISR read");
            // The ELCR of an unwritten pair stays zero (all edge) however the other registers move.
            assert_eq!(
                (pic.io_read(ELCR_MASTER), pic.io_read(ELCR_SLAVE)),
                (Some(0), Some(0))
            );
        }
    }
    assert!(
        acks > 500,
        "only {acks} acknowledges: the generator is too weak"
    );
    let _ = spurious;
}

// ---- I/O APIC ---------------------------------------------------------------------------------------------------

/// Observations of the I/O APIC the test keeps to check the delivery rules from the outside.
struct ApicWatch {
    /// A latched edge not yet delivered, per pin, by the documented rules.
    credit: [bool; 24],
    /// A level pin delivered since the last EOI or reprogramming of that pin.
    level_out: [bool; 24],
    line: [bool; 24],
    deliveries: u32,
}

impl ApicWatch {
    /// Checks one delivery against the entry and the rules, and updates the bookkeeping.
    fn delivered(&mut self, apic: &IoApic, d: ioapic::Delivery, ctx: &str) {
        let p = usize::from(d.pin);
        assert!(p < 24, "{ctx}: delivery from pin {p}");
        let e = apic.entry(d.pin).unwrap();
        assert_eq!(e & 1 << 16, 0, "{ctx}: delivery from masked pin {p}");
        assert_eq!(u64::from(d.vector), e & 0xff, "{ctx}");
        assert_eq!(u64::from(d.dest), e >> 56, "{ctx}");
        assert_eq!(d.dest_mode == DestMode::Logical, e & 1 << 11 != 0, "{ctx}");
        assert_eq!(d.trigger == Trigger::Level, e & 1 << 15 != 0, "{ctx}");
        assert_eq!(d.delivery_mode, decode_mode(((e >> 8) & 7) as u8), "{ctx}");
        self.deliveries += 1;
        if d.trigger == Trigger::Level {
            assert!(self.line[p], "{ctx}: level delivery while the line is low");
            assert!(
                !self.level_out[p],
                "{ctx}: pin {p} delivered twice with no EOI"
            );
            assert!(
                apic.remote_irr(d.pin),
                "{ctx}: no remote IRR after delivering pin {p}"
            );
            self.level_out[p] = true;
        } else {
            assert!(
                self.credit[p],
                "{ctx}: edge delivery on pin {p} with no latched edge"
            );
            self.credit[p] = false;
        }
    }
}

/// Random line changes, entry programming through the indirect registers (any vector, mask, trigger, destination),
/// EOIs and polls. After every operation and a full drain: every delivery decodes its entry, a level pin delivers once
/// per EOI, a latched edge delivers once, no unmasked edge latch or high level line with a clear remote IRR is left
/// undelivered, and the remote-IRR bit a guest reads equals `remote_irr`.
#[test]
fn the_ioapic_obeys_its_edge_and_level_delivery_rules() {
    let mut total = 0u32;
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut apic = IoApic::new();
        let mut w = ApicWatch {
            credit: [false; 24],
            level_out: [false; 24],
            line: [false; 24],
            deliveries: 0,
        };
        for step in 0..3_000u32 {
            let ctx = format!("seed {seed} step {step}");
            let mut out = Vec::new();
            match rng.below(8) {
                0..=2 => {
                    let pin = rng.below(26) as u8;
                    let p = usize::from(pin);
                    if p < 24 {
                        let e = apic.entry(pin).unwrap();
                        if !w.line[p] && e & 1 << 15 == 0 {
                            w.credit[p] = true;
                        }
                        w.line[p] = true;
                    }
                    out.extend(apic.assert_irq(pin));
                }
                3 => {
                    let pin = rng.below(26) as u8;
                    if usize::from(pin) < 24 {
                        w.line[usize::from(pin)] = false;
                    }
                    apic.deassert_irq(pin);
                }
                4 | 5 => {
                    // Program a pin's low or high dword through IOREGSEL/IOWIN.
                    let pin = rng.below(24) as u8;
                    let reg = 0x10 + 2 * pin;
                    apic.mmio_write(ioapic::IOREGSEL, 4, u32::from(reg));
                    let vector = 0x30 + rng.below(6) as u32;
                    let mask = if rng.chance(3) { 1 << 16 } else { 0 };
                    let level = if rng.chance(2) { 1 << 15 } else { 0 };
                    let mode = (rng.below(8) as u32) << 8;
                    let value = vector
                        | mask
                        | level
                        | mode
                        | (rng.below(2) as u32) << 11
                        | (rng.next() as u32 & 0x2000);
                    let old = apic.entry(pin).unwrap();
                    let p = usize::from(pin);
                    // A reprogram keeps a remote IRR that was set (while the entry stays level); the delivery the
                    // write itself may release is recorded below with the rest.
                    w.level_out[p] = apic.remote_irr(pin);
                    out.extend(apic.mmio_write(ioapic::IOWIN, 4, value));
                    let new = apic.entry(pin).unwrap();
                    if new & 1 << 15 != 0 || old & 1 << 15 != 0 {
                        w.credit[p] = false;
                    }
                    if new & 1 << 15 == 0 {
                        w.level_out[p] = false;
                    }
                    // Record what the low write released before the next write changes the entry again.
                    for d in out.drain(..) {
                        w.delivered(&apic, d, &ctx);
                    }
                    if rng.chance(3) {
                        apic.mmio_write(ioapic::IOREGSEL, 4, u32::from(0x11 + 2 * pin));
                        let hi = (rng.next() as u32) & 0xff00_0000;
                        out.extend(apic.mmio_write(ioapic::IOWIN, 4, hi));
                        assert_eq!(apic.entry(pin).unwrap() >> 56, u64::from(hi >> 24));
                    }
                }
                6 => {
                    let v = 0x30 + rng.below(7) as u8;
                    let before: Vec<bool> = (0..24u8).map(|p| apic.remote_irr(p)).collect();
                    // The EOI register and the indirect form are the same operation.
                    if rng.chance(2) {
                        out.extend(apic.eoi(v));
                    } else {
                        out.extend(apic.mmio_write(ioapic::EOI_REG, 4, u32::from(v)));
                    }
                    for p in 0..24usize {
                        let e = apic.entry(p as u8).unwrap();
                        if e & 1 << 15 != 0 && (e & 0xff) as u8 == v && before[p] {
                            w.level_out[p] = false;
                        }
                    }
                }
                _ => {
                    // Reads of anything must not change state and the RIRR bit must agree.
                    let reg = 0x10 + rng.below(48) as u32;
                    apic.mmio_write(ioapic::IOREGSEL, 4, reg);
                    let v = apic.mmio_read(ioapic::IOWIN, 4);
                    if reg & 1 == 0 {
                        let pin = ((reg - 0x10) / 2) as u8;
                        assert_eq!(v >> 14 & 1 == 1, apic.remote_irr(pin), "{ctx}");
                        assert_eq!(v >> 12 & 1, 0, "{ctx}: delivery status bit reads as zero");
                    }
                    for off in [0u64, 1, 3, 4, 0x10, 0x14, 0x40, 0x41, 0xff, 0x100, u64::MAX] {
                        let _ =
                            apic.mmio_read(off, [0usize, 1, 2, 3, 4, 5, 8][rng.below(7) as usize]);
                    }
                }
            }
            // Drain: everything deliverable now is delivered, one per poll, lowest pin first.
            for d in out {
                w.delivered(&apic, d, &ctx);
            }
            let mut guard = 0;
            while let Some(d) = apic.poll() {
                w.delivered(&apic, d, &ctx);
                guard += 1;
                assert!(guard <= 24, "{ctx}: poll did not run dry");
            }
            for p in 0..24usize {
                let e = apic.entry(p as u8).unwrap();
                if e & 1 << 16 == 0 {
                    if e & 1 << 15 == 0 {
                        assert!(
                            !w.credit[p],
                            "{ctx}: edge latched on unmasked pin {p} and never delivered"
                        );
                    } else {
                        assert!(
                            !w.line[p] || apic.remote_irr(p as u8),
                            "{ctx}: pin {p} is a high unmasked level line with a clear remote IRR, undelivered"
                        );
                    }
                }
                assert_eq!(
                    apic.line_level(p as u8),
                    w.line[p],
                    "{ctx}: line level of {p}"
                );
            }
        }
        total += w.deliveries;
    }
    assert!(
        total > 2_000,
        "only {total} deliveries: the generator is too weak"
    );
}

// ---- HPET -------------------------------------------------------------------------------------------------------

/// The main counter is exactly `base + floor(elapsed_ns * 10^6 / period_fs)` while enabled, halts at its value when
/// disabled, ignores writes while running, and a 64-bit read equals the two 32-bit halves read at the same time; the
/// counter never goes backwards between disable/enable cycles that do not write it; other register traffic (timers,
/// status, reserved offsets, odd widths) neither moves it nor panics; every fire names an existing timer and carries
/// the route the timer reports.
#[test]
fn the_hpet_main_counter_follows_its_closed_form() {
    let mut fires = 0u32;
    for seed in 1..=6u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0xA24B_AED4_963E_E407));
        let clock = Arc::new(ManualClock::new());
        let cfg = HpetConfig {
            num_timers: 1 + rng.below(u64::from(MAX_TIMERS) + 2) as u8,
            period_fs: [100_000_000, 69_841_279, 1, 14_318_180, u32::MAX][rng.below(5) as usize],
            ..HpetConfig::default()
        };
        let period = u128::from(cfg.period_fs.clamp(1, MAX_PERIOD_FS));
        let timers = cfg.num_timers.clamp(1, MAX_TIMERS);
        let mut hpet = Hpet::new(Arc::clone(&clock) as Arc<dyn Clock>, cfg);
        let (mut enabled, mut anchor_ns, mut anchor_cnt) = (false, 0u64, 0u64);
        let counter_model = |enabled: bool, anchor_ns: u64, anchor_cnt: u64, now: u64| {
            if enabled {
                anchor_cnt.wrapping_add((u128::from(now - anchor_ns) * 1_000_000 / period) as u64)
            } else {
                anchor_cnt
            }
        };
        for step in 0..2_500u32 {
            let ctx = format!("seed {seed} step {step}");
            match rng.below(8) {
                0 | 1 => {
                    let dt = match rng.below(4) {
                        0 => rng.below(100),
                        1 => rng.below(10_000_000),
                        2 => rng.below(1 << 40),
                        _ => 0,
                    };
                    clock.advance_ns(dt);
                }
                2 => {
                    // Enable or disable, through any width.
                    let now = clock.now_ns();
                    let on = rng.chance(2);
                    let legacy = u64::from(rng.chance(2)) << 1;
                    if on && !enabled {
                        anchor_ns = now;
                    } else if !on && enabled {
                        anchor_cnt = counter_model(true, anchor_ns, anchor_cnt, now);
                    }
                    enabled = on;
                    hpet.mmio_write(0x10, 8, u64::from(on) | legacy);
                }
                3 => {
                    // Write the counter: only a halted counter takes it.
                    let v = rng.next();
                    let w = [8usize, 8, 4][rng.below(3) as usize];
                    if !enabled {
                        match w {
                            8 => anchor_cnt = v,
                            _ => anchor_cnt = anchor_cnt & !0xffff_ffff | (v & 0xffff_ffff),
                        }
                    }
                    hpet.mmio_write(0xF0, w, v);
                }
                4 | 5 => {
                    // Other traffic: timers, status, reserved offsets, odd widths; never CONF or the counter.
                    let mut off = rng.below(MMIO_SIZE + 16);
                    if (0x10..0x18).contains(&off) || (0xF0..0xF8).contains(&off) {
                        off += 0x20;
                    }
                    let size = [1usize, 2, 4, 8, 3, 5, 0, 16][rng.below(8) as usize];
                    let value = rng.next();
                    // A 4-byte write at 0xF4 would be a counter write: keep clear of the whole counter register.
                    if (0xF0..0xF8).contains(&(off & !7)) {
                        continue;
                    }
                    hpet.mmio_write(off, size, value);
                    let _ = hpet.mmio_read(off, size);
                }
                _ => {
                    let now = clock.now_ns();
                    for f in hpet.advance() {
                        fires += 1;
                        assert!(f.timer < timers, "{ctx}: fire from timer {}", f.timer);
                        assert_eq!(hpet.route(f.timer), Some(f.route), "{ctx}");
                    }
                    assert_eq!(hpet.route(timers), None);
                    let _ = now;
                }
            }
            let now = clock.now_ns();
            let want = counter_model(enabled, anchor_ns, anchor_cnt, now);
            assert_eq!(hpet.counter(), want, "{ctx}: counter");
            let q = hpet.mmio_read(0xF0, 8);
            assert_eq!(q, want, "{ctx}: 64-bit read");
            assert_eq!(
                hpet.mmio_read(0xF0, 4) | hpet.mmio_read(0xF4, 4) << 32,
                want,
                "{ctx}: halves"
            );
            // Reads of anything out of the register block, or misaligned, read all ones.
            assert_eq!(hpet.mmio_read(MMIO_SIZE, 4), u64::MAX);
            assert_eq!(hpet.mmio_read(0xF1, 4), u64::MAX);
            assert_eq!(hpet.mmio_read(0x0, 3), u64::MAX);
        }
    }
    assert!(
        fires > 0,
        "no timer ever fired: the generator never armed one"
    );
}

// ---- RTC calendar -----------------------------------------------------------------------------------------------

/// The calendar arithmetic: `from_unix` and `to_unix` are inverse over years 0 to 9999, the fields are always in range,
/// the next second is the next broken-down time, the weekday advances by one a day, and the day-number conversions
/// invert each other for every valid date.
#[test]
fn rtc_calendar_arithmetic_round_trips_and_keeps_every_field_in_range() {
    let mut rng = Rng::new(0xCA1E_0DA2);
    let lo = Civil {
        year: 0,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    }
    .to_unix()
    .unwrap();
    let hi = Civil {
        year: 9999,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 59,
    }
    .to_unix()
    .unwrap();
    for _ in 0..40_000 {
        let s = match rng.below(4) {
            0 => lo + rng.below((hi - lo) as u64) as i64,
            1 => rng.below(4_000_000_000) as i64,
            2 => {
                // Around a month, year or century boundary.
                let y = rng.below(10_000) as i64;
                let m = 1 + rng.below(12) as u8;
                days_boundary(y, m, rng.below(3) as i64 - 1)
            }
            _ => lo + rng.below(2) as i64 * (hi - lo) + rng.below(5) as i64 - 2,
        };
        let c = Civil::from_unix(s);
        assert!((1..=12).contains(&c.month) && c.hour < 24 && c.minute < 60 && c.second < 60);
        assert!(
            c.day >= 1 && c.day <= rtc::days_in_month(c.year, c.month),
            "{c:?}"
        );
        if (lo..=hi).contains(&s) {
            assert_eq!(c.to_unix(), Some(s), "{c:?}");
            if s < hi {
                let n = Civil::from_unix(s + 1);
                let key = |c: &Civil| (c.year, c.month, c.day, c.hour, c.minute, c.second);
                assert!(key(&n) > key(&c), "time went backwards at {s}");
                let d = (rtc::days_from_civil(n.year, n.month, n.day)
                    - rtc::days_from_civil(c.year, c.month, c.day)) as u8;
                assert!(d <= 1);
                let w = c.weekday();
                assert!((1..=7).contains(&w));
                assert_eq!(n.weekday(), if d == 1 { w % 7 + 1 } else { w });
            }
        } else {
            assert_eq!(
                c.to_unix(),
                None,
                "out-of-range year {} must be refused",
                c.year
            );
        }
    }
    // Day numbers invert, one day at a time, across four centuries including the 1900 and 2000 rules.
    let mut day = rtc::days_from_civil(1899, 12, 25);
    for y in 1899..2301i64 {
        for m in 1..=12u8 {
            for d in 1..=rtc::days_in_month(y, m) {
                if (y, m, d) < (1899, 12, 25) {
                    continue;
                }
                assert_eq!(rtc::days_from_civil(y, m, d), day);
                assert_eq!(rtc::civil_from_days(day), (y, m, d));
                day += 1;
            }
        }
    }
    // The months of a year add up.
    for y in [1900, 2000, 2023, 2024, 2100, 2400] {
        let total: u32 = (1..=12).map(|m| u32::from(rtc::days_in_month(y, m))).sum();
        assert_eq!(total, if rtc::is_leap(y) { 366 } else { 365 });
    }
    assert_eq!(rtc::days_in_month(2024, 0), 0);
    assert_eq!(rtc::days_in_month(2024, 13), 0);
}

/// The unix second `delta` seconds from the start of month `m` of year `y` (clamped into the supported range).
fn days_boundary(y: i64, m: u8, delta: i64) -> i64 {
    rtc::days_from_civil(y, m, 1) * 86_400 + delta
}

/// Bits 10:8 of an entry as the type documents them.
fn decode_mode(bits: u8) -> DeliveryMode {
    match bits & 7 {
        0 => DeliveryMode::Fixed,
        1 => DeliveryMode::LowestPriority,
        2 => DeliveryMode::Smi,
        4 => DeliveryMode::Nmi,
        5 => DeliveryMode::Init,
        7 => DeliveryMode::ExtInt,
        other => DeliveryMode::Reserved(other),
    }
}
