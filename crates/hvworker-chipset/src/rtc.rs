//! An MC146818-style real-time clock with 128 bytes of CMOS RAM behind the index/data port pair 0x70/0x71.
//!
//! Sources. None read: **the Motorola MC146818 datasheet is not in the `primarysource` catalogue** (checked 2026-12-19),
//! and neither is the PC/AT CMOS map. UEFI 2.11 §8.3.1 says `GetTime` needs "a battery backed real time clock device"
//! (`uefi:uefi-2.11§8.3.1`, as quoted in `docs/windows-guest-plan.md`), which is why a guest firmware reads this
//! device; it does not describe the registers. Every register fact below is `(unconfirmed)`, from the author's memory.
//!
//! Index port 0x70 (write-only here): bits 6:0 select a register, bit 7 is the NMI-disable bit. Data port 0x71 reads or
//! writes the selected register. Registers (unconfirmed): 0 seconds, 1 seconds alarm, 2 minutes, 3 minutes alarm,
//! 4 hours, 5 hours alarm, 6 day of week (1 = Sunday), 7 day of month, 8 month, 9 year (00-99), 0x0A status A
//! (bit 7 update-in-progress, read-only; 6:4 divider; 3:0 rate), 0x0B status B (7 SET, 6 PIE, 5 AIE, 4 UIE, 3 SQWE,
//! 2 DM = binary, 1 = 24-hour, 0 DSE), 0x0C status C (7 IRQF, 6 PF, 5 AF, 4 UF; read-only, cleared by a read), 0x0D
//! status D (bit 7 valid RAM and time, read-only), 0x0E to 0x7F battery-backed RAM, with 0x32 serving as the century.
//!
//! Model choices that are not hardware facts: the time is the host's [`TimeSource`] plus an offset the guest sets (the
//! guest changes the clock only; it never moves the host's); the day of week is always derived from the date and a
//! write to it is dropped; a write of an out-of-range or non-BCD value is dropped, and a commit of an impossible date
//! (30 February) leaves the clock unchanged; "update in progress" is true for the 244 microseconds before each second
//! boundary and the time registers change atomically at the boundary; the oscillator is always running; periodic flags
//! use the divider-at-32.768-kHz rate table regardless of the divider bits.

use crate::clock::TimeSource;
use std::sync::Arc;

/// Index port.
pub const PORT_INDEX: u16 = 0x70;
/// Data port.
pub const PORT_DATA: u16 = 0x71;
/// Size of the CMOS address space.
pub const CMOS_SIZE: usize = 128;
/// Register used as the century (the ACPI FADT `CENTURY` convention, unconfirmed).
pub const REG_CENTURY: u8 = 0x32;

const NS_PER_SEC: i128 = 1_000_000_000;
/// How long before a second boundary the update-in-progress bit reads one.
const UIP_NS: u32 = 244_000;
/// Most seconds scanned for an alarm match in one go (one day covers every alarm pattern).
const ALARM_SCAN_SECS: i64 = 86_400;

const B_SET: u8 = 0x80;
const B_PIE: u8 = 0x40;
const B_AIE: u8 = 0x20;
const B_UIE: u8 = 0x10;
const B_DM: u8 = 0x04;
const B_24H: u8 = 0x02;
const C_PF: u8 = 0x40;
const C_AF: u8 = 0x20;
const C_UF: u8 = 0x10;
const C_IRQF: u8 = 0x80;

/// A broken-down time. The year is the full year.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    /// Full year.
    pub year: i64,
    /// 1 to 12.
    pub month: u8,
    /// 1 to 31.
    pub day: u8,
    /// 0 to 23.
    pub hour: u8,
    /// 0 to 59.
    pub minute: u8,
    /// 0 to 59.
    pub second: u8,
}

/// Whether `year` is a Gregorian leap year.
#[must_use]
pub fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days in `month` (1 to 12) of `year`; 0 for an impossible month.
#[must_use]
pub fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
#[must_use]
pub fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of day number `days` since 1970-01-01.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl Civil {
    /// The time of day-second `seconds` since the epoch.
    #[must_use]
    pub fn from_unix(seconds: i64) -> Self {
        let days = seconds.div_euclid(86_400);
        let sod = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: (sod / 3600) as u8,
            minute: (sod % 3600 / 60) as u8,
            second: (sod % 60) as u8,
        }
    }

    /// Seconds since the epoch, or `None` when a field is out of range.
    #[must_use]
    pub fn to_unix(&self) -> Option<i64> {
        let valid = self.hour < 24
            && self.minute < 60
            && self.second < 60
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && (0..=9999).contains(&self.year);
        valid.then(|| {
            days_from_civil(self.year, self.month, self.day) * 86_400
                + i64::from(self.hour) * 3600
                + i64::from(self.minute) * 60
                + i64::from(self.second)
        })
    }

    /// Day of week, 1 = Sunday.
    #[must_use]
    pub fn weekday(&self) -> u8 {
        let days = days_from_civil(self.year, self.month, self.day);
        ((days + 4).rem_euclid(7) + 1) as u8
    }
}

fn to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

fn from_bcd(v: u8) -> Option<u8> {
    let (hi, lo) = (v >> 4, v & 15);
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

/// The MC146818 and its CMOS RAM.
pub struct Rtc {
    source: Arc<dyn TimeSource>,
    index: u8,
    nmi_disabled: bool,
    /// Guest seconds minus host seconds.
    offset: i64,
    reg_a: u8,
    reg_b: u8,
    flags: u8,
    alarm: [u8; 3],
    nvram: [u8; CMOS_SIZE],
    /// While SET is one: the frozen time the guest is editing.
    frozen: Option<Civil>,
    /// Host time at the previous synchronisation.
    last: Option<(i64, u32)>,
}

impl std::fmt::Debug for Rtc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rtc")
            .field("index", &self.index)
            .field("reg_a", &self.reg_a)
            .field("reg_b", &self.reg_b)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl Rtc {
    /// A clock that follows `source`, with status A = 0x26 (divider 010, 1.024 kHz), status B = 0x02 (24-hour, BCD,
    /// interrupts off), no flags and zeroed RAM (the values a firmware leaves; unconfirmed).
    #[must_use]
    pub fn new(source: Arc<dyn TimeSource>) -> Self {
        Self {
            source,
            index: 0,
            nmi_disabled: false,
            offset: 0,
            reg_a: 0x26,
            reg_b: 0x02,
            flags: 0,
            alarm: [0; 3],
            nvram: [0; CMOS_SIZE],
            frozen: None,
            last: None,
        }
    }

    /// Whether `port` belongs to the device (0x70 and 0x71).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, PORT_INDEX | PORT_DATA)
    }

    /// Bit 7 of the last index write: non-maskable interrupts are disabled.
    #[must_use]
    pub fn nmi_disabled(&self) -> bool {
        self.nmi_disabled
    }

    /// The currently selected register.
    #[must_use]
    pub fn index(&self) -> u8 {
        self.index
    }

    /// The 128 bytes of CMOS RAM as stored (clock registers 0x00 to 0x0D are not part of it).
    #[must_use]
    pub fn nvram(&self) -> &[u8; CMOS_SIZE] {
        &self.nvram
    }

    /// Loads RAM contents (registers 0x0E and up; the clock registers in the image are ignored).
    pub fn load_nvram(&mut self, image: &[u8]) {
        for (i, b) in image.iter().take(CMOS_SIZE).enumerate() {
            if i >= 0x0e {
                self.nvram[i] = *b;
            }
        }
    }

    fn binary(&self) -> bool {
        self.reg_b & B_DM != 0
    }

    fn enc(&self, v: u8) -> u8 {
        if self.binary() { v } else { to_bcd(v) }
    }

    fn dec(&self, v: u8) -> Option<u8> {
        if self.binary() { Some(v) } else { from_bcd(v) }
    }

    fn enc_hour(&self, h: u8) -> u8 {
        if self.reg_b & B_24H != 0 {
            self.enc(h)
        } else {
            let h12 = if h % 12 == 0 { 12 } else { h % 12 };
            self.enc(h12) | if h >= 12 { 0x80 } else { 0 }
        }
    }

    fn dec_hour(&self, v: u8) -> Option<u8> {
        if self.reg_b & B_24H != 0 {
            self.dec(v).filter(|h| *h < 24)
        } else {
            let h12 = self.dec(v & 0x7f)?;
            (1..=12)
                .contains(&h12)
                .then(|| h12 % 12 + if v & 0x80 != 0 { 12 } else { 0 })
        }
    }

    fn guest_now(&self) -> i64 {
        self.source.unix_seconds().saturating_add(self.offset)
    }

    fn current(&self) -> Civil {
        self.frozen
            .unwrap_or_else(|| Civil::from_unix(self.guest_now()))
    }

    fn host_ns(&self) -> i128 {
        i128::from(self.source.unix_seconds()) * NS_PER_SEC
            + i128::from(self.source.subsec_nanos().min(999_999_999))
    }

    /// Period of the periodic interrupt in nanoseconds, or `None` when the rate is off.
    fn period_ns(&self) -> Option<i128> {
        let rs = self.reg_a & 0x0f;
        let hz_x2 = match rs {
            0 => return None,
            1 => 512,               // 256 Hz
            2 => 256,               // 128 Hz
            n => 65_536 >> (n - 1), // 8192 Hz down to 2 Hz, times two
        };
        Some(NS_PER_SEC * 2 / hz_x2)
    }

    /// Time registers are not stable while this is true.
    #[must_use]
    pub fn update_in_progress(&self) -> bool {
        self.frozen.is_none() && self.source.subsec_nanos() >= 1_000_000_000 - UIP_NS
    }

    /// Whether the alarm registers match the guest time `guest_secs` (an alarm depends on the time of day only).
    fn alarm_matches_at(&self, guest_secs: i64) -> bool {
        let tod = guest_secs.rem_euclid(86_400);
        let (hour, minute, second) = (
            (tod / 3600) as u8,
            (tod % 3600 / 60) as u8,
            (tod % 60) as u8,
        );
        let have = [self.enc(second), self.enc(minute), self.enc_hour(hour)];
        self.alarm
            .iter()
            .zip(have)
            .all(|(a, h)| a & 0xc0 == 0xc0 || *a == h)
    }

    /// Brings the flags up to the source's time.
    fn sync(&mut self) {
        let now = (
            self.source.unix_seconds(),
            self.source.subsec_nanos().min(999_999_999),
        );
        let Some(prev) = self.last.replace(now) else {
            return;
        };
        let now_ns = i128::from(now.0) * NS_PER_SEC + i128::from(now.1);
        let prev_ns = i128::from(prev.0) * NS_PER_SEC + i128::from(prev.1);
        if now_ns <= prev_ns {
            return;
        }
        if let Some(p) = self.period_ns() {
            if now_ns.div_euclid(p) > prev_ns.div_euclid(p) {
                self.flags |= C_PF;
            }
        }
        if self.frozen.is_some() {
            return;
        }
        let secs = now.0.saturating_sub(prev.0);
        if secs >= 1 {
            self.flags |= C_UF;
            let first = now.0.saturating_sub(secs.min(ALARM_SCAN_SECS) - 1);
            for s in first..=now.0 {
                if self.alarm_matches_at(s.saturating_add(self.offset)) {
                    self.flags |= C_AF;
                    break;
                }
            }
        }
    }

    /// The interrupt line (status C bit 7): a flag is set and its enable bit is set. Synchronises first.
    pub fn irq_line(&mut self) -> bool {
        self.sync();
        self.irqf()
    }

    fn irqf(&self) -> bool {
        (self.flags & C_PF != 0 && self.reg_b & B_PIE != 0)
            || (self.flags & C_AF != 0 && self.reg_b & B_AIE != 0)
            || (self.flags & C_UF != 0 && self.reg_b & B_UIE != 0)
    }

    /// Nanoseconds from now to the next moment an *enabled* interrupt source sets its flag (periodic tick, update
    /// ended, alarm), or `None` when none is enabled. The host schedules a wake-up for it and then calls
    /// [`irq_line`](Rtc::irq_line).
    #[must_use]
    pub fn next_event_ns(&self) -> Option<u64> {
        let now_ns = self.host_ns();
        let sub = i128::from(self.source.subsec_nanos().min(999_999_999));
        let to_second = NS_PER_SEC - sub;
        let mut best: Option<i128> = None;
        let mut take = |v: i128| best = Some(best.map_or(v, |b| b.min(v)));
        if self.reg_b & B_PIE != 0 {
            if let Some(p) = self.period_ns() {
                take(p - now_ns.rem_euclid(p));
            }
        }
        if self.frozen.is_none() {
            if self.reg_b & B_UIE != 0 {
                take(to_second);
            }
            if self.reg_b & B_AIE != 0 {
                let base = self.guest_now();
                for k in 1..=ALARM_SCAN_SECS {
                    if self.alarm_matches_at(base.saturating_add(k)) {
                        take(to_second + i128::from(k - 1) * NS_PER_SEC);
                        break;
                    }
                }
            }
        }
        best.map(|v| u64::try_from(v).unwrap_or(u64::MAX))
    }

    /// An `OUT` to `port`. Returns `false` when the port is not this device's. Only the low byte is used.
    pub fn write(&mut self, port: u16, value: u8) -> bool {
        match port {
            PORT_INDEX => {
                self.index = value & 0x7f;
                self.nmi_disabled = value & 0x80 != 0;
                true
            }
            PORT_DATA => {
                self.sync();
                self.write_reg(self.index, value);
                true
            }
            _ => false,
        }
    }

    /// An `IN` from `port`: the data port reads the selected register; the index port is write-only and answers
    /// `None`, as does any other port.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        if port != PORT_DATA {
            return None;
        }
        self.sync();
        Some(self.read_reg(self.index))
    }

    fn read_reg(&mut self, reg: u8) -> u8 {
        let c = self.current();
        match reg {
            0x00 => self.enc(c.second),
            0x01 => self.alarm[0],
            0x02 => self.enc(c.minute),
            0x03 => self.alarm[1],
            0x04 => self.enc_hour(c.hour),
            0x05 => self.alarm[2],
            0x06 => self.enc(c.weekday()),
            0x07 => self.enc(c.day),
            0x08 => self.enc(c.month),
            0x09 => self.enc(c.year.rem_euclid(100) as u8),
            0x0a => (self.reg_a & 0x7f) | if self.update_in_progress() { 0x80 } else { 0 },
            0x0b => self.reg_b,
            0x0c => {
                let v = self.flags | if self.irqf() { C_IRQF } else { 0 };
                self.flags = 0;
                v
            }
            0x0d => 0x80,
            REG_CENTURY => self.enc(c.year.div_euclid(100).rem_euclid(100) as u8),
            r => self.nvram[usize::from(r) % CMOS_SIZE],
        }
    }

    fn write_reg(&mut self, reg: u8, v: u8) {
        match reg {
            0x00 | 0x02 | 0x04 | 0x07 | 0x08 | 0x09 | REG_CENTURY => self.write_time(reg, v),
            0x01 => self.alarm[0] = v,
            0x03 => self.alarm[1] = v,
            0x05 => self.alarm[2] = v,
            0x06 | 0x0c | 0x0d => {}
            0x0a => self.reg_a = v & 0x7f,
            0x0b => {
                let was_set = self.reg_b & B_SET != 0;
                // SET also clears UIE (unconfirmed).
                self.reg_b = if v & B_SET != 0 { v & !B_UIE } else { v };
                let now_set = self.reg_b & B_SET != 0;
                if now_set && !was_set {
                    self.frozen = Some(Civil::from_unix(self.guest_now()));
                } else if !now_set && was_set {
                    self.commit();
                }
            }
            r => self.nvram[usize::from(r) % CMOS_SIZE] = v,
        }
    }

    fn write_time(&mut self, reg: u8, v: u8) {
        let mut c = self.current();
        let ok = match reg {
            0x00 => self.dec(v).filter(|s| *s < 60).map(|s| c.second = s),
            0x02 => self.dec(v).filter(|m| *m < 60).map(|m| c.minute = m),
            0x04 => self.dec_hour(v).map(|h| c.hour = h),
            0x07 => self
                .dec(v)
                .filter(|d| (1..=31).contains(d))
                .map(|d| c.day = d),
            0x08 => self
                .dec(v)
                .filter(|m| (1..=12).contains(m))
                .map(|m| c.month = m),
            0x09 => self
                .dec(v)
                .filter(|y| *y < 100)
                .map(|y| c.year = c.year.div_euclid(100) * 100 + i64::from(y)),
            _ => self
                .dec(v)
                .filter(|c2| *c2 < 100)
                .map(|c2| c.year = i64::from(c2) * 100 + c.year.rem_euclid(100)),
        };
        if ok.is_none() {
            return;
        }
        if self.frozen.is_some() {
            self.frozen = Some(c);
        } else if let Some(secs) = c.to_unix() {
            self.offset = secs.saturating_sub(self.source.unix_seconds());
        }
    }

    fn commit(&mut self) {
        if let Some(c) = self.frozen.take() {
            if let Some(secs) = c.to_unix() {
                self.offset = secs.saturating_sub(self.source.unix_seconds());
            }
        }
        // The update cycle restarts: do not report the time spent in SET as elapsed seconds.
        self.last = Some((
            self.source.unix_seconds(),
            self.source.subsec_nanos().min(999_999_999),
        ));
    }
}

#[cfg(test)]
mod tests;
