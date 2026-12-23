//! Channel 0 of an Intel 8253/8254 programmable interval timer: the system tick the guest kernel programs, whose output
//! drives IRQ 0 of the PIC.
//!
//! Sources. None read: **no 8253/8254 datasheet is in the `primarysource` catalogue** (`primarysource_collections`,
//! 2026-12-19, lists nothing for it under `cpu-arch` or `other`). Every register and mode fact below is
//! `(unconfirmed, from memory)`: the input clock of 1 193 182 Hz, port 0x40 for channel 0 data and 0x43 for the control
//! word, the control word layout (select 7:6, access 5:4, mode 3:1, BCD 0), the read-back command (select = 3) and the
//! status byte layout.
//!
//! Scope. Only channel 0 exists here. Channel 2 and port 0x61 are in `hypervkit-monitor::devices::Pit`; **both models see
//! port 0x43**, so the host must forward every control-word write to both: this model counts and ignores a control word
//! (or read-back) that does not select channel 0 ([`Pit8254::foreign_commands`]). Channel 1 does not exist on a modern
//! PC and is ignored the same way.
//!
//! Modes (unconfirmed): 0 (interrupt on terminal count: one edge, then the counter wraps and runs on), 2 (rate
//! generator: an edge every `N` input ticks) and 3 (square wave: the same period, high for `ceil(N/2)` ticks). Modes 6
//! and 7 are 2 and 3. Modes 1, 4 and 5 are refused: the channel stops and [`Pit8254::unsupported_modes`] counts it. BCD
//! counting is refused the same way ([`Pit8254::bcd_refused`]) and the channel counts in binary. In modes 2 and 3 a
//! reload of 0 means 65536 and a reload of 1 is raised to 2 (a model choice, no source).
//!
//! Time. The model reads an injectable [`Clock`] and converts nanoseconds to input ticks with 128-bit arithmetic, so a
//! clock that jumps costs no loop: [`Pit8254::poll`] computes how many period ends passed since the last poll in one
//! division. The IRQ 0 output is edge-like: any number of periods that elapsed between two polls give **one** pending
//! edge and the extra ones are counted in [`Pit8254::coalesced`], so a guest that programs a count of 2 cannot make the
//! host loop. A new count written while the channel runs restarts the period at once (real hardware finishes the
//! current period first; a model simplification).
//!
//! The line to vector path: `poll_into` raises IRQ 0 on the [`Pic8259`] and lowers it again, which latches one edge; the
//! PIC's acknowledge then answers the master's base plus 0, 0x20 after the usual programming
//! ([`Pic8259::vector_for_irq`]). Delivering that vector to a vCPU is the host's job and is not done here.

use std::sync::Arc;

use crate::Clock;
use crate::pic::Pic8259;

/// Channel 0 data port.
pub const CHANNEL0_DATA: u16 = 0x40;
/// Control word / read-back port.
pub const CONTROL: u16 = 0x43;
/// The timer's input clock in Hz (unconfirmed).
pub const INPUT_HZ: u64 = 1_193_182;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Lo,
    Hi,
    LoHi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    First,
    Second,
}

/// Channel 0 of the PIT.
pub struct Pit8254 {
    clock: Arc<dyn Clock>,
    access: Access,
    /// The mode in effect (0, 2 or 3), or `None` when the last control word asked for one that is not modelled.
    mode: Option<u8>,
    /// The mode bits of the last control word, for the status byte.
    mode_bits: u8,
    reload: u32,
    armed: bool,
    load_tick: u64,
    edges_seen: u64,
    write_phase: Phase,
    write_lo: u8,
    read_phase: Phase,
    latched: Option<u16>,
    status_latched: Option<u8>,
    coalesced: u64,
    edges: u64,
    foreign: u64,
    bcd: u64,
    unsupported: u64,
}

impl std::fmt::Debug for Pit8254 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pit8254")
            .field("mode", &self.mode)
            .field("reload", &self.reload)
            .field("armed", &self.armed)
            .finish_non_exhaustive()
    }
}

fn ns_to_ticks(ns: u64) -> u64 {
    // Below `ns`, so it always fits.
    (u128::from(ns) * u128::from(INPUT_HZ) / 1_000_000_000) as u64
}

fn ticks_to_ns_ceil(t: u64) -> u64 {
    let ns = (u128::from(t) * 1_000_000_000).div_ceil(u128::from(INPUT_HZ));
    u64::try_from(ns).unwrap_or(u64::MAX)
}

impl Pit8254 {
    /// A timer with channel 0 stopped (mode 3, lo/hi access, no count loaded).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            access: Access::LoHi,
            mode: Some(3),
            mode_bits: 3,
            reload: 0x1_0000,
            armed: false,
            load_tick: 0,
            edges_seen: 0,
            write_phase: Phase::First,
            write_lo: 0,
            read_phase: Phase::First,
            latched: None,
            status_latched: None,
            coalesced: 0,
            edges: 0,
            foreign: 0,
            bcd: 0,
            unsupported: 0,
        }
    }

    /// Whether `port` is one this model answers (0x40 and 0x43).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, CHANNEL0_DATA | CONTROL)
    }

    fn now_ticks(&self) -> u64 {
        ns_to_ticks(self.clock.now_ns())
    }

    fn elapsed(&self) -> u64 {
        self.now_ticks().saturating_sub(self.load_tick)
    }

    /// The period in input ticks for modes 2 and 3 (at least 2) or the terminal count for mode 0.
    fn n(&self) -> u64 {
        let n = u64::from(self.reload);
        if self.mode == Some(0) { n } else { n.max(2) }
    }

    /// Period ends (rising edges of the output) since the count was loaded.
    fn total_edges(&self) -> u64 {
        if !self.armed {
            return 0;
        }
        let e = self.elapsed();
        match self.mode {
            Some(0) => u64::from(e >= self.n()),
            Some(2 | 3) => e / self.n(),
            _ => 0,
        }
    }

    /// The level of the OUT pin now.
    #[must_use]
    pub fn output(&self) -> bool {
        if !self.armed {
            return self.mode == Some(3) || self.mode == Some(2);
        }
        let e = self.elapsed();
        let n = self.n();
        match self.mode {
            Some(0) => e >= n,
            Some(2) => e % n != n - 1,
            Some(3) => e % n < n.div_ceil(2),
            _ => false,
        }
    }

    /// The counter value now, as software would read it (16 bits).
    fn count_now(&self) -> u16 {
        if !self.armed {
            return 0;
        }
        let e = self.elapsed();
        let n = self.n();
        let v = match self.mode {
            Some(0) => n.wrapping_sub(e),
            Some(2) => n - e % n,
            Some(3) => {
                let h = n.div_ceil(2);
                let q = e % n;
                n.saturating_sub(2 * if q < h { q } else { q - h })
            }
            _ => 0,
        };
        (v & 0xffff) as u16
    }

    /// Counts the output's rising edges since the last poll: returns `true` when there was at least one (the edge is
    /// reported once however many period ends passed; the others go to [`coalesced`](Pit8254::coalesced)).
    pub fn poll(&mut self) -> bool {
        let total = self.total_edges();
        let new = total.saturating_sub(self.edges_seen);
        if new == 0 {
            return false;
        }
        self.edges_seen = total;
        self.edges = self.edges.saturating_add(1);
        self.coalesced = self.coalesced.saturating_add(new - 1);
        true
    }

    /// [`poll`](Pit8254::poll), and on an edge pulses IRQ 0 of `pic` (raise then lower, which latches one edge).
    /// Returns whether it did.
    pub fn poll_into(&mut self, pic: &mut Pic8259) -> bool {
        let edge = self.poll();
        if edge {
            pic.raise_irq(0);
            pic.lower_irq(0);
        }
        edge
    }

    /// The clock time in nanoseconds at which the next edge **not yet reported by [`poll`](Pit8254::poll)** happens, for a
    /// host that sleeps until then; `None` when the channel is stopped or (mode 0) its one edge was reported already.
    ///
    /// An edge that has passed and was not polled yet gives a time in the past (the host is due at once). Counting from the
    /// edges *elapsed* instead (the first version did) pushed the answer one period past `now` whenever the host's sleep
    /// overshot the boundary, so a host that wakes only at this time never looked again (`docs/multiboot-cli-real-run-2026-12-20.md`).
    #[must_use]
    pub fn next_deadline_ns(&self) -> Option<u64> {
        if !self.armed {
            return None;
        }
        let n = self.n();
        let tick = match self.mode {
            Some(0) if self.edges_seen == 0 => self.load_tick.saturating_add(n),
            Some(2 | 3) => {
                let next = self.edges_seen.saturating_add(1);
                self.load_tick.saturating_add(next.saturating_mul(n))
            }
            _ => return None,
        };
        Some(ticks_to_ns_ceil(tick))
    }

    /// Edges reported by [`poll`](Pit8254::poll) so far.
    #[must_use]
    pub fn edges(&self) -> u64 {
        self.edges
    }

    /// Period ends that were folded into an edge already pending.
    #[must_use]
    pub fn coalesced(&self) -> u64 {
        self.coalesced
    }

    /// Control words and read-backs that did not select channel 0.
    #[must_use]
    pub fn foreign_commands(&self) -> u64 {
        self.foreign
    }

    /// Control words that asked for BCD counting.
    #[must_use]
    pub fn bcd_refused(&self) -> u64 {
        self.bcd
    }

    /// Control words that asked for mode 1, 4 or 5.
    #[must_use]
    pub fn unsupported_modes(&self) -> u64 {
        self.unsupported
    }

    fn status_byte(&self) -> u8 {
        let acc = match self.access {
            Access::Lo => 1,
            Access::Hi => 2,
            Access::LoHi => 3,
        };
        (u8::from(self.output()) << 7) | (acc << 4) | (self.mode_bits << 1)
    }

    fn load(&mut self, count: u16) {
        self.reload = if count == 0 {
            0x1_0000
        } else {
            u32::from(count)
        };
        self.armed = matches!(self.mode, Some(0 | 2 | 3));
        self.load_tick = self.now_ticks();
        self.edges_seen = 0;
    }

    /// An `OUT` to `port`; `false` when the port is not 0x40 or 0x43.
    pub fn io_write(&mut self, port: u16, value: u8) -> bool {
        match port {
            CHANNEL0_DATA => self.write_data(value),
            CONTROL => self.write_control(value),
            _ => return false,
        }
        true
    }

    fn write_control(&mut self, v: u8) {
        let select = v >> 6;
        if select == 3 {
            // Read-back: bit 5 clear latches the count, bit 4 clear latches the status, bit 1 selects channel 0.
            if v & 0x02 == 0 {
                self.foreign += 1;
                return;
            }
            if v & 0x20 == 0 && self.latched.is_none() {
                self.latched = Some(self.count_now());
                self.read_phase = Phase::First;
            }
            if v & 0x10 == 0 && self.status_latched.is_none() {
                self.status_latched = Some(self.status_byte());
            }
            return;
        }
        if select != 0 {
            self.foreign += 1;
            return;
        }
        let rw = (v >> 4) & 3;
        if rw == 0 {
            if self.latched.is_none() {
                self.latched = Some(self.count_now());
                self.read_phase = Phase::First;
            }
            return;
        }
        self.access = match rw {
            1 => Access::Lo,
            2 => Access::Hi,
            _ => Access::LoHi,
        };
        let m = (v >> 1) & 7;
        let mode = match m {
            0 => Some(0),
            2 | 6 => Some(2),
            3 | 7 => Some(3),
            _ => None,
        };
        self.mode_bits = match m {
            6 => 2,
            7 => 3,
            m => m,
        };
        if mode.is_none() {
            self.unsupported += 1;
        }
        if v & 1 != 0 {
            self.bcd += 1;
        }
        self.mode = mode;
        self.armed = false;
        self.edges_seen = 0;
        self.write_phase = Phase::First;
        self.read_phase = Phase::First;
        self.latched = None;
        self.status_latched = None;
    }

    fn write_data(&mut self, v: u8) {
        match self.access {
            Access::Lo => self.load(u16::from(v)),
            Access::Hi => self.load(u16::from(v) << 8),
            Access::LoHi => match self.write_phase {
                Phase::First => {
                    self.write_lo = v;
                    self.write_phase = Phase::Second;
                }
                Phase::Second => {
                    self.write_phase = Phase::First;
                    self.load(u16::from(self.write_lo) | u16::from(v) << 8);
                }
            },
        }
    }

    /// An `IN` from `port`; `None` when the port is not 0x40 or 0x43. Port 0x43 reads as 0xFF (write-only).
    pub fn io_read(&mut self, port: u16) -> Option<u8> {
        match port {
            CONTROL => Some(0xff),
            CHANNEL0_DATA => Some(self.read_data()),
            _ => None,
        }
    }

    fn read_data(&mut self) -> u8 {
        if let Some(s) = self.status_latched.take() {
            return s;
        }
        let value = self.latched.unwrap_or_else(|| self.count_now());
        match self.access {
            Access::Lo => {
                self.latched = None;
                value as u8
            }
            Access::Hi => {
                self.latched = None;
                (value >> 8) as u8
            }
            Access::LoHi => match self.read_phase {
                Phase::First => {
                    self.read_phase = Phase::Second;
                    value as u8
                }
                Phase::Second => {
                    self.read_phase = Phase::First;
                    self.latched = None;
                    (value >> 8) as u8
                }
            },
        }
    }
}

#[cfg(test)]
mod tests;
