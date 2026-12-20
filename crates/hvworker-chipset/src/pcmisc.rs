//! The small legacy PC platform devices a Multiboot or BSD-era kernel probes at boot, behind one port decoder: the 8042
//! keyboard controller ([`crate::i8042`]), the system control port A at 0x92 (this file), the 8237 DMA register stubs
//! ([`crate::dma`]) and the VGA register stubs ([`crate::vga`]). The CMOS RAM bytes are [`crate::cmos_map`], loaded into the
//! RTC by the host.
//!
//! **Every register fact is unconfirmed (from memory)** (no PC/AT platform reference is in the `primarysource` catalogue).
//!
//! System control port A, 0x92: bit 1 is the A20 gate (shared with the 8042's output port, one flag), bit 0 written as 1
//! requests a fast reset (counted, not performed), bits 7:6 are the drive-activity indicator and are remembered, every
//! other bit reads 0. Every write with bit 0 set counts one request; the bit itself reads back as 0.
//!
//! The decoder takes byte accesses; width policy is the host's. Every access is counted per device in [`PcCounts`], which is
//! what a report line is built from.

use crate::dma::Dma;
use crate::i8042::{self, I8042};
use crate::vga::Vga;

/// System control port A.
pub const PORT_SYSCTL_A: u16 = 0x92;

/// What the guest did to the small devices, counted over the run (every counter saturates).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcCounts {
    /// Accesses to the 8042 (0x60, 0x64).
    pub kbc: u32,
    /// Accesses to port 0x92.
    pub sysctl: u32,
    /// Accesses to the DMA registers and page registers.
    pub dma: u32,
    /// Accesses to the VGA ports.
    pub vga: u32,
    /// Times the A20 gate changed state.
    pub a20_changes: u32,
    /// Reset requests, from the 8042 and from port 0x92 together.
    pub reset_requests: u32,
}

impl PcCounts {
    /// All device accesses added together.
    #[must_use]
    pub fn accesses(&self) -> u64 {
        u64::from(self.kbc) + u64::from(self.sysctl) + u64::from(self.dma) + u64::from(self.vga)
    }
}

/// The devices and the decoder.
#[derive(Debug, Default)]
pub struct LegacyPc {
    kbc: I8042,
    dma: Dma,
    vga: Vga,
    sysctl_leds: u8,
    sysctl_resets: u32,
    counts: PcCounts,
}

fn bump(n: &mut u32) {
    *n = n.saturating_add(1);
}

impl LegacyPc {
    /// The devices in their power-on state (A20 enabled).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `port` is one of the devices'.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        I8042::claims(port) || port == PORT_SYSCTL_A || Dma::claims(port) || Vga::claims(port)
    }

    /// The A20 gate.
    #[must_use]
    pub fn a20_enabled(&self) -> bool {
        self.kbc.a20_enabled()
    }

    /// Whether the guest has asked for a reset, by the 8042 or by port 0x92.
    #[must_use]
    pub fn reset_requested(&self) -> bool {
        self.kbc.reset_requests() != 0 || self.sysctl_resets != 0
    }

    /// The 8042.
    #[must_use]
    pub fn kbc(&self) -> &I8042 {
        &self.kbc
    }

    /// The VGA registers.
    #[must_use]
    pub fn vga(&self) -> &Vga {
        &self.vga
    }

    /// The counters, with the reset requests of both sources folded in.
    #[must_use]
    pub fn counts(&self) -> PcCounts {
        PcCounts {
            reset_requests: self.kbc.reset_requests().saturating_add(self.sysctl_resets),
            ..self.counts
        }
    }

    /// An `IN` from `port`: `None` when the port is not claimed.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        if I8042::claims(port) {
            bump(&mut self.counts.kbc);
            return self.kbc.read(port);
        }
        if port == PORT_SYSCTL_A {
            bump(&mut self.counts.sysctl);
            return Some(self.sysctl_leds | (u8::from(self.kbc.a20_enabled()) << 1));
        }
        if Dma::claims(port) {
            bump(&mut self.counts.dma);
            return self.dma.read(port);
        }
        if Vga::claims(port) {
            bump(&mut self.counts.vga);
            return self.vga.read(port);
        }
        None
    }

    /// An `OUT` to `port`; false when the port is not claimed.
    pub fn write(&mut self, port: u16, value: u8) -> bool {
        let before = self.kbc.a20_enabled();
        let claimed = if I8042::claims(port) {
            bump(&mut self.counts.kbc);
            self.kbc.write(port, value)
        } else if port == PORT_SYSCTL_A {
            bump(&mut self.counts.sysctl);
            self.kbc.set_a20(value & 0x02 != 0);
            self.sysctl_leds = value & 0xC0;
            if value & 1 != 0 {
                bump(&mut self.sysctl_resets);
            }
            true
        } else if Dma::claims(port) {
            bump(&mut self.counts.dma);
            self.dma.write(port, value)
        } else if Vga::claims(port) {
            bump(&mut self.counts.vga);
            self.vga.write(port, value)
        } else {
            false
        };
        if self.kbc.a20_enabled() != before {
            bump(&mut self.counts.a20_changes);
        }
        claimed
    }
}

/// The 8042's data and status ports, re-exported for callers that wire only those.
pub use i8042::{PORT_DATA as KBC_DATA, PORT_STATUS as KBC_STATUS};

#[cfg(test)]
mod tests;
