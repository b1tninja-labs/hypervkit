//! The host's clock as a time-sync sample source.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::proto::timesync::{ClockSource, UNIX_EPOCH_AS_TICKS};

/// The host's wall clock, with the reference time counted from creation. Not used by the monitor yet; whether the guest
/// should be handed real time at all is the owner's question W15 of the plan (default: samples only).
#[derive(Clone, Copy, Debug)]
pub struct SystemClock {
    started: Instant,
}

impl SystemClock {
    /// A clock whose reference time starts at zero now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockSource for SystemClock {
    fn host_utc(&self) -> u64 {
        // A host clock before 1970 reads as the epoch rather than failing; ticks saturate instead of wrapping.
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ticks = u64::try_from(since.as_nanos() / 100).unwrap_or(u64::MAX);
        ticks.saturating_add(UNIX_EPOCH_AS_TICKS)
    }
    fn reference_time(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos() / 100).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_clock_is_after_2020_in_1601_ticks() {
        let c = SystemClock::new();
        assert!(c.host_utc() > 132_000_000_000_000_000);
        assert!(c.reference_time() < 10_000_000 * 60);
    }
}
