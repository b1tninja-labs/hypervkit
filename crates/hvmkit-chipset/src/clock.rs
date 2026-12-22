//! Time sources the models read, so tests are deterministic.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// A monotonic clock in nanoseconds since some fixed origin. Never decreases.
pub trait Clock: Send + Sync {
    /// Nanoseconds since the clock's origin.
    fn now_ns(&self) -> u64;
}

/// A clock that moves only when told to; for tests and for hosts that drive the model from their own timer.
#[derive(Debug, Default)]
pub struct ManualClock {
    nanos: AtomicU64,
}

impl ManualClock {
    /// A clock at time zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves the clock forward by `ns`, saturating at `u64::MAX`.
    pub fn advance_ns(&self, ns: u64) {
        let mut cur = self.nanos.load(Ordering::Acquire);
        while let Err(seen) = self.nanos.compare_exchange_weak(
            cur,
            cur.saturating_add(ns),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            cur = seen;
        }
    }

    /// Sets the clock to `ns`; it never moves backwards (a smaller value is ignored).
    pub fn set_ns(&self, ns: u64) {
        self.nanos.fetch_max(ns, Ordering::AcqRel);
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> u64 {
        self.nanos.load(Ordering::Acquire)
    }
}

/// A wall-clock source: seconds since 1970-01-01 00:00:00 UTC plus a sub-second part.
pub trait TimeSource: Send + Sync {
    /// Whole seconds since the Unix epoch (negative before 1970).
    fn unix_seconds(&self) -> i64;
    /// Nanoseconds past the second, `0..1_000_000_000`. Defaults to zero.
    fn subsec_nanos(&self) -> u32 {
        0
    }
}

/// A wall clock that moves only when told to; for tests.
#[derive(Debug, Default)]
pub struct ManualTime {
    seconds: AtomicI64,
    nanos: AtomicU64,
}

impl ManualTime {
    /// A source at the Unix epoch.
    #[must_use]
    pub fn new(seconds: i64) -> Self {
        Self {
            seconds: AtomicI64::new(seconds),
            nanos: AtomicU64::new(0),
        }
    }

    /// Sets the time.
    pub fn set(&self, seconds: i64, subsec_nanos: u32) {
        self.seconds.store(seconds, Ordering::Release);
        self.nanos
            .store(u64::from(subsec_nanos.min(999_999_999)), Ordering::Release);
    }

    /// Moves the time forward by `ns` nanoseconds (saturating).
    pub fn advance_ns(&self, ns: u64) {
        let total = self.nanos.load(Ordering::Acquire).saturating_add(ns);
        let secs = i64::try_from(total / 1_000_000_000).unwrap_or(i64::MAX);
        self.seconds.store(
            self.seconds.load(Ordering::Acquire).saturating_add(secs),
            Ordering::Release,
        );
        self.nanos.store(total % 1_000_000_000, Ordering::Release);
    }
}

impl TimeSource for ManualTime {
    fn unix_seconds(&self) -> i64 {
        self.seconds.load(Ordering::Acquire)
    }
    fn subsec_nanos(&self) -> u32 {
        u32::try_from(self.nanos.load(Ordering::Acquire)).unwrap_or(0)
    }
}
