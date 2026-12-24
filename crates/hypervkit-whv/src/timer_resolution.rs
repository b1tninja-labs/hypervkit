//! The system timer resolution, raised for as long as a guard lives.
//!
//! A Windows wait with a timeout (`recv_timeout`, `park_timeout`, `Sleep`) is rounded up to the system timer period, which
//! is 15.625 ms unless a process asks for less. The monitor of a `--legacy-irq` run sleeps until the next PIT edge, and
//! an edge every 10 ms woke it every 15.6 ms: a halted guest saw about 65 interrupts a second instead of 100
//! (`docs/pit-rate-2026-12-20.md`). [`TimerResolution::begin`] asks for 1 ms through `timeBeginPeriod` and gives it back
//! with `timeEndPeriod` when dropped; the two calls nest, so overlapping guards in one process are fine.
//!
//! Cost: the request is for the whole system while it is held (the kernel runs the timer interrupt at the highest rate any
//! process asked for), so idle power rises a little for as long as a legacy-irq run lives. Nothing is requested for any
//! other run.

use std::time::Duration;

/// A held request for a finer system timer period; the request ends when the guard is dropped.
#[derive(Debug)]
pub struct TimerResolution {
    millis: u32,
    held: bool,
}

impl TimerResolution {
    /// Asks the system for a timer period of `period` (rounded up to whole milliseconds, at least 1 ms). The returned guard
    /// reports through [`TimerResolution::is_held`] whether the system granted the request; a refusal is not an error,
    /// the waits just stay coarse. Off Windows nothing is requested and the guard is never held.
    #[must_use]
    pub fn begin(period: Duration) -> Self {
        let millis = u32::try_from(period.as_micros().div_ceil(1000).max(1)).unwrap_or(u32::MAX);
        let held = imp::begin(millis);
        Self { millis, held }
    }

    /// Whether the system granted the request (and it is returned when this guard drops).
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.held
    }

    /// The period requested, in milliseconds.
    #[must_use]
    pub fn millis(&self) -> u32 {
        self.millis
    }
}

impl Drop for TimerResolution {
    fn drop(&mut self) {
        if self.held {
            imp::end(self.millis);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    #[link(name = "winmm")]
    unsafe extern "system" {
        /// `MMRESULT timeBeginPeriod(UINT uPeriod)`; 0 is `TIMERR_NOERROR`.
        fn timeBeginPeriod(period: u32) -> u32;
        /// `MMRESULT timeEndPeriod(UINT uPeriod)`; must match an earlier `timeBeginPeriod` of the same value.
        fn timeEndPeriod(period: u32) -> u32;
    }

    pub(super) fn begin(millis: u32) -> bool {
        // SAFETY: takes and returns plain integers and touches no memory of ours.
        unsafe { timeBeginPeriod(millis) == 0 }
    }

    pub(super) fn end(millis: u32) {
        // SAFETY: as above; called only for a `begin` that returned true, with the same value.
        unsafe {
            timeEndPeriod(millis);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn begin(_: u32) -> bool {
        false
    }

    pub(super) fn end(_: u32) {}
}

#[cfg(test)]
mod tests {
    use super::TimerResolution;
    use std::time::Duration;

    /// The mean wake interval of 1 ms timeouts over `window`, in milliseconds.
    #[cfg(windows)]
    fn mean_wake_ms(window: Duration) -> f64 {
        let (_keep, rx) = std::sync::mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let mut wakes = 0u32;
        while start.elapsed() < window {
            let _ = rx.recv_timeout(Duration::from_millis(1));
            wakes += 1;
        }
        start.elapsed().as_secs_f64() * 1000.0 / f64::from(wakes)
    }

    #[test]
    fn a_period_rounds_up_to_whole_milliseconds_and_never_below_one() {
        assert_eq!(TimerResolution::begin(Duration::ZERO).millis(), 1);
        assert_eq!(
            TimerResolution::begin(Duration::from_micros(1500)).millis(),
            2
        );
        assert_eq!(TimerResolution::begin(Duration::from_millis(1)).millis(), 1);
    }

    #[test]
    fn guards_nest_and_drop_in_any_order() {
        let a = TimerResolution::begin(Duration::from_millis(1));
        let b = TimerResolution::begin(Duration::from_millis(1));
        drop(a);
        drop(b);
    }

    #[cfg(windows)]
    #[test]
    fn a_held_guard_makes_a_one_millisecond_wait_last_well_under_the_default_period() {
        let guard = TimerResolution::begin(Duration::from_millis(1));
        assert!(guard.is_held(), "the system refused 1 ms");
        // Without the guard the same loop measures about 15.6 ms (`docs/pit-rate-2026-12-20.md`); allow a loaded host.
        let mean = mean_wake_ms(Duration::from_millis(400));
        assert!(mean < 8.0, "mean wake interval {mean:.2} ms with 1 ms held");
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_nothing_is_held() {
        assert!(!TimerResolution::begin(Duration::from_millis(1)).is_held());
    }
}
