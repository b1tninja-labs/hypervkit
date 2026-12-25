//! [`NetPump`]: the hook the monitor calls to move network frames.

#[cfg(doc)]
use crate::assemble::Vm;
use std::fmt;
use std::sync::{Arc, Mutex};

/// The hook that drives what a network backend is attached to, from the monitor's own thread and on its existing wake
/// cadence (no thread is started for it). `hypervkit-monitor` cannot depend on the switch crate, so the caller closes over its own
/// `SwitchHandle` and peer and does the work in the closure: typically `handle.pump(secs, budget)`, `peer.poll(secs)`,
/// `handle.pump(secs, budget)`.
///
/// **Unit.** The closure is given *milliseconds*. The switch's ageing (300 ticks) and move hold-down (10 ticks) are tuned for
/// seconds, so a closure that passes the argument to `SwitchHandle::pump` unchanged ages a MAC out after 300 ms: convert
/// with `millis / 1000` first (`hypervkit::netsim` does).
///
/// The closure gets the monitor clock in milliseconds since the [`Vm`] was created (the clock of [`Vm::boot_linux_with_clock`], monotonic). It is
/// called once per servicing pass (a wake-up with no exit, which with a hook installed happens at least every 50 ms), once
/// per memory-access exit, once on any other exit that finds 50 ms gone since the last call, and once more on an exit after
/// which a legacy network card handed its link a frame, never in a loop, so the work per pass is the closure's own bound.
/// Clones share the one closure.
#[derive(Clone)]
pub struct NetPump(Arc<Mutex<PumpFn>>);

type PumpFn = Box<dyn FnMut(u64) + Send>;

impl NetPump {
    /// A pump hook from a closure.
    pub fn new(hook: impl FnMut(u64) + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(hook))))
    }

    /// Calls the hook once with `millis`. The monitor does this; a test or another driver may too.
    pub fn call(&self, millis: u64) {
        let mut hook = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (*hook)(millis);
    }
}

impl fmt::Debug for NetPump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetPump")
    }
}
