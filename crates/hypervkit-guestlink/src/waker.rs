/// How a relay thread wakes the monitor. The monitor supplies it; in `hypervkit-monitor` it would send
/// `Request::Wake(WakeReason::Input)` on the monitor's channel, as `ConsoleInput::push` does. It must not block.
pub trait Waker: Send + Sync {
    /// Ask the monitor to call [`crate::Relay::pump`] soon. Calls are coalesced: the relay calls this at most once
    /// between two pumps.
    fn wake(&self);
}

impl<F: Fn() + Send + Sync> Waker for F {
    fn wake(&self) {
        self();
    }
}

/// A [`Waker`] that does nothing, for a monitor that pumps on a timer.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopWaker;

impl Waker for NoopWaker {
    fn wake(&self) {}
}
