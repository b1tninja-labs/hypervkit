use std::sync::Arc;
use std::time::Instant;

/// Where a relay reads the time its connection timeouts are measured by. [`Relay::new`] and [`HvSockRelay::serve`]
/// read [`Instant::now`]; `with_clock` and `serve_with_clock` take another, so that a test decides when time passes
/// instead of the scheduler. The pauses of the relay's own threads and the deadlines for joining them stay on the
/// real clock.
///
/// [`Relay::new`]: crate::Relay::new
/// [`HvSockRelay::serve`]: crate::HvSockRelay::serve
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

pub(crate) fn system() -> Clock {
    Arc::new(Instant::now)
}
