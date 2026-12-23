//! What the periodic engine's host keeps for its owner's report.

use crate::engine::{EngineStats, GuestState, ShutdownOutcome};
use crate::proto::kvp::EnumerateReply;

/// Most event lines [`EngineReport::log`] keeps for a run; the rest are counted in [`EngineReport::log_dropped`]. The host's
/// choice.
pub const MAX_ENGINE_LOG_LINES: usize = 64;
/// Most harvested pools [`EngineReport::harvests`] keeps; the rest are counted in [`EngineReport::harvests_dropped`]. A pool
/// is at most [`MAX_ITEMS_PER_POOL`](crate::MAX_ITEMS_PER_POOL) items. The host's choice.
pub const MAX_ENGINE_HARVESTS: usize = 16;

/// One KVP pool the engine read to its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarvestedPool {
    /// The pool, 0 to 3.
    pub pool: u8,
    /// Its items in the guest's enumeration order. Guest data, untrusted.
    pub items: Vec<EnumerateReply>,
    /// Whether the pool was cut at the item cap.
    pub truncated: bool,
}

/// What the periodic integration engine did over the life of the monitor's `Vm` (present only when it ran, see
/// `VmConfig::ic_engine` in `hypervkit-monitor`). Every drop and refusal the engine made is a counter in [`EngineReport::stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineReport {
    /// The engine's counters of what it dropped or ignored.
    pub stats: EngineStats,
    /// The last heartbeat verdict, or `None` before the first valid reply.
    pub guest_state: Option<GuestState>,
    /// Guest-state changes and other engine news, one line each, at most [`MAX_ENGINE_LOG_LINES`].
    pub log: Vec<String>,
    /// Lines [`EngineReport::log`] did not keep.
    pub log_dropped: u64,
    /// Pools read from the guest, oldest first, at most [`MAX_ENGINE_HARVESTS`].
    pub harvests: Vec<HarvestedPool>,
    /// Harvested pools not kept in [`EngineReport::harvests`].
    pub harvests_dropped: u64,
    /// How the shutdown request ended, once it has.
    pub shutdown: Option<ShutdownOutcome>,
    /// Engine packets the guest's receive ring had no room for.
    pub send_failed: u64,
}
