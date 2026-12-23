//! The states a P1 client sees.

use hypervkit_protocol::message::State;

/// hyperward's five VM states, the values of `expect_state` (design section 5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmState {
    /// Running.
    Running,
    /// Not running (a worker that never started, stopped or failed).
    Off,
    /// Accepted on the wire and refused `INVALID_ARGUMENT`: there is no snapshot here.
    Saved,
    /// Held (no operation produces it yet).
    Paused,
    /// Starting or stopping.
    Transitioning,
}

impl VmState {
    /// Every value, in the order of `EXPECT_STATE_ARG`.
    pub const ALL: [VmState; 5] = [
        Self::Running,
        Self::Off,
        Self::Saved,
        Self::Paused,
        Self::Transitioning,
    ];

    /// The wire text.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Off => "Off",
            Self::Saved => "Saved",
            Self::Paused => "Paused",
            Self::Transitioning => "Transitioning",
        }
    }

    /// The state with this wire text.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The mapping of design section 5.3: `Starting` and `Stopping` collapse to `Transitioning`; `Failed` is `Off`
    /// (the detail is in the row).
    #[must_use]
    pub fn from_worker(state: State) -> Self {
        match state {
            State::Idle | State::Stopped | State::Failed => Self::Off,
            State::Starting | State::Stopping => Self::Transitioning,
            State::Running => Self::Running,
            State::Paused => Self::Paused,
        }
    }
}

/// Whether a worker in this state has, or may have, a live process doing work.
#[must_use]
pub fn is_live(state: State) -> bool {
    matches!(
        state,
        State::Starting | State::Running | State::Paused | State::Stopping
    )
}
