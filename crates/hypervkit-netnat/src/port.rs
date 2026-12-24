//! The NAT as one port of the switch.

use std::fmt;

use hypervkit_netswitch::{HostPort, PinError, SwitchError, SwitchHandle};

use crate::limits;
use crate::nat::{GATEWAY_MAC, Nat, NatConfig};
use crate::sockets::{Sockets, StdSockets};

/// Frames the NAT leaves waiting on the switch before it holds its own back.
const INGRESS_BACKLOG: usize = 128;

/// Why a NAT could not be attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachError {
    /// The switch has no free port.
    Port(SwitchError),
    /// The gateway's MAC is taken on this switch.
    Mac(PinError),
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(e) => write!(f, "no switch port for the NAT: {e:?}"),
            Self::Mac(e) => write!(f, "the NAT's MAC cannot be pinned: {e:?}"),
        }
    }
}

impl std::error::Error for AttachError {}

/// A [`Nat`] on a switch port. The caller pumps the switch: `handle.pump`, [`NatPort::poll`], `handle.pump`.
#[derive(Debug)]
pub struct NatPort<S: Sockets = StdSockets> {
    port: HostPort,
    nat: Nat<S>,
}

impl NatPort {
    /// A NAT over the host's sockets on a new port of `switch`.
    ///
    /// # Errors
    /// [`AttachError`].
    pub fn attach(switch: &SwitchHandle, config: NatConfig) -> Result<Self, AttachError> {
        Self::attach_with(switch, Nat::new(config, StdSockets::new()))
    }
}

impl<S: Sockets> NatPort<S> {
    /// `nat` on a new port of `switch`, its gateway MAC pinned there so that a guest cannot take it.
    ///
    /// # Errors
    /// [`AttachError`].
    pub fn attach_with(switch: &SwitchHandle, nat: Nat<S>) -> Result<Self, AttachError> {
        let port = switch.attach_host().map_err(AttachError::Port)?;
        port.pin_mac(GATEWAY_MAC).map_err(AttachError::Mac)?;
        Ok(Self { port, nat })
    }

    /// Takes the guest's frames, does what is due and sends the answers. `now_ms` is a monotonic clock in
    /// milliseconds. Bounded work: at most [`limits::INPUT_FRAMES`] in and [`limits::OUTPUT_QUEUE`] out.
    pub fn poll(&mut self, now_ms: u64) {
        for _ in 0..limits::INPUT_FRAMES {
            let Some(frame) = self.port.port().take() else {
                break;
            };
            self.nat.input(&frame, now_ms);
        }
        self.nat.tick(now_ms);
        let room = INGRESS_BACKLOG.saturating_sub(self.port.port().ingress_pending());
        for _ in 0..room {
            let Some(frame) = self.nat.pop_output() else {
                break;
            };
            if self.port.port().send(&frame).is_err() {
                self.nat.switch_refused();
            }
        }
    }

    /// The core, for its counters.
    #[must_use]
    pub fn nat(&self) -> &Nat<S> {
        &self.nat
    }
}
