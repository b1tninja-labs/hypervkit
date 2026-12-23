//! The description of one probe channel to offer and the factory of its responder, shared by the monitor that offers
//! the channel (`hypervkit-monitor`) and the responder crates that build the factory (`hypervkit-netvsp`, `hypervkit-monitor`'s
//! storvsc). They live here, beside [`ProbeResponder`], so a responder crate needs no dependency on the monitor.

use crate::probe::ProbeResponder;
use std::fmt;
use std::sync::Arc;

/// Builds the [`ProbeResponder`] of one probe when the monitor's VM is created. A factory rather than the responder
/// itself so that the VM configuration stays `Clone`: every clone of the config builds its own responder.
#[derive(Clone)]
pub struct ProbeResponderFactory(Arc<dyn Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync>);

impl ProbeResponderFactory {
    /// A factory from a closure that makes a fresh responder each time.
    pub fn new(make: impl Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }

    /// Makes a fresh responder.
    #[must_use]
    pub fn make(&self) -> Box<dyn ProbeResponder + Send> {
        (self.0)()
    }
}

impl fmt::Debug for ProbeResponderFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeResponderFactory")
    }
}

/// One probe channel to offer: any class and instance GUID (mixed-endian bytes, as in [`hypervkit_vmbus_protocol::message::Offer`]), a
/// name for the log, and optionally scripted replies.
#[derive(Clone, Debug)]
pub struct ProbeSpec {
    /// Device class GUID bytes.
    pub class: [u8; 16],
    /// Device instance GUID bytes.
    pub instance: [u8; 16],
    /// A name for the monitor's log.
    pub name: String,
    /// Makes the responder; `None` means the probe says nothing to the guest.
    pub responder: Option<ProbeResponderFactory>,
}

impl ProbeSpec {
    /// A silent probe.
    #[must_use]
    pub fn new(class: [u8; 16], instance: [u8; 16], name: &str) -> Self {
        Self {
            class,
            instance,
            name: name.to_owned(),
            responder: None,
        }
    }

    /// The same probe with a responder made by `factory`.
    #[must_use]
    pub fn with_responder(mut self, factory: ProbeResponderFactory) -> Self {
        self.responder = Some(factory);
        self
    }
}
