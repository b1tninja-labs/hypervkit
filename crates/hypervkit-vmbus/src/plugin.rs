//! [`VmbusPlugin`]: a VMBus device as its host sets it up, without the host naming its type.

use crate::probe::ProbeResponder;
use std::any::Any;
use std::fmt;
use std::sync::Arc;

/// What a device calls when it has work for the host that no guest packet announced, so that the host polls its channels.
pub type Waker = Arc<dyn Fn() + Send + Sync>;

/// One channel a device offers, and the responder that serves it.
pub struct PluginOffer {
    /// The class GUID.
    pub class: [u8; 16],
    /// The instance GUID.
    pub instance: [u8; 16],
    /// The name the report and the logs use.
    pub name: &'static str,
    /// The responder.
    pub responder: Box<dyn ProbeResponder + Send>,
}

impl fmt::Debug for PluginOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginOffer")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A VMBus device: the channels it offers, and afterwards whatever its builder knows it by.
pub trait VmbusPlugin: Send {
    /// The channels to offer, in order. A host asks once; a second call offers nothing.
    fn offers(&mut self, wake: Waker) -> Vec<PluginOffer>;
    /// This device, for whoever built it and knows its type (its counters and host inputs).
    fn as_any(&self) -> &dyn Any;
}
