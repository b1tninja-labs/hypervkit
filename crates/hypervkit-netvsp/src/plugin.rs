//! [`NetVspPlugin`]: the network device as a [`VmbusPlugin`].

use crate::NetVspStats;
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_vmbus::ProbeResponderFactory;
use hypervkit_vmbus::plugin::{PluginOffer, VmbusPlugin, Waker};
use std::any::Any;
use std::sync::{Arc, Mutex};

/// One network channel served by a responder of `factory`, and the counters that responder publishes.
pub struct NetVspPlugin {
    instance: [u8; 16],
    name: &'static str,
    factory: Option<ProbeResponderFactory>,
    stats: Arc<Mutex<NetVspStats>>,
}

impl NetVspPlugin {
    /// A device on a channel of this instance and name; `factory`'s responders publish into `stats`.
    #[must_use]
    pub fn new(
        instance: [u8; 16],
        name: &'static str,
        factory: ProbeResponderFactory,
        stats: Arc<Mutex<NetVspStats>>,
    ) -> Self {
        Self {
            instance,
            name,
            factory: Some(factory),
            stats,
        }
    }

    /// The responder's counters, as last published.
    #[must_use]
    pub fn counters(&self) -> NetVspStats {
        self.stats.lock().map(|s| *s).unwrap_or_default()
    }
}

impl VmbusPlugin for NetVspPlugin {
    fn offers(&mut self, _wake: Waker) -> Vec<PluginOffer> {
        self.factory
            .take()
            .map(|factory| PluginOffer {
                class: NETWORK_CLASS,
                instance: self.instance,
                name: self.name,
                responder: factory.make(),
            })
            .into_iter()
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
