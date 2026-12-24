//! The virtio-net side of a port (feature `virtio`).

use hypervkit_netswitch::SwitchPort;
use hypervkit_virtio::net::NetBackend;

/// The virtio-net host side of a [`SwitchPort`].
///
/// `transmit` sends to the switch; `poll_receive` takes what the last pump delivered. The receive queue is the
/// port's bounded egress queue, so nothing is copied twice and nothing grows without bound.
#[derive(Debug)]
pub struct SwitchBackend {
    port: SwitchPort,
}

impl SwitchBackend {
    /// A backend on `port`.
    #[must_use]
    pub fn new(port: SwitchPort) -> Self {
        Self { port }
    }

    /// The port, for counters and pumping.
    #[must_use]
    pub fn port(&self) -> &SwitchPort {
        &self.port
    }
}

impl NetBackend for SwitchBackend {
    fn transmit(&mut self, frame: &[u8]) {
        // The refusal is counted on the port and in the switch; the guest's frame is gone either way.
        let _ = self.port.send(frame);
    }

    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.port.take()
    }

    fn reset(&mut self) {
        let _ = self.port.reset();
    }

    fn dropped_tx(&self) -> u64 {
        self.port.stats().tx_refused
    }
}
