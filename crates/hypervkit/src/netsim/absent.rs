//! A build without the feature `test-net`: the switch cannot be built, and `--net-switch` (with it `--net-peer` and
//! `--net-dhcp`, which need it) is refused when the run starts.

use std::convert::Infallible;

use hypervkit_monitor::legacy_pci::LegacyLinkFactory;
use hypervkit_monitor::{NetBackendFactory, NetPump};

use super::{MirrorOption, NatOption, PeerOption};

const REFUSED: &str =
    "this build has no in-process switch (feature `test-net` is off): --net-switch is refused";

/// The pieces of one `--net-switch` run: none in this build.
pub struct NetSim {
    never: Infallible,
    /// Unreachable: there is no value of this type.
    pub backend: NetBackendFactory,
    /// Unreachable.
    pub pump: NetPump,
}

/// Refuses.
///
/// # Errors
///
/// Always.
pub fn build(_peer: Option<&PeerOption>) -> Result<NetSim, String> {
    Err(REFUSED.to_owned())
}

/// Refuses.
///
/// # Errors
///
/// Always.
pub fn build_with_guest_mac(
    _peer: Option<&PeerOption>,
    _guest_mac: [u8; 6],
) -> Result<NetSim, String> {
    Err(REFUSED.to_owned())
}

/// Refuses.
///
/// # Errors
///
/// Always.
pub fn build_with_services(
    _peer: Option<&PeerOption>,
    _guest_mac: [u8; 6],
    _mirror: Option<&MirrorOption>,
    _nat: Option<&NatOption>,
) -> Result<NetSim, String> {
    Err(REFUSED.to_owned())
}

impl NetSim {
    /// Unreachable.
    #[must_use]
    pub fn legacy_link(&self) -> LegacyLinkFactory {
        match self.never {}
    }

    /// Unreachable.
    #[must_use]
    pub fn summary(&self, _verbose: bool) -> String {
        match self.never {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_is_refused_by_name() {
        for refused in [build(None), build_with_guest_mac(None, [2, 0, 0, 0, 0, 3])] {
            assert!(refused.err().is_some_and(|e| e.contains("`test-net`")));
        }
    }
}
