//! What a [`VmConfig`] offers over VMBus: the integration components, the pipe offers and the host that holds them.

use super::config::VmConfig;
use crate::vm::offers::{OfferProfile, build, rdv_offer};
use hypervkit_ic::IcKind;
use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::message::Offer;

/// The services a [`VmConfig`] asks for, in relid order. A component is offered when it is not in
/// [`VmConfig::disabled_services`] and either its profile offers it by default or a switch asks for it: shutdown for
/// `shutdown` or `shutdown_after`, KVP for `kvp` or `kvp_probe`. Disabling wins over every switch.
pub(crate) fn configured_services(config: &VmConfig) -> Vec<(IcKind, Offer)> {
    build(config.effective_offer_profile(), |kind| {
        let asked = match kind {
            IcKind::Shutdown => config.shutdown || config.shutdown_after.is_some(),
            IcKind::Kvp => config.kvp || config.kvp_probe,
            IcKind::Heartbeat | IcKind::TimeSync => false,
        };
        !config.disabled_services.contains(&kind)
            && (asked || config.effective_offer_profile().offers_by_default(kind))
    })
}

/// The offers of `config` that no integration-component responder serves: the RDV pipe offer when the profile is
/// [`OfferProfile::WindowsShaped`] **and** [`VmConfig::offer_rdv`] is set, else none.
pub(crate) fn configured_pipe_offers(config: &VmConfig) -> Vec<Offer> {
    if config.effective_offer_profile() == OfferProfile::WindowsShaped && config.offer_rdv {
        vec![rdv_offer()]
    } else {
        Vec::new()
    }
}

/// The [`Host`] for `config` and its `services`: their offers, then the pipe offers, and for
/// [`OfferProfile::WindowsShaped`] the profile's version ceiling. [`OfferProfile::LinuxObserved`] gets a host with no
/// ceiling, as before profiles existed.
pub(crate) fn build_host(config: &VmConfig, services: &[(IcKind, Offer)]) -> Host {
    let offers = services
        .iter()
        .map(|(_, offer)| offer.clone())
        .chain(configured_pipe_offers(config))
        .collect();
    let host = Host::new(offers);
    match config.effective_offer_profile() {
        OfferProfile::LinuxObserved => host,
        OfferProfile::WindowsShaped => {
            let (major, minor) = OfferProfile::WindowsShaped.version_ceiling();
            host.with_version_ceiling(major, minor)
        }
    }
}
