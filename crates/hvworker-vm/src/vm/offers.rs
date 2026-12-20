//! The integration-component offers a [`Vm`] makes: the instance GUIDs and the list a [`VmConfig`] asks for.

#[cfg(doc)]
use super::Vm;
use super::VmConfig;
use crate::services::{HEARTBEAT_CLASS, IcKind, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS};
use hvworker_vmbus::message::Offer;

/// The instance GUID bytes of the heartbeat offer.
pub const HEARTBEAT_INSTANCE: [u8; 16] = [0x11; 16];
/// The instance GUID bytes of the time-sync offer.
pub const TIMESYNC_INSTANCE: [u8; 16] = [0x22; 16];
/// The instance GUID bytes of the shutdown offer, present when [`VmConfig::shutdown`] or [`VmConfig::shutdown_after`] is set.
pub const SHUTDOWN_INSTANCE: [u8; 16] = [0x33; 16];
/// The instance GUID bytes of the KVP offer, present when [`VmConfig::kvp`] or [`VmConfig::kvp_probe`] is set.
pub const KVP_INSTANCE: [u8; 16] = [0x44; 16];

/// The services the VM offers: heartbeat as relid 1 and time sync as relid 2.
pub(super) fn default_services() -> Vec<(IcKind, Offer)> {
    vec![
        (
            IcKind::Heartbeat,
            Offer::new(HEARTBEAT_CLASS, HEARTBEAT_INSTANCE, 1),
        ),
        (
            IcKind::TimeSync,
            Offer::new(TIMESYNC_CLASS, TIMESYNC_INSTANCE, 2),
        ),
    ]
}

/// The services a [`VmConfig`] asks for: the defaults, then shutdown as relid 3 and KVP as relid 4 when configured.
pub(super) fn configured_services(config: &VmConfig) -> Vec<(IcKind, Offer)> {
    let mut services = default_services();
    if config.shutdown || config.shutdown_after.is_some() {
        services.push((
            IcKind::Shutdown,
            Offer::new(SHUTDOWN_CLASS, SHUTDOWN_INSTANCE, 3),
        ));
    }
    if config.kvp || config.kvp_probe {
        services.push((IcKind::Kvp, Offer::new(KVP_CLASS, KVP_INSTANCE, 4)));
    }
    services
}
