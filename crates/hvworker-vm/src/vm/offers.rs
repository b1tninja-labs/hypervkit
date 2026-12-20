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

/// Which set of integration components a [`VmConfig`] offers before its own switches and disables apply.
///
/// The set is data (the table in this module), not a branch in the offer builder. Neither profile offers VSS or the guest
/// service interface (file copy), the remote-desktop-virtualization channel or an `hvsock` channel: none of those has a
/// codec or a responder yet (`docs/windows-guest-services-plan.md`, questions W4 and W5, rungs R5 and R6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OfferProfile {
    /// Exactly the set offered before profiles existed: heartbeat and time sync always, shutdown when
    /// [`VmConfig::shutdown`] or [`VmConfig::shutdown_after`] is set, KVP when [`VmConfig::kvp`] or
    /// [`VmConfig::kvp_probe`] is set. The default.
    #[default]
    LinuxObserved,
    /// The set a Windows guest's Hyper-V services expect to find: heartbeat, time sync, shutdown and KVP, all four by
    /// default. **Unconfirmed**: no Windows guest has been run against it.
    WindowsShaped,
}

/// The highest `VMBus` protocol version a profile means to accept, as `(major, minor)`.
pub type VmbusVersion = (u16, u16);

impl OfferProfile {
    /// The `VMBus` version ceiling of this profile: 5.3, the version a real Linux guest used, so that a Windows guest falls
    /// through its own list instead of exercising an untried 6.0 (plan question W3).
    ///
    /// **Not enforced here.** The protocol handshake lives in `hvworker-vmbus`, which this module does not change; the
    /// value is carried so that the handshake can read it when a ceiling is wired in. Nothing refuses a version today.
    #[must_use]
    pub const fn version_ceiling(self) -> VmbusVersion {
        (5, 3)
    }

    /// Whether this profile offers `kind` before the configuration's own switches.
    #[must_use]
    pub fn offers_by_default(self, kind: IcKind) -> bool {
        let row = ROWS.iter().find(|row| row.kind == kind);
        row.is_some_and(|row| match self {
            Self::LinuxObserved => row.linux_default,
            Self::WindowsShaped => row.windows_default,
        })
    }

    /// The components this profile offers by default, in relid order.
    #[must_use]
    pub fn default_kinds(self) -> Vec<IcKind> {
        ROWS.iter()
            .map(|row| row.kind)
            .filter(|kind| self.offers_by_default(*kind))
            .collect()
    }
}

/// One offerable integration component: its class, instance GUID and fixed relid, and whether each profile offers it by
/// default. The relids are fixed per component, so disabling one leaves a gap and never renumbers another (probe channels
/// take the relid after the highest one offered).
struct Row {
    kind: IcKind,
    class: [u8; 16],
    instance: [u8; 16],
    relid: u32,
    linux_default: bool,
    windows_default: bool,
}

const ROWS: [Row; 4] = [
    Row {
        kind: IcKind::Heartbeat,
        class: HEARTBEAT_CLASS,
        instance: HEARTBEAT_INSTANCE,
        relid: 1,
        linux_default: true,
        windows_default: true,
    },
    Row {
        kind: IcKind::TimeSync,
        class: TIMESYNC_CLASS,
        instance: TIMESYNC_INSTANCE,
        relid: 2,
        linux_default: true,
        windows_default: true,
    },
    Row {
        kind: IcKind::Shutdown,
        class: SHUTDOWN_CLASS,
        instance: SHUTDOWN_INSTANCE,
        relid: 3,
        linux_default: false,
        windows_default: true,
    },
    Row {
        kind: IcKind::Kvp,
        class: KVP_CLASS,
        instance: KVP_INSTANCE,
        relid: 4,
        linux_default: false,
        windows_default: true,
    },
];

/// The services the VM offers before a configuration: heartbeat as relid 1 and time sync as relid 2.
pub(super) fn default_services() -> Vec<(IcKind, Offer)> {
    build(|kind| OfferProfile::LinuxObserved.offers_by_default(kind))
}

/// The services a [`VmConfig`] asks for, in relid order. A component is offered when it is not in
/// [`VmConfig::disabled_services`] and either its profile offers it by default or a switch asks for it: shutdown for
/// `shutdown` or `shutdown_after`, KVP for `kvp` or `kvp_probe`. Disabling wins over every switch.
pub(super) fn configured_services(config: &VmConfig) -> Vec<(IcKind, Offer)> {
    build(|kind| {
        let asked = match kind {
            IcKind::Shutdown => config.shutdown || config.shutdown_after.is_some(),
            IcKind::Kvp => config.kvp || config.kvp_probe,
            IcKind::Heartbeat | IcKind::TimeSync => false,
        };
        !config.disabled_services.contains(&kind)
            && (asked || config.offer_profile.offers_by_default(kind))
    })
}

fn build(offered: impl Fn(IcKind) -> bool) -> Vec<(IcKind, Offer)> {
    ROWS.iter()
        .filter(|row| offered(row.kind))
        .map(|row| (row.kind, Offer::new(row.class, row.instance, row.relid)))
        .collect()
}

#[cfg(test)]
mod tests;
