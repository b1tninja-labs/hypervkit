//! The integration-component offers a [`Vm`] makes: the instance GUIDs and the list a [`VmConfig`] asks for.

#[cfg(doc)]
use super::Vm;
use super::VmConfig;
use crate::services::{HEARTBEAT_CLASS, IcKind, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS};
use hypervkit_vmbus::Host;
use hypervkit_vmbus::message::Offer;

/// The mixed-endian wire bytes of the GUID `d1-d2-d3-d4[0..2]-d4[2..8]`: the first three fields little-endian, the rest as
/// written.
pub(super) const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// The instance GUID bytes of the heartbeat offer.
pub const HEARTBEAT_INSTANCE: [u8; 16] = [0x11; 16];
/// The instance GUID bytes of the time-sync offer.
pub const TIMESYNC_INSTANCE: [u8; 16] = [0x22; 16];
/// The instance GUID bytes of the shutdown offer, present when [`VmConfig::shutdown`] or [`VmConfig::shutdown_after`] is set.
pub const SHUTDOWN_INSTANCE: [u8; 16] = [0x33; 16];
/// The instance GUID bytes of the KVP offer, present when [`VmConfig::kvp`] or [`VmConfig::kvp_probe`] is set.
pub const KVP_INSTANCE: [u8; 16] = [0x44; 16];

/// The instance GUID of the heartbeat offer in the [`OfferProfile::WindowsShaped`] profile: `fd149e91-82e0-4a7d-afa6-2a4166cbd7c0`,
/// the value in the guest's instance table (`docs/ghidra-icsvc-findings.md` section 2, table at `0x18004bdc0`, type 1).
pub const WINDOWS_HEARTBEAT_INSTANCE: [u8; 16] = guid(
    0xfd14_9e91,
    0x82e0,
    0x4a7d,
    [0xaf, 0xa6, 0x2a, 0x41, 0x66, 0xcb, 0xd7, 0xc0],
);
/// As [`WINDOWS_HEARTBEAT_INSTANCE`] for time sync: `2dd1ce17-079e-403c-b352-a1921ee207ee` (type 4).
pub const WINDOWS_TIMESYNC_INSTANCE: [u8; 16] = guid(
    0x2dd1_ce17,
    0x079e,
    0x403c,
    [0xb3, 0x52, 0xa1, 0x92, 0x1e, 0xe2, 0x07, 0xee],
);
/// As [`WINDOWS_HEARTBEAT_INSTANCE`] for shutdown: `b6650ff7-33bc-4840-8048-e0676786f393` (type 3).
pub const WINDOWS_SHUTDOWN_INSTANCE: [u8; 16] = guid(
    0xb665_0ff7,
    0x33bc,
    0x4840,
    [0x80, 0x48, 0xe0, 0x67, 0x67, 0x86, 0xf3, 0x93],
);
/// As [`WINDOWS_HEARTBEAT_INSTANCE`] for KVP: `242ff919-07db-4180-9c2e-b86cb68c8c55` (type 2).
pub const WINDOWS_KVP_INSTANCE: [u8; 16] = guid(
    0x242f_f919,
    0x07db,
    0x4180,
    [0x9c, 0x2e, 0xb8, 0x6c, 0xb6, 0x8c, 0x8c, 0x55],
);

/// The class GUID of the remote-desktop-virtualization (RDV) pipe offer: `276aacf4-ac15-426c-98dd-7521ad3f01fe`
/// (`docs/ghidra-icsvc-findings.md` section 2, type 6; `docs/ghidra-vmrdvcore-findings.md`).
pub const RDV_CLASS: [u8; 16] = guid(
    0x276a_acf4,
    0xac15,
    0x426c,
    [0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f, 0x01, 0xfe],
);
/// The RDV instance GUID `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2`: the offer's instance id and the first 16 bytes of its user
/// data, which is what `icsvcext` compares (`docs/ghidra-vmbuspipe-findings.md`, U15).
pub const RDV_INSTANCE: [u8; 16] = guid(
    0xf5be_e29c,
    0x1741,
    0x4aad,
    [0xa4, 0xc2, 0x8f, 0xde, 0xdb, 0x46, 0xdc, 0xc2],
);
/// The relid of the RDV pipe offer: after the four components, so no relid of theirs moves.
pub const RDV_RELID: u32 = 5;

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
    /// default, each with the instance GUID of the guest's own table (`WINDOWS_*_INSTANCE`), and a `VMBus` version ceiling
    /// of [`OfferProfile::version_ceiling`] that `build_host` applies. [`VmConfig::offer_rdv`] adds the RDV pipe
    /// offer. **Unconfirmed**: no Windows guest has been run against it, and the guest was not shown to filter on the
    /// instance of the four components.
    WindowsShaped,
}

/// The highest `VMBus` protocol version a profile means to accept, as `(major, minor)`.
pub type VmbusVersion = (u16, u16);

impl OfferProfile {
    /// The `VMBus` version ceiling of this profile: 5.3, the version a real Linux guest used, so that a Windows guest falls
    /// through its own list instead of exercising an untried 6.0 (plan question W3).
    ///
    /// `build_host` passes it to [`Host::with_version_ceiling`] for [`OfferProfile::WindowsShaped`] only; under
    /// [`OfferProfile::LinuxObserved`] the host has no ceiling, as before, though this method returns the same value.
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

/// One offerable integration component: its class, its instance GUID in each profile and fixed relid, and whether each
/// profile offers it by default. The relids are fixed per component, so disabling one leaves a gap and never renumbers another (probe channels
/// take the relid after the highest one offered).
struct Row {
    kind: IcKind,
    class: [u8; 16],
    instance: [u8; 16],
    windows_instance: [u8; 16],
    relid: u32,
    linux_default: bool,
    windows_default: bool,
}

const ROWS: [Row; 4] = [
    Row {
        kind: IcKind::Heartbeat,
        class: HEARTBEAT_CLASS,
        instance: HEARTBEAT_INSTANCE,
        windows_instance: WINDOWS_HEARTBEAT_INSTANCE,
        relid: 1,
        linux_default: true,
        windows_default: true,
    },
    Row {
        kind: IcKind::TimeSync,
        class: TIMESYNC_CLASS,
        instance: TIMESYNC_INSTANCE,
        windows_instance: WINDOWS_TIMESYNC_INSTANCE,
        relid: 2,
        linux_default: true,
        windows_default: true,
    },
    Row {
        kind: IcKind::Shutdown,
        class: SHUTDOWN_CLASS,
        instance: SHUTDOWN_INSTANCE,
        windows_instance: WINDOWS_SHUTDOWN_INSTANCE,
        relid: 3,
        linux_default: false,
        windows_default: true,
    },
    Row {
        kind: IcKind::Kvp,
        class: KVP_CLASS,
        instance: KVP_INSTANCE,
        windows_instance: WINDOWS_KVP_INSTANCE,
        relid: 4,
        linux_default: false,
        windows_default: true,
    },
];

impl Row {
    fn instance_in(&self, profile: OfferProfile) -> [u8; 16] {
        match profile {
            OfferProfile::LinuxObserved => self.instance,
            OfferProfile::WindowsShaped => self.windows_instance,
        }
    }
}

/// The services the VM offers before a configuration: heartbeat as relid 1 and time sync as relid 2.
pub(super) fn default_services() -> Vec<(IcKind, Offer)> {
    build(OfferProfile::LinuxObserved, |kind| {
        OfferProfile::LinuxObserved.offers_by_default(kind)
    })
}

/// The services a [`VmConfig`] asks for, in relid order. A component is offered when it is not in
/// [`VmConfig::disabled_services`] and either its profile offers it by default or a switch asks for it: shutdown for
/// `shutdown` or `shutdown_after`, KVP for `kvp` or `kvp_probe`. Disabling wins over every switch.
pub(super) fn configured_services(config: &VmConfig) -> Vec<(IcKind, Offer)> {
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

fn build(profile: OfferProfile, offered: impl Fn(IcKind) -> bool) -> Vec<(IcKind, Offer)> {
    ROWS.iter()
        .filter(|row| offered(row.kind))
        .map(|row| {
            (
                row.kind,
                Offer::new(row.class, row.instance_in(profile), row.relid),
            )
        })
        .collect()
}

/// The RDV pipe-mode offer: class [`RDV_CLASS`], instance [`RDV_INSTANCE`] as the instance id and as the first 16 bytes of
/// the user data, flag `0x10` alone, relid [`RDV_RELID`].
///
/// # Panics
/// Never: 16 bytes of user data always fit.
#[must_use]
pub fn rdv_offer() -> Offer {
    Offer::pipe_mode(RDV_CLASS, RDV_INSTANCE, RDV_RELID, &RDV_INSTANCE)
        .expect("16 bytes fit in the user data")
}

/// The offers of `config` that no integration-component responder serves: the RDV pipe offer when the profile is
/// [`OfferProfile::WindowsShaped`] **and** [`VmConfig::offer_rdv`] is set, else none.
pub(super) fn configured_pipe_offers(config: &VmConfig) -> Vec<Offer> {
    if config.effective_offer_profile() == OfferProfile::WindowsShaped && config.offer_rdv {
        vec![rdv_offer()]
    } else {
        Vec::new()
    }
}

/// The [`Host`] for `config` and its `services`: their offers, then the pipe offers, and for
/// [`OfferProfile::WindowsShaped`] the profile's version ceiling. [`OfferProfile::LinuxObserved`] gets a host with no
/// ceiling, as before profiles existed.
pub(super) fn build_host(config: &VmConfig, services: &[(IcKind, Offer)]) -> Host {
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

#[cfg(test)]
mod tests;
