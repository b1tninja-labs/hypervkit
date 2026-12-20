use super::*;
use crate::services::IcKind::{Heartbeat, Kvp, Shutdown, TimeSync};
use std::time::Duration;

fn kinds(config: &VmConfig) -> Vec<IcKind> {
    configured_services(config)
        .iter()
        .map(|(kind, _)| *kind)
        .collect()
}

fn relids(config: &VmConfig) -> Vec<u32> {
    configured_services(config)
        .iter()
        .map(|(_, offer)| offer.relid)
        .collect()
}

#[test]
fn the_default_profile_is_the_linux_observed_one() {
    assert_eq!(OfferProfile::default(), OfferProfile::LinuxObserved);
    assert_eq!(
        VmConfig::default().offer_profile,
        OfferProfile::LinuxObserved
    );
    assert!(VmConfig::default().disabled_services.is_empty());
}

#[test]
fn the_default_configuration_offers_what_it_always_did() {
    let from_config = configured_services(&VmConfig::default());
    let expected = default_services();
    assert_eq!(from_config.len(), 2);
    for ((ak, ao), (bk, bo)) in from_config.iter().zip(&expected) {
        assert_eq!(ak, bk);
        assert_eq!(ao.class, bo.class);
        assert_eq!(ao.instance, bo.instance);
        assert_eq!(ao.relid, bo.relid);
    }
    assert_eq!(kinds(&VmConfig::default()), [Heartbeat, TimeSync]);
}

#[test]
fn the_linux_profile_adds_shutdown_and_kvp_only_when_asked() {
    let shutdown_after = VmConfig {
        shutdown_after: Some(Duration::from_secs(1)),
        ..VmConfig::default()
    };
    assert_eq!(kinds(&shutdown_after), [Heartbeat, TimeSync, Shutdown]);
    let kvp_probe = VmConfig {
        kvp_probe: true,
        ..VmConfig::default()
    };
    assert_eq!(kinds(&kvp_probe), [Heartbeat, TimeSync, Kvp]);
    assert_eq!(relids(&kvp_probe), [1, 2, 4]);
}

#[test]
fn the_windows_shaped_profile_offers_four_components_and_no_other() {
    let config = VmConfig {
        offer_profile: OfferProfile::WindowsShaped,
        ..VmConfig::default()
    };
    assert_eq!(kinds(&config), [Heartbeat, TimeSync, Shutdown, Kvp]);
    assert_eq!(relids(&config), [1, 2, 3, 4]);
    let classes: Vec<[u8; 16]> = configured_services(&config)
        .iter()
        .map(|(_, offer)| offer.class)
        .collect();
    assert_eq!(
        classes,
        [HEARTBEAT_CLASS, TIMESYNC_CLASS, SHUTDOWN_CLASS, KVP_CLASS]
    );
    // The IcKind enum has four members: VSS and file copy cannot be offered through this table.
    assert_eq!(ROWS.len(), 4);
    assert_eq!(
        OfferProfile::WindowsShaped.default_kinds(),
        [Heartbeat, TimeSync, Shutdown, Kvp]
    );
    assert_eq!(
        OfferProfile::LinuxObserved.default_kinds(),
        [Heartbeat, TimeSync]
    );
}

#[test]
fn the_instance_guids_are_distinct_in_every_profile() {
    for profile in [OfferProfile::LinuxObserved, OfferProfile::WindowsShaped] {
        let config = VmConfig {
            offer_profile: profile,
            shutdown: true,
            kvp: true,
            ..VmConfig::default()
        };
        let services = configured_services(&config);
        for (i, (_, a)) in services.iter().enumerate() {
            for (_, b) in &services[i + 1..] {
                assert_ne!(a.instance, b.instance);
                assert_ne!(a.class, b.class);
                assert_ne!(a.relid, b.relid);
            }
        }
    }
}

#[test]
fn both_profiles_carry_the_same_unenforced_version_ceiling() {
    assert_eq!(OfferProfile::LinuxObserved.version_ceiling(), (5, 3));
    assert_eq!(OfferProfile::WindowsShaped.version_ceiling(), (5, 3));
}

#[test]
fn each_service_is_disabled_on_its_own_and_the_others_keep_their_relids() {
    for (profile, all) in [(
        OfferProfile::WindowsShaped,
        [Heartbeat, TimeSync, Shutdown, Kvp],
    )] {
        for off in all {
            let config = VmConfig {
                offer_profile: profile,
                disabled_services: vec![off],
                ..VmConfig::default()
            };
            let expected: Vec<IcKind> = all.into_iter().filter(|k| *k != off).collect();
            assert_eq!(kinds(&config), expected, "disabling {off:?}");
            for (kind, offer) in configured_services(&config) {
                let row = ROWS.iter().find(|r| r.kind == kind).unwrap();
                assert_eq!(offer.relid, row.relid);
            }
        }
    }
    let linux = VmConfig {
        disabled_services: vec![Heartbeat],
        ..VmConfig::default()
    };
    assert_eq!(kinds(&linux), [TimeSync]);
    assert_eq!(relids(&linux), [2]);
}

#[test]
fn disabling_wins_over_a_switch_that_asks_for_the_same_service() {
    let config = VmConfig {
        shutdown: true,
        shutdown_after: Some(Duration::from_secs(1)),
        kvp: true,
        kvp_probe: true,
        disabled_services: vec![Shutdown, Kvp],
        ..VmConfig::default()
    };
    assert_eq!(kinds(&config), [Heartbeat, TimeSync]);
}

#[test]
fn every_service_disabled_offers_nothing_and_the_host_still_builds() {
    for profile in [OfferProfile::LinuxObserved, OfferProfile::WindowsShaped] {
        let config = VmConfig {
            offer_profile: profile,
            shutdown: true,
            kvp: true,
            disabled_services: vec![Heartbeat, TimeSync, Shutdown, Kvp],
            ..VmConfig::default()
        };
        let services = configured_services(&config);
        assert!(services.is_empty());
        let _host = hvworker_vmbus::Host::new(services.iter().map(|(_, o)| o.clone()).collect());
    }
}

#[test]
fn a_repeated_disable_is_the_same_as_one() {
    let once = VmConfig {
        offer_profile: OfferProfile::WindowsShaped,
        disabled_services: vec![Kvp],
        ..VmConfig::default()
    };
    let many = VmConfig {
        disabled_services: vec![Kvp, Kvp, Kvp, Kvp],
        ..once.clone()
    };
    assert_eq!(kinds(&once), kinds(&many));
    assert_eq!(kinds(&many), [Heartbeat, TimeSync, Shutdown]);
}

#[test]
fn a_probe_channel_follows_the_highest_relid_offered_whatever_is_disabled() {
    let config = VmConfig {
        disabled_services: vec![Heartbeat],
        ..VmConfig::default()
    };
    let services = configured_services(&config);
    let mut host = hvworker_vmbus::Host::new(services.iter().map(|(_, o)| o.clone()).collect());
    let id = host.offer_probe([0x77; 16], [0x88; 16], "probe");
    assert_eq!(id.0, 3);
}
