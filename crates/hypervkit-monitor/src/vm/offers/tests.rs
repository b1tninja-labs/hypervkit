use super::*;
use crate::assemble::VmConfig;
use crate::assemble::offers::{build_host, configured_pipe_offers, configured_services};
use hypervkit_ic::IcKind::{Heartbeat, Kvp, Shutdown, TimeSync};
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
fn both_profiles_report_the_same_version_ceiling_and_only_windows_enforces_it() {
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
        let _host = hypervkit_vmbus::Host::new(services.iter().map(|(_, o)| o.clone()).collect());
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
    let mut host = hypervkit_vmbus::Host::new(services.iter().map(|(_, o)| o.clone()).collect());
    let id = host.offer_probe([0x77; 16], [0x88; 16], "probe");
    assert_eq!(id.0, 3);
}

// The expected bytes below are written out from the GUID text in `docs/ghidra-icsvc-findings.md` section 2 (mixed-endian:
// the first three fields little-endian), not computed with `guid`, so a wrong field in `guid` or a table entry fails.
const HB_WIN: [u8; 16] = [
    0x91, 0x9e, 0x14, 0xfd, 0xe0, 0x82, 0x7d, 0x4a, 0xaf, 0xa6, 0x2a, 0x41, 0x66, 0xcb, 0xd7, 0xc0,
];
const TS_WIN: [u8; 16] = [
    0x17, 0xce, 0xd1, 0x2d, 0x9e, 0x07, 0x3c, 0x40, 0xb3, 0x52, 0xa1, 0x92, 0x1e, 0xe2, 0x07, 0xee,
];
const SD_WIN: [u8; 16] = [
    0xf7, 0x0f, 0x65, 0xb6, 0xbc, 0x33, 0x40, 0x48, 0x80, 0x48, 0xe0, 0x67, 0x67, 0x86, 0xf3, 0x93,
];
const KVP_WIN: [u8; 16] = [
    0x19, 0xf9, 0x2f, 0x24, 0xdb, 0x07, 0x80, 0x41, 0x9c, 0x2e, 0xb8, 0x6c, 0xb6, 0x8c, 0x8c, 0x55,
];
const RDV_CLASS_BYTES: [u8; 16] = [
    0xf4, 0xac, 0x6a, 0x27, 0x15, 0xac, 0x6c, 0x42, 0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f, 0x01, 0xfe,
];
const RDV_INSTANCE_BYTES: [u8; 16] = [
    0x9c, 0xe2, 0xbe, 0xf5, 0x41, 0x17, 0xad, 0x4a, 0xa4, 0xc2, 0x8f, 0xde, 0xdb, 0x46, 0xdc, 0xc2,
];

fn windows() -> VmConfig {
    VmConfig {
        offer_profile: OfferProfile::WindowsShaped,
        ..VmConfig::default()
    }
}

fn instances(config: &VmConfig) -> Vec<[u8; 16]> {
    configured_services(config)
        .iter()
        .map(|(_, offer)| offer.instance)
        .collect()
}

#[test]
fn the_windows_profile_uses_the_instance_guids_of_the_guest_table() {
    assert_eq!(instances(&windows()), [HB_WIN, TS_WIN, SD_WIN, KVP_WIN]);
    assert_eq!(WINDOWS_HEARTBEAT_INSTANCE, HB_WIN);
    assert_eq!(WINDOWS_TIMESYNC_INSTANCE, TS_WIN);
    assert_eq!(WINDOWS_SHUTDOWN_INSTANCE, SD_WIN);
    assert_eq!(WINDOWS_KVP_INSTANCE, KVP_WIN);
    // The class GUIDs and relids are the same in both profiles.
    let linux = VmConfig {
        shutdown: true,
        kvp: true,
        ..VmConfig::default()
    };
    for ((_, w), (_, l)) in configured_services(&windows())
        .iter()
        .zip(&configured_services(&linux))
    {
        assert_eq!((w.class, w.relid), (l.class, l.relid));
        assert_ne!(w.instance, l.instance);
    }
    // A disabled component leaves the others' real GUIDs alone.
    let no_hb = VmConfig {
        disabled_services: vec![Heartbeat],
        ..windows()
    };
    assert_eq!(instances(&no_hb), [TS_WIN, SD_WIN, KVP_WIN]);
}

#[test]
fn the_linux_profile_keeps_its_repeated_byte_instances_whatever_else_is_set() {
    let linux = VmConfig {
        shutdown: true,
        kvp: true,
        // Opting in to RDV under the Linux profile changes nothing.
        offer_rdv: true,
        ..VmConfig::default()
    };
    assert_eq!(
        instances(&linux),
        [[0x11; 16], [0x22; 16], [0x33; 16], [0x44; 16]]
    );
    assert_eq!(instances(&VmConfig::default()), [[0x11; 16], [0x22; 16]]);
    assert!(configured_pipe_offers(&linux).is_empty());
    let host = build_host(&linux, &configured_services(&linux));
    assert_eq!(host.offered_relids(), [1, 2, 3, 4]);
}

#[test]
fn the_rdv_offer_is_off_by_default_and_only_the_windows_profile_honours_the_switch() {
    assert!(!VmConfig::default().offer_rdv);
    assert!(configured_pipe_offers(&windows()).is_empty());
    let host = build_host(&windows(), &configured_services(&windows()));
    assert_eq!(host.offered_relids(), [1, 2, 3, 4]);
    let on = VmConfig {
        offer_rdv: true,
        ..windows()
    };
    assert_eq!(configured_pipe_offers(&on).len(), 1);
    // The components are the same four with or without it.
    assert_eq!(kinds(&on), [Heartbeat, TimeSync, Shutdown, Kvp]);
    let host = build_host(&on, &configured_services(&on));
    assert_eq!(host.offered_relids(), [1, 2, 3, 4, 5]);
    // Every component disabled: the RDV pipe offer still stands alone at its own relid.
    let alone = VmConfig {
        disabled_services: vec![Heartbeat, TimeSync, Shutdown, Kvp],
        ..on
    };
    let host = build_host(&alone, &configured_services(&alone));
    assert_eq!(host.offered_relids(), [5]);
}

#[test]
fn the_rdv_offer_is_a_pipe_mode_offer_carrying_its_instance_in_the_user_data() {
    let offer = rdv_offer();
    assert_eq!(offer.class, RDV_CLASS_BYTES);
    assert_eq!(offer.instance, RDV_INSTANCE_BYTES);
    assert_eq!(RDV_CLASS, RDV_CLASS_BYTES);
    assert_eq!(RDV_INSTANCE, RDV_INSTANCE_BYTES);
    assert_eq!(offer.relid, RDV_RELID);
    assert_eq!(offer.flags, 0x10, "pipe mode alone: no provider flag");
    assert_eq!(offer.user_data[..16], RDV_INSTANCE_BYTES);
    assert!(offer.user_data[16..].iter().all(|b| *b == 0));
    let wire = offer.to_message();
    assert_eq!(wire[0x38..0x3a], [0x10, 0x00]);
    assert_eq!(wire[0x3c..0x4c], RDV_INSTANCE_BYTES);
    // Its GUIDs collide with no component's, in either profile.
    for config in [windows(), VmConfig::default()] {
        for (_, c) in configured_services(&config) {
            assert_ne!(c.class, offer.class);
            assert_ne!(c.instance, offer.instance);
            assert_ne!(c.relid, offer.relid);
        }
    }
}

#[test]
fn a_user_data_of_121_bytes_is_refused_and_120_is_not() {
    use hypervkit_vmbus_protocol::message::HvsockError;
    assert_eq!(
        Offer::pipe_mode(RDV_CLASS, RDV_INSTANCE, RDV_RELID, &[0; 121]),
        Err(HvsockError::UserDataTooLong { got: 121 })
    );
    let full = Offer::pipe_mode(RDV_CLASS, RDV_INSTANCE, RDV_RELID, &[7; 120]).unwrap();
    assert_eq!(full.user_data, [7; 120]);
}

fn contact(version: u32) -> Vec<u8> {
    hypervkit_vmbus_protocol::message::InitiateContact {
        version,
        target_vcpu: 0,
        interrupt_page: 0,
        feature_flags: 0,
        monitor_page1: 0x6000,
        monitor_page2: 0x7000,
    }
    .to_message()
}

const V6_0: u32 = 6 << 16;
const V5_3: u32 = 5 << 16 | 3;

#[test]
fn the_windows_host_refuses_6_0_and_takes_5_3_while_the_linux_host_has_no_ceiling() {
    let mut win = build_host(&windows(), &configured_services(&windows()));
    assert_eq!(win.version_ceiling(), Some((5, 3)));
    let refused = win.handle(&contact(V6_0));
    assert_eq!(refused[0].payload[8], 0, "6.0 is a plain refusal");
    assert_eq!(win.version(), None);
    let accepted = win.handle(&contact(V5_3));
    assert_eq!(accepted[0].payload[8], 1);
    assert_eq!(win.version(), Some(V5_3));

    let linux_config = VmConfig::default();
    let mut linux = build_host(&linux_config, &configured_services(&linux_config));
    assert_eq!(linux.version_ceiling(), None);
    let reply = linux.handle(&contact(V6_0));
    assert_eq!(reply[0].payload[8], 1, "the Linux host's walk is as before");
    assert_eq!(linux.version(), Some(V6_0));
}

#[test]
fn the_monitor_builds_its_host_through_the_profile() {
    // `Monitor::configure_services` is the only caller of `build_host`; this pins that a Windows-shaped configuration
    // reaches the host it owns with the ceiling and the RDV offer.
    let config = VmConfig {
        offer_rdv: true,
        ..windows()
    };
    let host = build_host(&config, &configured_services(&config));
    assert_eq!(host.version_ceiling(), Some((5, 3)));
    assert_eq!(host.offered_relids(), [1, 2, 3, 4, 5]);
}

#[test]
fn a_probe_channel_follows_the_rdv_relid() {
    let config = VmConfig {
        offer_rdv: true,
        ..windows()
    };
    let mut host = build_host(&config, &configured_services(&config));
    assert_eq!(host.offer_probe([0x77; 16], [0x88; 16], "probe").0, 6);
}

#[test]
fn late_offers_beyond_the_table_limit_are_refused_with_the_rdv_offer_counted() {
    use hypervkit_vmbus::{LateOfferError, MAX_OFFERS};
    let config = VmConfig {
        offer_rdv: true,
        ..windows()
    };
    let mut host = build_host(&config, &configured_services(&config));
    let room = MAX_OFFERS - host.offered_relids().len();
    for i in 0..room {
        let mut instance = [0u8; 16];
        instance[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        host.offer_late(RDV_CLASS, instance).unwrap();
    }
    assert_eq!(host.offered_relids().len(), MAX_OFFERS);
    assert_eq!(
        host.offer_late(RDV_CLASS, [0xee; 16]),
        Err(LateOfferError::OfferTableFull)
    );
    assert_eq!(host.late_stats().late_offers_refused, 1);
    // The RDV offer kept its relid throughout.
    assert!(host.offered_relids().contains(&RDV_RELID));
}

/// The mixed-endian wire bytes of a GUID written as text, parsed here and not by the code under test.
fn guid_text(text: &str) -> [u8; 16] {
    let hex: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("not a GUID: {text}"),
        })
        .collect();
    assert_eq!(hex.len(), 32, "{text}");
    let byte = |i: usize| hex[2 * i] << 4 | hex[2 * i + 1];
    let mut out = [0u8; 16];
    // Groups 1 to 3 little-endian, the rest as written.
    for (i, o) in [3usize, 2, 1, 0, 5, 4, 7, 6].into_iter().enumerate() {
        out[i] = byte(o);
    }
    for (i, o) in out.iter_mut().enumerate().skip(8) {
        *o = byte(i);
    }
    out
}

#[test]
fn the_windows_instance_guids_are_the_host_default_instance_table() {
    // `docs/ic-host-side-ghidra-2026-12-20.md` section 2.1, table `0x180054360` of `vmiccore.dll` (feature index 1 to 4),
    // read from decompile, no Windows guest run; the same values as the guest's table (`ghidra-icsvc-findings.md`
    // section 2).
    assert_eq!(
        instances(&windows()),
        [
            guid_text("fd149e91-82e0-4a7d-afa6-2a4166cbd7c0"),
            guid_text("2dd1ce17-079e-403c-b352-a1921ee207ee"),
            guid_text("b6650ff7-33bc-4840-8048-e0676786f393"),
            guid_text("242ff919-07db-4180-9c2e-b86cb68c8c55"),
        ]
    );
    // The type GUIDs are the host's table `0x1800543f0`.
    let classes: Vec<[u8; 16]> = configured_services(&windows())
        .iter()
        .map(|(_, offer)| offer.class)
        .collect();
    assert_eq!(
        classes,
        [
            guid_text("57164f39-9115-4e78-ab55-382f3bd5422d"),
            guid_text("9527e630-d0ae-497b-adce-e80ab0175caf"),
            guid_text("0e0b6031-5213-4934-818b-38d90ced39db"),
            guid_text("a9a0f4e7-5a45-4d96-b827-8a841e8c03e6"),
        ]
    );
    // The Linux profile keeps its repeated-byte instances.
    assert_eq!(
        instances(&VmConfig::default()),
        [HEARTBEAT_INSTANCE, TIMESYNC_INSTANCE]
    );
}
