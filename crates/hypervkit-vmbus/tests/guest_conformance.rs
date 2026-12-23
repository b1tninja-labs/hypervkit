//! Conformance of [`Host`] and the Hyper-V socket codecs against a scripted guest that behaves like the decompiled
//! Windows guest `vmbus.sys` (`docs/ghidra-vmbus-guest-findings.md`, tests T1 to T13 of its section 9).
//!
//! Everything the scripted guest does is **from decompile (doc section N)**, not observed on a running Windows guest.
//! A test tagged `[unc]` encodes a finding that is medium confidence or lower, or a choice of this crate, and is to be
//! re-checked against a real guest run. The guest here is a model of what the binary was read to do; a green test
//! shows that the host agrees with that reading, not that a Windows guest agrees with either.
#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::missing_panics_doc,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use std::collections::{BTreeMap, BTreeSet};

use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::HvMessage;
use hypervkit_vmbus_protocol::message::{
    self, GuestMessage, HVSOCK_CONNECT_REQUEST_SIZE, HVSOCK_CONNECT_RESULT_SIZE, HostMessage,
    HvsockConnectRequest, HvsockConnectResult, HvsockError, InitiateContact,
    OFFER_FLAG_HVSOCK_PROVIDER, OFFER_FLAG_PIPE_MODE, OFFER_SIZE, Offer, Open, VersionResponse,
    gpadl_messages, kind,
};

const CLASS: [u8; 16] = [0x39; 16];

/// The guest's version table (doc section 2): nine dwords, `major << 16 | minor`, 6.0 first, no 5.1 or 5.0.
const TABLE: [u32; 9] = [
    6 << 16,
    5 << 16 | 3,
    5 << 16 | 2,
    4 << 16 | 1,
    4 << 16,
    3 << 16,
    2 << 16 | 4,
    1 << 16 | 1,
    13,
];
const V6_0: u32 = 6 << 16;
const V5_3: u32 = 5 << 16 | 3;
const V5_2: u32 = 5 << 16 | 2;
const V5_1: u32 = 5 << 16 | 1;
const V4_1: u32 = 4 << 16 | 1;

/// The mask the guest tests offer flags against from 5.2 up when feature bit 0x10 was not negotiated (doc section 3,
/// medium). Read here as a mask of **reserved** bits, a stray bit being one that is set in it: its complement is
/// exactly `0x2011` (enumerate `0x1`, pipe mode `0x10`, provider `0x2000`), which fits the doc's account of the flags
/// the guest routes on. `[unc]`: the doc says only "validates against a mask".
const RESERVED_FLAGS: u16 = 0xdfee;

/// How the scripted guest's version walk ended.
#[derive(Debug, PartialEq, Eq)]
enum Negotiation {
    /// A version was accepted with connection state 0.
    Connected(u32),
    /// Every table entry was refused: the guest sent UNLOAD (doc section 2).
    AllRefused,
    /// A reply that is not a plain refusal ended the walk with no further try (doc section 2).
    Failed { version: u32, state: u8 },
}

/// Where the guest routed an offer (doc section 3).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Route {
    /// Flag `0x2000` clear: a PnP child device.
    ChildDevice,
    /// Flag `0x2000` set: a provider channel for the Hyper-V socket provider.
    Provider,
}

#[derive(Debug)]
struct Chan {
    instance: [u8; 16],
    sub_channel: u16,
    route: Route,
}

/// A model of the decompiled guest `vmbus.sys` bus driver, host-message side and version walk.
#[derive(Default)]
struct WinGuest {
    version: Option<u32>,
    proposals: Vec<u32>,
    /// Every message the guest sent, in order.
    sent: Vec<Vec<u8>>,
    channels: BTreeMap<u32, Chan>,
    /// Offers refused for a duplicate instance GUID (doc section 3).
    rejected: Vec<u32>,
    /// Rescinds of a relid the guest does not know: logged and ignored (doc section 7).
    ignored_rescinds: Vec<u32>,
    all_delivered: bool,
    /// Relids accepted after ALL_OFFERS_DELIVERED (doc sections 3 and 7: no state gate).
    late_accepted: Vec<u32>,
    fast_fail: bool,
    /// Connect requests waiting for a result, by the pair of GUIDs sent (doc section 4).
    pending_connects: BTreeSet<([u8; 16], [u8; 16])>,
    /// Statuses of completed connects.
    connect_results: Vec<u32>,
}

fn release(relid: u32) -> Vec<u8> {
    GuestMessage::RelIdReleased { relid }.to_message()
}

impl WinGuest {
    fn new() -> Self {
        Self::default()
    }

    fn send(&mut self, m: Vec<u8>) -> Vec<u8> {
        self.sent.push(m.clone());
        m
    }

    /// The version walk of doc section 2: one INITIATE_CONTACT per attempt; `version_supported == 0` moves to the
    /// next lower entry; any other failure ends it; all refused sends UNLOAD. `ask` delivers a message to the host
    /// and returns its one reply.
    fn negotiate(&mut self, mut ask: impl FnMut(&[u8]) -> Vec<u8>) -> Negotiation {
        for v in TABLE {
            self.proposals.push(v);
            let contact = InitiateContact {
                version: v,
                target_vcpu: 0,
                // The interrupt page is sent only below 3.0, the feature flags only from 6.0 and then 0.
                interrupt_page: if v < 3 << 16 { 0x5000 } else { 0 },
                feature_flags: 0,
                monitor_page1: 0x6000,
                monitor_page2: 0x7000,
            };
            let reply = ask(&self.send(contact.to_message()));
            assert_eq!(message::message_kind(&reply), Some(kind::VERSION_RESPONSE));
            // A reply shorter than 0x14 bytes fast-fails the guest at 6.0 or more.
            assert!(reply.len() >= 0x14, "reply of {} bytes", reply.len());
            if reply[8] == 0 {
                continue;
            }
            // From 2.4 up the connection state byte must be 0; any other value ends negotiation.
            if v >= 2 << 16 | 4 && reply[9] != 0 {
                return Negotiation::Failed {
                    version: v,
                    state: reply[9],
                };
            }
            self.version = Some(v);
            return Negotiation::Connected(v);
        }
        let reply = ask(&self.send(message::unload()));
        assert_eq!(message::message_kind(&reply), Some(kind::UNLOAD_RESPONSE));
        Negotiation::AllRefused
    }

    /// The route the guest gives an offer, by flag `0x2000` alone (doc section 3).
    fn route(flags: u16) -> Route {
        if flags & OFFER_FLAG_HVSOCK_PROVIDER == 0 {
            Route::ChildDevice
        } else {
            Route::Provider
        }
    }

    /// Handles one message from the host; returns what the guest sends in answer (also recorded in `sent`).
    fn on_host(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
        let Some(parsed) = HostMessage::parse(payload) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        match parsed {
            HostMessage::Offer(o) => {
                if self.version.is_some_and(|v| v >= V5_2) && o.flags & RESERVED_FLAGS != 0 {
                    // A stray flag bit fast-fails the guest (doc section 3, medium).
                    self.fast_fail = true;
                    return out;
                }
                let duplicate = self
                    .channels
                    .values()
                    .any(|c| c.instance == o.instance && c.sub_channel == o.sub_channel_index);
                if duplicate {
                    // Rejected with 0xC000020E; RELID_RELEASED for the offered relid at once (doc section 3).
                    self.rejected.push(o.relid);
                    out.push(release(o.relid));
                } else {
                    self.channels.insert(
                        o.relid,
                        Chan {
                            instance: o.instance,
                            sub_channel: o.sub_channel_index,
                            route: Self::route(o.flags),
                        },
                    );
                    if self.all_delivered {
                        self.late_accepted.push(o.relid);
                    }
                }
            }
            HostMessage::AllOffersDelivered => self.all_delivered = true,
            HostMessage::Rescind { relid } => {
                if self.channels.remove(&relid).is_some() {
                    // Teardown, then RELID_RELEASED (doc section 7, medium: the send on a normal teardown was
                    // not traced; modelled as immediate).
                    out.push(release(relid));
                } else {
                    self.ignored_rescinds.push(relid);
                }
            }
            HostMessage::Other(kind::HVSOCK_CONNECT_RESULT) => {
                if let Ok(r) = HvsockConnectResult::parse(payload) {
                    if self.pending_connects.remove(&(r.guid_08, r.guid_18)) {
                        self.connect_results.push(r.status);
                    }
                }
            }
            _ => {}
        }
        for m in &out {
            self.sent.push(m.clone());
        }
        out
    }

    /// Feeds every host message to the guest and collects its answers.
    fn on_all(&mut self, msgs: &[HvMessage]) -> Vec<Vec<u8>> {
        msgs.iter().flat_map(|m| self.on_host(&m.payload)).collect()
    }
}

/// The one reply the host gives a message.
fn ask(h: &mut Host) -> impl FnMut(&[u8]) -> Vec<u8> + '_ {
    |m| {
        let out = h.handle(m);
        assert_eq!(out.len(), 1, "one reply expected");
        out[0].payload.clone()
    }
}

fn sent_kinds(g: &WinGuest) -> Vec<u32> {
    g.sent
        .iter()
        .map(|m| message::message_kind(m).unwrap())
        .collect()
}

/// A host and a guest that has negotiated at the default (no ceiling) and requested offers.
fn requested(offers: Vec<Offer>) -> (Host, WinGuest) {
    let mut h = Host::new(offers);
    let mut g = WinGuest::new();
    assert_eq!(g.negotiate(ask(&mut h)), Negotiation::Connected(V6_0));
    let out = h.handle(&g.send(message::request_offers()));
    g.on_all(&out);
    assert!(g.all_delivered);
    (h, g)
}

// T1 (doc section 9, from decompile sections 2 and 9)
#[test]
fn negotiation_refuses_6_0_then_accepts_5_3() {
    let mut h = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]).with_version_ceiling(5, 3);
    assert_eq!(h.version_ceiling(), Some((5, 3)));
    let mut g = WinGuest::new();
    let mut replies = Vec::new();
    let result = g.negotiate(|m| {
        let out = h.handle(m);
        replies.push(out[0].payload.clone());
        out[0].payload.clone()
    });
    assert_eq!(result, Negotiation::Connected(V5_3));
    assert_eq!(g.proposals, [V6_0, V5_3]);
    // 6.0 is a plain refusal: version_supported 0 and connection state 0, never an error state.
    assert_eq!(replies[0], VersionResponse::new(false).to_message());
    assert_eq!((replies[0][8], replies[0][9]), (0, 0));
    assert_eq!((replies[1][8], replies[1][9]), (1, 0));
    assert_eq!(h.version(), Some(V5_3));
    // The refused attempt recorded nothing: after a fresh 6.0 the recorded version is still 5.3.
    let out = h.handle(
        &InitiateContact {
            version: V6_0,
            ..InitiateContact::default()
        }
        .to_message(),
    );
    assert_eq!(out[0].payload, VersionResponse::new(false).to_message());
    assert_eq!(h.version(), Some(V5_3));
    // The guest's table order is the one the doc lists.
    assert_eq!(
        TABLE.map(|v| (v >> 16, v & 0xffff)),
        [
            (6, 0),
            (5, 3),
            (5, 2),
            (4, 1),
            (4, 0),
            (3, 0),
            (2, 4),
            (1, 1),
            (0, 13)
        ]
    );
}

#[test]
fn without_a_ceiling_the_host_still_accepts_6_0_first() {
    let mut h = Host::new(Vec::new());
    assert_eq!(h.version_ceiling(), None);
    let mut g = WinGuest::new();
    assert_eq!(g.negotiate(ask(&mut h)), Negotiation::Connected(V6_0));
    assert_eq!(g.proposals, [V6_0]);
    assert_eq!(h.version(), Some(V6_0));
}

#[test]
fn a_ceiling_refuses_every_version_above_it_and_accepts_the_ones_at_or_below() {
    for (major, minor) in [(6u16, 0u16), (5, 3), (5, 1), (4, 0), (1, 1)] {
        let ceiling = u32::from(major) << 16 | u32::from(minor);
        let mut h = Host::new(Vec::new()).with_version_ceiling(major, minor);
        for v in hypervkit_vmbus_protocol::message::SUPPORTED_VERSIONS {
            let out = h.handle(
                &InitiateContact {
                    version: v,
                    ..InitiateContact::default()
                }
                .to_message(),
            );
            let expect = VersionResponse::new(v <= ceiling).to_message();
            assert_eq!(
                out[0].payload, expect,
                "ceiling {major}.{minor} version {v:#x}"
            );
        }
    }
}

// T2 [unc] (doc section 2: the W3 hazard, from decompile)
#[test]
fn ceiling_without_5_3_and_5_2_drops_to_4_1() {
    // A scripted host whose list is {5.1, 5.0, 4.1}: the guest model never proposes 5.1 or 5.0. This checks the
    // guest model, not `Host` (whose list is fixed).
    let list = [V5_1, 5 << 16, V4_1];
    let mut g = WinGuest::new();
    let result = g.negotiate(|m| {
        let c = contact_version(m);
        VersionResponse::new(list.contains(&c)).to_message()
    });
    assert_eq!(result, Negotiation::Connected(V4_1));
    assert_eq!(g.proposals, [V6_0, V5_3, V5_2, V4_1]);

    // The real host: a ceiling of 5.1 leaves 5.1 and 5.0 as the top of its list, and the guest lands on 4.1.
    let mut h = Host::new(Vec::new()).with_version_ceiling(5, 1);
    let mut g = WinGuest::new();
    assert_eq!(g.negotiate(ask(&mut h)), Negotiation::Connected(V4_1));
    assert_eq!(g.proposals, [V6_0, V5_3, V5_2, V4_1]);
    assert_eq!(h.version(), Some(V4_1));
}

/// Reads the version out of an INITIATE_CONTACT.
fn contact_version(m: &[u8]) -> u32 {
    match GuestMessage::parse(m) {
        Some(GuestMessage::InitiateContact(c)) => c.version,
        other => panic!("not an initiate contact: {other:?}"),
    }
}

// T3 [unc]
#[test]
fn all_versions_refused_ends_in_unload() {
    let mut h = Host::new(Vec::new()).with_version_ceiling(0, 1);
    let mut g = WinGuest::new();
    assert_eq!(g.negotiate(ask(&mut h)), Negotiation::AllRefused);
    assert_eq!(g.proposals, TABLE);
    let kinds = sent_kinds(&g);
    assert_eq!(kinds.len(), 10);
    assert!(kinds[..9].iter().all(|k| *k == kind::INITIATE_CONTACT));
    assert_eq!(kinds[9], kind::UNLOAD, "UNLOAD last, no further contact");
    assert_eq!(h.version(), None);
}

// T4 [unc]
#[test]
fn connection_state_nonzero_is_not_retried() {
    // The guest model stops at a reply that accepts the version but carries connection state 1.
    let mut g = WinGuest::new();
    let result = g.negotiate(|_| {
        let mut r = VersionResponse::new(true).to_message();
        r[9] = 1;
        r
    });
    assert_eq!(
        result,
        Negotiation::Failed {
            version: V6_0,
            state: 1
        }
    );
    assert_eq!(g.proposals, [V6_0], "no further proposal");
    assert_eq!(g.version, None);

    // The host never relies on a retry: for every version it accepts, the reply carries state 0.
    let mut h = Host::new(Vec::new());
    for v in hypervkit_vmbus_protocol::message::SUPPORTED_VERSIONS {
        let out = h.handle(
            &InitiateContact {
                version: v,
                ..InitiateContact::default()
            }
            .to_message(),
        );
        assert_eq!(out[0].payload[8], 1);
        assert_eq!(out[0].payload[9], 0, "version {v:#x}");
    }
}

// T5 (flag bit high confidence, doc section 3)
#[test]
fn late_offer_flag_2000_is_not_a_child_device() {
    let user_data = [0xa5, 0x5a, 0x01];
    let offer = Offer::hvsock_pipe(CLASS, [7; 16], 5, &user_data).unwrap();
    assert_eq!(offer.flags, 0x2010);
    assert_eq!(
        offer.flags,
        OFFER_FLAG_HVSOCK_PROVIDER | OFFER_FLAG_PIPE_MODE
    );
    let m = offer.to_message();
    assert_eq!(m.len(), OFFER_SIZE);
    assert_eq!(m.len(), 0xc4);
    assert_eq!(u16::from_le_bytes([m[0x38], m[0x39]]), 0x2010);
    assert_eq!(&m[0x3c..0x3f], &user_data);
    assert!(m[0x3f..0x3c + 120].iter().all(|b| *b == 0));
    assert_eq!(u32::from_le_bytes(m[0xb8..0xbc].try_into().unwrap()), 5);
    // A 6.0-sized offer keeps the connection id at +0xc0.
    assert_eq!(
        u32::from_le_bytes(m[0xc0..0xc4].try_into().unwrap()),
        offer.connection_id
    );
    assert_eq!(
        HostMessage::parse(&m),
        Some(HostMessage::Offer(Box::new(offer.clone())))
    );
    // The flags touch no reserved bit, so the model does not fast-fail.
    assert_eq!(offer.flags & RESERVED_FLAGS, 0);
    assert_eq!(!RESERVED_FLAGS, 0x2011);

    // Routing is by 0x2000 alone: pipe mode (0x10) without it is an ordinary child device.
    assert_eq!(WinGuest::route(0x2010), Route::Provider);
    assert_eq!(WinGuest::route(0x2000), Route::Provider);
    assert_eq!(WinGuest::route(0x0010), Route::ChildDevice);
    assert_eq!(WinGuest::route(0), Route::ChildDevice);
    let (_, mut g) = requested(Vec::new());
    g.on_host(&m);
    assert_eq!(g.channels[&5].route, Route::Provider);
    assert!(!g.fast_fail);

    assert_eq!(
        Offer::hvsock_pipe(CLASS, [7; 16], 5, &[0; 121]).unwrap_err(),
        HvsockError::UserDataTooLong { got: 121 }
    );
}

// T6 [unc]
#[test]
#[ignore = "T6 needs a captured Linux or Windows hvsock offer; base A versus base B (doc section 3.1) is open"]
fn hvsock_offer_user_data_layout() {
    // Two table-driven cases, base A (user-data indexes 4, 5, 6..7, 10..25) and base B (8, 9, 10..11, 14..29), are
    // asserted here against a captured offer; the case that does not match is deleted when the capture exists.
    // Until then `Offer::hvsock_pipe` takes the bytes from its caller and claims no layout.
    panic!("no capture exists; see docs/ghidra-vmbus-guest-findings.md section 3.1");
}

fn guid(seed: u8) -> [u8; 16] {
    std::array::from_fn(|i| seed.wrapping_add(u8::try_from(i).unwrap()))
}

// T7 (doc section 4; the 0x30 tolerance below 5.2 is [unc])
#[test]
fn connect_request_roundtrip_0x38() {
    let req = HvsockConnectRequest {
        guid_08: guid(0x10),
        guid_18: guid(0x30),
        guid_28: guid(0x50),
    };
    let m = req.to_message(V5_3);
    assert_eq!(m.len(), 0x38);
    assert_eq!(m.len(), HVSOCK_CONNECT_REQUEST_SIZE);
    assert_eq!(message::message_kind(&m), Some(21));
    assert_eq!(&m[4..8], &[0; 4]);
    assert_eq!(&m[0x08..0x18], &req.guid_08);
    assert_eq!(&m[0x18..0x28], &req.guid_18);
    assert_eq!(&m[0x28..0x38], &req.guid_28);
    assert_eq!(HvsockConnectRequest::parse(&m, V5_3), Ok(req));
    assert_eq!(
        HvsockConnectRequest::parse(&m, V5_2),
        Ok(req),
        "5.2 is above 5.1"
    );

    // At 5.1 or below the third GUID is zero whatever the caller holds, and the message is still 0x38 bytes.
    for v in [V5_1, V4_1, 1 << 16 | 1] {
        let m = req.to_message(v);
        assert_eq!(m.len(), 0x38);
        assert_eq!(&m[0x28..0x38], &[0; 16], "version {v:#x}");
        let back = HvsockConnectRequest::parse(&m, v).unwrap();
        assert_eq!(back.guid_28, [0; 16]);
        assert_eq!((back.guid_08, back.guid_18), (req.guid_08, req.guid_18));
        // A non-zero third GUID on such a connection is refused.
        assert_eq!(
            HvsockConnectRequest::parse(&req.to_message(V5_3), v),
            Err(HvsockError::ThirdGuidNotZero)
        );
    }

    // Lengths: 0x37 is short above 5.1; one byte more is tolerated; 0x30 is tolerated at or below 5.1 [unc].
    let full = req.to_message(V5_3);
    assert_eq!(
        HvsockConnectRequest::parse(&full[..0x37], V5_3),
        Err(HvsockError::TooShort {
            need: 0x38,
            got: 0x37
        })
    );
    let mut long = full.clone();
    long.push(0);
    assert_eq!(HvsockConnectRequest::parse(&long, V5_3), Ok(req));
    let low = req.to_message(V5_1);
    assert_eq!(
        HvsockConnectRequest::parse(&low[..0x30], V5_1)
            .unwrap()
            .guid_28,
        [0; 16]
    );
    assert!(matches!(
        HvsockConnectRequest::parse(&low[..0x2f], V5_1),
        Err(HvsockError::TooShort {
            need: 0x30,
            got: 0x2f
        })
    ));
    assert_eq!(
        HvsockConnectRequest::parse(&message::request_offers(), V5_3),
        Err(HvsockError::WrongType { found: 3 })
    );
    assert!(HvsockConnectRequest::parse(&[], V5_3).is_err());

    // The host does not answer a type-21 message yet: it is an unhandled type.
    let mut h = Host::new(Vec::new());
    assert!(h.handle(&full).is_empty());
}

// T8 (doc section 4; pair order is medium)
#[test]
fn connect_result_roundtrip_0x2c() {
    let r = HvsockConnectResult {
        guid_08: guid(0x70),
        guid_18: guid(0x90),
        status: 0xdead_beef,
    };
    let m = r.to_message();
    assert_eq!(m.len(), 0x2c);
    assert_eq!(m.len(), HVSOCK_CONNECT_RESULT_SIZE);
    assert_eq!(message::message_kind(&m), Some(23));
    assert_eq!(&m[0x08..0x18], &r.guid_08);
    assert_eq!(&m[0x18..0x28], &r.guid_18);
    assert_eq!(&m[0x28..0x2c], &0xdead_beef_u32.to_le_bytes());
    assert_eq!(HvsockConnectResult::parse(&m), Ok(r));
    assert_eq!(
        HvsockConnectResult::parse(&m[..0x2b]),
        Err(HvsockError::TooShort {
            need: 0x2c,
            got: 0x2b
        })
    );
    let mut long = m.clone();
    long.extend_from_slice(&[0; 4]);
    assert_eq!(HvsockConnectResult::parse(&long), Ok(r));
    assert_eq!(
        HvsockConnectResult::parse(&r_as_request(&r)),
        Err(HvsockError::WrongType { found: 21 })
    );

    // The guest model completes a pending connect on the pair it sent, and ignores a result for any other pair.
    let (_, mut g) = requested(Vec::new());
    g.pending_connects.insert((r.guid_08, r.guid_18));
    let other = HvsockConnectResult {
        guid_08: guid(1),
        ..r
    };
    assert!(g.on_host(&other.to_message()).is_empty());
    assert!(g.connect_results.is_empty());
    assert!(!g.fast_fail);
    assert!(g.on_host(&m).is_empty());
    assert_eq!(g.connect_results, [0xdead_beef]);
    assert!(g.pending_connects.is_empty());
}

fn r_as_request(r: &HvsockConnectResult) -> Vec<u8> {
    let mut m = r.to_message();
    m[0..4].copy_from_slice(&kind::HVSOCK_CONNECT_REQUEST.to_le_bytes());
    m
}

// T9 [unc] (doc section 3, medium: failure path read, not run)
#[test]
fn duplicate_instance_guid_offer_is_released_at_once() {
    let same = [0x44; 16];
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    assert_eq!(g.channels.len(), 1);
    // A second live offer with the same instance GUID and sub-channel index.
    let relid = h.offer_late(CLASS, same).unwrap();
    assert_eq!(relid, 2);
    let answers = g.on_all(&h.take_pending());
    assert_eq!(g.rejected, [2]);
    assert_eq!(
        answers,
        [release(2)],
        "RELID_RELEASED for the offered relid, at once"
    );
    assert_eq!(g.channels.keys().copied().collect::<Vec<_>>(), [1]);
    for a in &answers {
        assert!(h.handle(a).is_empty());
    }
    // The release of a live offer the guest never opened is a refusal: the host drops the offer and frees the relid
    // (no rescind, which a guest with no channel for it would ignore).
    let stats = h.late_stats();
    assert_eq!(
        (
            stats.relids_released,
            stats.stray_releases,
            stats.offers_declined
        ),
        (0, 0, 1)
    );
    assert_eq!(h.offered_relids(), [1]);
    assert_eq!(h.rescinded_relids(), Vec::<u32>::new());
    assert_eq!(
        h.offer_late(CLASS, [0x45; 16]).unwrap(),
        2,
        "relid 2 is free again"
    );
}

// T9 companion [unc]: a host that withdraws the refused duplicate with a rescind pins its relid for ever, because the
// guest has no channel for it and so never answers the rescind. This is the behaviour the release handling above
// replaces; it is still what happens when the host rescinds before it has seen the release.
#[test]
fn rescind_of_a_refused_duplicate_pins_its_relid() {
    let same = [0x44; 16];
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    h.offer_late(CLASS, same).unwrap();
    for a in g.on_all(&h.take_pending()) {
        h.handle(&a);
    }
    // The release has been handled: there is nothing left to rescind and nothing pinned.
    assert!(h.rescind(2).is_err());
    assert_eq!(h.rescinded_relids(), Vec::<u32>::new());

    // A host that rescinds before the release reaches it (the guest's answer is still in flight) pins the relid: the
    // guest ignores the rescind and sends no second release.
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    h.offer_late(CLASS, same).unwrap();
    let release_in_flight = g.on_all(&h.take_pending());
    h.rescind(2).unwrap();
    let answers = g.on_all(&h.take_pending());
    assert!(answers.is_empty());
    assert_eq!(g.ignored_rescinds, [2]);
    assert_eq!(h.rescinded_relids(), [2]);
    // The one release then frees it as a rescinded relid (the host holds it in `rescinded`), so it is not stuck.
    for a in &release_in_flight {
        h.handle(a);
    }
    assert_eq!(h.rescinded_relids(), Vec::<u32>::new());
    assert_eq!(h.late_stats().relids_released, 1);
}

// The corrected T9 behaviour, end to end: the guest refuses a duplicate, the host frees the relid with no rescind, the
// relid is reused by the next offer, and the guest accepts it.
#[test]
fn a_refused_duplicate_frees_its_relid_for_the_next_offer_without_a_rescind() {
    let same = [0x44; 16];
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    assert_eq!(h.offer_late(CLASS, same).unwrap(), 2);
    for a in g.on_all(&h.take_pending()) {
        assert!(h.handle(&a).is_empty());
    }
    assert_eq!(g.rejected, [2]);
    assert_eq!(h.late_stats().rescinds, 0);
    assert_eq!(h.pending_len(), 0, "no rescind was queued");
    assert_eq!(h.offer_late(CLASS, [0x46; 16]).unwrap(), 2);
    g.on_all(&h.take_pending());
    assert_eq!(g.late_accepted, [2]);
    assert_eq!(g.channels.keys().copied().collect::<Vec<_>>(), [1, 2]);
}

// Hostile: the same refusal repeated, a refusal before the guest asked for offers, a release naming a relid with a
// GPADL, and a probe offer all stay bounded and counted.
#[test]
fn declined_offer_edge_cases_are_counted_and_bounded() {
    let same = [0x44; 16];
    // Released twice: the first declines, the second is a stray.
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    h.offer_late(CLASS, same).unwrap();
    let answers = g.on_all(&h.take_pending());
    h.handle(&answers[0]);
    h.handle(&answers[0]);
    let s = h.late_stats();
    assert_eq!((s.offers_declined, s.stray_releases), (1, 1));

    // Before REQUEST_OFFERS no offer has been sent, so a release is nobody's refusal.
    let mut fresh = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]);
    fresh.handle(&release(1));
    assert_eq!(fresh.offered_relids(), [1]);
    assert_eq!(fresh.late_stats().stray_releases, 1);
    assert_eq!(fresh.late_stats().offers_declined, 0);

    // A release for a relid the guest has a GPADL for is not a refusal.
    let (mut h, _g) = requested(vec![Offer::new(CLASS, [1; 16], 1)]);
    let pfns: Vec<u64> = (0x9000..0x9008).collect();
    for m in gpadl_messages(1, 0xe700, &pfns).unwrap() {
        h.handle(&m);
    }
    h.handle(&release(1));
    assert_eq!(h.offered_relids(), [1]);
    assert_eq!(h.late_stats().stray_releases, 1);

    // A refused probe offer drops its probe too, and the relid is reused.
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, same, 1)]);
    let id = h.offer_probe_late(CLASS, same, "dup").unwrap();
    assert_eq!(id.0, 2);
    for a in g.on_all(&h.take_pending()) {
        h.handle(&a);
    }
    assert_eq!(h.offered_relids(), [1]);
    assert_eq!(h.offer_probe_late(CLASS, [9; 16], "next").unwrap().0, 2);
}

// Hostile: a guest that refuses every offer past the table limit cannot grow the table, and each refusal frees a slot.
#[test]
fn a_full_offer_table_is_relieved_by_a_refusal_and_not_by_a_stray_release() {
    use hypervkit_vmbus::{LateOfferError, MAX_OFFERS};
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, [1; 16], 1)]);
    for i in 1..MAX_OFFERS {
        let mut instance = [0u8; 16];
        instance[..8].copy_from_slice(&u64::try_from(i).unwrap().to_le_bytes());
        instance[8] = 0xaa;
        h.offer_late(CLASS, instance).unwrap();
    }
    assert_eq!(h.offered_relids().len(), MAX_OFFERS);
    assert_eq!(
        h.offer_late(CLASS, [0xee; 16]),
        Err(LateOfferError::OfferTableFull)
    );
    // A release for a relid nobody offered frees nothing.
    h.handle(&release(9999));
    assert_eq!(
        h.offer_late(CLASS, [0xee; 16]),
        Err(LateOfferError::OfferTableFull)
    );
    // The guest has accepted every offer but the refused duplicate: offer one with relid 1's instance.
    g.on_all(&h.take_pending());
    assert_eq!(g.channels.len(), MAX_OFFERS);
    h.rescind(u32::try_from(MAX_OFFERS).unwrap()).unwrap();
    g.on_all(&h.take_pending());
    // (the guest released it on the rescind; deliver that) then offer the duplicate of relid 1 and have it refused.
    h.handle(&release(u32::try_from(MAX_OFFERS).unwrap()));
    let dup = h.offer_late(CLASS, [1; 16]).unwrap();
    assert_eq!(dup, u32::try_from(MAX_OFFERS).unwrap());
    for a in g.on_all(&h.take_pending()) {
        h.handle(&a);
    }
    assert_eq!(g.rejected, [dup]);
    assert_eq!(h.offered_relids().len(), MAX_OFFERS - 1);
    assert_eq!(h.late_stats().offers_declined, 1);
    assert!(h.offer_late(CLASS, [0xee; 16]).is_ok());
}

// T10 (doc section 7, high)
#[test]
fn rescind_unknown_relid_is_silent() {
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, [1; 16], 1)]);
    // Guest side: a rescind for a relid it never saw gets no reply and no fast-fail.
    assert!(g.on_host(&message::rescind(99)).is_empty());
    assert_eq!(g.ignored_rescinds, [99]);
    assert!(!g.fast_fail);
    assert_eq!(
        sent_kinds(&g),
        [kind::INITIATE_CONTACT, kind::REQUEST_OFFERS],
        "nothing was sent in answer"
    );
    // Host side: a rescind of an unknown relid is refused, counted, and queues nothing.
    assert!(h.rescind(99).is_err());
    assert_eq!(h.late_stats().rescinds_refused, 1);
    assert_eq!((h.pending_len(), h.rescinded_relids()), (0, vec![]));

    // A host whose guest has not requested offers: the rescind sends nothing and pins nothing.
    let mut fresh = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]);
    fresh.rescind(1).unwrap();
    assert_eq!((fresh.pending_len(), fresh.rescinded_relids()), (0, vec![]));
    // A release for a relid nobody offered is a counted stray, not an error.
    assert!(fresh.handle(&release(99)).is_empty());
    assert_eq!(fresh.late_stats().stray_releases, 1);
}

// T11 (doc section 7: host behaviour extended with the guest model)
#[test]
fn relid_not_reused_until_released_with_late_offers() {
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, [1; 16], 1)]);
    h.rescind(1).unwrap();
    let two = h.offer_late(CLASS, [2; 16]).unwrap();
    assert_eq!(two, 2, "relid 1 awaits RELID_RELEASED");
    let answers = g.on_all(&h.take_pending());
    assert_eq!(answers, [release(1)]);
    assert_eq!(g.late_accepted, [2]);
    // The guest's release is in flight: a further late offer must not take relid 1.
    let three = h.offer_late(CLASS, [3; 16]).unwrap();
    assert_eq!(three, 3);
    g.on_all(&h.take_pending());
    assert_eq!(h.rescinded_relids(), [1]);
    // Delivered: the relid is free and the next late offer takes it.
    for a in &answers {
        assert!(h.handle(a).is_empty());
    }
    assert_eq!(h.late_stats().relids_released, 1);
    assert!(h.rescinded_relids().is_empty());
    assert_eq!(h.offer_late(CLASS, [4; 16]).unwrap(), 1);
    g.on_all(&h.take_pending());
    assert_eq!(g.channels.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
}

// T12 [unc] (doc section 3 and 7: no state gate; for a real-guest run)
#[test]
fn offer_after_all_offers_delivered_is_accepted() {
    let (mut h, mut g) = requested(vec![Offer::new(CLASS, [1; 16], 1)]);
    assert!(g.all_delivered);
    let relid = h.offer_late(CLASS, [2; 16]).unwrap();
    g.on_all(&h.take_pending());
    assert_eq!(g.late_accepted, [relid]);
    assert_eq!(g.channels[&relid].route, Route::ChildDevice);
    // A Hyper-V socket offer after ALL_OFFERS_DELIVERED goes the same way and is routed to the provider.
    let hv = Offer::hvsock_pipe(CLASS, [9; 16], 7, &[1, 2, 3]).unwrap();
    g.on_host(&hv.to_message());
    assert_eq!(g.late_accepted, [relid, 7]);
    assert_eq!(g.channels[&7].route, Route::Provider);
    assert!(!g.fast_fail);
}

// T13 (doc section 5: OPEN layout 0x9c)
#[test]
fn open_message_layout_0x9c() {
    // The message the guest builds, written by offset from the decompile and not through `Open::to_message`.
    let pipe_mode = [0x01, 0x00, 0x00, 0x00]; // the caller's choice; not a value from a source
    let mut raw = vec![0u8; 0x9c];
    raw[0..4].copy_from_slice(&5u32.to_le_bytes());
    raw[0x08..0x0c].copy_from_slice(&1u32.to_le_bytes()); // relid
    raw[0x0c..0x10].copy_from_slice(&0x22u32.to_le_bytes()); // open id
    raw[0x10..0x14].copy_from_slice(&0xe700u32.to_le_bytes()); // ring GPADL
    raw[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // target VP: 0 above 2.3
    raw[0x18..0x1c].copy_from_slice(&4u32.to_le_bytes()); // downstream ring page offset
    raw[0x1c..0x20].copy_from_slice(&pipe_mode); // first user-data dword: the pipe mode of a pipe channel
    raw[0x20..0x94].fill(0x5c);
    let Some(GuestMessage::Open(open)) = GuestMessage::parse(&raw) else {
        panic!("not an OPEN");
    };
    assert_eq!(
        (
            open.relid,
            open.open_id,
            open.ring_gpadl,
            open.target_vcpu,
            open.downstream_offset
        ),
        (1, 0x22, 0xe700, 0, 4)
    );
    assert_eq!(open.user_data.len(), 120);
    assert_eq!(&open.user_data[..4], &pipe_mode);
    assert_eq!(open.user_data[4], 0x5c);
    assert_eq!(open.user_data[119], 0x5c);
    assert_eq!(
        open.to_message(),
        raw,
        "the codec writes what the guest writes"
    );
    assert_eq!(raw.len(), message::OPEN_SIZE);

    // The host answers it once the ring GPADL exists.
    let mut h = Host::new(vec![Offer::new(CLASS, [1; 16], 1)]);
    let pfns: Vec<u64> = (0x9000..0x9008).collect();
    for m in gpadl_messages(1, 0xe700, &pfns).unwrap() {
        h.handle(&m);
    }
    let out = h.handle(&raw);
    assert_eq!(out[0].payload, message::open_result(1, 0x22, 0));
    let stored = &h.channels()[0].open;
    assert_eq!(
        *stored,
        Open {
            relid: 1,
            open_id: 0x22,
            ring_gpadl: 0xe700,
            target_vcpu: 0,
            downstream_offset: 4,
            user_data: open.user_data.clone()
        }
    );
}
