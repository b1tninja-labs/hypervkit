//! The connection: the version walk, the offers, rescind, relid release, unload, GPADLs, open and close.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use hypervkit_vmbus_protocol::message::{
    GuestMessage, HostMessage, InitiateContact, Offer, Open, SUPPORTED_VERSIONS, close,
    gpadl_messages, gpadl_teardown, request_offers, unload,
};

const VERSION_2_4: u32 = 2 << 16 | 4;
const VERSION_3_0: u32 = 3 << 16;
const VERSION_6_0: u32 = 6 << 16;

/// The most offers the guest keeps. An offer for a new relid beyond this is ignored. The driver's choice.
pub const MAX_OFFERS: usize = 256;

/// What a host message meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The host took this version (`major << 16 | minor`); REQUEST_OFFERS is in the step's messages.
    VersionAccepted(u32),
    /// The host refused every version the guest offered; the connection is idle again.
    VersionsExhausted,
    /// The host took a version from 2.4 up but reported this non-zero connection state. No other version is tried and
    /// the connection is idle again, as the Windows guest ends its negotiation.
    ConnectionRefused(u8),
    /// An offer arrived (or replaced the one with this relid).
    Offered(u32),
    /// The host has sent the offers it had when asked.
    AllOffersDelivered,
    /// The host withdrew this relid; close what uses it, tear its GPADLs down, then [`Connection::release`] it.
    Rescinded(u32),
    /// The host forgot the connection.
    Unloaded,
    /// The host made this GPADL.
    GpadlCreated(u32),
    /// The host refused this GPADL; its pages are the guest's again.
    GpadlFailed(u32),
    /// The host tore this GPADL down; its pages are the guest's again.
    GpadlTornDown(u32),
    /// The channel of this relid is open.
    Opened(u32),
    /// The host refused to open the channel of this relid.
    OpenFailed(u32),
}

/// The result of one host message: what to post to the host, in order, and what happened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Channel messages to post.
    pub send: Vec<Vec<u8>>,
    /// What the host message meant, or `None` if it changed nothing.
    pub event: Option<Event>,
}

impl Step {
    fn of(event: Event) -> Self {
        Self {
            send: Vec::new(),
            event: Some(event),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    /// An INITIATE_CONTACT for this entry of [`SUPPORTED_VERSIONS`] is unanswered.
    Contacting(usize),
    Connected(u32),
    Unloading,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gpadl {
    relid: u32,
    phase: GpadlPhase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GpadlPhase {
    Creating,
    Created,
    TearingDown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Channel {
    gpadl: u32,
    open_id: u32,
    open: bool,
}

/// The guest's end of one VMBus connection.
#[derive(Clone, Debug)]
pub struct Connection {
    contact: InitiateContact,
    /// The caller's feature flags and interrupt page; each version's INITIATE_CONTACT takes the one it has a field for.
    feature_flags: u32,
    interrupt_page: u32,
    newest: u32,
    state: State,
    /// From the accepted VERSION_RESPONSE; read through [`Connection::message_connection_id`].
    message_connection_id: u32,
    offers: BTreeMap<u32, Offer>,
    rescinded: BTreeSet<u32>,
    all_offers_delivered: bool,
    gpadls: BTreeMap<u32, Gpadl>,
    channels: BTreeMap<u32, Channel>,
    /// The last GPADL handle and open id given out; neither is reused within a connection.
    last_gpadl: u32,
    last_open: u32,
}

impl Connection {
    /// An idle connection. `contact` supplies every field of INITIATE_CONTACT but the version (the target processor and
    /// the pages are the caller's to choose); the walk starts at the newest version not above `contact.version`, or at
    /// the newest of all if that is 0. The feature flags are sent from version 6.0 and the interrupt page below 3.0,
    /// each zero otherwise, as the Windows guest does.
    #[must_use]
    pub fn new(contact: InitiateContact) -> Self {
        let newest = if contact.version == 0 {
            u32::MAX
        } else {
            contact.version
        };
        Self {
            feature_flags: contact.feature_flags,
            interrupt_page: contact.interrupt_page,
            contact,
            newest,
            state: State::Idle,
            message_connection_id: 0,
            offers: BTreeMap::new(),
            rescinded: BTreeSet::new(),
            all_offers_delivered: false,
            gpadls: BTreeMap::new(),
            channels: BTreeMap::new(),
            last_gpadl: 0,
            last_open: 0,
        }
    }

    /// The version the host accepted.
    #[must_use]
    pub fn version(&self) -> Option<u32> {
        match self.state {
            State::Connected(v) => Some(v),
            _ => None,
        }
    }

    /// The message connection id of the accepted VERSION_RESPONSE, from then until the unload is answered: the
    /// REQUEST_OFFERS of that step and every later message are posted to it (`HvPostMessage`). The observed Windows
    /// guest posts to id 1; whether it takes this field from version 6.0 is **unconfirmed**
    /// (`docs/ghidra-vmbus-guest-findings.md` section 2), so the caller chooses.
    #[must_use]
    pub fn message_connection_id(&self) -> Option<u32> {
        match self.state {
            State::Connected(_) | State::Unloading => Some(self.message_connection_id),
            State::Idle | State::Contacting(_) => None,
        }
    }

    /// The live offers, by relid.
    pub fn offers(&self) -> impl Iterator<Item = &Offer> {
        self.offers.values()
    }

    /// The live offer with this relid.
    #[must_use]
    pub fn offer(&self, relid: u32) -> Option<&Offer> {
        self.offers.get(&relid)
    }

    /// Whether the host has said it sent all its offers.
    #[must_use]
    pub fn all_offers_delivered(&self) -> bool {
        self.all_offers_delivered
    }

    /// The first INITIATE_CONTACT. `None` unless the connection is idle and some version is not above the ceiling.
    pub fn connect(&mut self) -> Option<Vec<u8>> {
        if self.state != State::Idle {
            return None;
        }
        self.contact_from(0)
    }

    fn contact_from(&mut self, from: usize) -> Option<Vec<u8>> {
        // The list is newest first.
        let index =
            (from..SUPPORTED_VERSIONS.len()).find(|&i| SUPPORTED_VERSIONS[i] <= self.newest)?;
        self.state = State::Contacting(index);
        let version = SUPPORTED_VERSIONS[index];
        self.contact.version = version;
        self.contact.feature_flags = if version >= VERSION_6_0 {
            self.feature_flags
        } else {
            0
        };
        self.contact.interrupt_page = if version < VERSION_3_0 {
            self.interrupt_page
        } else {
            0
        };
        Some(self.contact.to_message())
    }

    /// Takes one channel message from the host. A message that does not fit the state changes nothing.
    pub fn handle(&mut self, message: &[u8]) -> Step {
        let Some(parsed) = HostMessage::parse(message) else {
            return Step::default();
        };
        let connected = matches!(self.state, State::Connected(_));
        match parsed {
            HostMessage::VersionResponse(r) => {
                let State::Contacting(index) = self.state else {
                    return Step::default();
                };
                if r.accepted {
                    let version = SUPPORTED_VERSIONS[index];
                    if version >= VERSION_2_4 && r.connection_state != 0 {
                        self.state = State::Idle;
                        return Step::of(Event::ConnectionRefused(r.connection_state));
                    }
                    self.state = State::Connected(version);
                    self.message_connection_id = r.message_connection_id;
                    return Step {
                        send: alloc::vec![request_offers()],
                        event: Some(Event::VersionAccepted(version)),
                    };
                }
                if let Some(next) = self.contact_from(index + 1) {
                    Step {
                        send: alloc::vec![next],
                        event: None,
                    }
                } else {
                    self.state = State::Idle;
                    Step::of(Event::VersionsExhausted)
                }
            }
            HostMessage::Offer(offer) if connected => {
                let relid = offer.relid;
                if self.offers.len() >= MAX_OFFERS && !self.offers.contains_key(&relid) {
                    return Step::default();
                }
                self.rescinded.remove(&relid);
                self.offers.insert(relid, *offer);
                Step::of(Event::Offered(relid))
            }
            HostMessage::AllOffersDelivered if connected => {
                self.all_offers_delivered = true;
                Step::of(Event::AllOffersDelivered)
            }
            HostMessage::Rescind { relid } if connected => {
                if self.offers.remove(&relid).is_none() {
                    return Step::default();
                }
                self.rescinded.insert(relid);
                Step::of(Event::Rescinded(relid))
            }
            HostMessage::UnloadResponse if self.state == State::Unloading => {
                self.state = State::Idle;
                self.offers.clear();
                self.rescinded.clear();
                self.all_offers_delivered = false;
                self.gpadls.clear();
                self.channels.clear();
                Step::of(Event::Unloaded)
            }
            HostMessage::GpadlCreated(c) if connected => match self.gpadls.get_mut(&c.gpadl) {
                Some(g) if g.phase == GpadlPhase::Creating && g.relid == c.relid => {
                    if c.status == 0 {
                        g.phase = GpadlPhase::Created;
                        Step::of(Event::GpadlCreated(c.gpadl))
                    } else {
                        self.gpadls.remove(&c.gpadl);
                        Step::of(Event::GpadlFailed(c.gpadl))
                    }
                }
                _ => Step::default(),
            },
            HostMessage::GpadlTorndown { gpadl } if connected => match self.gpadls.get(&gpadl) {
                Some(g) if g.phase == GpadlPhase::TearingDown => {
                    self.gpadls.remove(&gpadl);
                    Step::of(Event::GpadlTornDown(gpadl))
                }
                _ => Step::default(),
            },
            HostMessage::OpenResult(r) if connected => match self.channels.get_mut(&r.relid) {
                Some(c) if !c.open && c.open_id == r.open_id => {
                    if r.status == 0 {
                        c.open = true;
                        Step::of(Event::Opened(r.relid))
                    } else {
                        self.channels.remove(&r.relid);
                        Step::of(Event::OpenFailed(r.relid))
                    }
                }
                _ => Step::default(),
            },
            _ => Step::default(),
        }
    }

    /// Whether the channel of `relid` is open.
    #[must_use]
    pub fn is_open(&self, relid: u32) -> bool {
        self.channels.get(&relid).is_some_and(|c| c.open)
    }

    /// The handle of a new GPADL of `pfns` for an offered relid, and the header and body messages that make it.
    /// `None` without a live offer, or for more pages than one range can describe. The GPADL may be used after
    /// [`Event::GpadlCreated`].
    pub fn create_gpadl(&mut self, relid: u32, pfns: &[u64]) -> Option<(u32, Vec<Vec<u8>>)> {
        if !matches!(self.state, State::Connected(_)) || !self.offers.contains_key(&relid) {
            return None;
        }
        let handle = self.last_gpadl.checked_add(1)?;
        let messages = gpadl_messages(relid, handle, pfns)?;
        self.last_gpadl = handle;
        self.gpadls.insert(
            handle,
            Gpadl {
                relid,
                phase: GpadlPhase::Creating,
            },
        );
        Some((handle, messages))
    }

    /// OPEN for an offered relid over a GPADL made for it. `None` unless the offer is live, the GPADL is created
    /// and belongs to the relid, and the channel is not open or opening.
    pub fn open(
        &mut self,
        relid: u32,
        ring_gpadl: u32,
        downstream_offset: u32,
        user_data: &[u8],
    ) -> Option<Vec<u8>> {
        let usable = self
            .gpadls
            .get(&ring_gpadl)
            .is_some_and(|g| g.relid == relid && g.phase == GpadlPhase::Created);
        if !usable || !self.offers.contains_key(&relid) || self.channels.contains_key(&relid) {
            return None;
        }
        let open_id = self.last_open.checked_add(1)?;
        self.last_open = open_id;
        self.channels.insert(
            relid,
            Channel {
                gpadl: ring_gpadl,
                open_id,
                open: false,
            },
        );
        Some(
            Open {
                relid,
                open_id,
                ring_gpadl,
                target_vcpu: self.contact.target_vcpu,
                downstream_offset,
                user_data: user_data.to_vec(),
            }
            .to_message(),
        )
    }

    /// CLOSE, which has no answer. `None` if the channel is neither open nor opening.
    pub fn close(&mut self, relid: u32) -> Option<Vec<u8>> {
        self.channels.remove(&relid)?;
        Some(close(relid))
    }

    /// GPADL_TEARDOWN. `None` unless the GPADL is created, or its relid is rescinded and it is still being created (a
    /// host that dropped it sends no GPADL_CREATED), and no channel is open over it. The pages stay the host's until
    /// [`Event::GpadlTornDown`], or until a rescinded relid is released ([`Connection::release`]). Our host answers a
    /// teardown of a handle it dropped; whether a Windows host does is **unconfirmed**.
    pub fn teardown(&mut self, handle: u32) -> Option<Vec<u8>> {
        if self.channels.values().any(|c| c.gpadl == handle) {
            return None;
        }
        let g = self.gpadls.get_mut(&handle)?;
        let abandoned = g.phase == GpadlPhase::Creating && self.rescinded.contains(&g.relid);
        if g.phase != GpadlPhase::Created && !abandoned {
            return None;
        }
        g.phase = GpadlPhase::TearingDown;
        Some(gpadl_teardown(g.relid, handle))
    }

    /// RELID_RELEASED for a relid the host rescinded, or for a live offer the guest refuses. `None` if the guest holds
    /// no such relid, is not connected, or still has a channel or a GPADL for it.
    ///
    /// A rescinded relid does not wait for [`Event::GpadlTornDown`]: a GPADL whose teardown [`Connection::teardown`]
    /// has given (post it first) is forgotten here, its pages are the guest's again, and a GPADL_TORNDOWN that comes
    /// later changes nothing. A Linux guest does not wait for that answer on a rescinded channel either
    /// (`docs/sources.md` S13).
    pub fn release(&mut self, relid: u32) -> Option<Vec<u8>> {
        let rescinded = self.rescinded.contains(&relid);
        let in_use = self.channels.contains_key(&relid)
            || self
                .gpadls
                .values()
                .any(|g| g.relid == relid && !(rescinded && g.phase == GpadlPhase::TearingDown));
        if !matches!(self.state, State::Connected(_)) || in_use {
            return None;
        }
        let held = self.rescinded.remove(&relid) || self.offers.remove(&relid).is_some();
        // Only a rescinded relid's torn-down GPADLs can be left here.
        self.gpadls.retain(|_, g| g.relid != relid);
        held.then(|| GuestMessage::RelIdReleased { relid }.to_message())
    }

    /// UNLOAD. `None` if the connection is idle or already unloading.
    pub fn unload(&mut self) -> Option<Vec<u8>> {
        if matches!(self.state, State::Idle | State::Unloading) {
            return None;
        }
        self.state = State::Unloading;
        Some(unload())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_vmbus_protocol::message::{self, VersionResponse};

    #[test]
    fn a_message_out_of_state_changes_nothing() {
        let mut c = Connection::new(InitiateContact::default());
        let offer = Offer::new([1; 16], [2; 16], 1).to_message();
        for early in [
            offer.clone(),
            message::all_offers_delivered(),
            message::rescind(1),
            message::unload_response(),
            VersionResponse::new(true).to_message(),
            Vec::new(),
        ] {
            assert_eq!(c.handle(&early), Step::default());
        }
        assert_eq!((c.version(), c.offers().count()), (None, 0));
        assert_eq!((c.release(1), c.unload()), (None, None));
        assert!(c.connect().is_some());
        assert!(c.connect().is_none(), "already contacting");
        assert_eq!(
            c.handle(&offer),
            Step::default(),
            "no offers before a version"
        );
    }

    #[test]
    fn the_message_connection_id_of_the_response_is_the_callers() {
        let mut c = Connection::new(InitiateContact::default());
        assert!(c.connect().is_some());
        assert_eq!(c.message_connection_id(), None);
        let mut response = VersionResponse::new(true);
        response.message_connection_id = 0x1234;
        c.handle(&response.to_message());
        assert_eq!(c.message_connection_id(), Some(0x1234));
        assert!(c.unload().is_some());
        assert_eq!(c.message_connection_id(), Some(0x1234), "UNLOAD goes there");
        c.handle(&message::unload_response());
        assert_eq!(c.message_connection_id(), None);
    }

    #[test]
    fn a_connection_state_from_2_4_up_ends_the_negotiation() {
        for (ceiling, refused) in [(0, true), (2 << 16 | 4, true), (1 << 16 | 1, false)] {
            let mut c = Connection::new(InitiateContact {
                version: ceiling,
                ..InitiateContact::default()
            });
            assert!(c.connect().is_some());
            let mut response = VersionResponse::new(true);
            response.connection_state = 1;
            let step = c.handle(&response.to_message());
            if refused {
                assert_eq!(step, Step::of(Event::ConnectionRefused(1)));
                assert_eq!(c.version(), None);
                assert!(c.connect().is_some(), "idle again");
            } else {
                assert_eq!(step.event, Some(Event::VersionAccepted(ceiling)));
            }
        }
    }

    #[test]
    fn each_version_sends_only_the_fields_it_has() {
        let mut c = Connection::new(InitiateContact {
            interrupt_page: 5,
            feature_flags: 0x10,
            ..InitiateContact::default()
        });
        let mut next = c.connect();
        let mut seen = 0;
        while let Some(message) = next {
            // Version at +8, interrupt page at +0x10, feature flags at +0x14.
            let word = |at| u32::from_le_bytes(message[at..at + 4].try_into().unwrap());
            let version = word(8);
            assert_eq!(
                (word(0x10), word(0x14)),
                (
                    if version < 3 << 16 { 5 } else { 0 },
                    if version >= 6 << 16 { 0x10 } else { 0 }
                ),
                "{version:#x}"
            );
            seen += 1;
            next = c
                .handle(&VersionResponse::new(false).to_message())
                .send
                .pop();
        }
        assert_eq!(seen, SUPPORTED_VERSIONS.len());
    }

    #[test]
    fn a_ceiling_below_every_version_contacts_nobody() {
        let mut c = Connection::new(InitiateContact {
            version: 1,
            ..InitiateContact::default()
        });
        assert_eq!(c.connect(), None);
    }
}
