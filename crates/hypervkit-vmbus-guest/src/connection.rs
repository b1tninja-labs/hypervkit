//! The connection: the version walk, the offers, rescind, relid release and unload.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use hypervkit_vmbus_protocol::message::{
    GuestMessage, HostMessage, InitiateContact, Offer, SUPPORTED_VERSIONS, request_offers, unload,
};

/// The most offers the guest keeps. An offer for a new relid beyond this is ignored. The driver's choice.
pub const MAX_OFFERS: usize = 256;

/// What a host message meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The host took this version (`major << 16 | minor`); REQUEST_OFFERS is in the step's messages.
    VersionAccepted(u32),
    /// The host refused every version the guest offered; the connection is idle again.
    VersionsExhausted,
    /// An offer arrived (or replaced the one with this relid).
    Offered(u32),
    /// The host has sent the offers it had when asked.
    AllOffersDelivered,
    /// The host withdrew this relid; close what uses it, then [`Connection::release`] it.
    Rescinded(u32),
    /// The host forgot the connection.
    Unloaded,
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

/// The guest's end of one VMBus connection.
#[derive(Clone, Debug)]
pub struct Connection {
    contact: InitiateContact,
    newest: u32,
    state: State,
    offers: BTreeMap<u32, Offer>,
    rescinded: BTreeSet<u32>,
    all_offers_delivered: bool,
}

impl Connection {
    /// An idle connection. `contact` supplies every field of INITIATE_CONTACT but the version (the target processor and
    /// the pages are the caller's to choose); the walk starts at the newest version not above `contact.version`, or at
    /// the newest of all if that is 0.
    #[must_use]
    pub fn new(contact: InitiateContact) -> Self {
        let newest = if contact.version == 0 {
            u32::MAX
        } else {
            contact.version
        };
        Self {
            contact,
            newest,
            state: State::Idle,
            offers: BTreeMap::new(),
            rescinded: BTreeSet::new(),
            all_offers_delivered: false,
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
        self.contact.version = SUPPORTED_VERSIONS[index];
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
                    self.state = State::Connected(version);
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
                Step::of(Event::Unloaded)
            }
            _ => Step::default(),
        }
    }

    /// RELID_RELEASED for a relid the host rescinded, or for a live offer the guest refuses. `None` if the guest holds
    /// no such relid or is not connected.
    pub fn release(&mut self, relid: u32) -> Option<Vec<u8>> {
        if !matches!(self.state, State::Connected(_)) {
            return None;
        }
        let held = self.rescinded.remove(&relid) || self.offers.remove(&relid).is_some();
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
    fn a_ceiling_below_every_version_contacts_nobody() {
        let mut c = Connection::new(InitiateContact {
            version: 1,
            ..InitiateContact::default()
        });
        assert_eq!(c.connect(), None);
    }
}
