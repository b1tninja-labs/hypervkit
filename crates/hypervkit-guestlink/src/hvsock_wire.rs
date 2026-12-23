//! The adapter between the Hyper-V socket link and the `VMBus` connect messages: a [`crate::HvSockLink`]'s
//! [`PeerEvent::ConnectRequest`] becomes a type-21 message, a type-23 message becomes
//! [`HvSockPeer::accept`] or [`HvSockPeer::refuse`], that is [`Event::ConnectRequest`] and
//! [`Event::ConnectResult`] of the connection's [`crate::hvsock::HvConn`].
//!
//! The layouts are `hypervkit_vmbus_protocol::message::HvsockConnectRequest` and `HvsockConnectResult`
//! (`docs/ghidra-vmbus-guest-findings.md` section 4). Pure and in process: no channel is opened, no ring is
//! touched, nothing here starts a partition. The caller moves the bytes ([`HvSockWire::next_outbound`] gives the
//! message to send, [`HvSockWire::on_message`] takes the one received).
//!
//! What is **unconfirmed** `[unc]`, and decided here only so the two halves fit:
//!
//! * The binary does not say which GUID is the endpoint and which the service. The adapter puts the endpoint
//!   (the VM id) at +0x08 and the service id at +0x18, the order of the Linux guest's request; both are plain
//!   fields of [`WireIds`], so a change is one place.
//! * The third GUID (+0x28) is on the wire only above version 5.1 ([`HVSOCK_THIRD_GUID_AFTER`]); its meaning is
//!   open, so the adapter sends the id the caller configured ([`HvSockWire::with_third`], zero by default) and
//!   reports what it received without interpreting it. At 5.1 or below it is written as zero and a non-zero one
//!   in a received request is an error.
//! * A connect result carries no connection number, only the GUID pair of the request. The adapter therefore
//!   matches a result to the **oldest** pending connection with that pair; two connections to one service from
//!   one endpoint are answered in order. A result for a pair nobody waits on is counted and ignored.
//! * Status 0 is success; any other status refuses ([`STATUS_REFUSED`] is what [`encode_connect_result`] callers
//!   use for a refusal by default, the real values are not decoded).
//! * The roles in a host-initiated connection (who sends type 21) are not shown by the binaries; the link plays
//!   the side that has a connect request to send, and the peer the side that answers with type 23.
//!
//! Everything is bounded: a message longer than [`MAX_WIRE_MESSAGE`] (one `SynIC` payload) is refused before it is
//! looked at, and the table of pending connections never holds more than [`MAX_HVSOCK_CONNECTIONS`] entries.

use std::collections::BTreeMap;
use std::fmt;

use hypervkit_vmbus_protocol::message::{
    HVSOCK_THIRD_GUID_AFTER, HvsockConnectRequest, HvsockConnectResult, HvsockError,
};
use hypervkit_vmbus_protocol::synic::MAX_PAYLOAD;

use crate::hvsock::{Cause, Event, ServiceId, State};
use crate::hvsock_link::{ConnId, HvSockError, HvSockPeer, MAX_HVSOCK_CONNECTIONS, PeerEvent};

/// Longest message the adapter looks at: one `SynIC` message payload. Anything longer is refused unread.
pub const MAX_WIRE_MESSAGE: usize = MAX_PAYLOAD;
/// Status of a refusing connect result when the caller has no better one (`[unc]`: only 0 is meaningful).
pub const STATUS_REFUSED: u32 = 1;

/// The three GUIDs of a connect request, named by what the adapter makes of them (`[unc]`, module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireIds {
    /// GUID at +0x08: the endpoint (VM) id.
    pub endpoint: ServiceId,
    /// GUID at +0x18: the service id.
    pub service: ServiceId,
    /// GUID at +0x28: on the wire only above version 5.1.
    pub third: ServiceId,
}

/// A message that did not translate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Longer than [`MAX_WIRE_MESSAGE`]; not looked at.
    Oversize {
        /// Bytes given.
        len: usize,
    },
    /// The `VMBus` codec refused it (wrong type, too short, a third GUID that must be zero).
    Codec(HvsockError),
    /// A connect result for a GUID pair no connection waits on. Nothing changed.
    Unmatched,
    /// The link refused the result (the connection timed out, was released or is not waiting). The pending entry
    /// is gone.
    Peer(HvSockError),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len } => {
                write!(
                    f,
                    "{len} bytes exceed the {MAX_WIRE_MESSAGE}-byte message cap"
                )
            }
            Self::Codec(e) => e.fmt(f),
            Self::Unmatched => f.write_str("no connection waits for this GUID pair"),
            Self::Peer(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for WireError {}

impl From<HvsockError> for WireError {
    fn from(e: HvsockError) -> Self {
        Self::Codec(e)
    }
}

fn check_len(m: &[u8]) -> Result<(), WireError> {
    if m.len() > MAX_WIRE_MESSAGE {
        Err(WireError::Oversize { len: m.len() })
    } else {
        Ok(())
    }
}

/// The type-21 message for a connection negotiated at `version` (`major << 16 | minor`). At 5.1 or below the third
/// GUID is zero whatever `ids.third` holds.
#[must_use]
pub fn encode_connect_request(ids: &WireIds, version: u32) -> Vec<u8> {
    HvsockConnectRequest {
        guid_08: ids.endpoint.to_wire(),
        guid_18: ids.service.to_wire(),
        guid_28: ids.third.to_wire(),
    }
    .to_message(version)
}

/// Decode a type-21 message received on a connection negotiated at `version`. Returns the ids and
/// [`Event::ConnectRequest`], the event the message stands for.
///
/// # Errors
/// [`WireError`] for an oversize message or one the codec refuses (including a non-zero third GUID at 5.1 or below).
pub fn decode_connect_request(
    m: &[u8],
    version: u32,
) -> Result<(WireIds, Event<'static>), WireError> {
    check_len(m)?;
    let r = HvsockConnectRequest::parse(m, version)?;
    let ids = WireIds {
        endpoint: ServiceId::from_wire(r.guid_08),
        service: ServiceId::from_wire(r.guid_18),
        third: ServiceId::from_wire(r.guid_28),
    };
    Ok((ids, Event::ConnectRequest))
}

/// The type-23 message answering `ids` with `status` (0 accepts). The third GUID is not part of a result.
#[must_use]
pub fn encode_connect_result(ids: &WireIds, status: u32) -> Vec<u8> {
    HvsockConnectResult {
        guid_08: ids.endpoint.to_wire(),
        guid_18: ids.service.to_wire(),
        status,
    }
    .to_message()
}

/// Decode a type-23 message. Returns the ids (the third is [`ServiceId::ZERO`]: a result has none) and
/// [`Event::ConnectResult`] with `accepted` true exactly when the status is 0.
///
/// # Errors
/// [`WireError`] for an oversize message, another type or a short one.
pub fn decode_connect_result(m: &[u8]) -> Result<(WireIds, Event<'static>), WireError> {
    check_len(m)?;
    let r = HvsockConnectResult::parse(m)?;
    let ids = WireIds {
        endpoint: ServiceId::from_wire(r.guid_08),
        service: ServiceId::from_wire(r.guid_18),
        third: ServiceId::ZERO,
    };
    Ok((
        ids,
        Event::ConnectResult {
            accepted: r.status == 0,
        },
    ))
}

/// What the link has for the `VMBus` side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    /// Send this type-21 message; the connection is `id`.
    Request {
        /// The connection.
        id: ConnId,
        /// The message.
        message: Vec<u8>,
    },
    /// The host released the connection; the channel for it (if one was offered) is to be closed. No wire message
    /// of types 21 or 23 exists for this.
    Closed {
        /// The connection.
        id: ConnId,
        /// Why it ended.
        cause: Cause,
    },
}

/// Counters of the adapter; every refusal is counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireStats {
    /// Type-21 messages produced.
    pub requests: u64,
    /// Results that accepted a connection.
    pub accepted: u64,
    /// Results that refused a connection.
    pub refused: u64,
    /// Messages refused for size or layout.
    pub malformed: u64,
    /// Results for a pair nobody waits on.
    pub unmatched: u64,
    /// Results the link refused (late, released).
    pub late: u64,
    /// Pending entries dropped because the connection was gone without a release event.
    pub pruned: u64,
}

/// One connection's translation state between the link's peer end and `VMBus` messages. Not thread-safe; the owner
/// of the `VMBus` side drives it.
pub struct HvSockWire {
    peer: HvSockPeer,
    version: u32,
    endpoint: ServiceId,
    third: ServiceId,
    cap: usize,
    pending: BTreeMap<ConnId, (ServiceId, ServiceId)>,
    stats: WireStats,
}

impl HvSockWire {
    /// An adapter for connections negotiated at `version` (`major << 16 | minor`), with the guest's `endpoint` id at
    /// +0x08 of every request. The third GUID is zero.
    #[must_use]
    pub fn new(peer: HvSockPeer, version: u32, endpoint: ServiceId) -> Self {
        Self {
            peer,
            version,
            endpoint,
            third: ServiceId::ZERO,
            cap: MAX_HVSOCK_CONNECTIONS,
            pending: BTreeMap::new(),
            stats: WireStats::default(),
        }
    }

    /// The id sent as the third GUID above version 5.1 (`[unc]`: its meaning is open).
    #[must_use]
    pub fn with_third(mut self, third: ServiceId) -> Self {
        self.third = third;
        self
    }

    /// Bound the pending table to `cap` entries (clamped to `1..=`[`MAX_HVSOCK_CONNECTIONS`]; the default is the
    /// maximum).
    #[must_use]
    pub fn with_pending_cap(mut self, cap: usize) -> Self {
        self.cap = cap.clamp(1, MAX_HVSOCK_CONNECTIONS);
        self
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> WireStats {
        self.stats
    }

    /// Connections waiting for a result.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The negotiated version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Whether requests at this version carry the third GUID.
    #[must_use]
    pub fn sends_third_guid(&self) -> bool {
        self.version > HVSOCK_THIRD_GUID_AFTER
    }

    fn prune(&mut self) {
        let peer = &self.peer;
        let before = self.pending.len();
        self.pending.retain(|id, _| peer.state(*id).is_ok());
        self.stats.pruned += (before - self.pending.len()) as u64;
        while self.pending.len() >= self.cap {
            // Still full of live connections (a cap below the link's): the oldest loses its entry, so its result,
            // if it ever comes, is Unmatched. It is timed out now, or it would stay Connecting (and hold a relay
            // slot) for ever.
            let Some((id, _)) = self.pending.pop_first() else {
                break;
            };
            if matches!(self.peer.state(id), Ok(State::Offered | State::Connecting)) {
                let _ = self.peer.event(id, Event::Timeout);
            }
            self.stats.pruned += 1;
        }
    }

    /// The next thing the link has for the `VMBus` side, translated; `None` when it has nothing.
    ///
    /// A `Closed` the link's event queue had no room for waits in its overflow set and comes after the queue is
    /// empty ([`HvSockPeer::next_redelivered`]), so the `VMBus` side is told of every release (F6).
    pub fn next_outbound(&mut self) -> Option<Outbound> {
        let ev = match self.peer.next_event() {
            Some(ev) => ev,
            None => self.peer.next_redelivered()?,
        };
        match ev {
            PeerEvent::ConnectRequest { id, service, .. } => {
                if self.pending.len() >= self.cap {
                    self.prune();
                }
                let ids = WireIds {
                    endpoint: self.endpoint,
                    service,
                    third: self.third,
                };
                self.pending.insert(id, (ids.endpoint, ids.service));
                self.stats.requests += 1;
                Some(Outbound::Request {
                    id,
                    message: encode_connect_request(&ids, self.version),
                })
            }
            PeerEvent::Closed { id, cause } => {
                self.pending.remove(&id);
                Some(Outbound::Closed { id, cause })
            }
        }
    }

    /// A type-23 message arrived: apply it to the oldest connection waiting on its GUID pair. Returns the
    /// connection and whether it was accepted.
    ///
    /// # Errors
    /// [`WireError`]; a malformed or unmatched message changes nothing.
    pub fn on_message(&mut self, m: &[u8]) -> Result<(ConnId, bool), WireError> {
        let (ids, ev) = decode_connect_result(m).inspect_err(|_| self.stats.malformed += 1)?;
        let key = (ids.endpoint, ids.service);
        let Some(id) = self
            .pending
            .iter()
            .find(|(_, k)| **k == key)
            .map(|(id, _)| *id)
        else {
            self.stats.unmatched += 1;
            return Err(WireError::Unmatched);
        };
        self.pending.remove(&id);
        let accepted = matches!(ev, Event::ConnectResult { accepted: true });
        let r = if accepted {
            self.peer.accept(id)
        } else {
            self.peer.refuse(id)
        };
        match r {
            Ok(()) => {
                if accepted {
                    self.stats.accepted += 1;
                } else {
                    self.stats.refused += 1;
                }
                Ok((id, accepted))
            }
            Err(e) => {
                self.stats.late += 1;
                Err(WireError::Peer(e))
            }
        }
    }
}

#[cfg(test)]
mod tests;
