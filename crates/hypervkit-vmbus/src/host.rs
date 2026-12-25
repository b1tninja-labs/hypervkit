//! The host side of VMBus negotiation as a state machine: feed it the guest's channel messages, post what it returns.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::probe::{ChannelId, GpadlLookup, Probe, ProbeRecord, ProbeResponder, ProbeStats};
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus_protocol::message::{
    self, GPADL_FAILED, GPADL_HEADER_PFNS, GpadlHeader, GuestMessage, OPEN_REFUSED, Offer, Open,
    SUPPORTED_VERSIONS, VersionResponse,
};
use hypervkit_vmbus_protocol::ring::{Ring, split_gpadl};
use hypervkit_vmbus_protocol::synic::HvMessage;

/// `major << 16 | minor`, the wire form of a version.
const fn pack(major: u16, minor: u16) -> u32 {
    (major as u32) << 16 | minor as u32
}

/// Most GPADLs the host tracks at once. A guest chooses GPADL handles freely, so without a bound it could make the
/// host hold up to 64 KiB of range bytes per handle for ever. A header for a new handle beyond this is answered with
/// [`GPADL_FAILED`]. The host's choice; the prototype guests use a handful.
pub const MAX_GPADLS: usize = 256;

/// Most bytes the GPADL table holds in all: the page frame numbers of the completed GPADLs (8 bytes each) and, for a GPADL
/// whose range bytes have not all arrived, the length its header declared. A header that would take the table past it is
/// answered with [`GPADL_FAILED`] and not kept. The host's choice, below what [`MAX_GPADLS`] full GPADLs of 8,190 frame
/// numbers would take (16,773,120 bytes); the prototype guests use a handful of pages.
pub const MAX_GPADL_BYTES: usize = 8 << 20;

/// Most channels the host tracks as open at once (the guest chooses the relids). An OPEN for a new relid beyond this
/// is answered with [`OPEN_REFUSED`]. The host's choice.
pub const MAX_CHANNELS: usize = 256;

/// The most GPADLs the host holds at once whose range bytes have not all arrived (a header was received and the bodies
/// that complete it were not). A header that would make one more is answered [`GPADL_FAILED`] and not kept, and counted
/// in [`GpadlStats::incomplete_refused`]. The host's choice, not an observed value: a guest sends a header and its bodies
/// back to back, so the Linux transcripts never hold more than one.
pub const MAX_INCOMPLETE_GPADLS: usize = 128;

/// How many guest messages (every call of [`Host::handle`] counts one, whatever it carries) a half-built GPADL may wait
/// for its last body before it is dropped and counted in [`GpadlStats::incomplete_expired`]. A poll or operation count,
/// not a clock: the crate has none. The host's choice: a full GPADL is under twenty messages, so this leaves a guest that
/// interleaves other traffic a wide margin.
pub const MAX_INCOMPLETE_GPADL_AGE: u64 = 4096;

/// Most offers a host holds at once through [`Host::offer_late`] and [`Host::offer_probe_late`]: live offers plus
/// rescinded relids still waiting for the guest's RELID_RELEASED. A late offer beyond this is refused with
/// [`LateOfferError::OfferTableFull`]. A guest that never releases a rescinded relid therefore pins its slot, which is
/// the point: a relid is not reused before it is released. The host's choice; not observed.
pub const MAX_OFFERS: usize = 256;

/// Most host-initiated messages (late OFFERs and RESCINDs) queued for the guest and not yet taken with
/// [`Host::take_pending`]. Beyond it a late offer or a rescind is refused with `PendingFull` and changes nothing.
/// The host's choice; not observed.
pub const MAX_PENDING_HOST_MESSAGES: usize = 512;

/// Why [`Host::offer_late`] or [`Host::offer_probe_late`] refused. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LateOfferError {
    /// [`MAX_OFFERS`] offers and rescinded-but-unreleased relids are held.
    OfferTableFull,
    /// [`MAX_PENDING_HOST_MESSAGES`] messages are queued and not taken.
    PendingFull,
}

/// Why [`Host::rescind`] refused. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RescindError {
    /// No live offer has this relid.
    UnknownRelid,
    /// The relid was rescinded already and the guest has not released it.
    AlreadyRescinded,
    /// [`MAX_PENDING_HOST_MESSAGES`] messages are queued and not taken.
    PendingFull,
}

impl std::fmt::Display for LateOfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OfferTableFull => "the offer table is full",
            Self::PendingFull => "the queue of host messages is full",
        })
    }
}

impl std::fmt::Display for RescindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnknownRelid => "no live offer has this relid",
            Self::AlreadyRescinded => "the relid is already rescinded",
            Self::PendingFull => "the queue of host messages is full",
        })
    }
}

impl std::error::Error for LateOfferError {}
impl std::error::Error for RescindError {}

/// Counters of the late-offer and rescind paths; nothing is dropped silently. Not reset by an UNLOAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LateStats {
    /// Offers added with [`Host::offer_late`] or [`Host::offer_probe_late`].
    pub late_offers: u64,
    /// Of those, offers queued for the guest at once (the guest had already requested offers).
    pub late_offers_queued: u64,
    /// Late offers refused (table full or queue full).
    pub late_offers_refused: u64,
    /// Offers rescinded.
    pub rescinds: u64,
    /// Rescinds refused (unknown relid, already rescinded, queue full).
    pub rescinds_refused: u64,
    /// RELID_RELEASED messages that freed a rescinded relid.
    pub relids_released: u64,
    /// RELID_RELEASED messages that refused a live offer the guest had been sent and never opened (a duplicate
    /// instance GUID and sub-channel index): the offer was dropped and its relid freed, with no rescind.
    pub offers_declined: u64,
    /// RELID_RELEASED messages for a relid that was not awaiting release (never offered, live with an open channel or
    /// a GPADL, or released twice).
    pub stray_releases: u64,
    /// GPADL headers refused because their relid was rescinded and not yet released.
    pub gpadls_refused_rescinded: u64,
}

/// The bounds on half-built GPADLs; see [`Host::with_gpadl_limits`]. The default is [`MAX_INCOMPLETE_GPADLS`] and
/// [`MAX_INCOMPLETE_GPADL_AGE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpadlLimits {
    /// Most GPADLs whose range bytes are still arriving.
    pub max_incomplete: usize,
    /// Messages handled after its header that a half-built GPADL survives.
    pub max_age: u64,
}

impl Default for GpadlLimits {
    fn default() -> Self {
        Self {
            max_incomplete: MAX_INCOMPLETE_GPADLS,
            max_age: MAX_INCOMPLETE_GPADL_AGE,
        }
    }
}

/// Counters of the half-built GPADL bounds; nothing is dropped silently. Not reset by an UNLOAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpadlStats {
    /// Headers refused because [`GpadlLimits::max_incomplete`] half-built GPADLs were already held.
    pub incomplete_refused: u64,
    /// Half-built GPADLs dropped for waiting longer than [`GpadlLimits::max_age`] messages. The guest is not told: the
    /// header was never answered, and a body for the dropped handle is ignored like one for an unknown handle.
    pub incomplete_expired: u64,
}

/// A channel the guest has opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenChannel {
    /// The guest's OPEN message.
    pub open: Open,
}

#[derive(Clone, Debug)]
struct Gpadl {
    relid: u32,
    range_len: usize,
    range_count: u16,
    /// The range bytes received so far; emptied (and its allocation freed) once they are parsed.
    data: Vec<u8>,
    pfns: Option<Vec<u64>>,
    /// The host's message count when the header arrived (see [`Host::handle`]).
    born: u64,
    /// The ranges did not parse. A failed GPADL is answered and never kept.
    failed: bool,
}

impl Gpadl {
    /// What the entry holds against [`MAX_GPADL_BYTES`]: its frame numbers once parsed, else the length it declared.
    fn held_bytes(&self) -> usize {
        self.pfns
            .as_ref()
            .map_or(self.range_len, |p| p.len().saturating_mul(8))
    }
}

/// The GPADLs a probe's responder may name: those created for the probe's own channel, except that channel's ring
/// GPADL (the host reads and writes the rings itself; a responder handed them could scribble on them). A guest chooses
/// the handles in its messages, so without this scope it could name another channel's GPADL, or its own ring, as a
/// buffer the responder writes to.
struct GpadlTable<'a> {
    gpadls: &'a BTreeMap<u32, Gpadl>,
    relid: u32,
    ring_gpadl: Option<u32>,
}

impl GpadlLookup for GpadlTable<'_> {
    fn pfns(&self, gpadl: u32) -> Option<&[u64]> {
        if self.ring_gpadl == Some(gpadl) {
            return None;
        }
        let g = self.gpadls.get(&gpadl)?;
        if g.relid != self.relid {
            return None;
        }
        g.pfns.as_deref()
    }
}

/// The host side of one guest's VMBus connection.
#[derive(Clone, Debug, Default)]
pub struct Host {
    offers: Vec<Offer>,
    version: Option<u32>,
    gpadls: BTreeMap<u32, Gpadl>,
    channels: Vec<OpenChannel>,
    probes: BTreeMap<u32, Probe>,
    /// The guest has sent REQUEST_OFFERS on this connection: later offers and rescinds must be sent to it.
    offers_requested: bool,
    /// Relids rescinded and not yet released by the guest. Held out of reuse, and OPEN and GPADL for them refused.
    rescinded: BTreeSet<u32>,
    /// Late OFFER and RESCIND messages waiting for [`Host::take_pending`], oldest first.
    pending: VecDeque<HvMessage>,
    late: LateStats,
    gpadl_limits: GpadlLimits,
    gpadl_stats: GpadlStats,
    /// Messages handled so far: the clock of the half-built GPADL bound. Saturates.
    messages_handled: u64,
    /// Highest version the host accepts; `None` leaves [`SUPPORTED_VERSIONS`] alone.
    version_ceiling: Option<(u16, u16)>,
}

impl Host {
    /// A host that offers `offers` when the guest asks.
    #[must_use]
    pub fn new(offers: Vec<Offer>) -> Self {
        Self {
            offers,
            ..Self::default()
        }
    }

    /// Refuses every version above `major.minor`: an INITIATE_CONTACT for one is answered with `version_supported = 0`,
    /// exactly as for a version the host does not know, and the recorded version is not changed. A guest that walks
    /// down a version table (the decompiled Windows guest does, from 6.0; `docs/ghidra-vmbus-guest-findings.md`
    /// section 2) then proposes the next lower entry. With no ceiling (the default) only [`SUPPORTED_VERSIONS`]
    /// applies. The Windows profile's value is 5.3 (`OfferProfile::version_ceiling` in `hypervkit-monitor`, which the
    /// monitor passes here for that profile only).
    #[must_use]
    pub fn with_version_ceiling(mut self, major: u16, minor: u16) -> Self {
        self.version_ceiling = Some((major, minor));
        self
    }

    /// The ceiling set with [`Host::with_version_ceiling`], as `(major, minor)`; `None` when there is none.
    #[must_use]
    pub fn version_ceiling(&self) -> Option<(u16, u16)> {
        self.version_ceiling
    }

    /// Replaces the bounds on half-built GPADLs (`max_incomplete` of 0 refuses every GPADL that does not arrive whole;
    /// a `max_age` of 0 drops a half-built one at the next message). The defaults are generous; see
    /// [`MAX_INCOMPLETE_GPADLS`] and [`MAX_INCOMPLETE_GPADL_AGE`].
    #[must_use]
    pub fn with_gpadl_limits(mut self, limits: GpadlLimits) -> Self {
        self.gpadl_limits = limits;
        self
    }

    /// The bounds set with [`Host::with_gpadl_limits`].
    #[must_use]
    pub fn gpadl_limits(&self) -> GpadlLimits {
        self.gpadl_limits
    }

    /// Counters of the half-built GPADL bounds.
    #[must_use]
    pub fn gpadl_stats(&self) -> GpadlStats {
        self.gpadl_stats
    }

    /// The version the guest negotiated, if it has.
    #[must_use]
    pub fn version(&self) -> Option<u32> {
        self.version
    }

    /// The page frame numbers of a completed GPADL.
    #[must_use]
    pub fn gpadl_pfns(&self, gpadl: u32) -> Option<&[u64]> {
        self.gpadls.get(&gpadl)?.pfns.as_deref()
    }

    /// The channels the guest has opened and not closed.
    #[must_use]
    pub fn channels(&self) -> &[OpenChannel] {
        &self.channels
    }

    /// The (guest send ring, guest receive ring) of an open channel: the host reads the first and writes the second.
    /// `None` if the channel is not open, its GPADL is incomplete or its downstream offset does not split it.
    #[must_use]
    pub fn rings(&self, relid: u32) -> Option<(Ring, Ring)> {
        let channel = self.channels.iter().find(|c| c.open.relid == relid)?;
        split_gpadl(
            self.gpadl_pfns(channel.open.ring_gpadl)?,
            channel.open.downstream_offset,
        )
    }

    /// Offers a probe channel with any class and instance GUID (mixed-endian bytes as in [`Offer`]); see
    /// [`crate::probe`]. It is appended after the offers the host already has, which are unchanged, with the next
    /// free relid. `name` is for the monitor's log only. The host accepts the guest's GPADLs and OPEN for it as for any
    /// offer; call [`Host::poll_probes`] to read what the guest writes.
    pub fn offer_probe(&mut self, class: [u8; 16], instance: [u8; 16], name: &str) -> ChannelId {
        let next = self
            .offers
            .iter()
            .map(|o| o.relid)
            .chain(self.probes.keys().copied())
            .chain(self.rescinded.iter().copied())
            .max()
            .map_or(1, |m| m.saturating_add(1));
        let offer = Offer::new(class, instance, next);
        let id = ChannelId(next);
        self.probes.insert(next, Probe::new(id, &offer, name));
        self.offers.push(offer);
        id
    }

    /// Whether the guest has sent REQUEST_OFFERS on this connection (cleared by UNLOAD). From then on an offer added
    /// with [`Host::offer_late`] is queued for the guest instead of waiting for a request.
    #[must_use]
    pub fn offers_requested(&self) -> bool {
        self.offers_requested
    }

    /// The relids of the live offers, in offer order.
    #[must_use]
    pub fn offered_relids(&self) -> Vec<u32> {
        self.offers.iter().map(|o| o.relid).collect()
    }

    /// The relids rescinded and not yet released by the guest, ascending.
    #[must_use]
    pub fn rescinded_relids(&self) -> Vec<u32> {
        self.rescinded.iter().copied().collect()
    }

    /// The counters of the late-offer and rescind paths.
    #[must_use]
    pub fn late_stats(&self) -> LateStats {
        self.late
    }

    /// How many host-initiated messages wait for [`Host::take_pending`].
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Takes the queued late OFFER and RESCIND messages, oldest first. The caller posts them to the guest after the
    /// replies of the guest message it last handled, so a late offer never precedes the ALL_OFFERS_DELIVERED that
    /// answered REQUEST_OFFERS (that answer is returned synchronously by [`Host::handle`]; nothing is queued before it).
    pub fn take_pending(&mut self) -> Vec<HvMessage> {
        self.pending.drain(..).collect()
    }

    /// The lowest relid from 1 that no offer, probe or rescinded-but-unreleased channel holds.
    fn free_relid(&self) -> Option<u32> {
        let used: BTreeSet<u32> = self
            .offers
            .iter()
            .map(|o| o.relid)
            .chain(self.probes.keys().copied())
            .chain(self.rescinded.iter().copied())
            .collect();
        (1..=u32::MAX).find(|r| !used.contains(r))
    }

    fn late_checks(&self) -> Result<u32, LateOfferError> {
        let queued = usize::from(self.offers_requested);
        let refused = if self.offers.len() + self.rescinded.len() >= MAX_OFFERS {
            Some(LateOfferError::OfferTableFull)
        } else if self.pending.len() + queued > MAX_PENDING_HOST_MESSAGES {
            Some(LateOfferError::PendingFull)
        } else {
            None
        };
        if let Some(e) = refused {
            return Err(e);
        }
        self.free_relid().ok_or(LateOfferError::OfferTableFull)
    }

    fn push_late_offer(&mut self, offer: Offer) {
        self.late.late_offers += 1;
        if self.offers_requested {
            if let Some(m) = HvMessage::channel(offer.to_message()) {
                self.pending.push_back(m);
                self.late.late_offers_queued += 1;
            }
        }
        self.offers.push(offer);
    }

    /// Adds an offer after the host was built. The relid is the lowest free one: never a live offer's, a probe's or a
    /// rescinded relid the guest has not released. If the guest has not yet sent REQUEST_OFFERS the offer simply joins
    /// the set the coming answer delivers; if it has, an OFFERCHANNEL message is queued for [`Host::take_pending`]
    /// (the answer's ALL_OFFERS_DELIVERED has already gone, so the offer follows it). Returns the relid. The message
    /// layout is the observed offer layout (`docs/vmbus-observed.md`); that a guest accepts an offer after
    /// ALL_OFFERS_DELIVERED is **unconfirmed** against a real guest.
    ///
    /// # Errors
    /// [`LateOfferError`] when [`MAX_OFFERS`] or [`MAX_PENDING_HOST_MESSAGES`] is reached; the counter
    /// [`LateStats::late_offers_refused`] counts it.
    pub fn offer_late(
        &mut self,
        class: [u8; 16],
        instance: [u8; 16],
    ) -> Result<u32, LateOfferError> {
        let relid = self.late_checks().inspect_err(|_| {
            self.late.late_offers_refused += 1;
        })?;
        self.push_late_offer(Offer::new(class, instance, relid));
        Ok(relid)
    }

    /// As [`Host::offer_late`] for a probe channel (see [`Host::offer_probe`]); the probe is installed before the
    /// offer is queued.
    ///
    /// # Errors
    /// As [`Host::offer_late`].
    pub fn offer_probe_late(
        &mut self,
        class: [u8; 16],
        instance: [u8; 16],
        name: &str,
    ) -> Result<ChannelId, LateOfferError> {
        let relid = self.late_checks().inspect_err(|_| {
            self.late.late_offers_refused += 1;
        })?;
        let offer = Offer::new(class, instance, relid);
        let id = ChannelId(relid);
        self.probes.insert(relid, Probe::new(id, &offer, name));
        self.push_late_offer(offer);
        Ok(id)
    }

    /// Withdraws a live offer. The offer leaves the set a later REQUEST_OFFERS would deliver; an open channel for it is
    /// closed at once (its rings are no longer reachable through [`Host::rings`]), its GPADLs are dropped, and OPEN or
    /// GPADL_HEADER naming the relid are refused from now on. If the guest has requested offers it has seen the offer,
    /// so a RESCIND_CHANNELOFFER is queued and the relid is held out of reuse until the guest answers with
    /// RELID_RELEASED (or UNLOAD); otherwise the guest never saw the offer and the relid is free at once. The RESCIND
    /// layout (relid at +8) and the guest's RELID_RELEASED (type 13, relid at +8) are observed
    /// (`docs/vmbus-observed.md`); the order in which a real guest closes, tears down GPADLs and releases is
    /// **unconfirmed**, so the host tolerates any order.
    ///
    /// # Errors
    /// [`RescindError`] for a relid with no live offer, one already rescinded, or a full queue; nothing changes.
    pub fn rescind(&mut self, relid: u32) -> Result<(), RescindError> {
        let refused = if self.rescinded.contains(&relid) {
            Some(RescindError::AlreadyRescinded)
        } else if !self.offers.iter().any(|o| o.relid == relid) {
            Some(RescindError::UnknownRelid)
        } else if self.offers_requested && self.pending.len() >= MAX_PENDING_HOST_MESSAGES {
            Some(RescindError::PendingFull)
        } else {
            None
        };
        if let Some(e) = refused {
            self.late.rescinds_refused += 1;
            return Err(e);
        }
        self.late.rescinds += 1;
        self.offers.retain(|o| o.relid != relid);
        if self.channels.iter().any(|c| c.open.relid == relid) {
            if let Some(p) = self.probes.get_mut(&relid) {
                p.note_closed();
            }
            self.channels.retain(|c| c.open.relid != relid);
        }
        self.gpadls.retain(|_, g| g.relid != relid);
        if self.offers_requested {
            self.rescinded.insert(relid);
            if let Some(m) = HvMessage::channel(message::rescind(relid)) {
                self.pending.push_back(m);
            }
        } else {
            self.probes.remove(&relid);
        }
        Ok(())
    }

    /// Installs the scripted responder of a probe, replacing any; `false` if `id` is not a probe of this host.
    pub fn set_probe_responder(
        &mut self,
        id: ChannelId,
        responder: Box<dyn ProbeResponder + Send>,
    ) -> bool {
        self.probes
            .get_mut(&id.0)
            .map(|p| p.set_responder(responder))
            .is_some()
    }

    /// Reads, from guest memory, every packet the guest has written to each open probe channel's send ring, records
    /// it, and writes the responder's replies (if any) to the guest's receive ring. Returns the packets read. The
    /// caller signals the guest if it wants replies seen, and when [`ProbeStats::space_signals`] rose (the guest was
    /// waiting for room in its send ring); this does not.
    pub fn poll_probes(&mut self, memory: &mut impl GuestMemory) -> usize {
        // Every pass comes through here, most with nothing to read, so nothing is allocated to find that out: the rings
        // are kept with the probe and built again only when what the channel and its GPADL say has changed.
        let mut total = 0;
        for (&relid, probe) in &mut self.probes {
            let Some(open) = self.channels.iter().find(|c| c.open.relid == relid) else {
                continue;
            };
            let Some(pfns) = self
                .gpadls
                .get(&open.open.ring_gpadl)
                .and_then(|g| g.pfns.as_deref())
            else {
                continue;
            };
            let offset = open.open.downstream_offset;
            // Compared page by page with the GPADL as it stands now, so a kept pair can never be a stale one.
            let kept = probe.rings.take().filter(|(send, recv)| {
                usize::try_from(offset).is_ok_and(|at| {
                    at == send.pages().len()
                        && pfns.split_at_checked(at) == Some((send.pages(), recv.pages()))
                })
            });
            let Some((send, recv)) = kept.or_else(|| split_gpadl(pfns, offset)) else {
                continue;
            };
            let table = GpadlTable {
                gpadls: &self.gpadls,
                relid,
                ring_gpadl: Some(open.open.ring_gpadl),
            };
            total += probe.poll(&send, &recv, memory, &table);
            probe.rings = Some((send, recv));
        }
        total
    }

    /// Takes the records of a probe, oldest first, leaving it empty (a second call returns nothing until more
    /// happens). Sequence numbers continue; counters in [`Host::probe_stats`] are not reset. Empty for an unknown id.
    pub fn drain_probe(&mut self, id: ChannelId) -> Vec<ProbeRecord> {
        self.probes
            .get_mut(&id.0)
            .map(Probe::drain)
            .unwrap_or_default()
    }

    /// The counters of a probe.
    #[must_use]
    pub fn probe_stats(&self, id: ChannelId) -> Option<ProbeStats> {
        self.probes.get(&id.0).map(|p| p.stats)
    }

    /// The name a probe was offered with.
    #[must_use]
    pub fn probe_name(&self, id: ChannelId) -> Option<&str> {
        self.probes.get(&id.0).map(|p| p.name.as_str())
    }

    /// The (class, instance) GUID bytes a probe was offered with.
    #[must_use]
    pub fn probe_guids(&self, id: ChannelId) -> Option<([u8; 16], [u8; 16])> {
        self.probes.get(&id.0).map(|p| (p.class, p.instance))
    }

    /// Handles one guest channel message (the payload of its HvPostMessage) and returns the SynIC messages to post,
    /// in order. Unparseable or unhandled messages produce nothing.
    pub fn handle(&mut self, message: &[u8]) -> Vec<HvMessage> {
        self.messages_handled = self.messages_handled.saturating_add(1);
        self.expire_incomplete_gpadls();
        let Some(parsed) = GuestMessage::parse(message) else {
            return Vec::new();
        };
        let replies: Vec<Vec<u8>> = match parsed {
            GuestMessage::InitiateContact(c) => {
                vec![VersionResponse::new(self.accept_version(c.version)).to_message()]
            }
            GuestMessage::RequestOffers => {
                self.offers_requested = true;
                let mut out: Vec<Vec<u8>> = self.offers.iter().map(Offer::to_message).collect();
                out.push(message::all_offers_delivered());
                out
            }
            GuestMessage::GpadlHeader(h) => self.gpadl_header(&h),
            GuestMessage::GpadlBody(b) => {
                let relid = self.gpadls.get(&b.gpadl).map_or(0, |g| g.relid);
                match self.gpadls.get_mut(&b.gpadl) {
                    Some(g) if g.pfns.is_none() => {
                        let want = g.range_len - g.data.len();
                        g.data.extend_from_slice(&b.data[..b.data.len().min(want)]);
                        let reply: Vec<Vec<u8>> =
                            Self::finish_gpadl(g, relid, b.gpadl).into_iter().collect();
                        if !reply.is_empty() {
                            self.note_probe_gpadl(b.gpadl);
                            // A GPADL whose ranges did not parse has been answered and is not kept.
                            if self.gpadls.get(&b.gpadl).is_some_and(|g| g.failed) {
                                self.gpadls.remove(&b.gpadl);
                            }
                        }
                        reply
                    }
                    _ => Vec::new(),
                }
            }
            GuestMessage::Open(open) => {
                // An OPEN names an offered channel and a ring GPADL of its own that is complete and splits at the
                // downstream offset. Anything else is refused before it touches the channels the host tracks.
                if !self.open_is_valid(&open) {
                    return vec![message::open_result(open.relid, open.open_id, OPEN_REFUSED)]
                        .into_iter()
                        .filter_map(HvMessage::channel)
                        .collect();
                }
                self.channels.retain(|c| c.open.relid != open.relid);
                if self.channels.len() >= MAX_CHANNELS {
                    vec![message::open_result(open.relid, open.open_id, OPEN_REFUSED)]
                } else {
                    let reply = message::open_result(open.relid, open.open_id, 0);
                    if let Some(p) = self.probes.get_mut(&open.relid) {
                        p.note_open(&open);
                    }
                    self.channels.push(OpenChannel { open });
                    vec![reply]
                }
            }
            GuestMessage::Close { relid } => {
                if self.channels.iter().any(|c| c.open.relid == relid) {
                    if let Some(p) = self.probes.get_mut(&relid) {
                        p.note_closed();
                    }
                }
                self.channels.retain(|c| c.open.relid != relid);
                Vec::new()
            }
            GuestMessage::GpadlTeardown { gpadl, .. } => {
                self.gpadls.remove(&gpadl);
                vec![message::gpadl_torndown(gpadl)]
            }
            GuestMessage::Unload => {
                for c in &self.channels {
                    if let Some(p) = self.probes.get_mut(&c.open.relid) {
                        p.note_closed();
                    }
                }
                self.version = None;
                self.gpadls.clear();
                self.channels.clear();
                // A reset connection holds no rescinded relid and has seen no offer: the next REQUEST_OFFERS
                // delivers the live ones, so nothing queued for the old connection may follow.
                self.offers_requested = false;
                for relid in std::mem::take(&mut self.rescinded) {
                    self.probes.remove(&relid);
                }
                self.pending.clear();
                vec![message::unload_response()]
            }
            GuestMessage::RelIdReleased { relid } => {
                // Only a relid the host rescinded is freed; a release for any other relid (never offered, still
                // live, already released) changes nothing and is counted.
                if self.rescinded.remove(&relid) {
                    self.probes.remove(&relid);
                    self.late.relids_released += 1;
                } else if self.is_declined_offer(relid) {
                    // The guest refused an offer it was sent (a duplicate instance and sub-channel index: the
                    // decompiled Windows guest answers RELID_RELEASED at once and keeps no channel, doc section 3).
                    // It will not answer a rescind for a channel it never made, so the offer is dropped here and
                    // the relid is free for the next one.
                    self.offers.retain(|o| o.relid != relid);
                    self.probes.remove(&relid);
                    self.late.offers_declined += 1;
                } else {
                    self.late.stray_releases += 1;
                }
                Vec::new()
            }
            GuestMessage::Other(_) => Vec::new(),
        };
        replies.into_iter().filter_map(HvMessage::channel).collect()
    }

    /// Whether a RELID_RELEASED for `relid` is a refusal of an offer the guest was sent: the guest has requested
    /// offers, the offer is live, and the guest never opened the relid or made a GPADL for it. A release of a relid
    /// with an open channel or a GPADL is not a refusal and stays a stray.
    fn is_declined_offer(&self, relid: u32) -> bool {
        self.offers_requested
            && self.offers.iter().any(|o| o.relid == relid)
            && !self.channels.iter().any(|c| c.open.relid == relid)
            && !self.gpadls.values().any(|g| g.relid == relid)
    }

    /// Whether `version` is one the host accepts (listed and not above the ceiling); records it if so.
    fn accept_version(&mut self, version: u32) -> bool {
        let accepted = SUPPORTED_VERSIONS.contains(&version)
            && self
                .version_ceiling
                .is_none_or(|(major, minor)| version <= pack(major, minor));
        if accepted {
            self.version = Some(version);
        }
        accepted
    }

    /// Whether `open` names an offered relid and a completed GPADL whose pages split at the downstream offset into two
    /// rings. Which relid the GPADL was created for is not checked: it is the guest's own memory either way.
    fn open_is_valid(&self, open: &Open) -> bool {
        self.offers.iter().any(|o| o.relid == open.relid)
            && self
                .gpadls
                .get(&open.ring_gpadl)
                .and_then(|g| g.pfns.as_deref())
                .and_then(|pfns| split_gpadl(pfns, open.downstream_offset))
                .is_some()
    }

    fn note_probe_gpadl(&mut self, gpadl: u32) {
        let Some(g) = self.gpadls.get(&gpadl) else {
            return;
        };
        let (relid, pages) = (g.relid, g.pfns.as_ref().map(Vec::len));
        if let Some(p) = self.probes.get_mut(&relid) {
            p.note_gpadl(gpadl, pages.is_some(), pages.unwrap_or(0));
        }
    }

    fn note_probe_failed(&mut self, relid: u32, gpadl: u32) {
        if let Some(p) = self.probes.get_mut(&relid) {
            p.note_gpadl(gpadl, false, 0);
        }
    }

    fn gpadl_header(&mut self, h: &GpadlHeader) -> Vec<Vec<u8>> {
        if self.rescinded.contains(&h.relid) {
            // Like every other refusal of a header, this replaces whatever the handle held.
            self.gpadls.remove(&h.gpadl);
            self.late.gpadls_refused_rescinded += 1;
            return vec![message::gpadl_created(h.relid, h.gpadl, GPADL_FAILED)];
        }
        if self.gpadls.len() >= MAX_GPADLS && !self.gpadls.contains_key(&h.gpadl) {
            return vec![message::gpadl_created(h.relid, h.gpadl, GPADL_FAILED)];
        }
        let range_len = usize::from(h.range_len);
        let mut g = Gpadl {
            relid: h.relid,
            range_len,
            range_count: h.range_count,
            data: h.data[..h.data.len().min(range_len)].to_vec(),
            pfns: None,
            born: self.messages_handled,
            failed: false,
        };
        let reply = Self::finish_gpadl(&mut g, h.relid, h.gpadl);
        // A header for a handle in use replaces it, whatever the outcome: the old entry's bytes are not counted against the
        // new one.
        self.gpadls.remove(&h.gpadl);
        if g.failed {
            // Answered, noted for the probe, and not kept: a guest cannot fill the table with dead entries.
            self.note_probe_failed(h.relid, h.gpadl);
            return reply.into_iter().collect();
        }
        if self.gpadl_bytes().saturating_add(g.held_bytes()) > MAX_GPADL_BYTES {
            return vec![message::gpadl_created(h.relid, h.gpadl, GPADL_FAILED)];
        }
        let complete = reply.is_some();
        if !complete && self.incomplete_gpadl_count() >= self.gpadl_limits.max_incomplete {
            self.gpadl_stats.incomplete_refused =
                self.gpadl_stats.incomplete_refused.saturating_add(1);
            return vec![message::gpadl_created(h.relid, h.gpadl, GPADL_FAILED)];
        }
        self.gpadls.insert(h.gpadl, g);
        if complete {
            self.note_probe_gpadl(h.gpadl);
        }
        reply.into_iter().collect()
    }

    /// If all the range bytes have arrived, parses them and answers GPADL_CREATED. The raw bytes are dropped once parsed.
    fn finish_gpadl(g: &mut Gpadl, relid: u32, gpadl: u32) -> Option<Vec<u8>> {
        if g.data.len() < g.range_len {
            return None;
        }
        let parsed = parse_ranges(&g.data, g.range_count);
        g.data = Vec::new();
        if let Some(mut pfns) = parsed {
            pfns.shrink_to_fit();
            g.pfns = Some(pfns);
            Some(message::gpadl_created(relid, gpadl, 0))
        } else {
            g.failed = true;
            Some(message::gpadl_created(relid, gpadl, GPADL_FAILED))
        }
    }

    /// The bytes the table holds, as counted against [`MAX_GPADL_BYTES`].
    #[must_use]
    pub fn gpadl_bytes(&self) -> usize {
        self.gpadls
            .values()
            .map(Gpadl::held_bytes)
            .fold(0, usize::saturating_add)
    }

    /// Drops the half-built GPADLs that have waited more than `max_age` messages.
    fn expire_incomplete_gpadls(&mut self) {
        let (now, max_age) = (self.messages_handled, self.gpadl_limits.max_age);
        let before = self.gpadls.len();
        self.gpadls
            .retain(|_, g| g.pfns.is_some() || now.saturating_sub(g.born) <= max_age);
        let dropped = (before - self.gpadls.len()) as u64;
        self.gpadl_stats.incomplete_expired =
            self.gpadl_stats.incomplete_expired.saturating_add(dropped);
    }

    /// How many GPADLs the table holds whose range bytes have not all arrived.
    #[must_use]
    pub fn incomplete_gpadl_count(&self) -> usize {
        self.gpadls.values().filter(|g| g.pfns.is_none()).count()
    }

    /// How many GPADLs the table holds (completed or still waiting for range bytes; a failed one is never held).
    #[must_use]
    pub fn gpadl_count(&self) -> usize {
        self.gpadls.len()
    }
}

/// The page frame numbers of `count` ranges laid out as byte count u32, byte offset u32 and the u64 frame numbers.
/// A single range takes every frame number it carries (the prototype's reading); with several, each range's count
/// comes from its byte offset plus byte count.
fn parse_ranges(data: &[u8], count: u16) -> Option<Vec<u64>> {
    let mut pfns = Vec::new();
    let mut at = 0usize;
    for _ in 0..count {
        let byte_count =
            usize::try_from(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?)).ok()?;
        let byte_offset = usize::try_from(u32::from_le_bytes(
            data.get(at + 4..at + 8)?.try_into().ok()?,
        ))
        .ok()?;
        let n = if count == 1 {
            (data.len() - 8) / 8
        } else {
            (byte_offset + byte_count).div_ceil(4096)
        };
        let end = at + 8 + n.checked_mul(8)?;
        for chunk in data.get(at + 8..end)?.chunks_exact(8) {
            pfns.push(u64::from_le_bytes(chunk.try_into().ok()?));
        }
        at = end;
    }
    (!pfns.is_empty()).then_some(pfns)
}

const _: () = assert!(GPADL_HEADER_PFNS == 0x14 + 8);

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_vmbus_protocol::message::{HostMessage, InitiateContact, gpadl_messages};
    use hypervkit_vmbus_protocol::ring::SparseMemory;

    const CLASS: [u8; 16] = [
        0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42,
        0x2d,
    ];

    fn host() -> Host {
        Host::new(vec![Offer::new(CLASS, [0x11; 16], 1)])
    }

    fn parse_all(out: &[HvMessage]) -> Vec<HostMessage> {
        out.iter()
            .map(|m| HostMessage::parse(&m.payload).unwrap())
            .collect()
    }

    fn contact(version: u32) -> Vec<u8> {
        InitiateContact {
            version,
            ..InitiateContact::default()
        }
        .to_message()
    }

    #[test]
    fn contact_is_answered_with_a_version_response() {
        let mut h = host();
        let out = h.handle(&contact(5 << 16 | 3));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].message_type, 1);
        assert_eq!(out[0].payload, VersionResponse::new(true).to_message());
        assert_eq!(h.version(), Some(0x0005_0003));
        let out = h.handle(&contact(9 << 16));
        assert_eq!(out[0].payload, VersionResponse::new(false).to_message());
        assert_eq!(h.version(), Some(0x0005_0003));
    }

    #[test]
    fn request_offers_gives_the_offer_then_all_delivered() {
        let mut h = host();
        let out = h.handle(&message::request_offers());
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].payload,
            Offer::new(CLASS, [0x11; 16], 1).to_message()
        );
        assert_eq!(out[1].payload, message::all_offers_delivered());
    }

    #[test]
    fn a_one_message_gpadl_is_created_at_once() {
        let mut h = host();
        let pfns: Vec<u64> = (0x1000..0x1008).collect();
        let msgs = gpadl_messages(1, 0xe0001, &pfns).unwrap();
        assert_eq!(msgs.len(), 1);
        let out = h.handle(&msgs[0]);
        assert_eq!(parse_all(&out).len(), 1);
        assert_eq!(out[0].payload, message::gpadl_created(1, 0xe0001, 0));
        assert_eq!(h.gpadl_pfns(0xe0001), Some(&pfns[..]));
    }

    #[test]
    fn the_raw_range_bytes_are_freed_once_they_are_parsed() {
        let mut h = host();
        let pfns: Vec<u64> = (0x1000..0x1000 + 1000).collect();
        for m in gpadl_messages(1, 9, &pfns).unwrap() {
            h.handle(&m);
        }
        let g = &h.gpadls[&9];
        assert_eq!(g.data.capacity(), 0);
        assert_eq!(g.pfns.as_ref().unwrap().capacity(), pfns.len());
        assert_eq!(h.gpadl_bytes(), pfns.len() * 8);
    }

    #[test]
    fn a_multi_message_gpadl_is_created_after_the_last_body() {
        let mut h = host();
        let pfns: Vec<u64> = (0x2000..0x2000 + 60).collect();
        let msgs = gpadl_messages(1, 0xe0002, &pfns).unwrap();
        assert_eq!(msgs.len(), 3);
        assert!(h.handle(&msgs[0]).is_empty());
        assert!(h.gpadl_pfns(0xe0002).is_none());
        assert!(h.handle(&msgs[1]).is_empty());
        let out = h.handle(&msgs[2]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, message::gpadl_created(1, 0xe0002, 0));
        assert_eq!(h.gpadl_pfns(0xe0002), Some(&pfns[..]));
        // A stray body for a finished or unknown GPADL does nothing.
        assert!(h.handle(&msgs[2]).is_empty());
        assert!(h.handle(&message::gpadl_body(1, 0x99, &[0; 8])).is_empty());
    }

    #[test]
    fn open_is_answered_and_the_rings_split_at_the_downstream_offset() {
        let mut h = host();
        let pfns: Vec<u64> = (0x3000..0x3008).collect();
        for m in gpadl_messages(1, 0xe0003, &pfns).unwrap() {
            h.handle(&m);
        }
        let open = Open {
            relid: 1,
            open_id: 0x55,
            ring_gpadl: 0xe0003,
            target_vcpu: 0,
            downstream_offset: 4,
            user_data: Vec::new(),
        };
        let out = h.handle(&open.to_message());
        assert_eq!(out[0].payload, message::open_result(1, 0x55, 0));
        assert_eq!(h.channels().len(), 1);
        let (send, recv) = h.rings(1).unwrap();
        assert_eq!(send.pages(), &pfns[..4]);
        assert_eq!(recv.pages(), &pfns[4..]);
        h.handle(&message::close(1));
        assert!(h.channels().is_empty());
        assert!(h.rings(1).is_none());
    }

    fn open_message(relid: u32, ring_gpadl: u32, downstream_offset: u32) -> Vec<u8> {
        Open {
            relid,
            open_id: 0x77,
            ring_gpadl,
            target_vcpu: 0,
            downstream_offset,
            user_data: Vec::new(),
        }
        .to_message()
    }

    #[test]
    fn an_open_of_an_unoffered_relid_or_without_a_usable_ring_gpadl_is_refused_and_changes_nothing()
    {
        let mut h = host();
        let pfns: Vec<u64> = (0x3000..0x3008).collect();
        for m in gpadl_messages(1, 0xe0003, &pfns).unwrap() {
            h.handle(&m);
        }
        let refused = |relid| message::open_result(relid, 0x77, OPEN_REFUSED);
        // A relid that was never offered, though its GPADL is fine.
        let out = h.handle(&open_message(9, 0xe0003, 4));
        assert_eq!(out[0].payload, refused(9));
        // An offered relid whose GPADL does not exist.
        let out = h.handle(&open_message(1, 0xdead, 4));
        assert_eq!(out[0].payload, refused(1));
        // An offered relid whose GPADL is incomplete.
        let long: Vec<u64> = (0x4000..0x4000 + 60).collect();
        let parts = gpadl_messages(1, 0xe0004, &long).unwrap();
        h.handle(&parts[0]);
        assert!(h.gpadl_pfns(0xe0004).is_none());
        let out = h.handle(&open_message(1, 0xe0004, 4));
        assert_eq!(out[0].payload, refused(1));
        // A complete GPADL that does not split at the offset into two rings of at least two pages.
        for offset in [0, 1, 7, 8, 9, u32::MAX] {
            let out = h.handle(&open_message(1, 0xe0003, offset));
            assert_eq!(out[0].payload, refused(1), "offset {offset}");
        }
        assert!(h.channels().is_empty());
        // The same GPADL with a good offset is accepted, and a refused re-open leaves that channel as it was.
        assert_eq!(
            h.handle(&open_message(1, 0xe0003, 4))[0].payload,
            message::open_result(1, 0x77, 0)
        );
        assert_eq!(h.channels().len(), 1);
        let out = h.handle(&open_message(1, 0xdead, 4));
        assert_eq!(out[0].payload, refused(1));
        assert_eq!(h.channels().len(), 1, "the earlier open is still there");
        assert!(h.rings(1).is_some());
    }

    #[test]
    fn unload_is_answered_and_forgets_the_connection() {
        let mut h = host();
        h.handle(&contact(6 << 16));
        let out = h.handle(&message::unload());
        assert_eq!(out[0].payload, message::unload_response());
        assert_eq!(h.version(), None);
    }

    #[test]
    fn teardown_is_answered_with_torndown() {
        let mut h = host();
        for m in gpadl_messages(1, 7, &[0x10, 0x11]).unwrap() {
            h.handle(&m);
        }
        let out = h.handle(&message::gpadl_teardown(1, 7));
        assert_eq!(out[0].payload, message::gpadl_torndown(7));
        assert!(h.gpadl_pfns(7).is_none());
    }

    #[test]
    fn garbage_is_ignored() {
        let mut h = host();
        assert!(h.handle(&[]).is_empty());
        assert!(h.handle(&[8, 0, 0, 0]).is_empty());
        assert!(h.handle(&message::channel_message(99, &[])).is_empty());
    }

    #[test]
    fn a_full_negotiation_ends_in_rings_the_host_can_use() {
        let mut h = host();
        let mut mem = SparseMemory::new();
        let pfns: Vec<u64> = (0x4000..0x4008).collect();
        for pfn in &pfns {
            mem.map_page(*pfn);
        }
        h.handle(&contact(5 << 16 | 3));
        h.handle(&message::request_offers());
        for m in gpadl_messages(1, 0xe0004, &pfns).unwrap() {
            h.handle(&m);
        }
        let open = Open {
            relid: 1,
            open_id: 1,
            ring_gpadl: 0xe0004,
            target_vcpu: 0,
            downstream_offset: 4,
            user_data: Vec::new(),
        };
        h.handle(&open.to_message());
        let (send, recv) = h.rings(1).unwrap();
        assert!(recv.write(&mut mem, b"ping...."));
        assert!(send.write(&mut mem, b"pong...."));
        assert_eq!(send.read(&mut mem)[0][16..24], *b"pong....");
        assert_eq!(recv.read(&mut mem)[0][16..24], *b"ping....");
    }
}
