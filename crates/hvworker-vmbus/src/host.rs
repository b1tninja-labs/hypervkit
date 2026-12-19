//! The host side of VMBus negotiation as a state machine: feed it the guest's channel messages, post what it returns.

use std::collections::BTreeMap;

use crate::message::{
    self, GPADL_HEADER_PFNS, GpadlHeader, GuestMessage, Offer, Open, VersionResponse,
};
use crate::probe::{ChannelId, GpadlLookup, Probe, ProbeRecord, ProbeResponder, ProbeStats};
use crate::ring::{PageMemory, Ring, split_gpadl};
use crate::synic::HvMessage;

/// Protocol versions the host accepts (`vmbusr.sys`), as `major << 16 | minor`.
pub const SUPPORTED_VERSIONS: [u32; 11] = [
    6 << 16,
    5 << 16 | 3,
    5 << 16 | 2,
    5 << 16 | 1,
    5 << 16,
    4 << 16 | 1,
    4 << 16,
    3 << 16,
    2 << 16 | 4,
    1 << 16 | 1,
    13,
];

/// Status in a GPADL_CREATED for a GPADL whose ranges did not parse. The host's choice; not observed.
pub const GPADL_FAILED: u32 = u32::MAX;

/// Status in an OPEN_RESULT for an OPEN the host refused because it already tracks [`MAX_CHANNELS`] channels. The
/// host's choice; not observed.
pub const OPEN_REFUSED: u32 = u32::MAX;

/// Most GPADLs the host tracks at once. A guest chooses GPADL handles freely, so without a bound it could make the
/// host hold up to 64 KiB of range bytes per handle for ever. A header for a new handle beyond this is answered with
/// [`GPADL_FAILED`]. The host's choice; the prototype guests use a handful.
pub const MAX_GPADLS: usize = 256;

/// Most channels the host tracks as open at once (the guest chooses the relids). An OPEN for a new relid beyond this
/// is answered with [`OPEN_REFUSED`]. The host's choice.
pub const MAX_CHANNELS: usize = 256;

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
    data: Vec<u8>,
    pfns: Option<Vec<u64>>,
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
            .max()
            .map_or(1, |m| m.saturating_add(1));
        let offer = Offer::new(class, instance, next);
        let id = ChannelId(next);
        self.probes.insert(next, Probe::new(id, &offer, name));
        self.offers.push(offer);
        id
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
    /// caller signals the guest if it wants replies seen; this does not.
    pub fn poll_probes(&mut self, memory: &mut impl PageMemory) -> usize {
        let relids: Vec<u32> = self.probes.keys().copied().collect();
        let mut total = 0;
        for relid in relids {
            let Some((send, recv)) = self.rings(relid) else {
                continue;
            };
            let ring_gpadl = self
                .channels
                .iter()
                .find(|c| c.open.relid == relid)
                .map(|c| c.open.ring_gpadl);
            let table = GpadlTable {
                gpadls: &self.gpadls,
                relid,
                ring_gpadl,
            };
            if let Some(p) = self.probes.get_mut(&relid) {
                total += p.poll(&send, &recv, memory, &table);
            }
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
        let Some(parsed) = GuestMessage::parse(message) else {
            return Vec::new();
        };
        let replies: Vec<Vec<u8>> = match parsed {
            GuestMessage::InitiateContact(c) => {
                let accepted = SUPPORTED_VERSIONS.contains(&c.version);
                if accepted {
                    self.version = Some(c.version);
                }
                vec![VersionResponse::new(accepted).to_message()]
            }
            GuestMessage::RequestOffers => {
                let mut out: Vec<Vec<u8>> = self.offers.iter().map(Offer::to_message).collect();
                out.push(message::all_offers_delivered());
                out
            }
            GuestMessage::GpadlHeader(h) => {
                let replies = self.gpadl_header(&h);
                if !replies.is_empty() {
                    self.note_probe_gpadl(h.gpadl);
                }
                replies
            }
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
                vec![message::unload_response()]
            }
            GuestMessage::RelIdReleased { .. } | GuestMessage::Other(_) => Vec::new(),
        };
        replies.into_iter().filter_map(HvMessage::channel).collect()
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

    fn gpadl_header(&mut self, h: &GpadlHeader) -> Vec<Vec<u8>> {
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
        };
        let reply = Self::finish_gpadl(&mut g, h.relid, h.gpadl);
        self.gpadls.insert(h.gpadl, g);
        reply.into_iter().collect()
    }

    /// If all the range bytes have arrived, parses them and answers GPADL_CREATED.
    fn finish_gpadl(g: &mut Gpadl, relid: u32, gpadl: u32) -> Option<Vec<u8>> {
        if g.data.len() < g.range_len {
            return None;
        }
        match parse_ranges(&g.data, g.range_count) {
            Some(pfns) => {
                g.pfns = Some(pfns);
                Some(message::gpadl_created(relid, gpadl, 0))
            }
            None => Some(message::gpadl_created(relid, gpadl, GPADL_FAILED)),
        }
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
    use crate::message::{HostMessage, InitiateContact, gpadl_messages};
    use crate::ring::SparseMemory;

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
