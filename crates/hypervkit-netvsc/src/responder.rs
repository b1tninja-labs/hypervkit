use std::sync::{Arc, Mutex};

use hypervkit_vmbus::probe::{MAX_REPLIES_PER_PACKET, ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::{Packet, PacketKind};

use super::data::{DataError, parse_rndis_data, rndis_packet_msg};
use super::messages::{completion, init_c, keepalive_c, media_indicate, query_c, reset_c, set_c};
use super::{
    FrameSink, HOST_TXID_BASE, InjectRefused, MAC, MAX_DATA_MESSAGE, MAX_DATA_RANGE_PAGES,
    MAX_DATA_RANGES, MAX_RANGE_PAGES, MAX_RANGES, MAX_RNDIS_REQUEST, NETVSC_MAX_PACKET_UNCONFIRMED,
    NETWORK_CLASS, NVSP_REPLY_LEN, NVSP_STATUS_FAIL, NVSP_VERSION_6_1, NetProfile, NetvscLink,
    NetvscStats, RECV_RING_PAGES, RECV_SECTION_COUNT, RECV_SECTION_RING, RECV_SECTION_SIZE,
    RNDIS_MAX_PACKETS, RNDIS_MAX_PACKETS_WINDOWS, RNDIS_PACKET_HEADER, SEND_SECTION_SIZE,
    STATUS_BUFFER_TOO_SHORT, STATUS_NOT_SUPPORTED, bump, le32, nvsp, rndis, u32_at,
};
use hypervkit_vmbus::probe_spec::{ProbeResponderFactory, ProbeSpec};

/// What the type-9 reader may take from one packet.
#[derive(Clone, Copy)]
struct ReadLimits {
    ranges: usize,
    bytes: usize,
    pages: usize,
}

const CONTROL_LIMITS: ReadLimits = ReadLimits {
    ranges: MAX_RANGES,
    bytes: MAX_RNDIS_REQUEST,
    pages: MAX_RANGE_PAGES,
};

const DATA_LIMITS: ReadLimits = ReadLimits {
    ranges: MAX_DATA_RANGES,
    bytes: MAX_DATA_MESSAGE,
    pages: MAX_DATA_RANGE_PAGES,
};

/// The OIDs a [`NetProfile::WindowsShaped`] responder lists for `OID_GEN_SUPPORTED_LIST`. Each one is answered by
/// `answer_info`; the required ones of `docs/ghidra-netvsc-findings.md` section 4 are all here, and nothing the guest
/// would then ask for and not get (no `0x10203`, `0x1021b`, `0xfd010100`, `0xfa010101`, `0xfc01020b/c/d`).
const WINDOWS_SUPPORTED_OIDS: [u32; 7] = [
    rndis::OID_FRAME_SIZE,
    rndis::OID_LINK_SPEED,
    rndis::OID_MEDIA_CONNECT,
    rndis::OID_PACKET_FILTER,
    rndis::OID_PERMANENT_MAC,
    rndis::OID_CURRENT_MAC,
    rndis::OID_MULTICAST_LIST,
];

/// Answers the NVSP handshake, the RNDIS control requests and the data path; see the module notes.
#[derive(Debug, Default)]
pub struct NetvscResponder {
    stats: NetvscStats,
    shared: Option<Arc<Mutex<NetvscStats>>>,
    recv_gpadl: Option<u32>,
    send_gpadl: Option<u32>,
    /// The id (u16 at payload 8) of the last accepted `RECV_BUF`, echoed as the transfer-page set id.
    recv_set_id: u16,
    pub(super) next_section: u32,
    /// Bit `n` is set while section `n` of the ring holds an answer the guest has not completed.
    in_flight: u32,
    /// (host transaction id of a type-7 packet, section it published, whether it carries a data frame), at most
    /// [`RECV_SECTION_RING`] entries.
    pending: Vec<(u64, u32, bool)>,
    /// Type-7 packets sent, for their transaction ids.
    host_txids: u64,
    /// Where the guest's frames go.
    sink: Option<Box<dyn FrameSink>>,
    link: NetvscLink,
    profile: NetProfile,
    /// Test override of [`NETVSC_MAX_PACKET_UNCONFIRMED`].
    max_packet_override: Option<usize>,
    /// Zero bytes appended after every injected frame's data under [`NetProfile::WindowsShaped`] (the effective pad is at least `P5_MIN_TRAILING_PAD`).
    trailing_pad: usize,
}

impl NetvscResponder {
    /// A responder with fresh counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder that copies its counters to `shared` after every packet.
    #[must_use]
    pub fn with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> Self {
        Self {
            shared: Some(shared),
            ..Self::default()
        }
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> NetvscStats {
        let mut s = self.stats;
        let (queued, refused_full, refused_size) = self.link.counters();
        s.inject_queued = queued;
        s.inject_refused_full = refused_full;
        s.inject_refused_size = refused_size;
        let (requested, superseded) = self.link.media_counters();
        s.media_requested = requested;
        s.media_superseded = superseded;
        s
    }

    /// A responder whose sink and inbound queue are those of `link`.
    #[must_use]
    pub fn with_link(link: NetvscLink) -> Self {
        Self {
            link,
            ..Self::default()
        }
    }

    /// As [`NetvscResponder::with_link`], also publishing counters to `shared` after every packet and poll.
    #[must_use]
    pub fn with_link_and_stats(link: NetvscLink, shared: Arc<Mutex<NetvscStats>>) -> Self {
        Self {
            link,
            shared: Some(shared),
            ..Self::default()
        }
    }

    /// Hands every frame the guest sends to `sink` as well as to the link's default sink.
    #[must_use]
    pub fn with_sink(mut self, sink: Box<dyn FrameSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Selects the guest this responder is shaped for ([`NetProfile::LinuxObserved`] if never called).
    #[must_use]
    pub fn with_profile(mut self, profile: NetProfile) -> Self {
        self.profile = profile;
        self.link.set_max_frame(match profile {
            NetProfile::LinuxObserved => crate::MAX_INJECT_FRAME,
            NetProfile::WindowsShaped => crate::MAX_INJECT_FRAME_WINDOWS,
        });
        self
    }

    /// Lowers the largest host packet payload a [`NetProfile::WindowsShaped`] responder sends (default
    /// [`NETVSC_MAX_PACKET_UNCONFIRMED`]; a larger value is clamped to it). For tests of the size guard.
    #[must_use]
    pub fn with_max_packet_len(mut self, len: usize) -> Self {
        self.max_packet_override = Some(len.min(NETVSC_MAX_PACKET_UNCONFIRMED));
        self
    }

    /// Raises the zero bytes after the frame of every `PACKET_MSG` this responder injects, counted by `MessageLength`
    /// and not by `DataLength`. Only under [`NetProfile::WindowsShaped`] (the other profile's bytes never change). The
    /// effective pad is `max(pad, `[`crate::P5_MIN_TRAILING_PAD`]`)`: a smaller value cannot lower it, because from
    /// decompile (no Windows guest run) the guest drops a message with under 0x24 spare bytes
    /// (`docs/netvsc-validator-ghidra-2026-12-20.md`). A message that no longer fits a receive section is dropped and
    /// counted in [`NetvscStats::inject_pad_dropped`]. Clamped to [`RECV_SECTION_SIZE`].
    #[must_use]
    pub fn with_trailing_pad(mut self, pad: usize) -> Self {
        self.trailing_pad = pad.min(RECV_SECTION_SIZE as usize);
        self
    }

    /// The profile in force.
    #[must_use]
    pub fn profile(&self) -> NetProfile {
        self.profile
    }

    /// A factory whose responders have `profile` and share `link` and publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_profile(
        profile: NetProfile,
        link: NetvscLink,
        shared: Arc<Mutex<NetvscStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(
                Self::with_link_and_stats(link.clone(), Arc::clone(&shared)).with_profile(profile),
            )
        })
    }

    /// The link of this responder (its default sink and its inbound queue).
    #[must_use]
    pub fn link(&self) -> &NetvscLink {
        &self.link
    }

    /// Queues a frame for the guest; see [`NetvscLink::inject_frame`].
    ///
    /// # Errors
    /// [`InjectRefused`] as for [`NetvscLink::inject_frame`].
    pub fn inject_frame(&self, frame: &[u8]) -> Result<(), InjectRefused> {
        self.link.inject_frame(frame)
    }

    /// A factory whose responders share `link` and publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_link(
        link: NetvscLink,
        shared: Arc<Mutex<NetvscStats>>,
    ) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || {
            Box::new(Self::with_link_and_stats(link.clone(), Arc::clone(&shared)))
        })
    }

    /// The GPADL of the accepted receive buffer, `None` before one or after an INIT or revoke.
    #[must_use]
    pub fn recv_gpadl(&self) -> Option<u32> {
        self.recv_gpadl
    }

    /// The GPADL of the send buffer the guest registered, `None` before one or after an INIT or revoke.
    #[must_use]
    pub fn send_gpadl(&self) -> Option<u32> {
        self.send_gpadl
    }

    /// Receive-buffer sections holding an answer the guest has not yet completed.
    #[must_use]
    pub fn sections_in_flight(&self) -> u32 {
        self.in_flight.count_ones()
    }

    /// A factory for [`ProbeSpec::with_responder`].
    #[must_use]
    pub fn factory() -> ProbeResponderFactory {
        ProbeResponderFactory::new(|| Box::new(Self::new()))
    }

    /// A factory whose responders all publish their counters to `shared`.
    #[must_use]
    pub fn factory_with_shared_stats(shared: Arc<Mutex<NetvscStats>>) -> ProbeResponderFactory {
        ProbeResponderFactory::new(move || Box::new(Self::with_shared_stats(Arc::clone(&shared))))
    }

    /// A probe offering the network class with this responder.
    #[must_use]
    pub fn probe_spec(instance: [u8; 16], name: &str) -> ProbeSpec {
        ProbeSpec::new(NETWORK_CLASS, instance, name).with_responder(Self::factory())
    }

    fn publish(&self) {
        if let Some(shared) = &self.shared {
            if let Ok(mut guard) = shared.lock() {
                *guard = self.stats();
            }
        }
    }

    fn handle(&mut self, packet: &Packet, memory: Option<&mut ProbeMemory<'_>>) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        let replies = if packet.kind() == PacketKind::GpaDirect {
            // `rndis` counts its own outcome; without memory nothing can be read.
            if let Some(memory) = memory {
                self.rndis(packet, memory)
            } else {
                bump(&mut self.stats.rndis_dropped);
                Vec::new()
            }
        } else {
            self.handle_other(packet, memory).into_iter().collect()
        };
        self.within_max_packet(replies)
    }

    /// Whether the guest waits for a completion of `packet`: the flag is set and, under
    /// [`NetProfile::WindowsShaped`], the transaction id is not 0 (a completion of an id that is not pending is a
    /// protocol fault in the Windows guest library, `docs/ghidra-vmbkmcl-findings.md` F10).
    fn wants_completion(&self, packet: &Packet) -> bool {
        packet.completion_requested()
            && (self.profile != NetProfile::WindowsShaped || packet.transaction_id != 0)
    }

    /// [`NetProfile::WindowsShaped`]: drops (and counts) every reply whose payload, padding included, is above the
    /// maximum packet size. A type-7 packet's payload is what follows its 16 bytes of transfer-page header and range.
    /// Other profiles keep every reply.
    fn within_max_packet(&mut self, replies: Vec<Reply>) -> Vec<Reply> {
        if self.profile != NetProfile::WindowsShaped {
            return replies;
        }
        let max = self
            .max_packet_override
            .unwrap_or(NETVSC_MAX_PACKET_UNCONFIRMED);
        let mut kept = Vec::with_capacity(replies.len());
        for reply in replies {
            let header = if reply.packet_type == 7 { 16 } else { 0 };
            let len = reply.payload.len().saturating_sub(header);
            if len.div_ceil(8).saturating_mul(8) > max {
                bump(&mut self.stats.refused_oversize);
            } else {
                kept.push(reply);
            }
        }
        kept
    }

    /// Forgets the receive buffer and every section in flight (INIT, a revoke, a refused or replaced RECV_BUF).
    fn reset_sections(&mut self) {
        self.recv_gpadl = None;
        self.next_section = 0;
        self.in_flight = 0;
        self.pending.clear();
    }

    /// A guest completion of one of this responder's type-7 packets frees its section. `status` is the status word of
    /// the guest's `{0x6c, status}` message, if the completion carried one.
    fn release(&mut self, txid: u64, status: Option<u32>) {
        if let Some(i) = self.pending.iter().position(|(t, _, _)| *t == txid) {
            let (_, section, data) = self.pending.swap_remove(i);
            self.in_flight &= !(1u32 << section);
            bump(&mut self.stats.completions_matched);
            if data {
                // The guest's own verdict on a frame we delivered: 1 is success. Which status values the guest
                // sends for which failure is from memory of the Linux driver: unconfirmed.
                if status == Some(1) {
                    bump(&mut self.stats.inject_completed_ok);
                } else {
                    bump(&mut self.stats.inject_completed_other);
                }
                self.stats.last_inject_status = status;
            }
        } else {
            bump(&mut self.stats.completions_unmatched);
        }
    }

    /// The next section of the ring the guest does not own, in rotation order; `None` if all of them are in flight.
    fn free_section(&self) -> Option<u32> {
        (0..RECV_SECTION_RING)
            .map(|i| self.next_section.wrapping_add(i) % RECV_SECTION_RING)
            .find(|s| self.in_flight & (1u32 << s) == 0)
    }

    /// `RECV_BUF`: validates the GPADL when memory access is available, replaces any earlier buffer and answers.
    fn on_recv_buf(&mut self, packet: &Packet, memory: Option<&ProbeMemory<'_>>) -> Option<Reply> {
        let payload = packet.payload();
        let txid = packet.transaction_id;
        let (Some(handle), Some(id)) = (u32_at(payload, 4), payload.get(8..10)) else {
            bump(&mut self.stats.dropped_length);
            return None;
        };
        self.stats.last_recv_gpadl = handle;
        self.reset_sections();
        // With memory access the GPADL must exist (for this channel, see `Host::poll_probes`) and hold the pages
        // the ring needs. Without it (`on_packet`) nothing can be checked here; `write_gpadl` still bounds
        // every write by the GPADL's own length.
        let usable = memory.is_none_or(|m| {
            m.gpadl_pfns(handle)
                .is_some_and(|pfns| pfns.len() >= RECV_RING_PAGES)
        });
        if !usable {
            bump(&mut self.stats.recv_buf_refused);
            return Some(completion(
                txid,
                &[(0, nvsp::SEND_RECV_BUF_COMPLETE), (4, NVSP_STATUS_FAIL)],
            ));
        }
        bump(&mut self.stats.recv_buf);
        self.recv_gpadl = Some(handle);
        self.recv_set_id = u16::from_le_bytes([id[0], id[1]]);
        Some(completion(
            txid,
            &[
                (0, nvsp::SEND_RECV_BUF_COMPLETE),
                (4, 1),
                (8, 1),
                (0xc, 0),
                (0x10, RECV_SECTION_SIZE),
                (0x14, RECV_SECTION_COUNT),
                (0x18, RECV_SECTION_SIZE * RECV_SECTION_COUNT),
            ],
        ))
    }

    /// [`NetProfile::WindowsShaped`]: a synchronous request (`INIT`, `RECV_BUF`, `SEND_BUF`) nobody waits for gets no
    /// reply and changes no state; counts it and returns `true`.
    fn refuses_unawaited(&mut self, kind: u32, packet: &Packet) -> bool {
        let synchronous = matches!(kind, nvsp::INIT | nvsp::SEND_RECV_BUF | nvsp::SEND_SEND_BUF);
        if synchronous
            && self.profile == NetProfile::WindowsShaped
            && !self.wants_completion(packet)
        {
            bump(&mut self.stats.dropped_no_completion);
            return true;
        }
        false
    }

    fn handle_other(
        &mut self,
        packet: &Packet,
        mut memory: Option<&mut ProbeMemory<'_>>,
    ) -> Option<Reply> {
        match packet.kind() {
            PacketKind::Inband => {}
            PacketKind::GpaDirect => return None,
            PacketKind::Completion => {
                bump(&mut self.stats.guest_completions);
                let status = u32_at(packet.payload(), 4);
                self.release(packet.transaction_id, status);
                return None;
            }
            _ => {
                bump(&mut self.stats.dropped_kind);
                return None;
            }
        }
        let payload = packet.payload();
        let Some(kind) = u32_at(payload, 0) else {
            bump(&mut self.stats.dropped_length);
            return None;
        };
        let txid = packet.transaction_id;
        if self.refuses_unawaited(kind, packet) {
            return None;
        }
        match kind {
            nvsp::INIT => {
                let (Some(min), Some(max)) = (u32_at(payload, 4), u32_at(payload, 8)) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                self.stats.last_init_range = (min, max);
                // A new session: whatever the guest registered before is forgotten.
                self.reset_sections();
                self.send_gpadl = None;
                if min <= NVSP_VERSION_6_1 && NVSP_VERSION_6_1 <= max {
                    bump(&mut self.stats.init_accepted);
                    Some(completion(
                        txid,
                        &[(0, nvsp::INIT_COMPLETE), (4, NVSP_VERSION_6_1), (12, 1)],
                    ))
                } else {
                    bump(&mut self.stats.init_refused);
                    Some(completion(txid, &[(0, nvsp::INIT_COMPLETE)]))
                }
            }
            nvsp::SEND_NDIS_CONFIG => {
                bump(&mut self.stats.ndis_config);
                None
            }
            nvsp::SEND_RNDIS_PKT => {
                // A frame placed in a send-buffer section: read and handed to the sink if it is well formed; either
                // way the packet is completed, if the guest asked for a completion.
                self.inband_data(packet, memory.as_deref_mut());
                if self.wants_completion(packet) {
                    bump(&mut self.stats.data_completed);
                    Some(completion(
                        txid,
                        &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
                    ))
                } else {
                    bump(&mut self.stats.completions_not_requested);
                    None
                }
            }
            nvsp::SEND_NDIS_VER => {
                bump(&mut self.stats.ndis_ver);
                None
            }
            nvsp::SEND_RECV_BUF => self.on_recv_buf(packet, memory.as_deref()),
            nvsp::SEND_SEND_BUF => {
                let Some(handle) = u32_at(payload, 4) else {
                    bump(&mut self.stats.dropped_length);
                    return None;
                };
                bump(&mut self.stats.send_buf);
                self.stats.last_send_gpadl = handle;
                self.send_gpadl = Some(handle);
                Some(completion(
                    txid,
                    &[
                        (0, nvsp::SEND_SEND_BUF_COMPLETE),
                        (4, 1),
                        (8, SEND_SECTION_SIZE),
                    ],
                ))
            }
            nvsp::REVOKE_RECV_BUF => {
                // Whether the guest asks for a completion of a revoke is not in the note; none is sent.
                bump(&mut self.stats.revoke_recv_buf);
                self.reset_sections();
                None
            }
            nvsp::REVOKE_SEND_BUF => {
                bump(&mut self.stats.revoke_send_buf);
                self.send_gpadl = None;
                None
            }
            _ => {
                bump(&mut self.stats.dropped_other_type);
                None
            }
        }
    }
}

/// Why a type-9 packet was not answered.
enum Reject {
    Layout,
    Memory,
}

/// Why a [`NetProfile::WindowsShaped`] type-9 data packet gave no message.
enum DataReject {
    /// The ranges, as for a control packet.
    Read(Reject),
    /// The NVSP section index and size contradict each other, or are missing.
    Shape,
    /// The section is outside the send buffer or the size over the section.
    Section,
}

impl NetvscResponder {
    /// Reads the RNDIS request out of a type-9 packet's ranges.
    fn read_request(
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
        limits: ReadLimits,
    ) -> Result<Vec<u8>, Reject> {
        let b = &packet.bytes;
        let nvsp_at = usize::from(packet.data_offset) * 8;
        let nvsp = b
            .get(nvsp_at..)
            .filter(|n| n.len() >= 12)
            .ok_or(Reject::Layout)?;
        if u32_at(nvsp, 0) != Some(nvsp::SEND_RNDIS_PKT) {
            return Err(Reject::Layout);
        }
        let count =
            usize::try_from(u32_at(b, 0x14).ok_or(Reject::Layout)?).map_err(|_| Reject::Layout)?;
        if count == 0 || count > limits.ranges {
            return Err(Reject::Layout);
        }
        let mut pos = 0x18usize;
        let mut request = Vec::new();
        for _ in 0..count {
            let len = u32_at(b, pos).ok_or(Reject::Layout)?;
            let offset = u32_at(b, pos + 4).ok_or(Reject::Layout)?;
            let len = usize::try_from(len).map_err(|_| Reject::Layout)?;
            let offset = usize::try_from(offset).map_err(|_| Reject::Layout)?;
            if len == 0 || offset >= 4096 || request.len() + len > limits.bytes {
                return Err(Reject::Layout);
            }
            let pages = (offset + len).div_ceil(4096);
            let end = pos + 8 + 8 * pages;
            if pages > limits.pages || end > nvsp_at {
                return Err(Reject::Layout);
            }
            let mut left = len;
            for i in 0..pages {
                let at = pos + 8 + 8 * i;
                let pfn = b
                    .get(at..at + 8)
                    .and_then(|s| s.try_into().ok())
                    .map(u64::from_le_bytes)
                    .ok_or(Reject::Layout)?;
                let start = if i == 0 { offset } else { 0 };
                let n = (4096 - start).min(left);
                let gpa = pfn
                    .checked_mul(4096)
                    .and_then(|g| g.checked_add(start as u64))
                    .ok_or(Reject::Layout)?;
                let got = memory.read_gpa(gpa, n).map_err(|_| Reject::Memory)?;
                request.extend_from_slice(&got);
                left -= n;
            }
            pos = end;
        }
        Ok(request)
    }

    /// The RNDIS response to a request message, if the type has one.
    fn respond(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let req_id = u32_at(msg, 8)?;
        match u32_at(msg, 0)? {
            rndis::INIT => {
                bump(&mut self.stats.rndis_init);
                let max_packets = match self.profile {
                    NetProfile::LinuxObserved => RNDIS_MAX_PACKETS,
                    NetProfile::WindowsShaped => RNDIS_MAX_PACKETS_WINDOWS,
                };
                Some(init_c(req_id, max_packets))
            }
            rndis::QUERY => {
                let oid = u32_at(msg, 0xc)?;
                bump(&mut self.stats.rndis_query);
                self.stats.last_query_oid = oid;
                Some(Self::query_answer(msg, req_id, oid, self.profile))
            }
            rndis::SET => {
                let oid = u32_at(msg, 0xc)?;
                bump(&mut self.stats.rndis_set);
                self.stats.last_set_oid = oid;
                let status = match oid {
                    rndis::OID_OFFLOAD_PARAMS | rndis::OID_PACKET_FILTER => 0,
                    rndis::OID_MULTICAST_LIST if self.profile == NetProfile::WindowsShaped => 0,
                    _ => STATUS_NOT_SUPPORTED,
                };
                Some(set_c(req_id, status))
            }
            // The rest is answered only for a Windows guest; for the Linux-observed bytes these stay unanswered.
            rndis::KEEPALIVE if self.profile == NetProfile::WindowsShaped => {
                bump(&mut self.stats.rndis_keepalive);
                Some(keepalive_c(req_id))
            }
            rndis::RESET if self.profile == NetProfile::WindowsShaped => Some(reset_c()),
            rndis::DIRECT_OID if self.profile == NetProfile::WindowsShaped => {
                // The layout of QUERY, answered with the layout of QUERY_C under type `0x80000009`.
                let oid = u32_at(msg, 0xc)?;
                let mut answer = Self::query_answer(msg, req_id, oid, self.profile);
                le32(&mut answer, 0, rndis::DIRECT_OID_C);
                Some(answer)
            }
            _ => None,
        }
    }

    fn query_answer(msg: &[u8], req_id: u32, oid: u32, profile: NetProfile) -> Vec<u8> {
        let Some(info) = Self::answer_info(msg, oid, profile) else {
            return query_c(req_id, STATUS_NOT_SUPPORTED, &[]);
        };
        // A Windows guest rejects an answer longer than the buffer it passed (`info_buflen @0x10` of the request).
        if profile == NetProfile::WindowsShaped {
            let room = u32_at(msg, 0x10).and_then(|n| usize::try_from(n).ok());
            if room.is_none_or(|room| info.len() > room) {
                return query_c(req_id, STATUS_BUFFER_TOO_SHORT, &[]);
            }
        }
        query_c(req_id, 0, &info)
    }

    /// The info of the answer to a query of `oid`, `None` if the OID is not answered under `profile`.
    fn answer_info(msg: &[u8], oid: u32, profile: NetProfile) -> Option<Vec<u8>> {
        let windows = profile == NetProfile::WindowsShaped;
        Some(match oid {
            rndis::OID_FRAME_SIZE => 1500u32.to_le_bytes().to_vec(),
            rndis::OID_PERMANENT_MAC => MAC.to_vec(),
            rndis::OID_MEDIA_CONNECT => 0u32.to_le_bytes().to_vec(),
            rndis::OID_LINK_SPEED => 10_000_000u32.to_le_bytes().to_vec(),
            rndis::OID_OFFLOAD_CAPS => {
                // The request carries an NDIS object header {type, revision, size u16} at the start of its info buffer
                // (`info_buf_offset` is from `req_id`, so the info is at `8 + offset`); answer with the same revision
                // and the size it asks for, clamped to what the guest accepts, and a zero body (no offload).
                let at = u32_at(msg, 0x14)
                    .and_then(|o| usize::try_from(o).ok())
                    .and_then(|o| o.checked_add(8));
                let (revision, size) = at
                    .and_then(|at| msg.get(at..at.checked_add(4)?))
                    .map_or((1, 0x70), |h| {
                        (h[1].max(1), usize::from(u16::from_le_bytes([h[2], h[3]])))
                    });
                let size = size.clamp(0x70, 0x9c);
                let mut info = vec![0u8; size];
                info[0] = 0xa7;
                info[1] = revision;
                info[2..4].copy_from_slice(&u16::try_from(size).unwrap_or(0x70).to_le_bytes());
                info
            }
            rndis::OID_SUPPORTED_LIST if windows => WINDOWS_SUPPORTED_OIDS
                .iter()
                .flat_map(|o| o.to_le_bytes())
                .collect(),
            rndis::OID_CURRENT_MAC if windows => MAC.to_vec(),
            // No filter is remembered: the guest sets one and never needs it read back; 0 is "none".
            rndis::OID_PACKET_FILTER if windows => 0u32.to_le_bytes().to_vec(),
            // An empty multicast list.
            rndis::OID_MULTICAST_LIST if windows => Vec::new(),
            _ => return None,
        })
    }

    /// The `{0x6c, 1}` completion of a guest packet, if it asked for one.
    fn ack(&self, packet: &Packet) -> Option<Reply> {
        self.wants_completion(packet).then(|| {
            completion(
                packet.transaction_id,
                &[(0, nvsp::SEND_RNDIS_PKT_COMPLETE), (4, 1)],
            )
        })
    }

    /// An error path: the reason counter was bumped by the caller; the guest's packet is still completed if it asked.
    fn fail(&mut self, ack: Option<Reply>) -> Vec<Reply> {
        if let Some(ack) = ack {
            bump(&mut self.stats.rndis_error_completed);
            vec![ack]
        } else {
            bump(&mut self.stats.rndis_dropped);
            Vec::new()
        }
    }

    /// One type-9 packet: read the request, build the answer, write it to the receive buffer, return the type-7 packet
    /// and the completion. Every outcome is counted exactly once: `rndis_answered`, `rndis_data_completed`,
    /// `completions_not_requested`, `rndis_error_completed` or `rndis_dropped`. A failure still completes the guest's
    /// packet (if it asked), so its send path does not fill up.
    fn rndis(&mut self, packet: &Packet, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let ack = self.ack(packet);
        let nvsp = packet.payload();
        if u32_at(nvsp, 0) != Some(nvsp::SEND_RNDIS_PKT) || nvsp.len() < 12 {
            bump(&mut self.stats.rndis_bad_layout);
            return self.fail(ack);
        }
        // The NVSP message: channel type @4 (0 = data, 1 = control), the send-buffer index @8.
        let channel_type = u32_at(nvsp, 4).unwrap_or(u32::MAX);
        if channel_type == 0 {
            return self.data_gpa_direct(packet, memory, ack);
        }
        if channel_type != 1 {
            return if ack.is_some() {
                bump(&mut self.stats.rndis_data_completed);
                ack.into_iter().collect()
            } else {
                bump(&mut self.stats.completions_not_requested);
                Vec::new()
            };
        }
        let request = match Self::read_request(packet, memory, CONTROL_LIMITS) {
            Ok(r) => r,
            Err(Reject::Layout) => {
                bump(&mut self.stats.rndis_bad_layout);
                return self.fail(ack);
            }
            Err(Reject::Memory) => {
                bump(&mut self.stats.rndis_memory_errors);
                return self.fail(ack);
            }
        };
        let length = u32_at(&request, 4).and_then(|l| usize::try_from(l).ok());
        let Some(length) = length.filter(|l| (12..=request.len()).contains(l)) else {
            bump(&mut self.stats.rndis_bad_layout);
            return self.fail(ack);
        };
        let message = &request[..length];
        let Some(response) = self.respond(message) else {
            if ack.is_some() {
                bump(&mut self.stats.rndis_completed_only);
                bump(&mut self.stats.rndis_answered);
            } else {
                bump(&mut self.stats.completions_not_requested);
            }
            return ack.into_iter().collect();
        };
        let Some(handle) = self.recv_gpadl else {
            bump(&mut self.stats.rndis_memory_errors);
            return self.fail(ack);
        };
        let Some(section) = self.free_section() else {
            bump(&mut self.stats.rndis_no_section);
            return self.fail(ack);
        };
        let offset = section * RECV_SECTION_SIZE;
        if response.len() > RECV_SECTION_SIZE as usize
            || memory
                .write_gpadl(handle, offset as usize, &response)
                .is_err()
        {
            bump(&mut self.stats.rndis_memory_errors);
            return self.fail(ack);
        }
        let transfer = self.publish_section(section, response.len(), 1);
        bump(&mut self.stats.rndis_answered);
        let mut replies = vec![transfer];
        replies.extend(ack);
        replies
    }

    /// Marks `section` the guest's and returns the type-7 packet that publishes `len` bytes of it: set id the id of
    /// the accepted `RECV_BUF`, one range at the section, NVSP `SEND_RNDIS_PKT` of `channel_type` (1 control, 0 data).
    /// The section stays the guest's until it completes the packet.
    fn publish_section(&mut self, section: u32, len: usize, channel_type: u32) -> Reply {
        let offset = section * RECV_SECTION_SIZE;
        self.next_section = (section + 1) % RECV_SECTION_RING;
        let txid = HOST_TXID_BASE.wrapping_add(self.host_txids);
        self.host_txids = self.host_txids.wrapping_add(1);
        self.in_flight |= 1u32 << section;
        self.pending.push((txid, section, channel_type == 0));
        // Transfer-page packet payload: set id u16 @0, sender-owns u8 @2, range count u32 @4, one range
        // {byte count, byte offset} @8, then the NVSP message (data offset 4, i.e. 32 bytes into the packet).
        let mut payload = vec![0u8; 16 + NVSP_REPLY_LEN];
        payload[0..2].copy_from_slice(&self.recv_set_id.to_le_bytes());
        payload[2] = 1;
        le32(&mut payload, 4, 1);
        le32(&mut payload, 8, u32::try_from(len).unwrap_or(0));
        le32(&mut payload, 12, offset);
        le32(&mut payload, 16, nvsp::SEND_RNDIS_PKT);
        le32(&mut payload, 20, channel_type);
        le32(&mut payload, 24, u32::MAX);
        Reply {
            packet_type: 7,
            flags: 1,
            transaction_id: txid,
            payload,
        }
    }

    /// A data packet of any kind is done: the guest's completion, or the note that it asked for none.
    fn data_done(&mut self, ack: Option<Reply>) -> Vec<Reply> {
        if ack.is_some() {
            bump(&mut self.stats.rndis_data_completed);
        } else {
            bump(&mut self.stats.completions_not_requested);
        }
        ack.into_iter().collect()
    }

    /// Counts a data message that gave no frame.
    fn malformed(&mut self, why: DataError) {
        bump(&mut self.stats.data_malformed);
        bump(match why {
            DataError::Truncated | DataError::BadLayout => &mut self.stats.data_bad_layout,
            DataError::NotPacketMsg => &mut self.stats.data_not_packet_msg,
            DataError::FrameTooShort => &mut self.stats.data_frame_too_short,
            DataError::FrameTooLong => &mut self.stats.data_frame_too_long,
        });
    }

    /// A frame reaches the sinks.
    fn deliver(&mut self, frame: &[u8]) {
        bump(&mut self.stats.data_frames);
        self.stats.data_bytes = self
            .stats
            .data_bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
        self.link.sink.clone().on_frame(frame);
        if let Some(sink) = self.sink.as_mut() {
            sink.on_frame(frame);
        }
    }

    /// A type-9 packet of channel type 0: the RNDIS `PACKET_MSG` is in the ranges. Never answers with anything but the
    /// guest's completion; every outcome is counted once here and once as a completion.
    fn data_gpa_direct(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
        ack: Option<Reply>,
    ) -> Vec<Reply> {
        // Linux-observed: the ranges alone, as ever. Windows-shaped: the NVSP section index and size say whether a
        // send-buffer section leads the message (a hybrid send, `docs/ghidra-netvsc-datapath-findings.md` S3(c)).
        let read = if self.profile == NetProfile::WindowsShaped {
            self.read_data_message(packet, memory)
        } else {
            Self::read_request(packet, memory, DATA_LIMITS).map_err(DataReject::Read)
        };
        match read {
            Ok(message) => match parse_rndis_data(&message) {
                Ok(frame) => self.deliver(frame),
                Err(why) => self.malformed(why),
            },
            Err(DataReject::Read(Reject::Layout)) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_bad_layout);
            }
            Err(DataReject::Read(Reject::Memory)) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_unreadable);
            }
            Err(DataReject::Shape) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_hybrid_bad_shape);
            }
            Err(DataReject::Section) => {
                bump(&mut self.stats.data_malformed);
                bump(&mut self.stats.data_bad_section);
            }
        }
        self.data_done(ack)
    }

    /// The message of a type-9 data packet under [`NetProfile::WindowsShaped`]: NVSP `index @8` and `size @0xc`.
    /// `0xffffffff` and 0 is the all-ranges shape; any other index is a hybrid send, the first `size` bytes of that
    /// send-buffer section followed by the ranges. Every other combination is refused.
    fn read_data_message(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Result<Vec<u8>, DataReject> {
        let nvsp = packet.payload();
        let (Some(index), Some(size)) = (u32_at(nvsp, 8), u32_at(nvsp, 0xc)) else {
            return Err(DataReject::Shape);
        };
        if index == u32::MAX {
            if size != 0 {
                return Err(DataReject::Shape);
            }
            return Self::read_request(packet, memory, DATA_LIMITS).map_err(DataReject::Read);
        }
        let section_size = usize::try_from(SEND_SECTION_SIZE).unwrap_or(0);
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size == 0 {
            return Err(DataReject::Shape);
        }
        if size > section_size {
            return Err(DataReject::Section);
        }
        let Some(handle) = self.send_gpadl else {
            return Err(DataReject::Read(Reject::Memory));
        };
        let Some(sections) = memory
            .gpadl_pfns(handle)
            .map(|pfns| pfns.len().saturating_mul(4096) / section_size.max(1))
        else {
            return Err(DataReject::Read(Reject::Memory));
        };
        let section = usize::try_from(index).unwrap_or(usize::MAX);
        if section >= sections {
            return Err(DataReject::Section);
        }
        let Some(at) = section.checked_mul(section_size) else {
            return Err(DataReject::Section);
        };
        let mut message = memory
            .read_gpadl(handle, at, size)
            .map_err(|_| DataReject::Read(Reject::Memory))?;
        // The ranges may add at most what is left of the message cap.
        let limits = ReadLimits {
            bytes: MAX_DATA_MESSAGE - size.min(MAX_DATA_MESSAGE),
            ..DATA_LIMITS
        };
        let rest = Self::read_request(packet, memory, limits).map_err(DataReject::Read)?;
        message.extend_from_slice(&rest);
        bump(&mut self.stats.data_hybrid);
        Ok(message)
    }

    /// An inband `SEND_RNDIS_PKT`: `channel type @4`, `send-buffer section index @8`, `section size @0xc`. The message
    /// is read from the send buffer's GPADL if the section and size are inside it. Counts its own outcome; the caller
    /// completes the packet.
    fn inband_data(&mut self, packet: &Packet, memory: Option<&mut ProbeMemory<'_>>) {
        let payload = packet.payload();
        let (Some(channel_type), Some(index), Some(size)) =
            (u32_at(payload, 4), u32_at(payload, 8), u32_at(payload, 0xc))
        else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_bad_layout);
            return;
        };
        let (Some(memory), Some(handle)) = (memory, self.send_gpadl) else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_unreadable);
            return;
        };
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let sections = memory.gpadl_pfns(handle).map(|pfns| {
            pfns.len().saturating_mul(4096)
                / usize::try_from(SEND_SECTION_SIZE).unwrap_or(usize::MAX)
        });
        let section = usize::try_from(index).unwrap_or(usize::MAX);
        let at = section.checked_mul(usize::try_from(SEND_SECTION_SIZE).unwrap_or(0));
        // Channel type 0 only; index and size inside the section count and size the host advertised, the frame cap
        // and no smaller than a RNDIS header; every product checked.
        let ok = channel_type == 0
            && sections.is_some_and(|n| section < n)
            && at.is_some()
            && (RNDIS_PACKET_HEADER..=MAX_DATA_MESSAGE).contains(&size)
            && size <= usize::try_from(SEND_SECTION_SIZE).unwrap_or(0);
        let Some(at) = at.filter(|_| ok) else {
            bump(&mut self.stats.data_malformed);
            // An unknown send buffer is not the guest's doing.
            bump(if sections.is_none() {
                &mut self.stats.data_unreadable
            } else {
                &mut self.stats.data_bad_section
            });
            return;
        };
        let Ok(message) = memory.read_gpadl(handle, at, size) else {
            bump(&mut self.stats.data_malformed);
            bump(&mut self.stats.data_unreadable);
            return;
        };
        match parse_rndis_data(&message) {
            Ok(frame) => self.deliver(frame),
            Err(why) => self.malformed(why),
        }
    }

    /// Publishes the pending media indication, if any, as a 20-byte `INDICATE_STATUS` in a free receive section.
    /// [`NetProfile::LinuxObserved`] discards the request (its bytes never change); with no receive buffer or no free
    /// section the request stays pending; a failing write drops it.
    fn originate_media(&mut self, memory: &mut ProbeMemory<'_>, replies: &mut Vec<Reply>) {
        let Some(up) = self.link.pending_media() else {
            return;
        };
        if self.profile != NetProfile::WindowsShaped {
            if self.link.clear_media(up) {
                bump(&mut self.stats.media_refused_profile);
            }
            return;
        }
        let Some(handle) = self.recv_gpadl else {
            bump(&mut self.stats.media_no_buffer);
            return;
        };
        let Some(section) = self.free_section() else {
            bump(&mut self.stats.media_no_section);
            return;
        };
        let message = media_indicate(up);
        let offset = usize::try_from(section * RECV_SECTION_SIZE).unwrap_or(usize::MAX);
        if memory.write_gpadl(handle, offset, &message).is_err() {
            bump(&mut self.stats.media_write_errors);
            self.link.clear_media(up);
            return;
        }
        // A newer, different request made meanwhile stays pending and goes out at the next poll, in order.
        self.link.clear_media(up);
        bump(&mut self.stats.media_published);
        replies.push(self.publish_section(section, message.len(), 1));
    }

    /// Writes queued frames into free receive sections and publishes each as a type-7 packet. A frame that finds no
    /// receive buffer or no free section stays queued and the poll is counted; at most
    /// [`MAX_REPLIES_PER_PACKET`] frames per poll.
    fn originate(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let mut replies = Vec::new();
        self.originate_media(memory, &mut replies);
        let pad = if self.profile == NetProfile::WindowsShaped {
            self.trailing_pad.max(crate::P5_MIN_TRAILING_PAD)
        } else {
            0
        };
        while replies.len() < MAX_REPLIES_PER_PACKET {
            let Some((frame, epoch)) = self.link.front() else {
                break;
            };
            let Some(handle) = self.recv_gpadl else {
                bump(&mut self.stats.inject_no_buffer);
                break;
            };
            let Some(section) = self.free_section() else {
                bump(&mut self.stats.inject_no_section);
                break;
            };
            let message = rndis_packet_msg(&frame, pad);
            let offset = usize::try_from(section * RECV_SECTION_SIZE).unwrap_or(usize::MAX);
            // The queue holds only frames `inject_frame` accepted, which fit a section; checked again here.
            let fits = message.len() <= RECV_SECTION_SIZE as usize;
            if !self.link.pop_claimed(epoch) {
                // A reset took the frame between the read and now; publishing it would deliver a frame from
                // before the reset, and popping again would drop one nobody read.
                continue;
            }
            if !fits && frame.len() + RNDIS_PACKET_HEADER <= RECV_SECTION_SIZE as usize {
                // Only the pad made it too long.
                bump(&mut self.stats.inject_pad_dropped);
                break;
            }
            if !fits || memory.write_gpadl(handle, offset, &message).is_err() {
                bump(&mut self.stats.inject_write_errors);
                // A failing write (a receive buffer the guest unmapped, a spent budget) is not retried this poll.
                break;
            }
            bump(&mut self.stats.inject_published);
            replies.push(self.publish_section(section, message.len(), 0));
        }
        replies
    }
}

impl ProbeResponder for NetvscResponder {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let replies = self.handle(packet, None);
        self.publish();
        replies
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        let replies = self.handle(packet, Some(memory));
        self.publish();
        replies
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let replies = self.originate(memory);
        let replies = self.within_max_packet(replies);
        self.publish();
        replies
    }
}
