//! The host side of the integration-component exchanges the prototype drove: version negotiation, then one heartbeat
//! request on the heartbeat channel or one time-sync message on the time-sync channel.
//!
//! An [`IcChannel`] is one opened VMBus channel seen from the host: it reads the guest's send ring and writes the guest's
//! receive ring. It is a small state machine ([`IcChannel::stage`]) stepped by [`IcChannel::service`] and holds no
//! reference to a partition: the caller raises the guest's event flag through the closure it passes in.
//!
//! A channel speaks the [`IcProfile::LinuxObserved`] dialect by default: exactly the bytes the Linux runs recorded in
//! `docs/vmbus-observed.md`. [`IcChannel::with_profile`] selects [`IcProfile::WindowsShaped`], which follows the decompile
//! of the Windows guest's `icsvc.dll` (`docs/ghidra-icsvc-findings.md` sections 3 to 6, "confirmed by decompile"): a
//! negotiation header of 0.0 and 0.0, a 16-byte heartbeat request, a 24-byte time-sync sample taken from a
//! [`ClockSource`] the caller supplies (there is no constant-time default), and a UTF-16 shutdown message. **No Windows
//! guest has run**; nothing here is observed from one.

use crate::engine::{
    DisconnectReason, EngineConfig, Event, IcEngine, Service, ShutdownOutcome, TimeSyncEvent,
};
use crate::proto::timesync::{self, ClockSource, TimeSample};
use crate::proto::{self as ic, IcHeader, IcProfile, IcVersion, IcVersions};
use crate::proto::{HEARTBEAT_CLASS, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS};
use crate::{EngineReport, HarvestedPool, MAX_ENGINE_HARVESTS, MAX_ENGINE_LOG_LINES};
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus_protocol::Ring;
use std::sync::Arc;
use std::time::Duration;

/// IC message type of time synchronisation (0 negotiate, 1 heartbeat, 2 KVP, 3 shutdown, 4 time sync, 5 VSS, 7 guest
/// service).
pub const TIMESYNC_TYPE: u16 = 4;

/// Message versions the host offers for shutdown (the guest picks the highest it also supports).
const SHUTDOWN_MESSAGE_VERSIONS: [(u16, u16); 4] = [(1, 0), (3, 0), (3, 1), (3, 2)];
/// Message versions the host offers for KVP (the versions the hyperward note read from the host's own constructor).
const KVP_MESSAGE_VERSIONS: [(u16, u16); 3] = [(3, 0), (4, 0), (5, 0)];

/// How long after the open the host sends its negotiation request (the prototype's 300 ms).
pub const NEGOTIATE_DELAY: Duration = Duration::from_millis(300);

/// How long a channel under [`HostPolicy::immediate_negotiation`](crate::engine::HostPolicy::immediate_negotiation) waits for the guest's negotiation reply
/// before it sends the request again (`docs/ic-host-side-ghidra-2026-12-20.md` section 6 item 6; from decompile of the
/// host binaries, no Windows guest has run).
pub const HOST_NEGOTIATE_RETRY: Duration = Duration::from_secs(60);

/// How long a negotiation request may go unanswered before the channel logs the state of its ring, once.
const UNANSWERED_AFTER: Duration = Duration::from_secs(3);

/// Most packets one [`IcChannel::service`] pass takes from the guest's ring; the rest wait for the next pass. The guest
/// chooses how many it writes, so without a bound a pass could be made to read a whole ring. The host's choice.
pub const MAX_PACKETS_PER_PASS: usize = 64;

/// Longest packet, in bytes with its descriptor, a pass reads; a longer one stays in the ring and so does everything
/// behind it (an IC message is a few dozen bytes). The host's choice.
pub const MAX_PACKET_BYTES: usize = 4096;

/// Most guest packets one channel writes log lines for over its life (two lines each, and a third for a negotiation
/// reply it refuses); later packets are still handled. The host's choice.
pub const MAX_LOGGED_PACKETS: u32 = 32;

/// Bytes before the IC header in a ring packet: the 16-byte packet descriptor and the 8-byte pipe header.
const IC_AT: usize = 16 + 8;

/// Which integration component a channel carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcKind {
    /// Heartbeat: the host sends a sequence number, the guest answers with it plus one.
    Heartbeat,
    /// Time synchronisation: the host sends a time sample, the guest answers with a status.
    TimeSync,
    /// Shutdown: after negotiation the host may send a [`ic::shutdown::ShutdownRequest`]; the guest answers with a status.
    Shutdown,
    /// Data exchange (KVP): after negotiation the host may send one request (an enumerate, for the probe).
    Kvp,
}

impl IcKind {
    /// The component a device class GUID (mixed-endian bytes) names, if it is one of the four.
    #[must_use]
    pub fn from_class(class: &[u8; 16]) -> Option<Self> {
        if *class == HEARTBEAT_CLASS {
            Some(Self::Heartbeat)
        } else if *class == TIMESYNC_CLASS {
            Some(Self::TimeSync)
        } else if *class == SHUTDOWN_CLASS {
            Some(Self::Shutdown)
        } else if *class == KVP_CLASS {
            Some(Self::Kvp)
        } else {
            None
        }
    }

    /// Whether the exchange stops at stage 3 (negotiated) until the host decides to send a request, rather than sending
    /// its one request straight after the negotiation.
    const fn waits_for_the_host(self) -> bool {
        matches!(self, Self::Shutdown | Self::Kvp)
    }

    /// The message versions the negotiation request offers (the Linux-observed lists).
    #[cfg(test)]
    fn message_versions(self) -> Vec<IcVersion> {
        self.message_versions_for(IcProfile::LinuxObserved)
    }

    /// The message versions the negotiation request of `profile` offers: as [`Self::message_versions`] except that a
    /// Windows-shaped offer is the host's own list (`docs/ic-host-side-ghidra-2026-12-20.md` section 3, from decompile, no
    /// Windows guest run): heartbeat 3.0 and 3.1, time sync 1.0, 3.0 and 4.0.
    fn message_versions_for(self, profile: IcProfile) -> Vec<IcVersion> {
        if profile == IcProfile::WindowsShaped {
            match self {
                Self::TimeSync => return timesync::HOST_OFFERED_MESSAGE_VERSIONS.to_vec(),
                Self::Heartbeat => return ic::heartbeat::HOST_OFFERED_MESSAGE_VERSIONS.to_vec(),
                Self::Shutdown | Self::Kvp => {}
            }
        }
        let pairs: &[(u16, u16)] = match self {
            Self::Shutdown => &SHUTDOWN_MESSAGE_VERSIONS,
            Self::Kvp => &KVP_MESSAGE_VERSIONS,
            Self::Heartbeat | Self::TimeSync => &[(3, 0), (4, 0)],
        };
        pairs.iter().map(|&(a, b)| IcVersion::new(a, b)).collect()
    }
}

/// What the exchanges have shown so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcResults {
    /// The sequence number in the guest's heartbeat reply (the request carries 1, so a working guest gives 2).
    pub heartbeat_reply: Option<u64>,
    /// Whether the guest answered a time-sync message with status zero.
    pub timesync_ok: bool,
    /// The guest answered the shutdown channel's negotiation with status zero and a version pair.
    pub shutdown_negotiated: bool,
    /// The status in the guest's reply to the shutdown request (`Some(0)` is acceptance); `None` until it replied.
    pub shutdown_reply: Option<u32>,
    /// The guest answered the KVP channel's negotiation with status zero and a version pair.
    pub kvp_negotiated: bool,
    /// The status in the guest's reply to the KVP probe request; `None` until it replied. With no daemon answering, the
    /// guest driver itself fails the request with `0x80004005` after its timeout (`docs/kvp-investigation.md` section 8).
    pub kvp_reply: Option<u32>,
}

/// A shared clock a Windows-shaped time-sync channel reads its samples from.
#[derive(Clone)]
struct SharedClock(Arc<dyn ClockSource + Send + Sync>);

impl std::fmt::Debug for SharedClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedClock")
    }
}

/// One opened channel, from the host's side.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent wishes of one exchange, not a state machine: `stage` is that
pub struct IcChannel {
    /// The channel's relative id.
    pub relid: u32,
    /// The component it carries.
    pub kind: IcKind,
    send: Ring,
    recv: Ring,
    opened: Duration,
    /// 0 waiting to negotiate, 1 negotiation sent, 2 request sent, 3 answered. For shutdown and KVP, which wait for the
    /// host to decide: 3 negotiated and idle, 4 request sent, 5 request answered.
    pub stage: u8,
    /// The framework and message versions the guest's negotiation reply chose (shutdown and KVP only).
    versions: Option<(IcVersion, IcVersion)>,
    /// A shutdown request is wanted as soon as the channel is negotiated.
    request_pending: bool,
    /// Clock time at which a shutdown request becomes due.
    request_at: Option<Duration>,
    /// Send a KVP enumerate request as soon as the channel is negotiated.
    probe: bool,
    /// The unanswered-negotiation note has been logged.
    diagnosed: bool,
    /// Guest packets whose log lines were written, up to [`MAX_LOGGED_PACKETS`].
    logged_packets: u32,
    /// The packet being handled came after the last logged one: a refused negotiation reply writes no line. A guest can
    /// repeat such a reply for ever, since it leaves the channel at stage 1.
    refusals_muted: bool,
    /// Guest packets this channel took from its ring over its life.
    packets_read: u64,
    /// Which guest's dialect the channel speaks; the default is the Linux-observed one.
    profile: IcProfile,
    /// The clock a Windows-shaped time-sync sample is read from; `None` sends no sample.
    clock: Option<SharedClock>,
    /// The channel only negotiates and hands the rest to the monitor's [`IcEngine`] (see [`Self::with_engine`]).
    engine: bool,
    /// Versions the negotiation just chose, until the monitor takes them ([`Self::take_negotiated`]); engine mode only.
    new_versions: Option<IcVersions>,
    /// IC messages (pipe header stripped) the guest wrote after the negotiation, until the monitor takes them
    /// ([`Self::take_inbox`]); engine mode only. At most [`MAX_PACKETS_PER_PASS`] per pass, as every ring read.
    inbox: Vec<Vec<u8>>,
    /// The host's receive rules ([`Self::with_strict_receive`]): a negotiation reply lists at most one version per list and
    /// the inbox keeps every IC message of a read.
    strict_receive: bool,
    /// The negotiation request goes out the moment the channel opens and again every [`HOST_NEGOTIATE_RETRY`] until the
    /// guest answers ([`Self::with_immediate_negotiation`]).
    immediate_negotiation: bool,
    /// Clock time at which the negotiation request was last written (stage 1).
    negotiation_sent: Duration,
}

/// A pipe header (flags 1 and the message size) followed by `message`; IC messages on a ring carry it
/// (`docs/vmbus-observed.md`).
#[must_use]
pub fn pipe_packet(message: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8 + message.len());
    packet.extend_from_slice(&1u32.to_le_bytes());
    packet.extend_from_slice(
        &u32::try_from(message.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    packet.extend_from_slice(message);
    packet
}

/// A host request ready to write to a ring: pipe header, IC header (transaction id 1) and `payload`. `None` if the
/// payload is not one an IC message can carry.
#[must_use]
pub fn ic_request(
    kind: u16,
    frame: (u16, u16),
    message: (u16, u16),
    payload: &[u8],
) -> Option<Vec<u8>> {
    let mut header = IcHeader::request(kind, u16::try_from(payload.len()).ok()?, 1);
    header.frame = IcVersion::new(frame.0, frame.1);
    header.message = IcVersion::new(message.0, message.1);
    Some(pipe_packet(&ic::write_packet(&header, payload).ok()?))
}

/// The payload of the IC message `body` starts with, as its header says (the ring packet may carry padding after it).
fn payload_of<'a>(header: &IcHeader, body: &'a [u8]) -> &'a [u8] {
    body.get(ic::HEADER_SIZE..ic::HEADER_SIZE + usize::from(header.payload_size))
        .unwrap_or_default()
}

impl IcChannel {
    /// A channel opened at clock time `opened` whose guest send ring is `send` and receive ring `recv`.
    #[must_use]
    pub fn new(relid: u32, kind: IcKind, send: Ring, recv: Ring, opened: Duration) -> Self {
        Self {
            relid,
            kind,
            send,
            recv,
            opened,
            stage: 0,
            versions: None,
            request_pending: false,
            request_at: None,
            probe: false,
            diagnosed: false,
            logged_packets: 0,
            refusals_muted: false,
            packets_read: 0,
            profile: IcProfile::LinuxObserved,
            clock: None,
            engine: false,
            new_versions: None,
            inbox: Vec::new(),
            strict_receive: false,
            immediate_negotiation: false,
            negotiation_sent: Duration::ZERO,
        }
    }

    /// Selects the host's negotiation timing (`docs/ic-host-side-ghidra-2026-12-20.md` section 6 item 6; from decompile, no
    /// Windows guest run): the request is written at the first pass after the open instead of [`NEGOTIATE_DELAY`] later,
    /// and written again when the guest has not answered within [`HOST_NEGOTIATE_RETRY`] (a timeout and a retry; the
    /// channel stays at stage 1). Only a [`IcProfile::WindowsShaped`] channel changes; Linux ignores it.
    #[must_use]
    pub fn with_immediate_negotiation(mut self) -> Self {
        self.immediate_negotiation = true;
        self
    }

    fn is_immediate(&self) -> bool {
        self.immediate_negotiation && self.profile == IcProfile::WindowsShaped
    }

    /// The delay between the open and the first negotiation request of this channel.
    fn negotiate_delay(&self) -> Duration {
        if self.is_immediate() {
            Duration::ZERO
        } else {
            NEGOTIATE_DELAY
        }
    }

    /// Selects the host's receive rules (`docs/ic-host-side-ghidra-2026-12-20.md` section 2; from decompile, no Windows guest
    /// run): a negotiation reply with more than one version in either list is refused (as `EpIcMsgValidateIcMsgNegotiate`
    /// does), and [`Self::take_inbox_messages`] hands over every complete IC message of a read. Only a
    /// [`IcProfile::WindowsShaped`] channel changes; Linux ignores it.
    #[must_use]
    pub fn with_strict_receive(mut self) -> Self {
        self.strict_receive = true;
        self
    }

    fn is_strict(&self) -> bool {
        self.strict_receive && self.profile == IcProfile::WindowsShaped
    }

    /// The host disconnected the channel and negotiates again ([`Event::Disconnect`]): back to the stage before the
    /// negotiation request, which goes out on the next pass, with no versions and an empty inbox.
    pub fn renegotiate(&mut self, now: Duration) {
        self.stage = 0;
        self.opened = now.saturating_sub(self.negotiate_delay());
        self.versions = None;
        self.new_versions = None;
        self.inbox.clear();
        self.diagnosed = false;
    }

    /// Puts the channel under the periodic engine: it still sends the negotiation request and reads the guest's reply, but
    /// it then sends nothing of its own and queues every later guest packet for the monitor, which feeds an
    /// [`IcEngine`] and writes what the engine sends (through [`Self::send_ic`]). Without this call the
    /// channel's single-stage exchange is exactly as it always was.
    #[must_use]
    pub fn with_engine(mut self) -> Self {
        self.engine = true;
        self
    }

    /// Whether the channel is under the engine ([`Self::with_engine`]).
    #[must_use]
    pub fn is_engine(&self) -> bool {
        self.engine
    }

    /// The versions the negotiation chose, once, after the reply that fixed them (engine mode).
    pub fn take_negotiated(&mut self) -> Option<IcVersions> {
        self.new_versions.take()
    }

    /// The IC messages the guest wrote since the last call, each trimmed to its header's size when that header parses (engine
    /// mode). A packet that does not parse is handed over as it is: the engine counts it.
    pub fn take_inbox(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.inbox)
            .into_iter()
            .map(|m| {
                let end = IcHeader::parse_prefix(&m)
                    .ok()
                    .map(|h| ic::HEADER_SIZE + usize::from(h.payload_size))
                    .filter(|&end| end <= m.len())
                    .unwrap_or(m.len());
                m[..end].to_vec()
            })
            .collect()
    }

    /// As [`Self::take_inbox`] but each item holds **every** complete IC message of one read, back to back, for an engine
    /// that splits them ([`ic::split_packets`]); trailing bytes after the last complete message are left out. A read whose
    /// first message does not parse or fit is handed over whole.
    pub fn take_inbox_messages(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.inbox)
    }

    /// Whether a shutdown request is wanted now on a negotiated shutdown channel under the engine: asked for with
    /// [`Self::request_shutdown`] or due by [`Self::request_shutdown_at`]. Answering true clears the wish.
    pub fn take_shutdown_wanted(&mut self, now: Duration) -> bool {
        if !self.engine || self.kind != IcKind::Shutdown || self.stage != 3 {
            return false;
        }
        let wanted = self.request_pending || self.request_at.is_some_and(|at| now >= at);
        if wanted {
            self.request_pending = false;
            self.request_at = None;
        }
        wanted
    }

    /// Writes the IC `packet` (header and payload, no pipe header) to the guest's receive ring behind a pipe header, then
    /// calls `signal(relid)` and logs both as [`IcChannel::service`] does. Returns whether it fitted in the ring; the signal is
    /// raised either way. The engine's own sends go through here.
    pub fn send_ic(
        &mut self,
        memory: &mut impl GuestMemory,
        packet: &[u8],
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) -> bool {
        let wrote = self.recv.write(memory, &pipe_packet(packet));
        log.push(format!("ic {:?} engine send written: {wrote}", self.kind));
        log.push(signal(self.relid));
        wrote
    }

    /// Selects the dialect the channel speaks (the default is [`IcProfile::LinuxObserved`], today's bytes).
    #[must_use]
    pub fn with_profile(mut self, profile: IcProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Supplies the clock a Windows-shaped time-sync sample is built from. Without one a Windows-shaped time-sync channel
    /// negotiates and sends nothing: no constant parent time is ever substituted.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn ClockSource + Send + Sync>) -> Self {
        self.clock = Some(SharedClock(clock));
        self
    }

    /// The dialect the channel speaks.
    #[must_use]
    pub fn profile(&self) -> IcProfile {
        self.profile
    }

    /// Guest packets this channel has taken from its ring.
    #[must_use]
    pub fn packets_read(&self) -> u64 {
        self.packets_read
    }

    /// Asks for a shutdown request to be sent once the channel is negotiated (a shutdown channel only).
    pub fn request_shutdown(&mut self) {
        if self.kind == IcKind::Shutdown {
            self.request_pending = true;
        }
    }

    /// Sets the clock time at which a shutdown request is sent, once the channel is negotiated.
    pub fn request_shutdown_at(&mut self, at: Duration) {
        if self.kind == IcKind::Shutdown {
            self.request_at = Some(at);
        }
    }

    /// Asks for a KVP enumerate request (pool 0, index 0) once the channel is negotiated (a KVP channel only).
    pub fn probe_kvp(&mut self) {
        if self.kind == IcKind::Kvp {
            self.probe = true;
        }
    }

    /// The clock time at which a timed shutdown request becomes due, while the channel is negotiated and idle.
    #[must_use]
    pub fn request_due(&self) -> Option<Duration> {
        if self.stage == 3 {
            self.request_at
        } else {
            None
        }
    }

    /// Whether the channel is waiting for the guest's answer to something the host sent.
    #[must_use]
    pub fn awaiting_reply(&self) -> bool {
        matches!(self.stage, 1 | 2 | 4)
    }

    /// How long the channel has been open at clock time `now`.
    #[must_use]
    pub fn age(&self, now: Duration) -> Duration {
        now.saturating_sub(self.opened)
    }

    /// The clock time at which the negotiation request becomes due (the first instant [`IcChannel::service`] sends it),
    /// or `None` once it has been sent.
    #[must_use]
    pub fn negotiation_due(&self) -> Option<Duration> {
        match self.stage {
            0 if self.is_immediate() => Some(self.opened),
            0 => Some(self.opened + NEGOTIATE_DELAY + Duration::from_nanos(1)),
            1 if self.is_immediate() => Some(self.negotiation_sent + HOST_NEGOTIATE_RETRY),
            _ => None,
        }
    }

    /// Writes `packet` to the guest's receive ring and, if it fitted, calls `signal(relid)` and logs what it returns.
    /// The write is logged as `ic <what> written: <bool>`; the signal is raised even if the write failed, as the
    /// prototype's was.
    fn send_request(
        &mut self,
        memory: &mut impl GuestMemory,
        what: &str,
        packet: Option<Vec<u8>>,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        let wrote = packet.is_some_and(|p| self.recv.write(memory, &p));
        log.push(format!("ic {what} written: {wrote}"));
        log.push(signal(self.relid));
    }

    /// The negotiation request of this channel's profile, with its pipe header: frames 1.0 and 3.0, the kind's message
    /// versions, and the header versions [`IcProfile::negotiate_header_versions`] gives.
    fn negotiation_request(&self) -> Option<Vec<u8>> {
        ic::negotiate::request_packet(
            self.profile,
            &[IcVersion::new(1, 0), IcVersion::new(3, 0)],
            &self.kind.message_versions_for(self.profile),
            1,
        )
        .ok()
        .map(|p| pipe_packet(&p))
    }

    /// Logs, once, whether the guest read the request: the host-to-guest ring's write index is at +0 of its header page and
    /// the guest's read index at +4. Equal means the guest consumed it and chose not to answer.
    fn diagnose_unanswered(
        &mut self,
        memory: &mut impl GuestMemory,
        now: Duration,
        log: &mut Vec<String>,
    ) {
        self.diagnosed = true;
        let header = self
            .recv
            .pages()
            .first()
            .and_then(|pfn| memory.read_vec(pfn << 12, 8));
        let indices = header.map(|h| {
            (
                u32::from_le_bytes([h[0], h[1], h[2], h[3]]),
                u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
            )
        });
        log.push(format!(
            "ic {:?} negotiation unanswered {:?} after the request: host ring (write, read) indices {indices:?}",
            self.kind,
            self.age(now).saturating_sub(self.negotiate_delay())
        ));
    }

    /// Writes the line of a guest packet while the channel is under [`MAX_LOGGED_PACKETS`]; returns whether it did, and
    /// mutes the refusal lines of a packet it did not.
    fn note_packet(&mut self, packet: &[u8], log: &mut Vec<String>) -> bool {
        let log_it = self.logged_packets < MAX_LOGGED_PACKETS;
        self.refusals_muted = !log_it;
        if log_it {
            self.logged_packets += 1;
            log.push(format!(
                "guest ring packet {:02x?}",
                &packet[..packet.len().min(64)]
            ));
            if self.logged_packets == MAX_LOGGED_PACKETS {
                log.push(format!(
                    "ic {:?}: {MAX_LOGGED_PACKETS} guest packets logged; later ones are handled without a line",
                    self.kind
                ));
            }
        }
        log_it
    }

    /// Steps the exchange at clock time `now`: sends the negotiation request once [`NEGOTIATE_DELAY`] has passed, then
    /// answers each packet the guest has written. Every request written is followed by `signal(relid)`, which raises the
    /// guest's event flag and returns a line for the log.
    pub fn service(
        &mut self,
        memory: &mut impl GuestMemory,
        now: Duration,
        results: &mut IcResults,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        if self.stage == 0 && self.negotiation_due().is_some_and(|due| now >= due) {
            let packet = self.negotiation_request();
            self.send_request(memory, "negotiate", packet, log, signal);
            self.negotiation_sent = now;
            self.stage = 1;
        } else if self.stage == 1
            && self.is_immediate()
            && now >= self.negotiation_sent + HOST_NEGOTIATE_RETRY
        {
            log.push(format!(
                "ic {:?} negotiation timed out after {:?}: sending it again",
                self.kind, HOST_NEGOTIATE_RETRY
            ));
            let packet = self.negotiation_request();
            self.send_request(memory, "negotiate", packet, log, signal);
            self.negotiation_sent = now;
        }
        if self.stage == 1
            && !self.diagnosed
            && self.age(now) > self.negotiate_delay() + UNANSWERED_AFTER
        {
            self.diagnose_unanswered(memory, now, log);
        }
        if self.stage < 1 {
            return;
        }
        let packets = self
            .send
            .read_limited(memory, MAX_PACKETS_PER_PASS, MAX_PACKET_BYTES);
        // A guest that found its send ring full waits to be told of the room this read made.
        let taken = packets.iter().map(|p| p.len() + 8).sum();
        if self.send.reader_made_room(memory, taken) {
            log.push(signal(self.relid));
        }
        for packet in packets {
            self.packets_read += 1;
            let log_it = self.note_packet(&packet, log);
            if self.engine {
                self.on_engine_packet(packet.get(IC_AT..).unwrap_or_default(), results, log);
                continue;
            }
            let Some(body) = packet.get(IC_AT..) else {
                continue;
            };
            let Ok(header) = IcHeader::parse_prefix(body) else {
                continue;
            };
            if log_it {
                log.push(format!("ic reply header {header:?}"));
            }
            if self.kind.waits_for_the_host() {
                self.on_host_driven_packet(&header, body, results, log, log_it);
                continue;
            }
            if self.profile == IcProfile::WindowsShaped {
                self.on_windows_packet(&header, body, memory, results, log, signal);
                continue;
            }
            let timesync = self.kind == IcKind::TimeSync;
            if self.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE && timesync {
                // ictimesync_ref_data: parent time u64, reference time u64, flags (1 = sync), leap, stratum, pad: the
                // 22 bytes of `TimeSample::LEGACY`, unchanged since the first Linux run.
                let payload = TimeSample::LEGACY.to_payload();
                let request = ic_request(TIMESYNC_TYPE, (3, 0), (4, 0), &payload);
                self.send_request(memory, "timesync", request, log, signal);
                self.stage = 2;
            } else if self.stage == 2 && timesync && header.msg_type == TIMESYNC_TYPE {
                results.timesync_ok = header.status == 0;
                log.push(format!("timesync reply flags {}", header.flags));
                self.stage = 3;
            } else if self.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE {
                let request = ic_request(
                    ic::heartbeat::MESSAGE_TYPE,
                    (3, 0),
                    (3, 0),
                    &ic::heartbeat::build_request(1),
                );
                self.send_request(memory, "heartbeat", request, log, signal);
                self.stage = 2;
            } else if self.stage == 2 && header.msg_type == ic::heartbeat::MESSAGE_TYPE {
                results.heartbeat_reply = body
                    .get(ic::HEADER_SIZE..ic::HEADER_SIZE + ic::heartbeat::PAYLOAD_SIZE)
                    .and_then(|payload| ic::heartbeat::seq(payload).ok());
                log.push(format!("heartbeat reply seq {:?}", results.heartbeat_reply));
                self.stage = 3;
            }
        }
        if self.kind.waits_for_the_host() && !self.engine {
            self.send_host_request(memory, now, log, signal);
        }
    }

    /// Reads a guest packet on a channel under the engine. Before the negotiation is done it looks only for the negotiation
    /// reply (anything else is ignored, as in the single-stage exchange); afterwards every packet goes to the inbox.
    fn on_engine_packet(&mut self, body: &[u8], results: &mut IcResults, log: &mut Vec<String>) {
        if self.stage >= 3 {
            // Walk the messages of the read: the end of the last complete one. A read whose first message does not parse or
            // fit is kept whole, as it always was.
            let mut end = 0usize;
            while let Some(rest) = body.get(end..) {
                let Some(h) = IcHeader::parse_prefix(rest).ok() else {
                    break;
                };
                let size = ic::HEADER_SIZE + usize::from(h.payload_size);
                if size > rest.len() {
                    break;
                }
                end += size;
            }
            let end = if end == 0 { body.len() } else { end };
            self.inbox.push(body[..end].to_vec());
            return;
        }
        if self.stage != 1 {
            return;
        }
        let Ok(header) = IcHeader::parse_prefix(body) else {
            return;
        };
        if header.msg_type != ic::NEGOTIATE_TYPE {
            return;
        }
        if self.kind.waits_for_the_host() {
            self.on_host_driven_packet(&header, body, results, log, false);
        } else if let Some(versions) =
            self.windows_negotiation_versions(&header, payload_of(&header, body), log)
        {
            self.versions = Some((versions.frame, versions.message));
            self.stage = 3;
        }
        if self.stage == 3 {
            self.new_versions = self
                .versions
                .map(|(frame, message)| IcVersions { frame, message });
        }
    }

    /// Logs why a negotiation reply led nowhere, unless the packet is past the log cap ([`MAX_LOGGED_PACKETS`]).
    fn note_refusal(&self, log: &mut Vec<String>, line: impl FnOnce() -> String) {
        if !self.refusals_muted {
            log.push(line());
        }
    }

    /// The versions a heartbeat or time-sync negotiation reply chose, by the Windows rules, or `None` (with a line in the
    /// log) when the reply is "no common version", not understood or refused.
    fn windows_negotiation_versions(
        &self,
        header: &IcHeader,
        payload: &[u8],
        log: &mut Vec<String>,
    ) -> Option<IcVersions> {
        let parsed = if self.is_strict() {
            ic::negotiate::parse_reply_strict(payload)
        } else {
            ic::negotiate::parse_reply(payload)
        };
        let (frame, message) = match parsed {
            Ok((f, m)) => (f.first().copied(), m.first().copied()),
            Err(ic::IcError::NoCommonVersion) => {
                self.note_refusal(log, || {
                    format!("ic {:?} negotiation: no common version", self.kind)
                });
                return None;
            }
            Err(_) => (None, None),
        };
        let offered = self.kind.message_versions_for(self.profile);
        let (Some(frame), Some(message)) = (frame, message) else {
            self.note_refusal(log, || {
                format!("ic {:?} negotiation reply not understood", self.kind)
            });
            return None;
        };
        if header.status != 0 || !offered.contains(&message) {
            self.note_refusal(log, || {
                format!(
                    "ic {:?} negotiation reply refused: status {:#x}, chose ({frame:?}, {message:?})",
                    self.kind, header.status
                )
            });
            return None;
        }
        Some(IcVersions { frame, message })
    }

    /// Reads a guest packet on a Windows-shaped heartbeat or time-sync channel (stage 1 to 3). A negotiation reply of two
    /// zero counts is "no common version" and leaves the channel at stage 1; otherwise the chosen pair is used in the one
    /// request this channel sends. Replies are read by the Windows rules: a heartbeat reply of 16 bytes or more, a
    /// time-sync echo of 24 bytes (findings sections 3 to 5).
    fn on_windows_packet(
        &mut self,
        header: &IcHeader,
        body: &[u8],
        memory: &mut impl GuestMemory,
        results: &mut IcResults,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        let timesync = self.kind == IcKind::TimeSync;
        let payload = payload_of(header, body);
        if self.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE {
            let Some(versions) = self.windows_negotiation_versions(header, payload, log) else {
                return;
            };
            let (frame, message) = (versions.frame, versions.message);
            self.versions = Some((frame, message));
            let (what, request) = if timesync {
                let sample = self.clock.as_ref().and_then(|c| {
                    timesync::build_windows_sample(&*c.0, timesync::FLAG_SAMPLE, false).ok()
                });
                let Some(sample) = sample else {
                    self.note_refusal(log, || {
                        "ic timesync: no clock source, no sample sent".to_owned()
                    });
                    return;
                };
                let request = sample.to_payload_for(self.profile).ok().and_then(|p| {
                    ic_request(
                        TIMESYNC_TYPE,
                        (versions.frame.major, versions.frame.minor),
                        (versions.message.major, versions.message.minor),
                        &p,
                    )
                });
                ("timesync", request)
            } else {
                let seq = ic::heartbeat::next_seq(self.profile, None);
                (
                    "heartbeat",
                    ic_request(
                        ic::heartbeat::MESSAGE_TYPE,
                        (versions.frame.major, versions.frame.minor),
                        (versions.message.major, versions.message.minor),
                        &ic::heartbeat::build_request_for(self.profile, seq),
                    ),
                )
            };
            self.send_request(memory, what, request, log, signal);
            self.stage = 2;
        } else if self.stage == 2 && timesync && header.msg_type == TIMESYNC_TYPE {
            results.timesync_ok =
                header.status == 0 && TimeSample::from_payload_for(self.profile, payload).is_ok();
            log.push(format!("timesync reply flags {}", header.flags));
            self.stage = 3;
        } else if self.stage == 2 && !timesync && header.msg_type == ic::heartbeat::MESSAGE_TYPE {
            results.heartbeat_reply = ic::heartbeat::seq_for(self.profile, payload).ok();
            log.push(format!("heartbeat reply seq {:?}", results.heartbeat_reply));
            self.stage = 3;
        }
    }

    /// Reads a guest packet on a shutdown or KVP channel: the negotiation reply (stage 1 to 3) or the answer to the host's
    /// one request (stage 4 to 5).
    fn on_host_driven_packet(
        &mut self,
        header: &IcHeader,
        body: &[u8],
        results: &mut IcResults,
        log: &mut Vec<String>,
        log_it: bool,
    ) {
        let shutdown = self.kind == IcKind::Shutdown;
        let expected = if shutdown {
            ic::shutdown::MESSAGE_TYPE
        } else {
            ic::kvp::MESSAGE_TYPE
        };
        if self.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE {
            let payload = payload_of(header, body);
            let strict = self.is_strict();
            let chosen = ic::negotiate::parse(payload)
                .ok()
                .and_then(|(frame, message)| {
                    if strict && (frame.len() > 1 || message.len() > 1) {
                        return None;
                    }
                    Some((*frame.first()?, *message.first()?))
                });
            if header.status == 0
                && ic::negotiate::parse_reply(payload) == Err(ic::IcError::NoCommonVersion)
            {
                self.note_refusal(log, || {
                    format!("ic {:?} negotiation: no common version", self.kind)
                });
            }
            if log_it || (header.status == 0 && chosen.is_some()) {
                log.push(format!(
                    "ic {:?} negotiation reply status {:#x} chose {chosen:?}",
                    self.kind, header.status
                ));
            }
            if header.status == 0 {
                if let Some(chosen) = chosen {
                    self.versions = Some(chosen);
                    self.stage = 3;
                    if shutdown {
                        results.shutdown_negotiated = true;
                    } else {
                        results.kvp_negotiated = true;
                    }
                }
            }
        } else if self.stage == 4 && header.msg_type == expected {
            log.push(format!(
                "ic {:?} request answered: status {:#x} flags {} payload {} bytes, first 16 {:02x?}",
                self.kind,
                header.status,
                header.flags,
                header.payload_size,
                &payload_of(header, body)[..payload_of(header, body).len().min(16)]
            ));
            if shutdown {
                results.shutdown_reply = Some(header.status);
            } else {
                results.kvp_reply = Some(header.status);
            }
            self.stage = 5;
        }
    }

    /// Sends the one request of a negotiated, idle shutdown or KVP channel if the host wants it now.
    fn send_host_request(
        &mut self,
        memory: &mut impl GuestMemory,
        now: Duration,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        if self.stage != 3 {
            return;
        }
        let Some((frame, message)) = self.versions else {
            return;
        };
        let versions = ((frame.major, frame.minor), (message.major, message.minor));
        let (what, request) = match self.kind {
            IcKind::Shutdown => {
                if !(self.request_pending || self.request_at.is_some_and(|at| now >= at)) {
                    return;
                }
                let payload = ic::shutdown::ShutdownRequest {
                    reason_code: 0,
                    timeout_seconds: 30,
                    flags: 0,
                    message: "hvmkit shutdown request".to_owned(),
                }
                .to_payload_for(self.profile)
                .ok();
                (
                    "shutdown",
                    payload.and_then(|p| {
                        ic_request(ic::shutdown::MESSAGE_TYPE, versions.0, versions.1, &p)
                    }),
                )
            }
            IcKind::Kvp => {
                if !self.probe {
                    return;
                }
                let payload = ic::kvp::build_enumerate(0, 0).ok();
                (
                    "kvp enumerate",
                    payload.and_then(|p| {
                        ic_request(ic::kvp::MESSAGE_TYPE, versions.0, versions.1, &p)
                    }),
                )
            }
            IcKind::Heartbeat | IcKind::TimeSync => return,
        };
        self.request_pending = false;
        self.request_at = None;
        self.probe = false;
        self.send_request(memory, what, request, log, signal);
        self.stage = 4;
    }
}

impl IcKind {
    /// The engine's name for the component.
    #[must_use]
    pub const fn engine_service(self) -> Service {
        match self {
            Self::Heartbeat => Service::Heartbeat,
            Self::TimeSync => Service::TimeSync,
            Self::Shutdown => Service::Shutdown,
            Self::Kvp => Service::Kvp,
        }
    }
}

fn describe_disconnect(reason: DisconnectReason) -> String {
    match reason {
        DisconnectReason::BadStatus(status) => format!("reply status {status:#x}"),
        DisconnectReason::OversizedReply => "reply longer than 16 bytes".to_owned(),
        DisconnectReason::BadReply => "unreadable reply".to_owned(),
    }
}

/// A clock that is never read: the engine asks its clock only for a time sample, and a time-sync channel is not given to
/// the engine without a configured clock. It answers zero rather than the host's time, so that a mistake cannot hand the
/// guest real time.
struct NoClock;

impl ClockSource for NoClock {
    fn host_utc(&self) -> u64 {
        0
    }
    fn reference_time(&self) -> u64 {
        0
    }
}

/// The periodic engine of a monitor ([`IcEngine`]) with the clock a time sample is read from and what it reports. The
/// monitor calls [`Self::step`] once per servicing pass; the channels under the engine ([`IcChannel::with_engine`]) only
/// negotiate and queue what the guest wrote.
pub struct EngineHost {
    engine: IcEngine,
    clock: Option<Arc<dyn ClockSource + Send + Sync>>,
    report: EngineReport,
}

impl std::fmt::Debug for EngineHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngineHost")
    }
}

impl EngineHost {
    /// An engine with no service negotiated. With `clock` `None` no time sample is ever sent.
    #[must_use]
    pub fn new(config: EngineConfig, clock: Option<Arc<dyn ClockSource + Send + Sync>>) -> Self {
        Self {
            engine: IcEngine::new(config),
            clock,
            report: EngineReport::default(),
        }
    }

    /// The engine, for tests and the caller's own requests (`kvp_set` and the like).
    pub fn engine_mut(&mut self) -> &mut IcEngine {
        &mut self.engine
    }

    /// The report so far: the engine's counters and verdict with what the host kept.
    #[must_use]
    pub fn report(&self) -> EngineReport {
        let mut report = self.report.clone();
        report.stats = *self.engine.stats();
        report.guest_state = self.engine.guest_state();
        report
    }

    /// Whether the engine runs the host's receive rules ([`HostPolicy::strict_receive`](crate::engine::HostPolicy::strict_receive) on a Windows-shaped
    /// engine): the channels are then built with [`IcChannel::with_strict_receive`].
    #[must_use]
    pub fn strict_receive(&self) -> bool {
        self.engine.policy().strict_receive
    }

    /// Whether the channels use the host's negotiation timing ([`HostPolicy::immediate_negotiation`](crate::engine::HostPolicy::immediate_negotiation) on a
    /// Windows-shaped engine): they are then built with [`IcChannel::with_immediate_negotiation`].
    #[must_use]
    pub fn immediate_negotiation(&self) -> bool {
        self.engine.policy().immediate_negotiation
    }

    /// The clock time at which the engine next has something to do, if it does.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        self.engine.next_deadline_ms().map(Duration::from_millis)
    }

    fn note(&mut self, line: String) {
        if self.report.log.len() < MAX_ENGINE_LOG_LINES {
            self.report.log.push(line);
        } else {
            self.report.log_dropped += 1;
        }
    }

    /// One servicing pass at clock time `now`: gives the engine each new negotiation and each packet the channels queued,
    /// asks for the shutdown request a channel wants, ticks it and writes what it sends. `signal(relid)` raises the guest's
    /// event flag and returns a log line, as for [`IcChannel::service`].
    pub fn step(
        &mut self,
        channels: &mut [IcChannel],
        memory: &mut impl GuestMemory,
        now: Duration,
        results: &mut IcResults,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        let now_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        let strict = self.strict_receive();
        for channel in channels.iter_mut().filter(|c| c.is_engine()) {
            let service = channel.kind.engine_service();
            if let Some(versions) = channel.take_negotiated() {
                if service == Service::TimeSync && self.clock.is_none() {
                    log.push("ic TimeSync: no guest clock configured, no sample sent".to_owned());
                } else {
                    self.engine.set_negotiated(service, versions);
                }
            }
            let inbox = if strict {
                channel.take_inbox_messages()
            } else {
                channel.take_inbox()
            };
            for packet in inbox {
                self.engine.on_packet(now_ms, service, &packet);
            }
            if channel.take_shutdown_wanted(now) {
                let request = ic::shutdown::ShutdownRequest {
                    reason_code: 0,
                    timeout_seconds: 30,
                    flags: 0,
                    message: "hvmkit shutdown request".to_owned(),
                };
                if let Err(error) = self.engine.request_shutdown(now_ms, &request) {
                    self.note(format!("shutdown request not sent: {error:?}"));
                }
            }
        }
        match &self.clock {
            Some(clock) => self.engine.tick(now_ms, &**clock),
            None => self.engine.tick(now_ms, &NoClock),
        }
        for event in self.engine.drain_events() {
            self.on_event(event, now_ms, channels, memory, results, log, signal);
        }
    }

    #[allow(clippy::too_many_arguments)] // the pieces of one servicing pass, all borrowed from different monitor fields
    fn on_event(
        &mut self,
        event: Event,
        now_ms: u64,
        channels: &mut [IcChannel],
        memory: &mut impl GuestMemory,
        results: &mut IcResults,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        match event {
            Event::Send { service, packet } => {
                let channel = channels
                    .iter_mut()
                    .find(|c| c.is_engine() && c.kind.engine_service() == service);
                let wrote = channel.is_some_and(|c| c.send_ic(memory, &packet, log, signal));
                if !wrote {
                    self.report.send_failed += 1;
                }
            }
            Event::GuestState(state) => self.note(format!("guest {state:?} at {now_ms} ms")),
            Event::TimeSync(TimeSyncEvent::Acknowledged) => {}
            Event::TimeSync(news) => self.note(format!("time sync {news:?} at {now_ms} ms")),
            Event::Harvested {
                pool,
                items,
                truncated,
            } => {
                if self.report.harvests.len() < MAX_ENGINE_HARVESTS {
                    self.report.harvests.push(HarvestedPool {
                        pool,
                        items,
                        truncated,
                    });
                } else {
                    self.report.harvests_dropped += 1;
                }
            }
            Event::HeartbeatTimeout { timeout_ms, misses } => self.note(format!(
                "heartbeat timed out after {timeout_ms} ms ({misses} in a row) at {now_ms} ms"
            )),
            Event::Disconnect { service, reason } => {
                self.note(format!(
                    "{service:?} disconnected for a new negotiation ({}) at {now_ms} ms",
                    describe_disconnect(reason)
                ));
                let now = Duration::from_millis(now_ms);
                if let Some(channel) = channels
                    .iter_mut()
                    .find(|c| c.is_engine() && c.kind.engine_service() == service)
                {
                    channel.renegotiate(now);
                }
            }
            Event::Kvp(news) => self.note(format!("kvp {news:?} at {now_ms} ms")),
            Event::Outcome(outcome) => {
                self.report.shutdown = Some(outcome);
                results.shutdown_reply = match outcome {
                    ShutdownOutcome::Accepted => Some(0),
                    ShutdownOutcome::Refused(status) => Some(status),
                    ShutdownOutcome::Timeout => None,
                };
                self.note(format!("shutdown {outcome:?} at {now_ms} ms"));
            }
            Event::Fault { service, error } => {
                self.note(format!(
                    "{service:?} request not built: {error:?} at {now_ms} ms"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests;
