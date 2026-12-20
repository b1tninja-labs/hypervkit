//! The host side of the integration-component exchanges the prototype drove: version negotiation, then one heartbeat
//! request on the heartbeat channel or one time-sync message on the time-sync channel.
//!
//! An [`IcChannel`] is one opened VMBus channel seen from the host: it reads the guest's send ring and writes the guest's
//! receive ring. It is a small state machine ([`IcChannel::stage`]) stepped by [`IcChannel::service`] and holds no
//! reference to a partition: the caller raises the guest's event flag through the closure it passes in.

use hvworker_hv::ic::{self, IcHeader, IcVersion};
use hvworker_vmbus::{PageMemory, Ring};
use std::time::Duration;

/// The heartbeat device class, as the mixed-endian bytes of 57164f39-9115-4e78-ab55-382f3bd5422d.
pub const HEARTBEAT_CLASS: [u8; 16] = [
    0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42, 0x2d,
];

/// The time-sync device class, as the mixed-endian bytes of 9527e630-d0ae-497b-adce-e80ab0175caf.
pub const TIMESYNC_CLASS: [u8; 16] = [
    0x30, 0xe6, 0x27, 0x95, 0xae, 0xd0, 0x7b, 0x49, 0xad, 0xce, 0xe8, 0x0a, 0xb0, 0x17, 0x5c, 0xaf,
];

/// The shutdown device class, as the mixed-endian bytes of 0e0b6031-5213-4934-818b-38d90ced39db: the value the Linux
/// `hv_utils` driver binds to. The hyperward note records it at index 3 of a GUID table in `vmiccore.dll` and lists the
/// other candidate, b6650ff7-33bc-4840-8048-e0676786f393, as unresolved (`guest-service-re.md`, H4); the guest kernel
/// decides, and a run shows whether it binds this one.
pub const SHUTDOWN_CLASS: [u8; 16] = [
    0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39, 0xdb,
];

/// The data-exchange (KVP) device class, as the mixed-endian bytes of a9a0f4e7-5a45-4d96-b827-8a841e8c03e6 (the value
/// the hyperward note found in `vmiccore.dll`'s table).
pub const KVP_CLASS: [u8; 16] = [
    0xe7, 0xf4, 0xa0, 0xa9, 0x45, 0x5a, 0x96, 0x4d, 0xb8, 0x27, 0x8a, 0x84, 0x1e, 0x8c, 0x03, 0xe6,
];

/// IC message type of time synchronisation (0 negotiate, 1 heartbeat, 2 KVP, 3 shutdown, 4 time sync, 5 VSS, 7 guest
/// service).
pub const TIMESYNC_TYPE: u16 = 4;

/// Message versions the host offers for shutdown (the guest picks the highest it also supports).
const SHUTDOWN_MESSAGE_VERSIONS: [(u16, u16); 4] = [(1, 0), (3, 0), (3, 1), (3, 2)];
/// Message versions the host offers for KVP (the versions the hyperward note read from the host's own constructor).
const KVP_MESSAGE_VERSIONS: [(u16, u16); 3] = [(3, 0), (4, 0), (5, 0)];

/// How long after the open the host sends its negotiation request (the prototype's 300 ms).
pub const NEGOTIATE_DELAY: Duration = Duration::from_millis(300);

/// How long a negotiation request may go unanswered before the channel logs the state of its ring, once.
const UNANSWERED_AFTER: Duration = Duration::from_secs(3);

/// Most packets one [`IcChannel::service`] pass takes from the guest's ring; the rest wait for the next pass. The guest
/// chooses how many it writes, so without a bound a pass could be made to read a whole ring. The host's choice.
pub const MAX_PACKETS_PER_PASS: usize = 64;

/// Longest packet, in bytes with its descriptor, a pass reads; a longer one stays in the ring and so does everything
/// behind it (an IC message is a few dozen bytes). The host's choice.
pub const MAX_PACKET_BYTES: usize = 4096;

/// Most guest packets one channel writes log lines for over its life (two lines each); later packets are still
/// handled. The host's choice.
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

    /// The message versions the negotiation request offers.
    fn message_versions(self) -> Vec<IcVersion> {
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

/// One opened channel, from the host's side.
#[derive(Clone, Debug)]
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
    /// Guest packets this channel took from its ring over its life.
    packets_read: u64,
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
            packets_read: 0,
        }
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
        (self.stage == 0).then(|| self.opened + NEGOTIATE_DELAY + Duration::from_nanos(1))
    }

    /// Writes `packet` to the guest's receive ring and, if it fitted, calls `signal(relid)` and logs what it returns.
    /// The write is logged as `ic <what> written: <bool>`; the signal is raised even if the write failed, as the
    /// prototype's was.
    fn send_request(
        &mut self,
        memory: &mut impl PageMemory,
        what: &str,
        packet: Option<Vec<u8>>,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        let wrote = packet.is_some_and(|p| self.recv.write(memory, &p));
        log.push(format!("ic {what} written: {wrote}"));
        log.push(signal(self.relid));
    }

    /// Steps the exchange at clock time `now`: sends the negotiation request once [`NEGOTIATE_DELAY`] has passed, then
    /// answers each packet the guest has written. Every request written is followed by `signal(relid)`, which raises the
    /// guest's event flag and returns a line for the log.
    pub fn service(
        &mut self,
        memory: &mut impl PageMemory,
        now: Duration,
        results: &mut IcResults,
        log: &mut Vec<String>,
        signal: &mut impl FnMut(u32) -> String,
    ) {
        if self.stage == 0 && self.age(now) > NEGOTIATE_DELAY {
            let packet = ic::negotiate::build(
                &[IcVersion::new(1, 0), IcVersion::new(3, 0)],
                &self.kind.message_versions(),
            )
            .ok()
            .and_then(|payload| ic_request(ic::NEGOTIATE_TYPE, (1, 0), (0, 0), &payload));
            self.send_request(memory, "negotiate", packet, log, signal);
            self.stage = 1;
        }
        if self.stage == 1 && !self.diagnosed && self.age(now) > NEGOTIATE_DELAY + UNANSWERED_AFTER
        {
            // Whether the guest read the request: the host-to-guest ring's write index is at +0 of its header page and the
            // guest's read index at +4. Equal means the guest consumed it and chose not to answer.
            self.diagnosed = true;
            let header = self
                .recv
                .pages()
                .first()
                .and_then(|pfn| memory.read(pfn << 12, 8));
            let indices = header.map(|h| {
                (
                    u32::from_le_bytes([h[0], h[1], h[2], h[3]]),
                    u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
                )
            });
            log.push(format!(
                "ic {:?} negotiation unanswered {:?} after the request: host ring (write, read) indices {indices:?}",
                self.kind,
                self.age(now).saturating_sub(NEGOTIATE_DELAY)
            ));
        }
        if self.stage < 1 {
            return;
        }
        for packet in self
            .send
            .read_limited(memory, MAX_PACKETS_PER_PASS, MAX_PACKET_BYTES)
        {
            self.packets_read += 1;
            let log_it = self.logged_packets < MAX_LOGGED_PACKETS;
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
            let timesync = self.kind == IcKind::TimeSync;
            if self.stage == 1 && header.msg_type == ic::NEGOTIATE_TYPE && timesync {
                // ictimesync_ref_data: parent time u64, reference time u64, flags (1 = sync), leap, stratum, pad.
                let mut payload = Vec::new();
                payload.extend_from_slice(&134_100_000_000_000_000u64.to_le_bytes());
                payload.extend_from_slice(&0u64.to_le_bytes());
                payload.extend_from_slice(&[1, 0, 1, 0, 0, 0]);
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
        if self.kind.waits_for_the_host() {
            self.send_host_request(memory, now, log, signal);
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
            let chosen = ic::negotiate::parse(payload)
                .ok()
                .and_then(|(frame, message)| Some((*frame.first()?, *message.first()?)));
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
        memory: &mut impl PageMemory,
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
                    message: "hvworker shutdown request".to_owned(),
                }
                .to_payload()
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

#[cfg(test)]
mod tests {
    use super::*;
    use hvworker_vmbus::SparseMemory;

    /// A channel over two four-page rings in sparse memory.
    fn channel(kind: IcKind) -> (IcChannel, SparseMemory, Ring, Ring) {
        let mut memory = SparseMemory::new();
        let send: Vec<u64> = (0x100..0x104).collect();
        let recv: Vec<u64> = (0x200..0x204).collect();
        for pfn in send.iter().chain(&recv) {
            memory.map_page(*pfn);
        }
        let send = Ring::new(send).unwrap();
        let recv = Ring::new(recv).unwrap();
        let channel = IcChannel::new(2, kind, send.clone(), recv.clone(), Duration::from_secs(1));
        (channel, memory, send, recv)
    }

    /// The guest answers with a message of `msg_type`: the host's reply is written to the guest's send ring.
    fn guest_reply(
        send: &Ring,
        memory: &mut SparseMemory,
        msg_type: u16,
        status: u32,
        payload: &[u8],
    ) {
        let mut header = IcHeader::request(msg_type, u16::try_from(payload.len()).unwrap(), 1);
        header.flags = 5;
        header.status = status;
        let message = ic::write_packet(&header, payload).unwrap();
        assert!(send.write(memory, &pipe_packet(&message)));
    }

    struct Signals(Vec<u32>);

    impl Signals {
        fn call(&mut self) -> impl FnMut(u32) -> String + '_ {
            |relid| {
                self.0.push(relid);
                format!("signal {relid}")
            }
        }
    }

    fn step(
        channel: &mut IcChannel,
        memory: &mut SparseMemory,
        at: Duration,
        results: &mut IcResults,
        signals: &mut Signals,
    ) -> Vec<String> {
        let mut log = Vec::new();
        channel.service(memory, at, results, &mut log, &mut signals.call());
        log
    }

    #[test]
    fn the_class_guids_name_the_components() {
        assert_eq!(
            IcKind::from_class(&HEARTBEAT_CLASS),
            Some(IcKind::Heartbeat)
        );
        assert_eq!(IcKind::from_class(&TIMESYNC_CLASS), Some(IcKind::TimeSync));
        assert_eq!(IcKind::from_class(&[0; 16]), None);
    }

    #[test]
    fn the_shutdown_and_kvp_classes_are_the_mixed_endian_guids() {
        assert_eq!(IcKind::from_class(&SHUTDOWN_CLASS), Some(IcKind::Shutdown));
        assert_eq!(IcKind::from_class(&KVP_CLASS), Some(IcKind::Kvp));
        // The first group of each GUID is stored little-endian.
        assert_eq!(SHUTDOWN_CLASS[..4], 0x0e0b_6031u32.to_le_bytes());
        assert_eq!(KVP_CLASS[..4], 0xa9a0_f4e7u32.to_le_bytes());
        // The third and fourth groups: 4934 stored little-endian, 818b big-endian.
        assert_eq!(SHUTDOWN_CLASS[6..10], [0x34, 0x49, 0x81, 0x8b]);
        assert_eq!(KVP_CLASS[6..10], [0x96, 0x4d, 0xb8, 0x27]);
    }

    /// Negotiates `channel` (the guest accepts message version `message`) and returns the memory, rings and results.
    fn negotiated(
        kind: IcKind,
        message: (u16, u16),
    ) -> (IcChannel, SparseMemory, Ring, Ring, IcResults, Signals) {
        let (mut channel, mut memory, send, recv) = channel(kind);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        let request = recv.read(&mut memory);
        let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
        assert_eq!(header.msg_type, ic::NEGOTIATE_TYPE);
        let offered = ic::negotiate::parse(payload_of(&header, &request[0][IC_AT..])).unwrap();
        assert_eq!(offered.1, kind.message_versions());
        let reply = ic::negotiate::build(
            &[IcVersion::new(3, 0)],
            &[IcVersion::new(message.0, message.1)],
        )
        .unwrap();
        guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &reply);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        (channel, memory, send, recv, results, signals)
    }

    #[test]
    fn a_shutdown_channel_negotiates_then_waits_for_the_host_and_records_the_reply() {
        let (mut channel, mut memory, send, recv, mut results, mut signals) =
            negotiated(IcKind::Shutdown, (3, 2));
        assert_eq!(channel.stage, 3);
        assert!(results.shutdown_negotiated);
        assert!(!results.kvp_negotiated);
        assert!(recv.read(&mut memory).is_empty(), "nothing is sent unasked");
        let later = Duration::from_secs(5);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(recv.read(&mut memory).is_empty());
        channel.request_shutdown();
        let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(
            log.contains(&"ic shutdown written: true".to_string()),
            "{log:?}"
        );
        assert_eq!(channel.stage, 4);
        let packets = recv.read(&mut memory);
        assert_eq!(packets.len(), 1);
        let header = IcHeader::parse_prefix(&packets[0][IC_AT..]).unwrap();
        assert_eq!(header.msg_type, ic::shutdown::MESSAGE_TYPE);
        assert_eq!(
            (header.frame, header.message),
            (IcVersion::new(3, 0), IcVersion::new(3, 2))
        );
        let payload = payload_of(&header, &packets[0][IC_AT..]);
        let request = ic::shutdown::ShutdownRequest::from_payload(payload).unwrap();
        assert_eq!((request.reason_code, request.flags), (0, 0));
        assert!(channel.awaiting_reply());
        // The guest accepts.
        guest_reply(
            &send,
            &mut memory,
            ic::shutdown::MESSAGE_TYPE,
            0,
            &vec![0; ic::shutdown::PAYLOAD_SIZE],
        );
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 5);
        assert_eq!(results.shutdown_reply, Some(0));
        assert!(!channel.awaiting_reply());
        // Only one request is ever sent.
        channel.request_shutdown();
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(recv.read(&mut memory).is_empty());
    }

    #[test]
    fn a_timed_shutdown_request_waits_for_its_time_and_for_the_negotiation() {
        let (mut channel, mut memory, _, recv, mut results, mut signals) =
            negotiated(IcKind::Shutdown, (3, 0));
        channel.request_shutdown_at(Duration::from_secs(4));
        assert_eq!(channel.request_due(), Some(Duration::from_secs(4)));
        step(
            &mut channel,
            &mut memory,
            Duration::from_secs(3),
            &mut results,
            &mut signals,
        );
        assert!(recv.read(&mut memory).is_empty());
        step(
            &mut channel,
            &mut memory,
            Duration::from_secs(4),
            &mut results,
            &mut signals,
        );
        assert_eq!(recv.read(&mut memory).len(), 1);
        assert_eq!(channel.request_due(), None);
    }

    #[test]
    fn a_request_before_the_negotiation_is_answered_is_sent_when_it_is() {
        let (mut channel, mut memory, send, recv) = channel(IcKind::Shutdown);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        channel.request_shutdown();
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        recv.read(&mut memory);
        assert_eq!(channel.stage, 1);
        let reply = ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
        guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &reply);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 4);
        assert_eq!(recv.read(&mut memory).len(), 1);
    }

    #[test]
    fn a_refused_negotiation_leaves_a_shutdown_channel_unnegotiated() {
        let (mut channel, mut memory, send, recv) = channel(IcKind::Shutdown);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        channel.request_shutdown();
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        recv.read(&mut memory);
        let reply = ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
        guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0x8000_4005, &reply);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 1);
        assert!(!results.shutdown_negotiated);
        assert!(recv.read(&mut memory).is_empty());
    }

    #[test]
    fn a_kvp_channel_negotiates_and_sends_an_enumerate_only_when_probing() {
        let (mut channel, mut memory, send, recv, mut results, mut signals) =
            negotiated(IcKind::Kvp, (4, 0));
        assert_eq!(channel.stage, 3);
        assert!(results.kvp_negotiated);
        assert!(!results.shutdown_negotiated);
        let later = Duration::from_secs(3);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(recv.read(&mut memory).is_empty());
        channel.request_shutdown(); // not a shutdown channel: no effect
        channel.probe_kvp();
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 4);
        let packets = recv.read(&mut memory);
        assert_eq!(packets.len(), 1);
        let header = IcHeader::parse_prefix(&packets[0][IC_AT..]).unwrap();
        assert_eq!(header.msg_type, ic::kvp::MESSAGE_TYPE);
        assert_eq!(header.message, IcVersion::new(4, 0));
        let payload = payload_of(&header, &packets[0][IC_AT..]);
        assert_eq!(
            ic::kvp::read_request_header(payload),
            Ok((ic::kvp::Operation::Enumerate, 0))
        );
        // The guest's refusal is recorded with its status; silence would leave `kvp_reply` empty.
        assert_eq!(results.kvp_reply, None);
        assert!(channel.awaiting_reply());
        guest_reply(
            &send,
            &mut memory,
            ic::kvp::MESSAGE_TYPE,
            0x8000_4005,
            &vec![0; ic::kvp::PAYLOAD_SIZE],
        );
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 5);
        assert_eq!(results.kvp_reply, Some(0x8000_4005));
    }

    #[test]
    fn a_heartbeat_channel_ignores_shutdown_and_kvp_requests() {
        let (mut channel, mut memory, _, recv, mut results, mut signals) =
            negotiated(IcKind::Heartbeat, (3, 0));
        channel.request_shutdown();
        channel.probe_kvp();
        step(
            &mut channel,
            &mut memory,
            Duration::from_secs(3),
            &mut results,
            &mut signals,
        );
        // The only packet is the heartbeat request that followed the negotiation.
        assert_eq!(recv.read(&mut memory).len(), 1);
        assert_eq!(channel.stage, 2);
    }

    #[test]
    fn a_request_carries_the_pipe_header_then_the_ic_header() {
        let packet = ic_request(1, (3, 0), (3, 0), &[7; 40]).unwrap();
        assert_eq!(packet[..4], 1u32.to_le_bytes());
        assert_eq!(
            packet[4..8],
            u32::try_from(ic::HEADER_SIZE + 40).unwrap().to_le_bytes()
        );
        let header = IcHeader::parse_prefix(&packet[8..]).unwrap();
        assert_eq!(
            (header.msg_type, header.frame, header.message),
            (1, IcVersion::new(3, 0), IcVersion::new(3, 0))
        );
        assert_eq!(header.flags, ic::REQUEST_FLAGS);
        assert_eq!(header.payload_size, 40);
        assert!(
            ic_request(1, (3, 0), (3, 0), &[]).is_none(),
            "an empty payload is not an IC message"
        );
    }

    #[test]
    fn nothing_is_sent_until_the_delay_has_passed_since_the_open() {
        let (mut channel, mut memory, _, recv) = channel(IcKind::Heartbeat);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let at = |ms| Duration::from_secs(1) + Duration::from_millis(ms);
        assert!(
            step(
                &mut channel,
                &mut memory,
                at(300),
                &mut results,
                &mut signals
            )
            .is_empty()
        );
        assert_eq!(channel.stage, 0);
        assert!(recv.read(&mut memory).is_empty());
        let log = step(
            &mut channel,
            &mut memory,
            at(301),
            &mut results,
            &mut signals,
        );
        assert_eq!(log, ["ic negotiate written: true", "signal 2"]);
        assert_eq!(channel.stage, 1);
        let packets = recv.read(&mut memory);
        assert_eq!(packets.len(), 1);
        let header = IcHeader::parse_prefix(&packets[0][IC_AT..]).unwrap();
        assert_eq!(header.msg_type, ic::NEGOTIATE_TYPE);
        assert_eq!(signals.0, [2]);
    }

    #[test]
    fn a_heartbeat_channel_ends_with_the_reply_sequence_number() {
        let (mut channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        recv.read(&mut memory);
        // The guest answers the negotiation; the host sends sequence number 1.
        let negotiate =
            ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
        guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &negotiate);
        let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(log.contains(&"ic heartbeat written: true".to_string()));
        assert_eq!(channel.stage, 2);
        let request = recv.read(&mut memory);
        let payload = &request[0][IC_AT + ic::HEADER_SIZE..IC_AT + ic::HEADER_SIZE + 40];
        assert_eq!(ic::heartbeat::seq(payload), Ok(1));
        // The guest answers with sequence number 2.
        guest_reply(
            &send,
            &mut memory,
            ic::heartbeat::MESSAGE_TYPE,
            0,
            &ic::heartbeat::build_request(2),
        );
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 3);
        assert_eq!(results.heartbeat_reply, Some(2));
        assert!(!results.timesync_ok);
        assert_eq!(signals.0, [2, 2]);
    }

    #[test]
    fn a_timesync_channel_records_whether_the_status_was_zero() {
        for (status, expected) in [(0, true), (0x8000_4005, false)] {
            let (mut channel, mut memory, send, recv) = channel(IcKind::TimeSync);
            let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
            let later = Duration::from_secs(2);
            step(&mut channel, &mut memory, later, &mut results, &mut signals);
            recv.read(&mut memory);
            let negotiate =
                ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(4, 0)]).unwrap();
            guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &negotiate);
            let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
            assert!(log.contains(&"ic timesync written: true".to_string()));
            let request = recv.read(&mut memory);
            let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
            assert_eq!(header.msg_type, TIMESYNC_TYPE);
            guest_reply(&send, &mut memory, TIMESYNC_TYPE, status, &[0; 24]);
            step(&mut channel, &mut memory, later, &mut results, &mut signals);
            assert_eq!(channel.stage, 3);
            assert_eq!(results.timesync_ok, expected, "status {status:#x}");
            assert_eq!(results.heartbeat_reply, None);
        }
    }

    #[test]
    fn a_reply_of_the_wrong_kind_or_a_short_packet_changes_nothing() {
        let (mut channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        recv.read(&mut memory);
        // Too short to hold an IC header, then a heartbeat reply that arrives before the negotiation was answered.
        assert!(send.write(&mut memory, &[0; 8]));
        guest_reply(
            &send,
            &mut memory,
            ic::heartbeat::MESSAGE_TYPE,
            0,
            &ic::heartbeat::build_request(2),
        );
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 1);
        assert_eq!(results, IcResults::default());
        assert!(recv.read(&mut memory).is_empty());
    }

    #[test]
    fn a_pass_takes_at_most_the_packet_cap_from_the_ring_and_logs_a_bounded_number_of_lines() {
        let (mut channel, mut memory, send, _) = channel(IcKind::Heartbeat);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        // 300 packets of 32 bytes with the trailer fill most of the 12 KiB data area.
        for _ in 0..300 {
            assert!(send.write(&mut memory, &[0; 8]));
        }
        let mut lines = 0;
        lines += step(&mut channel, &mut memory, later, &mut results, &mut signals).len();
        assert_eq!(channel.packets_read(), MAX_PACKETS_PER_PASS as u64);
        let mut passes = 1;
        while channel.packets_read() < 300 {
            lines += step(&mut channel, &mut memory, later, &mut results, &mut signals).len();
            passes += 1;
            assert!(passes < 10, "the ring is drained a pass at a time");
        }
        assert_eq!(passes, 300_usize.div_ceil(MAX_PACKETS_PER_PASS));
        // A packet too short for an IC header logs only its own line: 32 of those, then one note.
        assert_eq!(lines, MAX_LOGGED_PACKETS as usize + 1);
    }

    #[test]
    fn a_packet_over_the_byte_cap_is_left_in_the_ring_not_read() {
        let (mut channel, mut memory, send, _) = channel(IcKind::Heartbeat);
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(send.write(&mut memory, &[0; MAX_PACKET_BYTES]));
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.packets_read(), 0);
    }

    #[test]
    fn a_full_receive_ring_is_logged_as_not_written_and_the_exchange_moves_on() {
        let (mut channel, mut memory, _, recv) = channel(IcKind::Heartbeat);
        // Park the receive ring's indices so that no packet fits: write index one byte behind the read index.
        let mut head = [0u8; 8];
        head[0..4].copy_from_slice(&99u32.to_le_bytes());
        head[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert!(memory.write(recv.pages()[0] << 12, &head));
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let log = step(
            &mut channel,
            &mut memory,
            Duration::from_secs(2),
            &mut results,
            &mut signals,
        );
        assert_eq!(log, ["ic negotiate written: false", "signal 2"]);
        assert_eq!(channel.stage, 1);
    }
}
