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

/// IC message type of time synchronisation (0 negotiate, 1 heartbeat, 2 KVP, 3 shutdown, 4 time sync, 5 VSS, 7 guest
/// service).
pub const TIMESYNC_TYPE: u16 = 4;

/// How long after the open the host sends its negotiation request (the prototype's 300 ms).
pub const NEGOTIATE_DELAY: Duration = Duration::from_millis(300);

/// Bytes before the IC header in a ring packet: the 16-byte packet descriptor and the 8-byte pipe header.
const IC_AT: usize = 16 + 8;

/// Which integration component a channel carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcKind {
    /// Heartbeat: the host sends a sequence number, the guest answers with it plus one.
    Heartbeat,
    /// Time synchronisation: the host sends a time sample, the guest answers with a status.
    TimeSync,
}

impl IcKind {
    /// The component a device class GUID (mixed-endian bytes) names, if it is one of the two.
    #[must_use]
    pub fn from_class(class: &[u8; 16]) -> Option<Self> {
        if *class == HEARTBEAT_CLASS {
            Some(Self::Heartbeat)
        } else if *class == TIMESYNC_CLASS {
            Some(Self::TimeSync)
        } else {
            None
        }
    }
}

/// What the exchanges have shown so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcResults {
    /// The sequence number in the guest's heartbeat reply (the request carries 1, so a working guest gives 2).
    pub heartbeat_reply: Option<u64>,
    /// Whether the guest answered a time-sync message with status zero.
    pub timesync_ok: bool,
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
    /// 0 waiting to negotiate, 1 negotiation sent, 2 request sent, 3 answered.
    pub stage: u8,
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
        }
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
                &[IcVersion::new(3, 0), IcVersion::new(4, 0)],
            )
            .ok()
            .and_then(|payload| ic_request(ic::NEGOTIATE_TYPE, (1, 0), (0, 0), &payload));
            self.send_request(memory, "negotiate", packet, log, signal);
            self.stage = 1;
        }
        if self.stage < 1 {
            return;
        }
        for packet in self.send.read(memory) {
            log.push(format!(
                "guest ring packet {:02x?}",
                &packet[..packet.len().min(64)]
            ));
            let Some(body) = packet.get(IC_AT..) else {
                continue;
            };
            let Ok(header) = IcHeader::parse_prefix(body) else {
                continue;
            };
            log.push(format!("ic reply header {header:?}"));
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
